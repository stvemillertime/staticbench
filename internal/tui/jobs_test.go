package tui

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"staticbench/internal/analyze"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"staticbench/internal/bus"
	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/upkeep"
)

// slowEngine is a synthetic slow engine in the strings slot: it reads
// the buffer in 200 steps of 20 ms, reporting each (bus.Report), and
// stops when its context ends. Its pacing runs on a goroutine of its
// own, so a run that outlives its cancel leaks one.
type slowEngine struct {
	running  atomic.Int32
	returned chan time.Time
}

func (e *slowEngine) Info() engine.Info {
	return engine.Info{Slot: adapters.SlotStrings, Name: "slow", Version: "1"}
}
func (e *slowEngine) Config() string { return "" }

func (e *slowEngine) Run(ctx context.Context, _ *evidence.Buffer, _ engine.Hints, _ engine.Emit) error {
	e.running.Add(1)
	defer func() { e.running.Add(-1); e.returned <- time.Now() }()
	const steps = 200
	tick := make(chan struct{})
	e.running.Add(1)
	go func() { // the pacer
		defer e.running.Add(-1)
		defer close(tick)
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for range steps {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			select {
			case <-ctx.Done():
				return
			case tick <- struct{}{}:
			}
		}
	}()
	done := int64(0)
	for range tick {
		done++
		engine.Report(ctx, done, steps)
	}
	return ctx.Err()
}

var pctRE = regexp.MustCompile(`(\d+) %`)

// TestJobsTrayCancelsASlowEngine is the tray's done-when: a synthetic
// slow engine shows in the tray within one frame of starting, its
// percent moves, Cancel ends it within 100 ms, its Evidence section says
// "cancelled", not empty, and nothing of it is left running (goleak).
// The list opens by key, its Cancel is a click; the palette has both.
func TestJobsTrayCancelsASlowEngine(t *testing.T) {
	before := goleak.IgnoreCurrent()
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	slow := &slowEngine{returned: make(chan time.Time, 1)}
	eng.Router.Remove(adapters.SlotStrings)
	if err := eng.Router.Register(slow); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng,
		Settings: SettingsOptions{Home: config.PathsFor(t.TempDir()), SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	frame := func() string { return strings.Join(plain(a), "\n") }
	isSlow := func(r *jobRow) bool { return r != nil && r.name == "engine "+adapters.SlotStrings }

	// Within one frame of its JobStarted, the tray lists it.
	deadline := time.After(20 * time.Second)
	var id bus.JobID
	for id == 0 {
		select {
		case m := <-ch:
			_, c := a.Update(m)
			drain(a, c)
			if js, ok := m.(bus.JobStarted); ok && js.Name == "engine "+adapters.SlotStrings {
				id = js.ID
			}
		case <-deadline:
			t.Fatal("the slow engine never started")
		}
	}
	tray := plain(a)[a.h-2]
	if !regexp.MustCompile(`\d+ jobs? ▸`).MatchString(tray) {
		t.Fatalf("the frame after the slow engine started has no jobs entry in the tray: %q", tray)
	}
	if !isSlow(a.jobs[id]) || a.jobs[id].tab != a.sampleTab {
		t.Fatalf("job table row = %+v", a.jobs[id])
	}

	// The list opens by key and lists it with its tab; the percent moves,
	// in the list and in the STRINGS section.
	// An app job beside it, two minutes old and with no progress: the
	// list's "app", "running" and minutes.
	appJob := bus.JobID(1 << 40)
	a.Update(bus.JobStarted{ID: appJob, Name: "settings", Cancel: func() {}})
	a.jobs[appJob].start = a.jobs[appJob].start.Add(-2 * time.Minute)
	var frames []string
	pressDrain(a, "ctrl+w", "J")
	if ok, rows, _ := a.JobsList(); !ok || !strings.Contains(strings.Join(rows, "\n"), "engine strings") {
		t.Fatalf("ctrl+w J: list %v %q (status %q)", ok, rows, a.Status())
	}
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case m := <-ch:
			a.Update(m)
		case <-deadline:
			t.Fatalf("the percent did not move: %v", seen)
		}
		if r := a.jobs[id]; r != nil && r.total > 0 {
			f := frame()
			if !strings.Contains(f, "STRINGS · running ") {
				t.Fatalf("the STRINGS section does not say it is running:\n%s", f)
			}
			for _, m := range pctRE.FindAllStringSubmatch(f, -1) {
				seen[m[1]] = true
			}
			frames = append(frames, f)
		}
	}

	// Cancel by a click on the row's [Cancel].
	ok, _, _ := a.JobsList()
	if !ok {
		t.Fatal("the list closed")
	}
	l := a.jobList
	row := -1
	for i, rid := range l.rows {
		if rid == id {
			row = i
		}
	}
	if row < 0 {
		t.Fatalf("the slow engine is not a row of the list: %v", l.rows)
	}
	x, y := l.rect.X+1+l.cancelX[0], l.rect.Y+1+row
	if got := []rune(plain(a)[y])[x:]; !strings.HasPrefix(string(got), jobCancel) {
		t.Fatalf("no %s at (%d, %d): %q", jobCancel, x, y, string(got))
	}
	if title, text, ok := a.explainAt(x+1, y); !ok || !strings.Contains(title, "Cancel") || !strings.Contains(text, "only this one") {
		t.Errorf("hover over %s: %q %q %v", jobCancel, title, text, ok)
	}
	clicked := time.Now()
	clickDrain(a, x, y, tea.MouseLeft)
	if !a.jobs[id].cancelling {
		t.Fatalf("the click did not cancel (status %q)", a.Status())
	}
	frames = append(frames, frame()) // "cancelling", in the list and the section
	for a.jobs[id] != nil {
		select {
		case m := <-ch:
			a.Update(m)
		case <-deadline:
			t.Fatal("the cancelled job never ended")
		}
	}
	ended := <-slow.returned
	if d := ended.Sub(clicked); d > 100*time.Millisecond {
		t.Errorf("Cancel took %v to end the engine (want ≤ 100 ms)", d)
	}
	if d := time.Since(clicked); d > 100*time.Millisecond {
		t.Logf("the JobDone landed %v after the click", d)
	}
	f := frame()
	frames = append(frames, f)
	// Every word the list, the tray and the section draw is explained.
	all := strings.Join(frames, "\n")
	for _, g := range glossary {
		switch {
		case g.scope == "Jobs", g.scope == "Evidence" && slices.ContainsFunc(g.terms, func(s string) bool { return strings.HasPrefix(s, "cancel") || s == "running" }):
		default:
			continue
		}
		for _, term := range g.terms {
			if !strings.Contains(all, term) {
				t.Errorf("%s: %q is never drawn", g.scope, term)
			}
		}
	}
	if !strings.Contains(all, "jobs ▸") {
		t.Error("the tray never says jobs ▸")
	}
	a.Update(bus.JobDone{ID: appJob, Name: "settings"})
	if !strings.Contains(f, "STRINGS · cancelled") || !strings.Contains(f, "cancelled part way") {
		t.Errorf("the STRINGS section does not say cancelled:\n%s", f)
	}
	if es, ok := a.Evidence().Status(adapters.SlotStrings); !ok || !es.Cancelled {
		t.Errorf("strings status = %+v %v", es, ok)
	}
	if n := slow.running.Load(); n != 0 {
		t.Errorf("%d of the slow engine's goroutines still run after the cancel", n)
	}

	// The rest of the tab's work went on: the open settles.
	settle := time.After(15 * time.Second)
	for !a.Settled() {
		select {
		case m := <-ch:
			a.Update(m)
		case <-settle:
			t.Fatalf("not settled: painted %v statuses %+v jobs %d digests %v struct %v hidden %v", a.painted, a.Evidence().Statuses(), len(a.jobs), a.digests != nil, a.structView.Ready(), a.hiddenSettled(a.sampleTab))
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	<-s.Bus.Stopped()
	goleak.VerifyNone(t, before, goleak.IgnoreTopFunction("database/sql.(*DB).connectionOpener"))
}

// TestJobsCommandsReachable: the palette lists the jobs list and the
// cancel; with nothing running each says so; the tray shows no jobs
// entry when nothing runs.
func TestJobsCommandsReachable(t *testing.T) {
	a := newApp(t, 120, 30)
	for _, id := range []CommandID{"jobs.list", "jobs.cancel"} {
		found := false
		for _, e := range a.Registry().Palette() {
			found = found || e.Command == id
		}
		if !found {
			t.Errorf("%s is not in the palette", id)
		}
		if ok, why := a.Can(id, Args{}); ok || why != "no jobs running" {
			t.Errorf("%s with no jobs: %v %q", id, ok, why)
		}
	}
	clear(a.jobs)
	a.Render()
	if strings.Contains(plain(a)[a.h-2], "job") {
		t.Errorf("tray with no jobs: %q", plain(a)[a.h-2])
	}
	// A job the App starts (no tab) is listed as the app's, and ctrl+w x
	// cancels the newest.
	cancelled := false
	a.Update(bus.JobStarted{ID: 999, Name: "settings", Cancel: func() { cancelled = true }})
	a.Render()
	if !strings.Contains(plain(a)[a.h-2], "1 job ▸") {
		t.Errorf("tray with one job: %q", plain(a)[a.h-2])
	}
	tray := plain(a)[a.h-2]
	at := strings.Index(tray, "job ▸")
	if at < 0 {
		t.Fatalf("no jobs entry in the tray: %q", tray)
	}
	if title, text, ok := a.explainAt(len([]rune(tray[:at]))+1, a.h-2); !ok || !strings.Contains(title, "job") || !strings.Contains(text, "cancel") {
		t.Errorf("hover over the tray's jobs: %q %q %v", title, text, ok)
	}
	a.Update(bus.JobProgress{ID: 999, Done: 1234})
	if got := a.jobCells(a.jobs[999]); got[1] != "app" || got[2] != "1,234" {
		t.Errorf("row = %q", got)
	}
	pressDrain(a, "ctrl+w", "x")
	if !cancelled || !a.jobs[999].cancelling {
		t.Errorf("ctrl+w x did not cancel the job (status %q)", a.Status())
	}
	a.Update(bus.JobDone{ID: 999, Name: "settings", Err: context.Canceled})
	if len(a.jobs) != 0 || !strings.Contains(a.Status(), "settings cancelled") {
		t.Errorf("after its JobDone: %d jobs, status %q", len(a.jobs), a.Status())
	}
}

// blockingUpkeep's sweep waits for its context: a long walk of a corpus.
type blockingUpkeep struct {
	fakeUpkeep
	reindexPanics bool
}

func (b *blockingUpkeep) Sweep(ctx context.Context, name string, progress func(string)) (upkeep.Swept, error) {
	progress(name + ": looking for new files…")
	<-ctx.Done()
	return upkeep.Swept{Corpus: name}, ctx.Err()
}

func (b *blockingUpkeep) Reindex(ctx context.Context, progress func(string)) (analyze.Stats, error) {
	progress("3 of 9 samples scanned…")
	if b.reindexPanics {
		panic("a fault in the pass")
	}
	<-ctx.Done()
	return analyze.Stats{}, analyze.ErrInterrupted // what a cancelled pass returns
}

// TestReindexIsAJob: the rules' re-index is a job of
// the bus, so the tray lists it and Cancel stops it. The status line and
// the RULES row say it was cancelled and that what it scanned is kept,
// and the tray's own "cancelled after" does not take that line. A
// re-index that stops on a fault ends too: the line is not left saying it
// is being indexed.
func TestReindexIsAJob(t *testing.T) {
	up := &blockingUpkeep{}
	a, err := New(Options{Theme: theme.MonoTheme(), Settings: SettingsOptions{Upkeep: up, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New(context.Background())
	defer b.Close()
	ch := make(chan tea.Msg, 64)
	b.Attach(chanSender(ch))
	a.ctx, a.bus = context.Background(), b
	a.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	next := func() tea.Msg {
		select {
		case m := <-ch:
			a.Update(m)
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
			return nil
		}
	}
	started := func() {
		for m := next(); ; m = next() {
			if js, ok := m.(bus.JobStarted); ok && js.Name == reindexJob {
				return
			}
		}
	}
	if cmd := a.reindexRules(); cmd != nil {
		t.Fatal("with a bus the re-index is a job, not a command")
	}
	started()
	a.Render()
	if !strings.Contains(plain(a)[a.h-2], "1 job ▸") || a.set.rsBusy == "" {
		t.Fatalf("tray: %q, busy %q", plain(a)[a.h-2], a.set.rsBusy)
	}
	if a.reindexRules(); !strings.Contains(a.Status(), "the rules are being indexed") {
		t.Errorf("a second re-index while one runs: %q", a.Status())
	}
	pressDrain(a, "ctrl+w", "x")
	for len(a.jobs) > 0 {
		next()
	}
	if a.set.rsBusy != "" || !strings.Contains(a.set.rsLast, "cancelled") || !strings.Contains(a.Status(), "the samples scanned so far are kept") {
		t.Errorf("after the cancel: busy %q, last %q, status %q", a.set.rsBusy, a.set.rsLast, a.Status())
	}
	// A fault in the pass.
	up.reindexPanics = true
	a.reindexRules()
	started()
	for len(a.jobs) > 0 {
		next()
	}
	for a.set.rsBusy != "" { // the job's last message may follow its JobDone
		next()
	}
	if !strings.Contains(a.set.rsLast, "not indexed") || !strings.Contains(a.Status(), "rules not indexed") {
		t.Errorf("after a fault: last %q, status %q", a.set.rsLast, a.Status())
	}
	if a.reindexRules(); strings.Contains(a.Status(), "are being indexed") {
		t.Errorf("a re-index after the fault is refused: %q", a.Status())
	}
}

// TestSweepIsAJob: a watched corpus's sweep is a job of the
// bus, so the tray lists it as the app's and Cancel stops the walk; the
// Settings row says it was cancelled.
func TestSweepIsAJob(t *testing.T) {
	up := &blockingUpkeep{}
	a, err := New(Options{Theme: theme.MonoTheme(), Settings: SettingsOptions{Upkeep: up, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	b := bus.New(context.Background())
	defer b.Close()
	ch := make(chan tea.Msg, 64)
	b.Attach(chanSender(ch))
	a.ctx, a.bus = context.Background(), b
	a.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	if cmd := a.sweep("malware"); cmd != nil {
		t.Fatal("with a bus the sweep is a job, not a command")
	}
	next := func() tea.Msg {
		select {
		case m := <-ch:
			a.Update(m)
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
			return nil
		}
	}
	for m := next(); ; m = next() {
		if js, ok := m.(bus.JobStarted); ok && js.Name == "sweep malware" {
			break
		}
	}
	a.Render()
	if !strings.Contains(plain(a)[a.h-2], "1 job ▸") {
		t.Fatalf("tray: %q", plain(a)[a.h-2])
	}
	if c := a.jobCells(a.jobOrder()[0]); c[1] != "app" {
		t.Errorf("row %q", c)
	}
	pressDrain(a, "ctrl+w", "x")
	for len(a.jobs) > 0 {
		next()
	}
	if got := a.set.last["malware"]; !strings.Contains(got, "sweep cancelled") {
		t.Errorf("Settings row after the cancel: %q", got)
	}
}
