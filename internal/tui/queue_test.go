package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/queue/queuetest"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	qview "staticbench/internal/tui/views/queue"
)

// queueIndex is the queue tests' index: prevalence from a table, and
// the samples it is told it holds.
type queueIndex struct {
	queuetest.Lookup
	*queuetest.Index
}

func queueLookup(known map[evidence.BufferID]index.KnownSample) queueIndex {
	return queueIndex{
		Lookup: queuetest.Lookup{
			"yara:prod/Alpha":    {MalFiles: 40, MalTotal: 100, GoodTotal: 100},
			"yara:prod/Beta":     {MalFiles: 3, MalTotal: 100, GoodTotal: 100},
			"yara:lab/Gamma":     {MalFiles: 2, GoodFiles: 1, MalTotal: 100, GoodTotal: 100},
			"feature:test.own=7": {MalFiles: 1, MalTotal: 100, GoodTotal: 100},
		},
		Index: &queuetest.Index{Known: known},
	}
}

func fileID(t *testing.T, p string) evidence.BufferID {
	t.Helper()
	b, err := buffer.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	return b.ID
}

// queueApp is the fixture app with the queue's stand-in engines over a
// synthetic folder of n files and the odd rows; f0003.bin is known
// malware, f0004.bin known goodware.
func queueApp(t *testing.T, w, h, n int) (*App, string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root reads locked.bin")
	}
	a := newSampleApp(t, fixtureSample(), w, h, nil)
	dir := t.TempDir()
	queuetest.Folder(t, dir, n)
	look := queueLookup(map[evidence.BufferID]index.KnownSample{
		fileID(t, filepath.Join(dir, "f0003.bin")): {Mal: true, Corpora: []string{"malware"}},
		fileID(t, filepath.Join(dir, "f0004.bin")): {Good: true, Corpora: []string{"goodware"}},
	})
	a.fq.eng = &triage.Engines{Router: queuetest.Router(t), Lookup: look}
	was := queueMaxSize
	queueMaxSize = 1 << 20
	t.Cleanup(func() { queueMaxSize = was })
	return a, dir
}

// queueLine is the screen row holding s.
func queueLine(t *testing.T, a *App, s string) string {
	t.Helper()
	for _, l := range plain(a) {
		if strings.Contains(l, s) {
			return l
		}
	}
	t.Fatalf("no %q on screen:\n%s", s, strings.Join(plain(a), "\n"))
	return ""
}

// TestQueueFill: b shows the empty Queue page with its [Open folder…];
// ctrl+w o opens the picker in its folder mode (folders only, the queue
// row first); Enter on it fills the page: one row per file with its
// format, its prod hits (most specific first), its rarest evidence, new
// or known, and a row with the reason for each odd entry; the toolbar's
// Queue button is lit, the side panels fold, the status line says how it
// ended. Nothing is added to the index.
func TestQueueFill(t *testing.T) {
	a, dir := queueApp(t, 160, 48, 30)
	pressDrain(a, "b")
	if a.pageCmd() != "queue.open" || !hasLine(plain(a), "No folder queued") || !hasLine(plain(a), qview.FolderButton) {
		t.Fatalf("b: page %s\n%s", a.pageCmd(), strings.Join(plain(a), "\n"))
	}
	if b := toolBt(t, a, "Queue"); !b.Active {
		t.Error("the Queue button is not lit")
	}
	if !a.appPage() {
		t.Error("the Queue is not an app page")
	}

	// The folder picker: folders only, the queue row on top.
	pressDrain(a, "ctrl+w", "o")
	open, _, _, _ := a.OpenPicker()
	if !open || !a.picker.folders {
		t.Fatalf("ctrl+w o: picker %v", open)
	}
	a.picker.query = dir + "/"
	drain(a, a.pickerRefresh())
	_, _, rows, sel := a.OpenPicker()
	if len(rows) < 3 || !strings.HasPrefix(rows[1], "queue every file under") || sel != 1 {
		t.Fatalf("folder rows %q, sel %d", rows, sel)
	}
	for _, r := range rows {
		if strings.Contains(r, "f0001.bin") {
			t.Errorf("a file in the folder picker: %q", r)
		}
	}
	if !hasLine(plain(a), " Open folder ") || !hasLine(plain(a), "sub/") {
		t.Errorf("picker frame:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "enter")
	v, qrows, running := a.Queue()
	if running || len(qrows) != 30+len(queuetest.Odd) {
		t.Fatalf("filled: %d rows, running %v (status %q)", len(qrows), running, a.Status())
	}
	if !strings.HasPrefix(a.Status(), "queue: 38 files in ") || !strings.Contains(a.Status(), "31 triaged, 5 skipped, 2 failed") {
		t.Errorf("status %q", a.Status())
	}
	for _, want := range []string{"QUEUE", "38 files in", "[Open folder…]", "[again]", "show [all 38]  [new 29]  [known 2]  [hits 15]  [not triaged 7]",
		"file", "format", "prod hits", "rarest", "kept", "known"} {
		if !hasLine(plain(a), want) {
			t.Errorf("no %q:\n%s", want, strings.Join(plain(a), "\n"))
		}
	}
	for name, want := range map[string][]string{
		"f0000.bin":   {"data", "Beta, Alpha", "3m 0g prod/Beta", "new"},
		"f0003.bin":   {"Alpha", "40m 0g prod/Alpha", "mal"},
		"f0004.bin":   {"good"},
		"f0007.bin":   {"1m 0g test.own=7"},
		"empty.bin":   {"empty file"},
		"huge.bin":    {"over 1 MB"},
		"pipe":        {"named pipe", "not a regular file"},
		"to-file.lnk": {"link", "a link to a file: not fol"},
		"to-dir.lnk":  {"a link to a folder"},
		"broken.lnk":  {"broken link"},
		"locked.bin":  {"permission denied"},
	} {
		l := queueLine(t, a, " "+name+" ")
		for _, w := range want {
			if !strings.Contains(l, w) {
				t.Errorf("%s: no %q in %q", name, w, l)
			}
		}
	}
	if v == nil || !a.queueShown() {
		t.Fatal("the page is not showing")
	}
	if l, all := v.Listed(); l != all {
		t.Errorf("listed %d of %d", l, all)
	}
	_ = dir
}

// TestQueueSortShowFilter: s steps the sort (rarest first), a heading
// click sorts and a second reverses; ] b and a click on a chip narrow
// the rows; / filters by words; the cursor stays on its row.
func TestQueueSortShowFilter(t *testing.T) {
	a, dir := queueApp(t, 160, 48, 30)
	drain(a, a.Run("queue.folder", Args{Text: dir}))
	v, _, _ := a.Queue()
	pressDrain(a, "s") // order found → rarest
	if c, _ := v.Sort(); c != qview.ColRare {
		t.Fatalf("s: sort %v", c)
	}
	if r, _ := v.CursorRow(); r.Rel != "broken.lnk" {
		t.Errorf("the cursor left its row: %q", r.Rel)
	}
	pressDrain(a, "g", "g")
	if r, _ := v.CursorRow(); r.Rare == nil || r.Rare.Label != "test.own=7" {
		t.Errorf("rarest first: %+v", r.Rare)
	}
	if !hasLine(plain(a), "sorted by rarest") || !hasLine(plain(a), "rarest▾") {
		t.Error("the sort is not shown")
	}
	// A click on the "prod hits" heading, twice.
	x, y := chipAt(t, a, "  file", "prod hits")
	clickDrain(a, x, y, tea.MouseLeft)
	if c, desc := v.Sort(); c != qview.ColHits || desc {
		t.Errorf("heading click: %v %v", c, desc)
	}
	pressDrain(a, "g", "g")
	if r, _ := v.CursorRow(); r.HitCount != 2 {
		t.Errorf("most hits first: %+v", r)
	}
	clickDrain(a, x, y, tea.MouseLeft)
	if _, desc := v.Sort(); !desc {
		t.Error("a second click did not reverse")
	}

	// ] b: new; a click on "not triaged".
	pressDrain(a, "]", "b")
	if v.Show() != qview.ShowNew || !strings.Contains(a.Status(), "showing new · 29 of 38 rows") {
		t.Errorf("] b: %v %q", v.Show(), a.Status())
	}
	x, y = chipAt(t, a, " show ", "not triaged")
	clickDrain(a, x, y, tea.MouseLeft)
	if l, _ := v.Listed(); v.Show() != qview.ShowOther || l != 7 {
		t.Errorf("chip click: %v, %d listed", v.Show(), l)
	}
	pressDrain(a, "[", "b", "[", "b", "[", "b", "[", "b")
	if v.Show() != qview.ShowAll {
		t.Fatalf("[ b back to all: %v", v.Show())
	}

	// / filters by words.
	pressDrain(a, "/")
	for _, k := range "beta new" {
		if k == ' ' {
			pressDrain(a, "space")
			continue
		}
		pressDrain(a, string(k))
	}
	pressDrain(a, "enter")
	if l, _ := v.Listed(); l != 6 || v.Filter() != "beta new" {
		t.Errorf("filter %q: %d listed", v.Filter(), l)
	}
	if !hasLine(plain(a), "/ filter: beta new") {
		t.Error("no filter row")
	}
	pressDrain(a, "/", "esc")
	if l, all := v.Listed(); l != all {
		t.Errorf("Esc kept the filter: %d of %d", l, all)
	}
}

// TestQueueOpen: Enter on a triaged row opens its file in a new tab
// (the ordinary open), and the row is marked ●; the Queue button brings
// the page back, the same for every tab; Enter on a row that was not
// triaged says why and opens nothing; ctrl+x runs the folder again; the
// right-click menu, the hint line and the palette have the queue's
// actions.
func TestQueueOpen(t *testing.T) {
	a, dir := queueApp(t, 160, 48, 30)
	drain(a, a.Run("queue.folder", Args{Text: dir}))
	v, _, _ := a.Queue()
	// broken.lnk is the first row: Enter says why.
	pressDrain(a, "enter")
	if len(a.samples) != 1 || !strings.Contains(a.Status(), "broken.lnk: broken link") {
		t.Fatalf("Enter on a broken link: %d tabs, %q", len(a.samples), a.Status())
	}
	if head, hs := a.Hints(); head != "QUEUE" || len(hs) == 0 || hs[0].Key == "enter" {
		t.Errorf("hints on a broken link: %q %+v", head, hs)
	}
	// Down to f0000.bin.
	for {
		r, _ := v.CursorRow()
		if r.Rel == "f0000.bin" {
			break
		}
		pressDrain(a, "j")
	}
	if _, hs := a.Hints(); len(hs) == 0 || hs[0].Key != "enter" || hs[0].Label != "open in a tab" {
		t.Errorf("hints: %+v", hs)
	}
	pressDrain(a, "enter")
	if len(a.samples) != 2 || a.path != filepath.Join(dir, "f0000.bin") {
		t.Fatalf("Enter opened %d tabs, path %q (status %q)", len(a.samples), a.path, a.Status())
	}
	if a.pageCmd() != "analysis.open" {
		t.Errorf("the new tab shows %s", a.pageCmd())
	}
	clickTool(t, a, "Queue")
	if !a.queueShown() || !hasLine(plain(a), "●f0000.bin") {
		t.Errorf("the page is not back, or the row is not marked:\n%s", strings.Join(plain(a), "\n"))
	}
	// Another tab: the same page.
	pressDrain(a, "g", "t")
	if !a.queueShown() {
		t.Error("the Queue left with the tab")
	}

	// The right-click menu.
	l := queueLine(t, a, " f0001.bin ")
	_ = l
	x, y := chipAt(t, a, " f0001.bin", "f0001.bin")
	clickDrain(a, x, y, tea.MouseRight)
	for _, title := range []string{"Open the file in a tab", "Open folder… (queue another)", "Run the folder again", "Filter the rows (type to narrow)…", "Show: next chip (new, known, hits…)"} {
		menuIt(t, a, title)
	}
	pressDrain(a, "esc")

	// ctrl+x again: the same rows.
	gen := a.fq.gen
	pressDrain(a, "ctrl+x")
	if _, rows, _ := a.Queue(); a.fq.gen != gen+1 || len(rows) != 38 {
		t.Errorf("again: gen %d → %d, %d rows", gen, a.fq.gen, len(rows))
	}
	// The palette lists every queue command.
	pressDrain(a, "ctrl+p")
	for _, k := range "queue" {
		pressDrain(a, string(k))
	}
	seen := map[CommandID]bool{}
	for _, it := range a.palette.items {
		seen[it.Command] = true
	}
	for _, id := range []CommandID{"queue.open", "queue.folder", "queue.stop", "queue.show"} {
		if !seen[id] {
			t.Errorf("palette: no %s", id)
		}
	}
	pressDrain(a, "esc")
}

// TestQueueNoSampleAndErrors: the Queue works with no file open; a path
// that is not a folder says so; ctrl+x with nothing queued says why;
// ] b off the page says where it works.
func TestQueueNoSampleAndErrors(t *testing.T) {
	a := newApp(t, 98, 22)
	pressDrain(a, "ctrl+x")
	if !strings.Contains(a.Status(), "no folder is queued") {
		t.Errorf("ctrl+x: %q", a.Status())
	}
	if ok, why := a.Can("queue.stop", Args{}); ok || why == "" {
		t.Errorf("Can queue.stop: %v %q", ok, why)
	}
	pressDrain(a, "]", "b")
	if !strings.Contains(a.Status(), noQueue) {
		t.Errorf("] b off the page: %q", a.Status())
	}
	pressDrain(a, "b")
	if a.pageCmd() != "queue.open" {
		t.Fatalf("no sample: b shows %s (status %q)", a.pageCmd(), a.Status())
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	drain(a, a.Run("queue.folder", Args{Text: f}))
	if !strings.Contains(a.Status(), "is not a folder") {
		t.Errorf("a file: %q", a.Status())
	}
	// A typed path with nothing listed is queued as typed.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one.bin"), queuetest.File(1), 0o600); err != nil {
		t.Fatal(err)
	}
	pressDrain(a, "ctrl+w", "o")
	a.picker.query = dir
	drain(a, a.pickerRefresh())
	drain(a, a.pickerChoose(-1))
	if _, rows, _ := a.Queue(); len(rows) != 1 || rows[0].State != qrow.Done {
		t.Errorf("typed path: %+v (status %q)", rows, a.Status())
	}
	for _, sz := range [][2]int{{98, 22}, {60, 16}, {40, 12}} {
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for i, l := range plain(a) {
			if w := len([]rune(l)); w > sz[0] {
				t.Errorf("%v: line %d is %d wide", sz, i, w)
			}
		}
	}
}

// TestQueueGlossary: every word the page draws that is not the files'
// own is in the glossary, drawn somewhere on the page; hovering a
// heading and a chip says what it means; F1 explains the page.
func TestQueueGlossary(t *testing.T) {
	a, dir := queueApp(t, 160, 48, 30)
	var frames []string
	shot := func() { frames = append(frames, strings.Join(plain(a), "\n")) }
	pressDrain(a, "b")
	shot()
	drain(a, a.Run("queue.folder", Args{Text: dir}))
	shot()
	pressDrain(a, "/", "x")
	shot()
	pressDrain(a, "esc")
	// A queue mid-fill: [stop] and "triaging:".
	a.fq.run = &queueRun{gen: a.fq.gen, cancel: func() {}}
	a.fq.last.Walked = true
	a.fq.ver++
	shot()
	a.fq.last.Walked = false
	a.fq.ver++
	shot()
	a.fq.run = nil
	// A row known from the "opened" corpus, one in both, an open tab.
	a.fq.rows[3].Polarity, a.fq.rows[4].Polarity = "opened", "mal+good"
	a.fq.rows[3].Known, a.fq.rows[4].Known = qrow.InIndex, qrow.InIndex
	a.fq.ver++
	drain(a, a.openPath(filepath.Join(dir, "f0000.bin")))
	clickTool(t, a, "Queue")
	shot()
	all := strings.Join(frames, "\n")
	for _, g := range glossary {
		if g.scope != "Queue" {
			continue
		}
		for _, term := range g.terms {
			if strings.HasSuffix(term, "▴") || strings.HasSuffix(term, "▾") && !strings.Contains(all, term) {
				continue // the other direction's mark
			}
			if !strings.Contains(all, term) {
				t.Errorf("Queue: %q is never drawn", term)
			}
		}
	}
	for _, h := range []struct{ row, what, want string }{
		{"  file", "rarest", "no goodware file has"},
		{" show ", "not triaged", "did not triage"},
		{"QUEUE", "[Open folder…]", "Picks a folder"},
	} {
		x, y := chipAt(t, a, h.row, h.what)
		if _, text, ok := a.explainAt(x, y); !ok || !strings.Contains(text, h.want) {
			t.Errorf("hover over %q: %q %v", h.what, text, ok)
		}
	}
	if _, text, ok := a.explainAt(toolBt(t, a, "Queue").X0, headerRows); !ok || !strings.Contains(text, "Queue page") {
		t.Errorf("hover over the toolbar's Queue: %q", text)
	}
	a.Update(tea.KeyPressMsg{Code: tea.KeyF1})
	if open, _ := a.Explain(); !open || !hasLine(plain(a), "never executed") {
		t.Errorf("F1 on the Queue: open %v\n%s", open, strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "esc")
}

// TestQueueJob: with the session's bus, the fill is a job of the jobs
// tray with the session's own engines (no stand-in), its rows land as
// batches while it runs, and ctrl+x (or the tray's Cancel) stops it:
// the rows so far stay and the page says it was stopped.
func TestQueueJob(t *testing.T) {
	dir := t.TempDir()
	for i := range 400 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), queuetest.File(i, "HIT:prod/Alpha"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	was := queueWorkers
	queueWorkers = func() int { return 1 }
	t.Cleanup(func() { queueWorkers = was })
	look := queueLookup(nil)
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: &Engines{Router: queuetest.RouterWith(t, queuetest.Engine{Delay: 10 * time.Millisecond}), Lookup: look},
		Settings: SettingsOptions{Home: config.PathsFor(t.TempDir()), SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ch := make(chan tea.Msg, 8192)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	drain(a, a.Run("queue.folder", Args{Text: dir}))
	deadline := time.After(30 * time.Second)
	var job *jobRow
	for job == nil || len(a.fq.rows) == 0 {
		select {
		case m := <-ch:
			_, c := a.Update(m)
			drain(a, c)
		case <-deadline:
			t.Fatal("no rows")
		}
		for _, r := range a.jobs {
			if strings.HasPrefix(r.name, "queue ") {
				job = r
			}
		}
	}
	if job.tab != nil || !hasLine(plain(a), "triaging:") || !hasLine(plain(a), "[stop]") {
		t.Errorf("job %+v\n%s", job, strings.Join(plain(a), "\n"))
	}
	if r := a.fq.rows[0]; r.State != qrow.Done || r.HitCount != 1 || r.Known != qrow.New {
		t.Errorf("row with the session's engines: %+v", r)
	}
	pressDrain(a, "ctrl+x")
	for a.fq.run != nil {
		select {
		case m := <-ch:
			_, c := a.Update(m)
			drain(a, c)
		case <-deadline:
			t.Fatal("the stop never landed")
		}
	}
	n := len(a.fq.rows)
	if n == 0 || n >= 400 || !a.fq.stopped || !strings.Contains(a.Status(), "stopped after") || !hasLine(plain(a), "[again]") {
		t.Errorf("stopped: %d rows, %v, %q", n, a.fq.stopped, a.Status())
	}
}

// TestGoldenQueue: the Queue page filled from the synthetic folder,
// sorted by rarest, at both golden sizes (the folder's name and the
// time fixed: they are the machine's).
func TestGoldenQueue(t *testing.T) {
	for _, sz := range goldenSizes {
		a, dir := queueApp(t, sz[0], sz[1], 30)
		drain(a, a.Run("queue.folder", Args{Text: dir}))
		a.fq.shown, a.fq.took = "~/cases/folder", 1500*time.Millisecond
		a.fq.ver++
		pressDrain(a, "s", "g", "g")
		checkGolden(t, "queue", sz[0], sz[1], a.Render())
	}
}
