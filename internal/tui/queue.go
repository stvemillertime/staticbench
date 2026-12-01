package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/queue"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/termsafe"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	qview "staticbench/internal/tui/views/queue"
)

// The Queue page. Open folder… (ctrl+w o, the page's
// [Open folder…], the menus' GO group, the palette) picks a folder in
// the Open… picker's folder mode; a bus job ("queue <folder>" in the
// jobs tray, with its Cancel) walks it and triages each file with the
// screenless triage (internal/queue over internal/triage) a few at a
// time, and the rows land on the Queue page as they finish. The page is
// the app's, as the Library is (one for every tab, a toolbar button, b):
// a folder is not one sample. Enter on a row opens its file in a sample
// tab through the ordinary open (openPath), which does what an open
// does; the queue itself writes nothing but the engines' result cache.
// [stop] or ctrl+x stops the fill (the rows so far stay), [again] runs
// the folder again.

const featQueue featureID = featFinder + 1

// queueCtl owns the Queue page's rows and its run (ADR 0002).
type queueCtl struct {
	sh  shell
	gen int // the queue: a new folder is a new one
	// root is the folder, as walked (absolute); shown is how it is drawn.
	root, shown string
	rows        []qrow.Row
	ver         uint64
	run         *queueRun // the fill in flight
	started     time.Time
	took        time.Duration
	last        queue.Batch
	stopped     bool
	err         error
	view        *qview.View
	// eng, when set, is what the queue triages with (tests); nil: the
	// session's engine pool.
	eng *triage.Engines
}

// queueRun is a fill in flight.
type queueRun struct {
	gen    int
	cancel context.CancelFunc
}

// queueBatchMsg is rows of queue gen that finished.
type queueBatchMsg struct {
	gen int
	b   queue.Batch
}

// queueDoneMsg ends queue gen's fill.
type queueDoneMsg struct {
	gen  int
	err  error
	took time.Duration
}

// queueAllMsg is a whole fill's messages, for an App with no bus (tests).
type queueAllMsg struct{ msgs []tea.Msg }

func (queueBatchMsg) feature() featureID { return featQueue }
func (queueDoneMsg) feature() featureID  { return featQueue }
func (queueAllMsg) feature() featureID   { return featQueue }

func (c *queueCtl) handle(msg tea.Msg) tea.Cmd {
	switch m := msg.(type) {
	case queueBatchMsg:
		c.applyBatch(m)
	case queueDoneMsg:
		c.applyDone(m)
	case queueAllMsg:
		for _, msg := range m.msgs {
			c.handle(msg)
		}
	}
	return nil
}

func (c *queueCtl) applyBatch(m queueBatchMsg) {
	if m.gen != c.gen {
		return // a queue since replaced
	}
	c.rows = append(c.rows, m.b.Rows...)
	c.last = m.b
	c.ver++
}

func (c *queueCtl) applyDone(m queueDoneMsg) {
	if m.gen != c.gen || c.run == nil {
		return
	}
	c.run.cancel()
	c.run, c.took = nil, m.took
	c.stopped = errors.Is(m.err, context.Canceled)
	if m.err != nil && !c.stopped {
		c.err = m.err
	}
	c.ver++
	c.sh.setStatus("queue: " + c.line())
}

// counts are the rows triaged, skipped and failed.
func (c *queueCtl) counts() (done, skipped, failed int) {
	for i := range c.rows {
		switch c.rows[i].State {
		case qrow.Done:
			done++
		case qrow.Skipped:
			skipped++
		default:
			failed++
		}
	}
	return done, skipped, failed
}

// line is the page's progress, or how the fill ended.
func (c *queueCtl) line() string {
	n := len(c.rows)
	switch {
	case c.err != nil:
		return "failed: " + termsafe.Line(c.err.Error())
	case c.run != nil && c.last.Walked:
		return fmt.Sprintf("triaging: %s of %s files", views.Commas(n), views.Commas(c.last.Found))
	case c.run != nil:
		return fmt.Sprintf("triaging: %s files, %s found so far", views.Commas(n), views.Commas(max(c.last.Found, n)))
	}
	done, skipped, failed := c.counts()
	s := fmt.Sprintf("%s files in %s: %s triaged", views.Commas(n), jobDur(c.took), views.Commas(done))
	if c.stopped {
		s = fmt.Sprintf("stopped after %s files (%s): %s triaged", views.Commas(n), jobDur(c.took), views.Commas(done))
	}
	if skipped > 0 {
		s += fmt.Sprintf(", %s skipped", views.Commas(skipped))
	}
	if failed > 0 {
		s += fmt.Sprintf(", %s failed", views.Commas(failed))
	}
	if c.last.Truncated {
		s += fmt.Sprintf(" · the walk stopped at %s files", views.Commas(queue.DefaultMaxFiles))
	}
	return s
}

func queueCommands() []Command {
	return []Command{
		{
			ID: "queue.open", Title: "Queue page: a folder's files, each triaged in the background",
			Bindings: []Binding{{Keys: []string{"b"}, Short: "Queue page"}},
			Run:      (*App).cmdQueueOpen, Keep: true,
		},
		{
			ID: "queue.folder", Title: "Open folder…: list a folder's files in the Queue, each triaged in the background",
			Bindings: []Binding{{Keys: []string{"ctrl+w o"}, Short: "Open folder…"}},
			Run:      (*App).cmdQueueFolder, Keep: true,
		},
		{
			ID: "queue.stop", Title: "Queue: end the fill early (the rows so far stay), or run the folder again",
			Bindings: []Binding{{Keys: []string{"ctrl+x"}, Short: "End or rerun the queue"}},
			Run:      (*App).cmdQueueStop, Keep: true,
		},
		{
			ID: "queue.show", Title: "Queue: list all rows, the new files, the known ones, the ones with prod hits, or the ones not triaged",
			Bindings: []Binding{
				{Keys: []string{"] b"}, Args: Args{Step: 1}, Title: "Queue: next show chip (all, new, known, hits, not triaged)"},
				{Keys: []string{"[ b"}, Args: Args{Step: -1}, Title: "Queue: previous show chip"},
			},
			Run: (*App).cmdQueueShow,
		},
	}
}

// queueView is the Queue page's view, made on first use.
func (a *App) queueView() *qview.View {
	c := a.fq
	if c.view == nil {
		c.view = qview.New(a.queueState)
	}
	return c.view
}

func (a *App) queueState() qview.State {
	c := a.fq
	st := qview.State{Ver: c.ver, Gen: c.gen, Root: c.shown, Rows: c.rows, Running: c.run != nil}
	if c.root != "" {
		st.Line = c.line()
	}
	for _, t := range a.samples {
		if t.buf != nil && t.path != "" && strings.HasPrefix(t.path, c.root) {
			if st.Opened == nil {
				st.Opened = map[string]bool{}
			}
			st.Opened[t.path] = true
		}
	}
	return st
}

// queueShown reports whether the center panel shows the Queue page.
func (a *App) queueShown() bool {
	return a.fq.view != nil && a.centerShows(a.fq.view)
}

func (a *App) cmdQueueOpen(Args) tea.Cmd {
	t := a.sampleTab
	if t == nil || t.panels[PanelCenter] == nil {
		a.status = "no sample tab to show the queue in"
		return nil
	}
	t.panels[PanelCenter].show(a.queueView())
	a.focus = PanelCenter
	if c := a.fq; c.root != "" {
		a.status = "queue: " + c.line() + " · Enter opens a row · s sorts · / filters · ] b next show chip"
	} else {
		a.status = "queue: no folder yet · Open folder… (ctrl+w o) triages every file of one in the background"
	}
	return nil
}

// cmdQueueFolder opens the Open… picker in its folder mode; with
// Args.Text (the [again] button, a test) it queues that folder at once.
func (a *App) cmdQueueFolder(args Args) tea.Cmd {
	if args.Text != "" {
		return a.startQueue(args.Text)
	}
	a.keys.Reset()
	p := &openPicker{folders: true}
	p.home, _ = os.UserHomeDir()
	switch {
	case a.fq.root != "":
		p.start = a.fq.root
	case a.buf != nil && a.path != "" && filepath.IsAbs(a.path):
		p.start = filepath.Dir(a.path)
	}
	if p.start != "" {
		p.query = p.tilde(p.start)
		if !strings.HasSuffix(p.query, string(filepath.Separator)) {
			p.query += string(filepath.Separator)
		}
	}
	a.picker = p
	a.status = "Open folder: Enter on ▸ queue lists every file of the folder · Enter on a folder goes in · Tab completes"
	return a.pickerRefresh()
}

func (a *App) cmdQueueStop(Args) tea.Cmd {
	c := a.fq
	switch {
	case c.run != nil:
		c.run.cancel()
		a.status = "stopping the queue: the rows so far stay…"
		return nil
	case c.root != "":
		return a.startQueue(c.root)
	}
	a.status = "no folder is queued: Open folder… (ctrl+w o) picks one"
	return nil
}

func (a *App) cmdQueueShow(args Args) tea.Cmd {
	v, ok := a.panels[a.target(args)].view().(*qview.View)
	if !ok {
		a.status = noQueue
		return nil
	}
	if args.Point {
		if s, ok := v.ShowAt(views.Point{X: args.X, Y: args.Y}); ok {
			v.SetShow(s)
			a.status = a.queueShowLine(v)
			return nil
		}
	}
	step := args.Step
	if step == 0 {
		step = 1
	}
	v.StepShow(step)
	a.status = a.queueShowLine(v)
	return nil
}

func (a *App) queueShowLine(v *qview.View) string {
	listed, all := v.Listed()
	return fmt.Sprintf("queue: showing %s · %s of %s rows", v.Show(), views.Commas(listed), views.Commas(all))
}

const noQueue = "the Queue page is not showing (b shows it)"

// queueWorkers is how many files the TUI's queue triages at once;
// queueMaxSize the largest it triages (0: queue.DefaultMaxSize). Tests
// change them.
var (
	queueWorkers       = queue.DefaultWorkers
	queueMaxSize int64 = 0
)

// startQueue replaces the queue with dir's files and starts filling it.
func (a *App) startQueue(dir string) tea.Cmd {
	root, err := queue.Root(dir)
	if err != nil {
		a.status = "Open folder: " + termsafe.Line(err.Error())
		return nil
	}
	c := a.fq
	if c.run != nil {
		c.run.cancel()
	}
	c.gen++
	c.root, c.rows, c.last, c.stopped, c.err, c.took = root, nil, queue.Batch{}, false, nil, 0
	c.shown = root
	if home, _ := os.UserHomeDir(); home != "" && (root == home || strings.HasPrefix(root, home+string(filepath.Separator))) {
		c.shown = "~" + root[len(home):]
	}
	c.ver++
	ctx, cancel := context.WithCancel(context.Background())
	c.run = &queueRun{gen: c.gen, cancel: cancel}
	c.started = a.now()
	a.cmdQueueOpen(Args{})
	a.status = "queue: triaging every file of " + termsafe.Line(c.shown) + " in the background · ctrl+x stops · Enter opens a row"

	eng := triage.Engines{Router: StringsOnly().Router, Workers: queueWorkers()}
	switch rt := a.eng; {
	case c.eng != nil:
		eng = *c.eng
	case rt != nil && rt.cfg != nil:
		eng.Router, eng.Cache, eng.Lookup, eng.Scorer = rt.cfg.Router, rt.cfg.Cache, rt.cfg.Lookup, rt.scorer
		if w := rt.cfg.ScanWorkers; w != nil {
			eng.Router = eng.Router.Map(w.Engine) // the YARA-X slots in the scan worker
		}
	}
	idx, _ := eng.Lookup.(queue.Index)
	eng.Timeout = a.limit.Get() // each file's deadline: [limits] sample_timeout
	opt := queue.Options{Workers: queueWorkers(), MaxSize: queueMaxSize, Chaff: eng.Scorer != nil}
	gen := c.gen
	fill := func(jctx context.Context, send func(tea.Msg)) error {
		start := time.Now()
		// The files' engine jobs report nothing to this job's row: its
		// progress is files.
		fctx := bus.Reporting(jctx, 0, func(tea.Msg) {})
		r := triage.New(fctx, eng)
		defer r.Close()
		err := queue.Run(fctx, r, idx, root, opt, func(b queue.Batch) {
			send(queueBatchMsg{gen: gen, b: b})
			total := int64(0)
			if b.Walked {
				total = int64(b.Found)
			}
			bus.Report(jctx, int64(b.Sent), total)
		})
		send(queueDoneMsg{gen: gen, err: err, took: time.Since(start)})
		return err
	}
	if a.bus != nil {
		a.bus.Go(a.jobCtx(), "queue "+filepath.Base(root), func(bctx context.Context, send func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			return fill(jctx, send)
		})
		return nil
	}
	return func() tea.Msg {
		var all queueAllMsg
		_ = fill(ctx, func(m tea.Msg) { all.msgs = append(all.msgs, m) })
		return all
	}
}

// queueJump is Enter or a double-click on the Queue page: the row's file
// opens in a sample tab, the ordinary open; a row that was not triaged
// says why instead, but for a file too big for the queue, which opens
// on its own.
func (a *App) queueJump(args Args) (tea.Cmd, bool) {
	v, ok := a.panels[a.target(args)].view().(*qview.View)
	if !ok {
		return nil, false
	}
	var r qrow.Row
	if args.Point {
		r, ok = v.RowAt(views.Point{X: args.X, Y: args.Y})
	} else {
		r, ok = v.CursorRow()
	}
	if !ok {
		return nil, true
	}
	if r.State != qrow.Done && !strings.HasPrefix(r.Reason, "over ") {
		a.status = termsafe.Line(r.Rel) + ": " + termsafe.Line(r.Reason)
		return nil, true
	}
	return a.openPath(r.Path), true
}

// Queue is the Queue page's view and rows (tests).
func (a *App) Queue() (*qview.View, []qrow.Row, bool) {
	return a.fq.view, a.fq.rows, a.fq.run != nil
}
