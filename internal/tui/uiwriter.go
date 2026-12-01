package tui

import (
	"slices"
	"sync"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
)

// The ui.toml writer (ADR 0004). saveUI hands each new
// config.UI to the writer and returns at once; the UI goroutine never
// touches the file. The writer writes the latest version it has: a
// version that a newer one arrives behind before its turn is never
// written (a layout drag writes once at its end). Just before it writes,
// it reads ui.toml and keeps off a plugin that another program switched
// off there. Each saveUI's command waits for the write that
// covers it and answers uiSavedMsg.
//
// There is one writer per ui.toml path in the process, so two Apps on
// one home (tests make several) never write it at once. Its goroutine
// runs only while there is something to write: an idle writer holds no
// goroutine (the leak checks).

// uiFiles are the writer's file operations, so a test can count writes
// and fail them (ADR 0004 step 4).
type uiFiles interface {
	Read(path string) (config.UI, error)
	Write(path string, u config.UI) error
}

type diskUI struct{}

func (diskUI) Read(path string) (config.UI, error)  { return config.ReadUI(path) }
func (diskUI) Write(path string, u config.UI) error { return config.WriteUI(path, u) }

// uiSavedMsg is what a ui.toml write did: Seq the newest version it
// wrote, Dropped the plugins it kept off because ui.toml had them off,
// Wrote the plugins the file has now, Err why it failed.
type uiSavedMsg struct {
	Seq     uint64
	Dropped []string
	Wrote   []string
	Err     error
}

type uiJob struct {
	seq uint64
	ui  config.UI
}

type uiWriter struct {
	path  string
	files uiFiles

	mu      sync.Mutex
	cond    *sync.Cond
	seq     uint64 // the newest version handed in
	pending *uiJob // the version waiting to be written; nil: none
	running bool   // a goroutine is writing
	last    uiSavedMsg
	// diskOn is ui.toml's plugins as this writer last wrote them, or as
	// the App last read them (seen): a plugin in it that the file no
	// longer has was switched off by another program.
	diskOn []string
	writes int // writes made, for tests
}

var (
	uiWritersMu sync.Mutex
	uiWriters   = map[string]*uiWriter{}
)

// uiWriterFor is the writer of path; diskOn is the plugins as the caller
// read them, used only when the writer is new.
func uiWriterFor(path string, diskOn []string) *uiWriter {
	uiWritersMu.Lock()
	defer uiWritersMu.Unlock()
	w := uiWriters[path]
	if w == nil {
		w = &uiWriter{path: path, files: diskUI{}, diskOn: slices.Clone(diskOn)}
		w.cond = sync.NewCond(&w.mu)
		uiWriters[path] = w
	}
	return w
}

// flushUI waits until path's writer has nothing left to write. The App
// calls it at exit (Session.Close), tests before they read ui.toml.
func flushUI(path string) {
	uiWritersMu.Lock()
	w := uiWriters[path]
	uiWritersMu.Unlock()
	if w != nil {
		w.flush()
	}
}

// submit hands u in as the newest version and returns its number.
func (w *uiWriter) submit(u config.UI) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	w.pending = &uiJob{seq: w.seq, ui: u.Clone()}
	if !w.running {
		w.running = true
		go w.loop()
	}
	return w.seq
}

// seen records ui.toml's plugins as the App read them (Settings' load).
func (w *uiWriter) seen(onDisk []string) {
	w.mu.Lock()
	w.diskOn = slices.Clone(onDisk)
	w.mu.Unlock()
}

func (w *uiWriter) loop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.pending != nil {
		j := *w.pending
		w.pending = nil
		diskOn := slices.Clone(w.diskOn)
		w.mu.Unlock()
		res := w.write(j, diskOn)
		w.mu.Lock()
		w.writes++
		if res.Err == nil {
			w.diskOn = slices.Clone(res.Wrote)
		}
		w.last = res
		w.cond.Broadcast()
	}
	w.running = false
	w.cond.Broadcast()
}

// write reads ui.toml, keeps off what was switched off there, and writes
// j's version.
func (w *uiWriter) write(j uiJob, diskOn []string) uiSavedMsg {
	res := uiSavedMsg{Seq: j.seq}
	u := j.ui
	if cur, err := w.files.Read(w.path); err == nil {
		res.Dropped = offOnDisk(u.Plugins, diskOn, cur.Plugins)
		if len(res.Dropped) > 0 {
			u.Plugins = slices.DeleteFunc(slices.Clone(u.Plugins), func(n string) bool { return slices.Contains(res.Dropped, n) })
		}
	}
	if err := w.files.Write(w.path, u); err != nil {
		res.Err = err
		return res
	}
	res.Wrote = slices.Clone(u.Plugins)
	return res
}

// wait blocks until a version at least seq is written (or failed) and
// is what that write did.
func (w *uiWriter) wait(seq uint64) uiSavedMsg {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.last.Seq < seq && (w.running || w.pending != nil) {
		w.cond.Wait()
	}
	return w.last
}

func (w *uiWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.running || w.pending != nil {
		w.cond.Wait()
	}
}

// offOnDisk is the plugins of on that ui.toml had (diskOn, as this App
// last read or wrote it) and no longer has (onDisk): another program
// switched them off, and a write must not switch them on again.
func offOnDisk(on, diskOn, onDisk []string) []string {
	var off []string
	for _, n := range on {
		if slices.Contains(diskOn, n) && !slices.Contains(onDisk, n) {
			off = append(off, n)
		}
	}
	return off
}

// uiSaveCmd waits for the write of version seq off the UI goroutine.
func (w *uiWriter) saveCmd(seq uint64) tea.Cmd {
	return func() tea.Msg { return w.wait(seq) }
}

// FlushUI waits for ui.toml's writer to write what it was handed: at
// exit, after the UI goroutine has stopped, so the last change is kept.
func (a *App) FlushUI() {
	if w := a.set.writer; w != nil {
		w.flush()
	}
}
