// Package viewhost runs view plugins:
// each one that is switched on is a tab of
// Analysis, drawn from the rows the plugin answers "view.render" with.
//
// The plugin is a supervised child (package plugin), started the first
// time its tab is shown and asked one thing at a time: "view.render" for
// a grid of a buffer at a size, and "view.event" when the analyst
// activates a region the plugin gave an id. While it runs it may read
// the buffers that are open (buffer.info, buffer.read), list a buffer's
// evidence (evidence.list) and ask what is selected (selection.get).
// Every grid and every action is checked (plugin.CheckGrid,
// plugin.CheckAction) before the caller has it. docs/PLUGINS.md has the
// contract.
//
// Render and Event wait for the plugin, so they are for jobs: the view
// (internal/tui/views/pluginview) draws the last grid it was given and
// never calls here. Nothing here decides that a plugin may run: Use is
// given the plugins the analyst switched on.
package viewhost

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
)

// The calls a view plugin answers.
const (
	MethodRender = "view.render"
	MethodEvent  = "view.event"
)

// MaxList is the most evidence one evidence.list answers with.
const MaxList = 10000

// Options configure a Set.
type Options struct {
	// HostVersion is staticbench's version, told to the plugins.
	HostVersion string
	// Log takes what a plugin logs (host.log) and the lines of its
	// standard error; nil drops them.
	Log func(plugin, level, msg string)
}

// EvidenceFunc lists the evidence of open buffer id that a filter
// profile's query keeps, at most MaxList of it; more says there was
// more. It is called from a plugin's request, never on the UI goroutine,
// and may wait.
type EvidenceFunc func(ctx context.Context, id evidence.BufferID, filter string) (evs []evidence.Evidence, more bool, err error)

// Set is the view plugins that are on, what runs of them, and what they
// may read: the open buffers, the selection and the evidence.
type Set struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	on     map[string]*viewer
	order  []string
	closed bool

	world    sync.RWMutex
	buffers  map[evidence.BufferID]*evidence.Buffer
	selected *evidence.Span
	evidence EvidenceFunc
}

// New makes a Set with nothing on.
func New(o Options) *Set {
	ctx, cancel := context.WithCancel(context.Background())
	return &Set{o: o, ctx: ctx, cancel: cancel, on: map[string]*viewer{}, buffers: map[evidence.BufferID]*evidence.Buffer{}}
}

// viewer is one view plugin.
type viewer struct {
	set *Set
	m   *plugin.Manifest

	// turn is held by the call that is open: a plugin is asked one thing
	// at a time, so one written as a plain read loop never finds a
	// second request where it waits for a host method's answer.
	turn chan struct{}

	mu   sync.Mutex
	proc *plugin.Proc // nil until its tab is shown
}

// Use says which plugins are switched on: the views among them replace
// the ones before. A plugin that is no longer in the list, or whose
// manifest changed, is stopped. It does not wait (a process is stopped
// in the background), so it may be called from the UI goroutine.
func (s *Set) Use(ms []*plugin.Manifest) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	next := map[string]*viewer{}
	var order []string
	for _, m := range ms {
		if m == nil || m.Kind != plugin.View || next[m.Name] != nil {
			continue
		}
		v := s.on[m.Name]
		if v == nil || !reflect.DeepEqual(v.m, m) {
			v = &viewer{set: s, m: m, turn: make(chan struct{}, 1)}
		}
		next[m.Name] = v
		order = append(order, m.Name)
	}
	var gone []*viewer
	for name, v := range s.on {
		if next[name] != v {
			gone = append(gone, v)
		}
	}
	s.on, s.order = next, order
	s.mu.Unlock()
	for _, v := range gone {
		go v.stop()
	}
}

// Manifests are the view plugins that are on, in the order Use was given
// them.
func (s *Set) Manifests() []*plugin.Manifest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*plugin.Manifest, 0, len(s.order))
	for _, name := range s.order {
		out = append(out, s.on[name].m)
	}
	return out
}

func (s *Set) viewer(name string) (*viewer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.on[name]; ok && !s.closed {
		return v, nil
	}
	return nil, fmt.Errorf("the plugin %s is switched off", name)
}

// Stop stops the process of the view plugin name, if one runs; the next
// call starts it again.
func (s *Set) Stop(name string) {
	if v, err := s.viewer(name); err == nil {
		v.stop()
	}
}

// Close stops every plugin. It returns when the processes are gone.
func (s *Set) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	all := s.on
	s.on, s.order = map[string]*viewer{}, nil
	s.mu.Unlock()
	s.cancel()
	var wg sync.WaitGroup
	for _, v := range all {
		wg.Go(v.stop)
	}
	wg.Wait()
	s.world.Lock()
	s.buffers = map[evidence.BufferID]*evidence.Buffer{}
	s.world.Unlock()
}

// --- what a view plugin may read ---

// Open makes buf readable by the view plugins: a sample that has a tab.
// The mapping must stay until Forget or Close.
func (s *Set) Open(buf *evidence.Buffer) {
	if buf == nil {
		return
	}
	s.world.Lock()
	s.buffers[buf.ID] = buf
	s.world.Unlock()
}

// Forget takes a buffer away from the view plugins: its tab was closed.
// A read that is copying its bytes is finished first.
func (s *Set) Forget(id evidence.BufferID) {
	s.world.Lock()
	delete(s.buffers, id)
	s.world.Unlock()
}

// Select says what the analyst has selected (nil: nothing), for
// selection.get.
func (s *Set) Select(sp *evidence.Span) {
	s.world.Lock()
	s.selected = sp
	s.world.Unlock()
}

// SetEvidence says who answers evidence.list; nil answers "not
// available".
func (s *Set) SetEvidence(f EvidenceFunc) {
	s.world.Lock()
	s.evidence = f
	s.world.Unlock()
}

// --- the calls ---

// Request is what a view is drawn for: a buffer at a size.
type Request struct {
	Buffer *evidence.Buffer
	// Width and Height are the cells the view has for the plugin's rows.
	// A grid may have more rows than Height: the view scrolls.
	Width, Height int
	Focused       bool
	// Selection is what is selected in Buffer, nil when nothing is.
	Selection *evidence.Span
}

type (
	wireSpan struct {
		Offset int64 `json:"offset"`
		Length int64 `json:"length"`
	}
	renderParams struct {
		Buffer    string     `json:"buffer"`
		Size      int64      `json:"size"`
		Format    string     `json:"format"`
		Arch      string     `json:"arch,omitempty"`
		Bits      int        `json:"bits,omitempty"`
		Width     int        `json:"width"`
		Height    int        `json:"height"`
		Focused   bool       `json:"focused"`
		Selection *wireSpan  `json:"selection,omitempty"`
		Event     *wireEvent `json:"event,omitempty"`
	}
	wireEvent struct {
		Type   string `json:"type"`
		Region string `json:"region"`
		Row    int    `json:"row"`
		Col    int    `json:"col"`
	}
	eventResult struct {
		Action *plugin.Action `json:"action"`
		Same   bool           `json:"same"`
	}
)

func (r Request) params() renderParams {
	b := r.Buffer
	p := renderParams{
		Buffer: b.ID.String(), Size: b.Size, Format: wireFormat(b.Format.Format), Arch: b.Format.Arch, Bits: b.Format.Bits,
		Width: r.Width, Height: r.Height, Focused: r.Focused,
	}
	if sp := r.Selection; sp != nil && sp.BufferID == b.ID {
		p.Selection = &wireSpan{Offset: sp.Offset, Length: sp.Length}
	}
	return p
}

// wireFormat is a format's name as a plugin is told it: "" when it is
// not known.
func wireFormat(f string) string {
	if f == "unknown" {
		return ""
	}
	return f
}

// Event is the analyst activating a region the plugin gave an id: a
// click on it, or Enter with the cursor on it.
type Event struct {
	Region   string // the region's id
	Row, Col int    // the region's place in the grid it was drawn in
}

// Outcome is a plugin's answer to an event.
type Outcome struct {
	// Action is what staticbench is to do, checked; nil is nothing.
	Action *plugin.Action
	// Same says the view looks as it did: it is not drawn again.
	Same bool
}

// RefusedError is a grid or an action that was not kept, as a sentence
// for the analyst. The plugin is not stopped: it answered, wrongly.
type RefusedError struct {
	Plugin string
	What   string // "grid" or "action"
	Why    string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("plugin %s: its %s cannot be used: %s", e.Plugin, e.What, e.Why)
}

// Render asks the view plugin name for its grid of req. It waits for the
// plugin (timeout_ms at most), so it is for a job. The plugin's own
// error is the error and it goes on running; a fault (no answer in time,
// a crash, garbage…) is the error as the supervision's sentence, and the
// next call starts the plugin again; a grid that cannot be drawn is a
// *RefusedError.
func (s *Set) Render(ctx context.Context, name string, req Request) (*plugin.Grid, error) {
	var g plugin.Grid
	if err := s.call(ctx, name, MethodRender, req.params(), &g); err != nil {
		return nil, err
	}
	if err := plugin.CheckGrid(&g, req.Buffer.ID, req.Buffer.Size); err != nil {
		return nil, &RefusedError{Plugin: name, What: "grid", Why: err.Error()}
	}
	return &g, nil
}

// Event tells the view plugin name that a region of its grid of req was
// activated and returns what it answers, checked.
func (s *Set) Event(ctx context.Context, name string, req Request, ev Event) (Outcome, error) {
	p := req.params()
	p.Event = &wireEvent{Type: "activate", Region: ev.Region, Row: ev.Row, Col: ev.Col}
	var res eventResult
	if err := s.call(ctx, name, MethodEvent, p, &res); err != nil {
		return Outcome{}, err
	}
	if res.Action != nil {
		if err := plugin.CheckAction(res.Action, req.Buffer.ID, req.Buffer.Size); err != nil {
			return Outcome{}, &RefusedError{Plugin: name, What: "action", Why: err.Error()}
		}
	}
	return Outcome(res), nil
}

func (s *Set) call(ctx context.Context, name, method string, params, result any) error {
	v, err := s.viewer(name)
	if err != nil {
		return err
	}
	select {
	case v.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-v.turn }()
	if now, err := s.viewer(name); err != nil || now != v {
		return fmt.Errorf("the plugin %s is switched off", name)
	}
	proc, err := v.running()
	if err != nil {
		return err
	}
	err = proc.Call(ctx, method, params, result)
	var ce *plugin.CallError
	switch {
	case errors.As(err, &ce):
		return fmt.Errorf("plugin %s could not draw it: %s", name, plugin.Clip(ce.Message, 300))
	case err != nil && ctx.Err() != nil:
		// The call cannot be withdrawn, and its answer would be taken
		// for the next one's.
		v.drop(proc)
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return errors.New("staticbench is closing")
	}
	return err // nil, or a *plugin.Fault: one sentence, and the plugin is stopped
}

// running is the plugin's process, started if there is none or the last
// one was stopped.
func (v *viewer) running() (*plugin.Proc, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.proc != nil && v.proc.Err() == nil {
		return v.proc, nil
	}
	p, err := plugin.Start(v.set.ctx, v.m, plugin.Options{Host: host{v: v}, HostVersion: v.set.o.HostVersion})
	if err != nil {
		return nil, err
	}
	v.proc = p
	return p, nil
}

func (v *viewer) drop(p *plugin.Proc) {
	v.mu.Lock()
	if v.proc == p {
		v.proc = nil
	}
	v.mu.Unlock()
	go func() { _ = p.Close() }()
}

func (v *viewer) stop() {
	v.mu.Lock()
	p := v.proc
	v.proc = nil
	v.mu.Unlock()
	if p != nil {
		_ = p.Close()
	}
}

// host is what a view plugin has of the host: the open buffers, their
// evidence, the selection and the log.
type host struct {
	plugin.NoHost
	v *viewer
}

func (h host) buffer(id string) (*evidence.Buffer, error) {
	bid, err := evidence.ParseBufferID(id)
	if err != nil {
		return nil, plugin.ErrNoBuffer
	}
	if b := h.v.set.buffers[bid]; b != nil {
		return b, nil
	}
	return nil, plugin.ErrNoBuffer
}

func (h host) BufferInfo(_ context.Context, id string) (plugin.BufferInfo, error) {
	s := h.v.set
	s.world.RLock()
	defer s.world.RUnlock()
	b, err := h.buffer(id)
	if err != nil {
		return plugin.BufferInfo{}, err
	}
	info := plugin.BufferInfo{ID: b.ID.String(), Size: b.Size, Format: wireFormat(b.Format.Format), Arch: b.Format.Arch}
	if b.Parent != nil {
		info.Parent = b.Parent.BufferID.String()
	}
	return info, nil
}

// ReadBuffer copies the bytes while the buffer is held open: Forget
// waits for it, and the mapping is not gone before Forget returns.
func (h host) ReadBuffer(_ context.Context, id string, off int64, n int) ([]byte, error) {
	s := h.v.set
	s.world.RLock()
	defer s.world.RUnlock()
	b, err := h.buffer(id)
	if err != nil {
		return nil, err
	}
	data := b.Data
	if off >= int64(len(data)) {
		return nil, nil
	}
	end := min(off+int64(n), int64(len(data)))
	out := make([]byte, end-off)
	if err := buffer.Guard(func() { copy(out, data[off:end]) }); err != nil {
		return nil, err
	}
	return out, nil
}

func (h host) Evidence(ctx context.Context, id, filter string) ([]evidence.Evidence, error) {
	s := h.v.set
	s.world.RLock()
	b, err := h.buffer(id)
	f := s.evidence
	s.world.RUnlock()
	switch {
	case err != nil:
		return nil, err
	case f == nil:
		return nil, plugin.ErrNotAvailable
	}
	evs, _, err := f(ctx, b.ID, filter)
	return evs, err
}

func (h host) Selection(context.Context) (*evidence.Span, error) {
	s := h.v.set
	s.world.RLock()
	defer s.world.RUnlock()
	if s.selected == nil {
		return nil, nil //nolint:nilnil // nothing selected is an answer, not an error
	}
	sp := *s.selected
	return &sp, nil
}

func (h host) Log(level, msg string) {
	if f := h.v.set.o.Log; f != nil {
		f(h.v.m.Name, level, msg)
	}
}
