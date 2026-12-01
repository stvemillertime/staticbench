// Package engines runs engine plugins: each one that is switched on is an
// engine.Engine in the slot "plugin.<name>", so the pipeline, the result
// cache, the event bus and a corpus pass treat it as they treat a
// built-in adapter, and its evidence gets a row, a badge and a pivot
// like any other.
//
// The plugin is a supervised child (package plugin), started the first
// time a buffer is routed to it and asked "engine.analyze" for one
// buffer at a time. It reads the buffer through buffer.info and
// buffer.read and sends what it finds with evidence.emit; every batch is
// checked (plugin.Checked) before any of it is kept: the keys are the
// plugin's own, feature:plugin.<name>.<path>=<value>, and the spans lie
// in the buffer. docs/PLUGINS.md has the contract.
//
// Nothing here decides that a plugin may run: Use is given the plugins
// the analyst switched on.
package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
)

// Method is the call an engine plugin answers.
const Method = "engine.analyze"

// Slot is the engine slot of the plugin name: "plugin.<name>".
func Slot(name string) string { return plugin.Source(name) }

// Options configure a Set.
type Options struct {
	// HostVersion is staticbench's version, told to the plugins.
	HostVersion string
	// Log takes what a plugin logs (host.log) and the lines of its
	// standard error; nil drops them.
	Log func(plugin, level, msg string)
}

// Set is the engine plugins that are on, and what runs of them.
type Set struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	on     map[string]*Adapter
	order  []string
	router *engine.Router
	closed bool
}

// New makes a Set with nothing on.
func New(o Options) *Set {
	ctx, cancel := context.WithCancel(context.Background())
	return &Set{o: o, ctx: ctx, cancel: cancel, on: map[string]*Adapter{}}
}

// Bind names the router the adapters are registered with, each in its
// own slot, after the slots already there. The engines that are on are
// registered now, and Use keeps the router in step from then on.
func (s *Set) Bind(r *engine.Router) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.router = r
	for _, name := range s.order {
		if err := r.Register(s.on[name]); err != nil {
			return err
		}
	}
	return nil
}

// Refusal is an engine plugin that is switched on and is not run.
type Refusal struct {
	Plugin string
	Err    error
}

// Use says which plugins are switched on: the engines among them become
// the adapters, replacing the ones before. A plugin that is no longer in
// the list, or whose manifest changed, is stopped. It does not wait (a
// process is stopped in the background), so it may be called from the UI
// goroutine. Two engines whose names are the same in a key (my-eng and
// my_eng) cannot both run: the second is refused.
func (s *Set) Use(ms []*plugin.Manifest) []Refusal {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	next := map[string]*Adapter{}
	spaces := map[string]string{}
	var order []string
	var refused []Refusal
	for _, m := range ms {
		if m == nil || m.Kind != plugin.Engine || next[m.Name] != nil {
			continue
		}
		space := plugin.KeySpace(m.Name)
		if other, taken := spaces[space]; taken {
			refused = append(refused, Refusal{Plugin: m.Name, Err: fmt.Errorf(
				"plugin %s is not run: its evidence keys would be feature:plugin.%s.…, which are the plugin %s's (switch one of the two off, or rename one)", m.Name, space, other)})
			continue
		}
		spaces[space] = m.Name
		a := s.on[m.Name]
		if a == nil || !reflect.DeepEqual(a.m, m) {
			a = &Adapter{set: s, m: m, turn: make(chan struct{}, 1)}
		}
		next[m.Name] = a
		order = append(order, m.Name)
	}
	var gone []*Adapter
	for name, a := range s.on {
		if next[name] != a {
			gone = append(gone, a)
			if s.router != nil {
				s.router.Remove(a.Info().Slot)
			}
		}
	}
	if s.router != nil {
		for _, name := range order {
			if s.on[name] != next[name] {
				_ = s.router.Register(next[name]) // the slot is the plugin's alone and was taken out above
			}
		}
	}
	s.on, s.order = next, order
	s.mu.Unlock()
	for _, a := range gone {
		go a.stop()
	}
	return refused
}

// Engine is the adapter of the engine plugin name, when it is on.
func (s *Set) Engine(name string) (*Adapter, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.on[name]
	return a, ok
}

// Names lists the engine plugins that are on, in the order Use was given
// them.
func (s *Set) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.order...)
}

// Close stops every plugin and takes the adapters out of the router. It
// returns when the processes are gone.
func (s *Set) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	all := s.on
	s.on, s.order = map[string]*Adapter{}, nil
	if s.router != nil {
		for _, a := range all {
			s.router.Remove(a.Info().Slot)
		}
	}
	s.mu.Unlock()
	s.cancel()
	var wg sync.WaitGroup
	for _, a := range all {
		wg.Go(a.stop)
	}
	wg.Wait()
}

// Adapter is one engine plugin as an engine.Engine.
type Adapter struct {
	set *Set
	m   *plugin.Manifest

	// turn is held by the analysis that is open: a plugin is asked for
	// one buffer at a time, so a plugin that reads its input in a plain
	// loop never finds a second request where it waits for an answer.
	turn chan struct{}

	mu   sync.Mutex
	proc *plugin.Proc // nil until a buffer needs it
	cfg  configStamp

	runMu sync.RWMutex // held for reading by a host method, for writing to open and close a run
	run   *run
}

// run is the analysis that is open.
type run struct {
	buf    *evidence.Buffer
	emitMu sync.Mutex
	emit   engine.Emit
	total  int
	// What was refused, for the gap the panel shows.
	refused int
	first   string
}

// Manifest is the plugin's manifest.
func (a *Adapter) Manifest() *plugin.Manifest { return a.m }

// KeyPrefix is what every key of the plugin's evidence starts with.
func (a *Adapter) KeyPrefix() string { return plugin.KeyPrefix(a.m.Name) }

// Info implements engine.Engine: the slot is "plugin.<name>", and the
// coverage is the manifest's [engine] formats and archs.
func (a *Adapter) Info() engine.Info {
	return engine.Info{
		Slot: Slot(a.m.Name), Name: a.m.Name, Version: a.m.Version,
		Cover: engine.Coverage{Formats: a.m.Engine.Formats, Archs: a.m.Engine.Archs},
	}
}

type configStamp struct {
	entry, manifest stamp
	hash            string
}

type stamp struct {
	size int64
	mod  time.Time
}

func stampOf(path string) (stamp, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return stamp{}, false
	}
	return stamp{st.Size(), st.ModTime()}, true
}

// Config implements engine.Engine: a hash of the plugin's program and
// its plugin.toml, so a result cached for a sample, and a sample's run in
// the index, are the plugin's as it is now. A plugin that was built
// again analyzes each sample again; the files are hashed again only when
// their size or time changed. It reads files, so it is not for the UI
// goroutine (the pipeline calls it in the job).
func (a *Adapter) Config() string {
	entry, manifest := a.m.EntryPath(), filepath.Join(a.m.Dir, plugin.ManifestName)
	es, ok1 := stampOf(entry)
	ms, ok2 := stampOf(manifest)
	a.mu.Lock()
	defer a.mu.Unlock()
	if ok1 && ok2 && a.cfg.hash != "" && a.cfg.entry == es && a.cfg.manifest == ms {
		return a.cfg.hash
	}
	h := sha256.New()
	for _, p := range []string{entry, manifest} {
		b, err := os.ReadFile(p) //nolint:gosec // the plugin's own files: its entry was held to its folder when it was loaded
		if err != nil {
			// A plugin whose files cannot be read does not start either;
			// its failures are not cached.
			return "unreadable"
		}
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	a.cfg = configStamp{entry: es, manifest: ms, hash: hex.EncodeToString(h.Sum(nil)[:16])}
	return a.cfg.hash
}

type (
	analyzeParams struct {
		Buffer string `json:"buffer"`
		Size   int64  `json:"size"`
		Format string `json:"format"`
		Arch   string `json:"arch,omitempty"`
		Bits   int    `json:"bits,omitempty"`
	}
	analyzeResult struct {
		// Unsupported is why the plugin does not cover this buffer after
		// all; "" when it analyzed it.
		Unsupported string `json:"unsupported"`
	}
)

// isOn reports whether a is still what its name runs.
func (a *Adapter) isOn() bool {
	a.set.mu.Lock()
	defer a.set.mu.Unlock()
	return !a.set.closed && a.set.on[a.m.Name] == a
}

// Run implements engine.Engine: the plugin is asked engine.analyze for
// buf and what it emits meanwhile goes to emit, checked. The plugin's
// own error is the run's error and it goes on running; a fault (no
// answer in timeout_ms, a crash, garbage…) is the run's error as the
// sentence, and the next buffer starts the plugin again. A run that is
// cancelled stops the plugin, since a call cannot be withdrawn and what
// it went on to emit would be another buffer's.
func (a *Adapter) Run(ctx context.Context, buf *evidence.Buffer, hints engine.Hints, emit engine.Emit) error {
	select {
	case a.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.turn }()
	if !a.isOn() {
		return fmt.Errorf("the plugin %s is switched off", a.m.Name)
	}
	proc, err := a.running()
	if err != nil {
		return err
	}
	r := &run{buf: buf, emit: emit}
	a.runMu.Lock()
	a.run = r
	a.runMu.Unlock()
	var res analyzeResult
	f := hints.Format
	err = proc.Call(ctx, Method, analyzeParams{Buffer: buf.ID.String(), Size: buf.Size, Format: wireFormat(f.Format), Arch: f.Arch, Bits: f.Bits}, &res)
	// From here nothing of the plugin's touches buf: a host method that is
	// reading it holds runMu until it has its copy.
	a.runMu.Lock()
	a.run = nil
	a.runMu.Unlock()

	var ce *plugin.CallError
	switch {
	case errors.As(err, &ce):
		return fmt.Errorf("plugin %s could not analyze it: %s", a.m.Name, ce.Message)
	case err != nil && ctx.Err() != nil:
		a.drop(proc)
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return errors.New("staticbench is closing")
	case err != nil:
		return err // a *plugin.Fault: one sentence, and the plugin is stopped
	}
	if r.refused > 0 {
		gap := evidence.Gap{Engine: Slot(a.m.Name), Reason: evidence.GapPartial,
			Detail: fmt.Sprintf("%d of its evidence.emit calls were refused, the first for %s", r.refused, r.first)}
		if r.refused == 1 {
			gap.Detail = "one of its evidence.emit calls was refused: " + r.first
		}
		if err := emit(engine.Batch{Gap: &gap}); err != nil {
			return err
		}
	}
	if res.Unsupported != "" {
		return &engine.GapError{Gap: evidence.Gap{Engine: Slot(a.m.Name), Reason: evidence.GapUnsupported, Detail: plugin.Clip(res.Unsupported, 200)}}
	}
	return nil
}

// wireFormat is a format's name as a plugin is told it: "" when it is
// not known.
func wireFormat(f string) string {
	if f == "unknown" {
		return ""
	}
	return f
}

// running is the plugin's process, started if there is none or the last
// one was stopped.
func (a *Adapter) running() (*plugin.Proc, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.proc != nil && a.proc.Err() == nil {
		return a.proc, nil
	}
	p, err := plugin.Start(a.set.ctx, a.m, plugin.Options{Host: host{a: a}, HostVersion: a.set.o.HostVersion})
	if err != nil {
		return nil, err
	}
	a.proc = p
	return p, nil
}

// drop stops a process whose call was given up on, in the background.
func (a *Adapter) drop(p *plugin.Proc) {
	a.mu.Lock()
	if a.proc == p {
		a.proc = nil
	}
	a.mu.Unlock()
	go func() { _ = p.Close() }()
}

// Stop stops the plugin's process, if one runs; the next buffer starts
// it again. Tests use it to have a rebuilt or changed plugin picked up.
func (a *Adapter) Stop() { a.stop() }

func (a *Adapter) stop() {
	a.mu.Lock()
	p := a.proc
	a.proc = nil
	a.mu.Unlock()
	if p != nil {
		_ = p.Close()
	}
}

// host is what an engine plugin has of the host: the buffer it is
// analyzing, evidence.emit and the log.
type host struct {
	plugin.NoHost
	a *Adapter
}

// open is the run a host method is for, with runMu held for reading
// until done is called.
func (h host) open(id string) (r *run, done func(), err error) {
	h.a.runMu.RLock()
	r = h.a.run
	switch {
	case r == nil:
		err = plugin.ErrNotAvailable
	case id != "" && id != r.buf.ID.String():
		err = plugin.ErrNoBuffer
	}
	if err != nil {
		h.a.runMu.RUnlock()
		return nil, nil, err
	}
	return r, h.a.runMu.RUnlock, nil
}

func (h host) BufferInfo(_ context.Context, id string) (plugin.BufferInfo, error) {
	r, done, err := h.open(id)
	if err != nil {
		return plugin.BufferInfo{}, err
	}
	defer done()
	b := r.buf
	info := plugin.BufferInfo{ID: b.ID.String(), Size: b.Size, Format: wireFormat(b.Format.Format), Arch: b.Format.Arch}
	if b.Parent != nil {
		info.Parent = b.Parent.BufferID.String()
	}
	return info, nil
}

// ReadBuffer copies the bytes: the buffer is a mapping that is gone when
// the run ends, and the answer is written after this returns.
func (h host) ReadBuffer(_ context.Context, id string, off int64, n int) ([]byte, error) {
	r, done, err := h.open(id)
	if err != nil {
		return nil, err
	}
	defer done()
	data := r.buf.Data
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

func (h host) Emit(_ context.Context, batch []plugin.Emitted) error {
	r, done, err := h.open("")
	if err != nil {
		return err
	}
	defer done()
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	refuse := func(why string) error {
		if r.refused++; r.refused == 1 {
			r.first = why
		}
		return &plugin.EmitRefused{Why: why}
	}
	if r.total+len(batch) > plugin.MaxEmitTotal {
		return refuse(fmt.Sprintf("more than %d evidence for one buffer", plugin.MaxEmitTotal))
	}
	evs, err := plugin.Checked(h.a.m.Name, r.buf.ID, r.buf.Size, batch)
	if err != nil {
		return refuse(err.Error())
	}
	r.total += len(evs)
	return r.emit(engine.Batch{Evidence: evs})
}

func (h host) Log(level, msg string) {
	if f := h.a.set.o.Log; f != nil {
		f(h.a.m.Name, level, msg)
	}
}
