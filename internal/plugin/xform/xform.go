// Package xform runs transform plugins: each one that is switched on is the
// transform "plugin.<name>" in package transform's table, so a recipe
// uses it like a built-in and saved recipes and lineage need nothing
// new.
//
// An exec plugin is a supervised child (package plugin) that is started
// the first time one of its steps runs and asked "transform.apply"; a
// wasm plugin is a WASI command run in wazero with no file system, no
// network and no clock, once per step (wasm.go). docs/PLUGINS.md has
// both contracts.
//
// Nothing here decides that a plugin may run: Use is given the plugins
// the analyst switched on, and a step of one that has been switched off
// since the recipe was parsed is refused.
package xform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"staticbench/internal/derive/transform"
	"staticbench/internal/plugin"
	"staticbench/internal/rpc"
)

// Method is the call an exec transform plugin answers.
const Method = "transform.apply"

// Options configure a Set.
type Options struct {
	// HostVersion is staticbench's version, told to exec plugins.
	HostVersion string
	// CacheDir keeps compiled wasm modules between runs; "" compiles
	// them again in each.
	CacheDir string
	// Log takes what a plugin logs (host.log) and the lines of its
	// standard error; nil drops them.
	Log func(plugin, level, msg string)
	// WASMMemoryMB is the most memory a wasm module is given, whatever
	// its manifest's memory_mb says: a module runs inside
	// staticbench's own process. 0 is DefaultWASMMemoryMB; the analyst
	// raises it in Settings (ui.toml's wasm_memory_mb).
	WASMMemoryMB int
}

// DefaultWASMMemoryMB is the wasm memory cap unless the analyst raises
// it, and WASMMemorySteps the caps Settings steps through.
const DefaultWASMMemoryMB = 512

// WASMMemorySteps are the caps Settings offers, smallest first.
var WASMMemorySteps = []int{512, 1024, 2048, 4096}

// WASMMemoryCap is mb held to a step Settings offers: 0 or a value not
// in WASMMemorySteps is DefaultWASMMemoryMB.
func WASMMemoryCap(mb int) int {
	for _, v := range WASMMemorySteps {
		if v == mb {
			return mb
		}
	}
	return DefaultWASMMemoryMB
}

// Set is the transform plugins that are on, and what runs of them.
type Set struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	on     map[string]*entry
	closed bool
	wasm   wasmHost
	capMB  int // the wasm memory cap (Options.WASMMemoryMB, SetWASMMemory)
}

// entry is one plugin that is on.
type entry struct {
	set *Set
	m   *plugin.Manifest

	mu   sync.Mutex
	proc *plugin.Proc // exec: the running program, nil until a step needs it
	mod  *module      // wasm: the compiled module, nil until a step needs it
}

// New makes a Set with nothing on.
func New(o Options) *Set {
	ctx, cancel := context.WithCancel(context.Background())
	return &Set{o: o, ctx: ctx, cancel: cancel, on: map[string]*entry{}, capMB: WASMMemoryCap(o.WASMMemoryMB)}
}

// SetWASMMemory changes the wasm memory cap (Settings). A module compiled
// under the old cap is compiled again at its next step. It does not wait,
// so it may be called from the UI goroutine.
func (s *Set) SetWASMMemory(mb int) {
	s.mu.Lock()
	s.capMB = WASMMemoryCap(mb)
	var all []*entry
	for _, e := range s.on {
		if e.m.Runtime == plugin.WASM {
			all = append(all, e)
		}
	}
	s.mu.Unlock()
	for _, e := range all {
		go e.stop()
	}
}

// memoryMB is the memory m's module is given: its memory_mb, held to the
// cap. capped says the cap is what holds it.
func (s *Set) memoryMB(m *plugin.Manifest) (mb int, capped bool) {
	s.mu.Lock()
	c := s.capMB
	s.mu.Unlock()
	if m.Limits.MemoryMB > c {
		return c, true
	}
	return m.Limits.MemoryMB, false
}

// capText is how a step's error names the memory it was given.
func (s *Set) capText(m *plugin.Manifest) string {
	mb, capped := s.memoryMB(m)
	if capped {
		return fmt.Sprintf("its memory is capped at %d MB by Settings, below its memory_mb of %d", mb, m.Limits.MemoryMB)
	}
	return fmt.Sprintf("its memory is capped at %d MB", mb)
}

// Name is the transform's name in a recipe.
func Name(plug string) string { return transform.PluginPrefix + plug }

// Use says which plugins are switched on: the transforms among them
// become the plugin transforms, replacing the ones before. A plugin that
// is no longer in the list, or whose manifest changed, is stopped. It
// does not wait for anything (a process is stopped in the background),
// so it may be called from the UI goroutine. It returns the transform
// names now registered.
func (s *Set) Use(ms []*plugin.Manifest) []string {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	next := map[string]*entry{}
	var specs []*transform.Spec
	var names []string
	for _, m := range ms {
		if m == nil || m.Kind != plugin.Transform || next[m.Name] != nil {
			continue
		}
		e := s.on[m.Name]
		if e == nil || !reflect.DeepEqual(e.m, m) {
			e = &entry{set: s, m: m}
		}
		next[m.Name] = e
		sp := Spec(m)
		sp.Fn = e.apply
		specs = append(specs, &sp)
		names = append(names, sp.Name)
	}
	var gone []*entry
	for name, e := range s.on {
		if next[name] != e {
			gone = append(gone, e)
		}
	}
	s.on = next
	s.mu.Unlock()
	_ = transform.SetPlugins(specs) // the names are distinct and prefixed
	for _, e := range gone {
		go e.stop()
	}
	return names
}

// Close stops every plugin and takes the plugin transforms out of the
// table. It returns when the processes are gone.
func (s *Set) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	all := s.on
	s.on = map[string]*entry{}
	s.mu.Unlock()
	_ = transform.SetPlugins(nil)
	var wg sync.WaitGroup
	for _, e := range all {
		wg.Go(e.stop)
	}
	wg.Wait()
	s.cancel()
	s.wasm.close()
}

func (e *entry) stop() {
	e.mu.Lock()
	p, mod := e.proc, e.mod
	e.proc, e.mod = nil, nil
	e.mu.Unlock()
	if p != nil {
		_ = p.Close()
	}
	if mod != nil {
		mod.close()
	}
}

// isOn reports whether e is still what its name runs.
func (e *entry) isOn() bool {
	e.set.mu.Lock()
	defer e.set.mu.Unlock()
	return !e.set.closed && e.set.on[e.m.Name] == e
}

// Spec is the transform a manifest describes, without its function: the
// name, the help and the parameters as a recipe writes them. An int is a
// number, a float a number with a fraction, a bool true or false, and a
// string or bytes is written as any byte string is ("text", 0x…,
// @offset+len). A parameter without a default must be given.
func Spec(m *plugin.Manifest) transform.Spec {
	sp := transform.Spec{Name: Name(m.Name), Help: m.About}
	if sp.Help == "" {
		sp.Help = "the plugin " + m.Name
	}
	for _, p := range m.Params {
		tp := transform.Param{Name: p.Name, Required: p.Default == nil, Help: paramHelp(p)}
		switch p.Type {
		case "int":
			tp.Kind = transform.Int
		case "float":
			tp.Kind = transform.Float
		case "bool":
			tp.Kind, tp.Values = transform.Word, []string{"false", "true"}
			if d, _ := p.Default.(bool); d {
				tp.Values = []string{"true", "false"}
			}
		default:
			tp.Kind = transform.Bytes
		}
		sp.Params = append(sp.Params, tp)
	}
	return sp
}

func paramHelp(p plugin.Param) string {
	var parts []string
	if p.About != "" {
		parts = append(parts, p.About)
	}
	switch {
	case p.Min != nil && p.Max != nil:
		parts = append(parts, fmt.Sprintf("%v to %v", p.Min, p.Max))
	case p.Min != nil:
		parts = append(parts, fmt.Sprintf("%v or more", p.Min))
	case p.Max != nil:
		parts = append(parts, fmt.Sprintf("%v at most", p.Max))
	}
	if p.Default != nil && p.Type != "bool" {
		if s, ok := p.Default.(string); ok {
			parts = append(parts, "default "+strconv.Quote(s))
		} else {
			parts = append(parts, fmt.Sprintf("default %v", p.Default))
		}
	}
	return strings.Join(parts, ", ")
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// Wire is the params object a plugin is given: every parameter that was
// written or has a default, by name. An int and a float are numbers, a
// bool a boolean, a string a string, and bytes are base64. It is where
// min and max are held.
func Wire(m *plugin.Manifest, p transform.Params) (map[string]any, error) {
	out := make(map[string]any, len(m.Params))
	for _, mp := range m.Params {
		v, given := p[mp.Name]
		if !given {
			switch d := mp.Default.(type) {
			case nil:
				return nil, fmt.Errorf("%w: %s is needed", transform.ErrParam, mp.Name)
			case string:
				if mp.Type == "bytes" {
					out[mp.Name] = []byte(d)
					continue
				}
				out[mp.Name] = d
			case int64:
				if mp.Type == "float" {
					out[mp.Name] = float64(d)
					continue
				}
				out[mp.Name] = d
			default:
				out[mp.Name] = d
			}
			continue
		}
		var n float64
		switch mp.Type {
		case "int":
			out[mp.Name], n = v.N, float64(v.N)
		case "float":
			out[mp.Name], n = v.F, v.F
		case "bool":
			out[mp.Name] = v.W == "true"
		case "string":
			if !utf8.Valid(v.B) {
				return nil, fmt.Errorf("%w: %s is text, and these %d bytes are not UTF-8", transform.ErrParam, mp.Name, len(v.B))
			}
			out[mp.Name] = string(v.B)
		default:
			out[mp.Name] = v.B // base64, as encoding/json writes bytes
		}
		if lo, ok := number(mp.Min); ok && n < lo {
			return nil, fmt.Errorf("%w: %s is %v, under its least, %v", transform.ErrParam, mp.Name, out[mp.Name], mp.Min)
		}
		if hi, ok := number(mp.Max); ok && n > hi {
			return nil, fmt.Errorf("%w: %s is %v, over its most, %v", transform.ErrParam, mp.Name, out[mp.Name], mp.Max)
		}
	}
	return out, nil
}

type (
	applyParams struct {
		Data   []byte         `json:"data"` // base64
		Params map[string]any `json:"params"`
	}
	applyResult struct {
		Data *[]byte `json:"data"`
	}
)

// apply is the transform's function: one step of a recipe.
func (e *entry) apply(in []byte, p transform.Params) ([]byte, error) {
	if !e.isOn() {
		return nil, fmt.Errorf("the plugin %s is switched off (Settings lists the plugins; Enter on its row switches it on)", e.m.Name)
	}
	wire, err := Wire(e.m, p)
	if err != nil {
		return nil, err
	}
	if e.m.Runtime == plugin.WASM {
		return e.applyWASM(in, wire)
	}
	if len(in) > plugin.MaxData {
		return nil, fmt.Errorf("%w: a plugin is given %s at most in one step, and this is %s (a slice or a take before it makes it smaller)",
			transform.ErrInput, sizeText(plugin.MaxData), sizeText(len(in)))
	}
	proc, err := e.running()
	if err != nil {
		return nil, err
	}
	var res applyResult
	err = proc.Call(e.set.ctx, Method, applyParams{Data: in, Params: wire}, &res)
	var ce *plugin.CallError
	switch {
	case errors.As(err, &ce):
		// The plugin's own refusal: it goes on running.
		kind := transform.ErrInput
		if ce.Code == rpc.CodeInvalidParams {
			kind = transform.ErrParam
		}
		return nil, fmt.Errorf("%w: %s", kind, ce.Message)
	case errors.Is(err, context.Canceled):
		return nil, errors.New("staticbench is closing")
	case err != nil:
		return nil, err // a *plugin.Fault: one sentence, and the plugin is stopped
	case res.Data == nil:
		return nil, fmt.Errorf("%w: the plugin %s answered %s without data", transform.ErrInput, e.m.Name, Method)
	case len(*res.Data) > plugin.MaxData:
		return nil, fmt.Errorf("%w: the plugin %s answered with %s, and %s is the most", transform.ErrTooLarge, e.m.Name, sizeText(len(*res.Data)), sizeText(plugin.MaxData))
	}
	return *res.Data, nil
}

// running is the plugin's process, started if there is none or the last
// one was stopped.
func (e *entry) running() (*plugin.Proc, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.proc != nil && e.proc.Err() == nil {
		return e.proc, nil
	}
	if !e.isOn() {
		return nil, fmt.Errorf("the plugin %s is switched off", e.m.Name)
	}
	p, err := plugin.Start(e.set.ctx, e.m, plugin.Options{Host: logHost{e: e}, HostVersion: e.set.o.HostVersion})
	if err != nil {
		return nil, err
	}
	e.proc = p
	return p, nil
}

// logHost is what a transform has of the host: the log.
type logHost struct {
	plugin.NoHost
	e *entry
}

func (h logHost) Log(level, msg string) {
	if f := h.e.set.o.Log; f != nil {
		f(h.e.m.Name, level, msg)
	}
}

func sizeText(n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// Check says whether a plugin can do its work, without giving it any
// bytes: an exec plugin is started, shakes hands and is stopped
// (plugin.Check); a wasm module is read and compiled, and must be a WASI
// command.
func (s *Set) Check(ctx context.Context, m *plugin.Manifest) (plugin.CheckResult, error) {
	if m.Runtime != plugin.WASM {
		return plugin.Check(ctx, m, plugin.Options{HostVersion: s.o.HostVersion})
	}
	t0 := time.Now()
	mod, err := s.wasm.compile(ctx, s, m)
	if err != nil {
		return plugin.CheckResult{}, err
	}
	mod.close()
	return plugin.CheckResult{Hello: plugin.Hello{API: plugin.API, Name: m.Name, Version: m.Version, Kind: m.Kind}, Took: time.Since(t0), Build: mod.build}, nil
}

// paramsJSON is the params object as one line of JSON.
func paramsJSON(wire map[string]any) (string, error) {
	b, err := json.Marshal(wire)
	return string(b), err
}
