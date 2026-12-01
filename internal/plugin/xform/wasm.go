package xform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"staticbench/internal/derive/transform"
	"staticbench/internal/plugin"
)

// A wasm transform is a WASI (preview 1) command: a module with _start
// that reads the step's input on standard input and writes its output
// on standard output. Its parameters are argument 1, the same JSON
// object an exec plugin gets as "params". An exit status other than 0
// is the transform's refusal, and the last line it wrote on standard
// error is why.
//
// Each step is a new instance of the module, so nothing is kept from
// one run to the next and two steps can run at once. The instance has
// what wazero gives a module by default and nothing more: no file
// system, no sockets, no environment, a clock that does not tell the
// time and a random source that is not random. Its memory is capped at
// the manifest's memory_mb, held to the Set's cap (512 MB unless the
// analyst raises it), and its time at timeout_ms.

// module is a compiled plugin and the runtime it was compiled in. The
// runtime is the plugin's own, since the memory cap is a runtime's.
type module struct {
	rt    wazero.Runtime
	code  wazero.CompiledModule
	size  int64
	mod   time.Time
	memMB int    // the memory it was compiled with
	build string // the sha256 of the bytes compiled

	uses sync.WaitGroup // the steps running in it
}

// close releases the module once the steps running in it are done.
func (m *module) close() {
	go func() {
		m.uses.Wait()
		_ = m.rt.Close(context.Background())
	}()
}

// wasmHost is what the modules of a Set share: the compilation cache.
type wasmHost struct {
	mu    sync.Mutex
	cache wazero.CompilationCache
}

func (h *wasmHost) get(dir string) wazero.CompilationCache {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cache == nil {
		if dir != "" {
			h.cache, _ = wazero.NewCompilationCacheWithDir(dir) // a folder that cannot be used costs a compile per run
		}
		if h.cache == nil {
			h.cache = wazero.NewCompilationCache()
		}
	}
	return h.cache
}

func (h *wasmHost) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cache != nil {
		_ = h.cache.Close(context.Background())
		h.cache = nil
	}
}

// compile reads m's module and compiles it. An error is a *plugin.Fault.
func (h *wasmHost) compile(ctx context.Context, s *Set, m *plugin.Manifest) (*module, error) {
	fail := func(format string, args ...any) (*module, error) {
		return nil, &plugin.Fault{Plugin: m.Name, Kind: plugin.FaultStart, Detail: fmt.Sprintf(format, args...)}
	}
	code, st, err := m.ReadEntry()
	if err != nil {
		return fail("%v", err)
	}
	memMB, _ := s.memoryMB(m)
	cfg := wazero.NewRuntimeConfig().
		WithCompilationCache(h.get(s.o.CacheDir)).
		WithMemoryLimitPages(uint32(memMB) * 16). //nolint:gosec // memory_mb is 1 to 4096: at most 65536 pages of 64 KiB
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return fail("%v", err)
	}
	cm, err := rt.CompileModule(ctx, code)
	if err != nil {
		_ = rt.Close(ctx)
		return fail("the entry %s is not a WebAssembly module staticbench can run: %s", m.Entry, plugin.Clip(err.Error(), 200))
	}
	if _, ok := cm.ExportedFunctions()["_start"]; !ok {
		_ = rt.Close(ctx)
		return fail("the module %s has no _start: a wasm transform is a WASI command (GOOS=wasip1 GOARCH=wasm go build, or a wasm32-wasip1 target)", m.Entry)
	}
	for _, f := range cm.ImportedFunctions() {
		if mod, name, _ := f.Import(); mod != wasi_snapshot_preview1.ModuleName {
			_ = rt.Close(ctx)
			return fail("the module %s imports %s.%s, and a transform is given WASI (%s) and nothing else", m.Entry, plugin.Clip(mod, 40), plugin.Clip(name, 40), wasi_snapshot_preview1.ModuleName)
		}
	}
	return &module{rt: rt, code: cm, size: st.Size(), mod: st.ModTime(), memMB: memMB, build: fmt.Sprintf("%x", sha256.Sum256(code))}, nil
}

// compiled is the plugin's module, compiled if it has not been or if
// the file changed since (its author rebuilt it). The caller owns one
// use of it.
func (e *entry) compiled() (*module, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.isOn() {
		return nil, fmt.Errorf("the plugin %s is switched off", e.m.Name)
	}
	if e.mod != nil {
		mb, _ := e.set.memoryMB(e.m)
		if st, err := e.m.StatEntry(); err == nil && st.Size() == e.mod.size && st.ModTime().Equal(e.mod.mod) && mb == e.mod.memMB {
			e.mod.uses.Add(1)
			return e.mod, nil
		}
		e.mod.close()
		e.mod = nil
	}
	m, err := e.set.wasm.compile(e.set.ctx, e.set, e.m)
	if err != nil {
		return nil, err
	}
	e.mod = m
	m.uses.Add(1)
	return m, nil
}

func (e *entry) applyWASM(in []byte, wire map[string]any) ([]byte, error) {
	params, err := paramsJSON(wire)
	if err != nil {
		return nil, err
	}
	mod, err := e.compiled()
	if err != nil {
		return nil, err
	}
	defer mod.uses.Done()

	timeout := e.m.Limits.Timeout()
	ctx, cancel := context.WithTimeout(e.set.ctx, timeout)
	defer cancel()
	out := &capWriter{most: transform.MaxOutput}
	said := &errTail{}
	cfg := wazero.NewModuleConfig().WithName("").WithArgs(e.m.Name, params).
		WithStdin(bytes.NewReader(in)).WithStdout(out).WithStderr(said)
	inst, err := mod.rt.InstantiateModule(ctx, mod.code, cfg)
	if inst != nil {
		_ = inst.Close(context.Background())
	}
	if f := e.set.o.Log; f != nil {
		for _, l := range said.lines {
			f(e.m.Name, "stderr", l)
		}
	}
	var exit *sys.ExitError
	switch {
	case out.over:
		return nil, fmt.Errorf("%w: the plugin %s wrote more than %s", transform.ErrTooLarge, e.m.Name, sizeText(transform.MaxOutput))
	case err == nil:
		return out.buf.Bytes(), nil
	case !errors.As(err, &exit):
		// A trap: unreachable, a bad memory access, memory that could not
		// grow. The module is not kept from running again.
		why := plugin.Clip(firstLine(err.Error()), 200)
		if l := said.why(); l != "" {
			why = l
		}
		return nil, fmt.Errorf("%w: the plugin %s stopped: %s (%s)", transform.ErrInput, e.m.Name, why, e.set.capText(e.m))
	}
	switch exit.ExitCode() {
	case 0:
		return out.buf.Bytes(), nil
	case sys.ExitCodeDeadlineExceeded:
		return nil, fmt.Errorf("the plugin %s did not finish within %s and was stopped", e.m.Name, timeout)
	case sys.ExitCodeContextCanceled:
		return nil, errors.New("staticbench is closing")
	}
	why := said.why()
	switch {
	case why == "":
		why = fmt.Sprintf("the plugin %s ended with exit status %d and wrote nothing on standard error", e.m.Name, exit.ExitCode())
	case said.panic != "":
		// Its runtime gave up. Memory that could not grow reads oddly in
		// some of them (Go: "arena already initialized"), so the cap is
		// named beside whatever it said.
		why = fmt.Sprintf("the plugin %s stopped: %s (%s)", e.m.Name, why, e.set.capText(e.m))
	}
	return nil, fmt.Errorf("%w: %s", transform.ErrInput, why)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

// capWriter keeps what is written up to most bytes and fails after.
type capWriter struct {
	buf  bytes.Buffer
	most int
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.over || w.buf.Len()+len(p) > w.most {
		w.over = true
		return 0, transform.ErrTooLarge
	}
	return w.buf.Write(p)
}

// errTail keeps the last lines of a module's standard error.
type errTail struct {
	part  []byte
	lines []string
	panic string // the first line of a runtime's panic
}

func (t *errTail) Write(p []byte) (int, error) {
	t.part = append(t.part, p...)
	for {
		i := bytes.IndexByte(t.part, '\n')
		if i < 0 {
			break
		}
		t.add(t.part[:i])
		t.part = t.part[i+1:]
	}
	if len(t.part) > 4096 {
		t.add(t.part)
		t.part = t.part[:0]
	}
	return len(p), nil
}

func (t *errTail) add(line []byte) {
	if s := strings.TrimSpace(plugin.Clip(string(line), 400)); s != "" {
		if t.panic == "" && (strings.HasPrefix(s, "panic: ") || strings.HasPrefix(s, "fatal error: ") || strings.Contains(s, "panicked at")) {
			t.panic = s
		}
		t.lines = append(t.lines, s)
		if len(t.lines) > 32 {
			t.lines = t.lines[len(t.lines)-32:]
		}
	}
}

// why is the line that says what went wrong: the last one, or the first
// line of a runtime's panic, whose last lines are a stack.
func (t *errTail) why() string {
	if len(t.part) > 0 {
		t.add(t.part)
		t.part = nil
	}
	if t.panic != "" {
		return t.panic
	}
	if len(t.lines) == 0 {
		return ""
	}
	return t.lines[len(t.lines)-1]
}
