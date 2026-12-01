package plugin_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
)

// install puts the fake in a plugins folder of the test's own and loads
// it.
func install(t *testing.T, name, kind, mode string, more ...string) *plugin.Manifest {
	t.Helper()
	dir := plugintest.Install(t, t.TempDir(), name, mode, plugintest.Manifest(name, kind, more...))
	m, err := plugin.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// soon runs f and fails the test if it has not returned in most: the
// difference between a message and a hang.
func soon(t *testing.T, most time.Duration, what string, f func()) time.Duration {
	t.Helper()
	t0 := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(most):
		t.Fatalf("%s did not return within %s: a hang", what, most)
	}
	return time.Since(t0)
}

type logHost struct {
	plugin.NoHost
	mu    sync.Mutex
	lines []string
}

func (h *logHost) Log(level, msg string) {
	h.mu.Lock()
	h.lines = append(h.lines, level+": "+msg)
	h.mu.Unlock()
}

func (h *logHost) ReadBuffer(_ context.Context, id string, off int64, n int) ([]byte, error) {
	if id != "sample" {
		return nil, plugin.ErrNoBuffer
	}
	data := []byte("the bytes of the sample")
	if off >= int64(len(data)) {
		return nil, nil
	}
	return data[off:min(off+int64(n), int64(len(data)))], nil
}

// TestHandshake is the done-when's first half: a fake plugin shakes
// hands. It is then called, calls the host back, answers with an error
// of its own without being stopped, and is shut down.
func TestHandshake(t *testing.T) {
	t.Setenv("FAKEPLUGIN_SECRET", "hunter2")
	m := install(t, "hello", "engine", "ok")
	h := &logHost{}
	var p *plugin.Proc
	var err error
	soon(t, 10*time.Second, "Start", func() { p, err = plugin.Start(context.Background(), m, plugin.Options{Host: h, HostVersion: "test"}) })
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Hello(); got != (plugin.Hello{API: "1", Name: "hello", Version: "9.9.9", Kind: plugin.Engine}) {
		t.Errorf("it said %+v", got)
	}
	ctx := context.Background()
	var back map[string]int
	if err := p.Call(ctx, "echo", map[string]int{"n": 3}, &back); err != nil || back["n"] != 3 {
		t.Errorf("echo: %v %v", back, err)
	}
	// The plugin asks the host for bytes while its own call is open.
	var read struct {
		Data []byte
		EOF  bool
	}
	ask := map[string]any{"method": "buffer.read", "params": map[string]any{"buffer": "sample", "offset": 4, "length": 5}}
	if err := p.Call(ctx, "ask", ask, &read); err != nil || string(read.Data) != "bytes" || read.EOF {
		t.Errorf("buffer.read through the plugin: %q %v %v", read.Data, read.EOF, err)
	}
	// What its kind may not ask is refused by the host, and the refusal
	// comes back through the plugin as its own error: nothing is stopped.
	var ce *plugin.CallError
	ask = map[string]any{"method": "selection.get", "params": map[string]any{}}
	if err := p.Call(ctx, "ask", ask, nil); !errors.As(err, &ce) || ce.Code != plugin.CodeNotAvailable {
		t.Errorf("selection.get from an engine: %v", err)
	}
	if err := p.Call(ctx, "fail", nil, nil); !errors.As(err, &ce) || ce.Error() != "plugin hello: fail: I do not like these params" {
		t.Errorf("a call the plugin refuses: %v", err)
	}
	if err := p.Call(ctx, "nope", nil, nil); !errors.As(err, &ce) {
		t.Errorf("a method it does not have: %v", err)
	}
	if p.Err() != nil {
		t.Fatalf("the plugin was stopped: %v", p.Err())
	}
	// A caller that gives up leaves the plugin running.
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	if err := p.Call(short, "sleep", 300, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a call given up on: %v", err)
	}
	cancel()
	if err := p.Call(ctx, "echo", 1, nil); err != nil {
		t.Errorf("after a call given up on: %v", err)
	}
	// Its standard error went to the log, and the shell's variables did
	// not go to the plugin.
	h.mu.Lock()
	logged := strings.Join(h.lines, "\n")
	h.mu.Unlock()
	if !strings.Contains(logged, "stderr: fakeplugin: hello from hello secret:") || strings.Contains(logged, "hunter2") {
		t.Errorf("the log: %q", logged)
	}
	took := soon(t, 10*time.Second, "Close", func() { _ = p.Close() })
	if took > 900*time.Millisecond {
		t.Errorf("Close took %s with a plugin that answers shutdown", took)
	}
	if err := p.Call(ctx, "echo", 1, nil); !errors.Is(err, plugin.ErrClosed) || !errors.Is(p.Err(), plugin.ErrClosed) {
		t.Errorf("a call after Close: %v (Err %v)", err, p.Err())
	}
	select {
	case <-p.Done():
	default:
		t.Error("Done is open after Close")
	}
}

// TestFaults is the done-when's second half: a hang, a crash, an
// oversized message and garbage, in the handshake and in a later call,
// each end in a Fault with a sentence for the analyst, in bounded time,
// with the process gone. So do the handshake's wrong answers and a
// plugin over its memory.
func TestFaults(t *testing.T) {
	limits := []string{"[limits]", "timeout_ms = 400", "memory_mb = 48"}
	for _, tc := range []struct {
		mode string
		kind plugin.FaultKind
		want string
	}{
		{"hang", plugin.FaultTimeout, "plugin p did not answer the handshake within 300ms and was stopped"},
		{"hang-call", plugin.FaultTimeout, "plugin p did not answer work within 400ms and was stopped"},
		{"crash", plugin.FaultCrashed, "plugin p stopped: it ended with exit status 3; it last wrote: fakeplugin: cannot find my license file"},
		{"crash-call", plugin.FaultCrashed, "plugin p stopped while work was running: it ended with exit status 3; it last wrote: fakeplugin: cannot find my license file"},
		{"big", plugin.FaultTooLarge, "plugin p sent a message over the limit of 64 KiB and was stopped"},
		{"big-call", plugin.FaultTooLarge, "plugin p sent a message over the limit of 64 KiB while work was running and was stopped"},
		{"garbage", plugin.FaultGarbage, `plugin p wrote something that is not JSON-RPC on its standard output and was stopped (its own printing belongs on standard error): "fakeplugin v1 starting up, please wait..."`},
		{"garbage-call", plugin.FaultGarbage, `plugin p wrote something that is not JSON-RPC on its standard output while work was running and was stopped`},
		{"cut", plugin.FaultCrashed, "plugin p stopped: it exited (status 0), in the middle of a message"},
		{"cut-call", plugin.FaultCrashed, "plugin p stopped while work was running: it exited (status 0), in the middle of a message"},
		{"api2", plugin.FaultHandshake, `plugin p did not shake hands and was stopped: it speaks api "2" and this staticbench speaks api 1`},
		{"othername", plugin.FaultHandshake, `it says it is "somebody-else", and its plugin.toml says p`},
		{"otherkind", plugin.FaultHandshake, `it says it is a "exporter" plugin, and its plugin.toml says view`},
		{"refuse", plugin.FaultHandshake, "it answered initialize with an error: no license"},
		{"hog-call", plugin.FaultMemory, "MB of memory, over its limit of 48 MB while work was running and was stopped"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			if tc.kind == plugin.FaultMemory && !plugin.MemoryCapped {
				t.Skip("memory is not measured on this system")
			}
			lim := limits
			if tc.kind == plugin.FaultMemory {
				lim = []string{"[limits]", "timeout_ms = 20000", "memory_mb = 48"}
			}
			m := install(t, "p", "view", tc.mode, lim...)
			o := plugin.Options{HandshakeTimeout: 300 * time.Millisecond, MaxMessage: 64 << 10, MemoryEvery: 10 * time.Millisecond}
			var p *plugin.Proc
			var err error
			soon(t, 8*time.Second, "Start", func() { p, err = plugin.Start(context.Background(), m, o) })
			if err == nil {
				if !strings.HasSuffix(tc.mode, "-call") {
					_ = p.Close()
					t.Fatal("the handshake went through")
				}
				soon(t, 8*time.Second, "Call", func() { err = p.Call(context.Background(), "work", nil, nil) })
				// It is stopped for good: the next call says the same at once.
				var again error
				if took := soon(t, time.Second, "the next Call", func() { again = p.Call(context.Background(), "echo", nil, nil) }); took > 200*time.Millisecond || again == nil || again.Error() != err.Error() {
					t.Errorf("the next call: %v after %s", again, took)
				}
				select {
				case <-p.Done():
				case <-time.After(time.Second):
					t.Error("Done is still open")
				}
				soon(t, 3*time.Second, "Close", func() { _ = p.Close() })
			}
			var f *plugin.Fault
			if !errors.As(err, &f) {
				t.Fatalf("not a Fault: %v", err)
			}
			if f.Kind != tc.kind || f.Plugin != "p" || !strings.Contains(f.Error(), tc.want) {
				t.Errorf("fault %s:\n got %s\nwant %s", f.Kind, f.Error(), tc.want)
			}
			if strings.ContainsAny(f.Error(), "\n\x1b") {
				t.Errorf("the message is not one line: %q", f.Error())
			}
		})
	}
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// TestStopTakesChildren: what a plugin started is killed with it.
func TestStopTakesChildren(t *testing.T) {
	m := install(t, "parent", "transform", "child")
	_, err := plugin.Start(context.Background(), m, plugin.Options{HandshakeTimeout: 600 * time.Millisecond})
	var f *plugin.Fault
	if !errors.As(err, &f) || f.Kind != plugin.FaultTimeout {
		t.Fatalf("Start: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(m.Dir, "child"))
	if err != nil {
		t.Fatalf("the fake did not start its child: %v", err)
	}
	pid, _ := strconv.Atoi(string(b))
	for i := 0; alive(pid); i++ {
		if i > 100 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the plugin's child %d outlived it", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCloseStubborn: a plugin that ignores shutdown and the end of its
// input is killed; Close does not wait for it for ever.
func TestCloseStubborn(t *testing.T) {
	m := install(t, "stubborn", "view", "stubborn")
	p, err := plugin.Start(context.Background(), m, plugin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	took := soon(t, 8*time.Second, "Close", func() { _ = p.Close() })
	if took < 500*time.Millisecond || took > 4*time.Second {
		t.Errorf("Close took %s", took)
	}
	if !errors.Is(p.Err(), plugin.ErrClosed) {
		t.Errorf("Err after Close: %v", p.Err())
	}
}

// TestContextEnds: the end of Start's context stops the plugin.
func TestContextEnds(t *testing.T) {
	m := install(t, "ctx", "view", "ok")
	ctx, cancel := context.WithCancel(context.Background())
	p, err := plugin.Start(ctx, m, plugin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the plugin outlived its context")
	}
	if err := p.Call(context.Background(), "echo", nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a call after the context ended: %v", err)
	}
	_ = p.Close()
}

// TestIdleCrash: a plugin that dies between calls is noticed without a
// call, and the next call says so.
func TestIdleCrash(t *testing.T) {
	m := install(t, "idle", "view", "ok")
	p, err := plugin.Start(context.Background(), m, plugin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// "shutdown" makes the fake exit; sent as a plain call it is an exit
	// nobody asked for.
	_ = p.Call(context.Background(), "shutdown", nil, nil)
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the exit was not noticed")
	}
	var f *plugin.Fault
	if err := p.Call(context.Background(), "echo", nil, nil); !errors.As(err, &f) || f.Kind != plugin.FaultCrashed || !strings.Contains(f.Error(), "it exited (status 0)") {
		t.Errorf("the call after: %v", err)
	}
}

// TestStartRefusals: what never becomes a process.
func TestStartRefusals(t *testing.T) {
	m := install(t, "gone", "view", "ok")
	if err := os.Remove(m.EntryPath()); err != nil {
		t.Fatal(err)
	}
	var f *plugin.Fault
	if _, err := plugin.Start(context.Background(), m, plugin.Options{}); !errors.As(err, &f) || f.Kind != plugin.FaultStart ||
		f.Error() != "plugin gone could not be started: the entry run is not there yet (a program has to be built first)" {
		t.Errorf("no entry: %v", err)
	}
	if err := os.WriteFile(m.EntryPath(), []byte("this is not a program"), 0o700); err != nil { //nolint:gosec // a test's own file
		t.Fatal(err)
	}
	if _, err := plugin.Start(context.Background(), m, plugin.Options{}); !errors.As(err, &f) || f.Kind != plugin.FaultStart {
		t.Errorf("an entry that is not a program: %v", err)
	}
	w := *m
	w.Runtime = plugin.WASM
	if _, err := plugin.Start(context.Background(), &w, plugin.Options{}); !errors.Is(err, plugin.ErrWASM) {
		t.Errorf("a wasm plugin: %v", err)
	}
}

// TestCheck: Check starts, shakes hands and stops.
func TestCheck(t *testing.T) {
	m := install(t, "chk", "transform", "ok")
	res, err := plugin.Check(context.Background(), m, plugin.Options{})
	if err != nil || res.Hello.Name != "chk" || res.Took <= 0 {
		t.Fatalf("Check: %+v %v", res, err)
	}
	plugintest.SetMode(t, m.Dir, "garbage")
	if _, err := plugin.Check(context.Background(), m, plugin.Options{}); err == nil || !strings.Contains(err.Error(), "not JSON-RPC") {
		t.Errorf("Check of a plugin that prints: %v", err)
	}
	b, _ := json.Marshal(res.Hello)
	if string(b) != `{"api":"1","name":"chk","version":"9.9.9","kind":"transform"}` {
		t.Errorf("Hello as JSON: %s", b)
	}
}
