package plugin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"staticbench/internal/rpc"
)

// Supervision. Start runs an exec plugin as a child process in a process
// group of its own, with pipes for its standard input, output and error,
// and shakes hands with it. From then on the process is watched: whatever
// goes wrong stops it (the whole group is killed) and is recorded as the
// Proc's error, which every later Call returns. A stopped plugin is not
// started again here; the caller starts a new one when it next needs it.

// FaultKind is the way a plugin went wrong.
type FaultKind string

const (
	FaultStart     FaultKind = "start"     // the program could not be started
	FaultHandshake FaultKind = "handshake" // it answered initialize wrongly, or with an error
	FaultTimeout   FaultKind = "timeout"   // no answer within the call's time
	FaultCrashed   FaultKind = "crashed"   // the process ended, or closed its output
	FaultTooLarge  FaultKind = "too-large" // it sent a message over the limit
	FaultGarbage   FaultKind = "garbage"   // it wrote something that is not JSON-RPC
	FaultMemory    FaultKind = "memory"    // it used more memory than its manifest allows
)

// Fault is a plugin that went wrong and was stopped. Its text is a whole
// sentence for the analyst: the status line and the Settings row show it
// as it is.
type Fault struct {
	Plugin string
	Kind   FaultKind
	Method string // the call that was open, "" when none was
	Detail string
}

func (f *Fault) Error() string {
	p := "plugin " + f.Plugin
	during := ""
	if f.Method != "" && f.Method != "initialize" {
		during = " while " + f.Method + " was running"
	}
	switch f.Kind {
	case FaultStart:
		return p + " could not be started: " + f.Detail
	case FaultHandshake:
		return p + " did not shake hands and was stopped: " + f.Detail
	case FaultTimeout:
		what := f.Method
		if what == "initialize" {
			what = "the handshake"
		}
		return fmt.Sprintf("%s did not answer %s within %s and was stopped", p, what, f.Detail)
	case FaultTooLarge:
		return fmt.Sprintf("%s sent a message over the limit of %s%s and was stopped", p, f.Detail, during)
	case FaultGarbage:
		return fmt.Sprintf("%s wrote something that is not JSON-RPC on its standard output%s and was stopped (its own printing belongs on standard error): %s", p, during, f.Detail)
	case FaultMemory:
		return fmt.Sprintf("%s used %s%s and was stopped", p, f.Detail, during)
	}
	return fmt.Sprintf("%s stopped%s: %s", p, during, f.Detail)
}

// ErrClosed is the error of a plugin that Close stopped.
var ErrClosed = errors.New("plugin: closed")

// ErrWASM is the error of starting a wasm plugin as a process: this
// package runs programs; a module is run by the transform host
// (internal/plugin/xform).
var ErrWASM = errors.New("a wasm plugin is a module, not a program: it is run when a recipe uses it, not started")

// Options configure Start.
type Options struct {
	// Host answers the plugin's host methods; nil is NoHost.
	Host Host
	// HostVersion is staticbench's version, told to the plugin.
	HostVersion string
	// MaxMessage is the largest message either way; 0 is
	// rpc.DefaultMaxMessage.
	MaxMessage int
	// HandshakeTimeout is how long initialize may take; 0 is 5s.
	HandshakeTimeout time.Duration
	// MemoryEvery is how often the process's memory is measured; 0 is
	// 100ms.
	MemoryEvery time.Duration

	// Program, when set, is run instead of the manifest's entry: a
	// program of staticbench's own (the scan worker, internal/worker),
	// run where it is, with these arguments, and not copied (the copy is
	// for somebody's program). The manifest then names the
	// process and holds its limits; its Entry and Dir are not used.
	Program []string
	// ExtraFiles are given to Program from fd 3 on (exec.Cmd.ExtraFiles).
	// Start does not close them: the caller closes its copies once Start
	// returns.
	ExtraFiles []*os.File
	// Env, when set, is Program's whole environment instead of environ's.
	Env []string
	// Dir is Program's working folder; "" is the manifest's Dir.
	Dir string
}

// closeGrace is how long a plugin has to answer shutdown, and then to
// exit once its input is closed, before it is killed.
const closeGrace = time.Second

// Hello is a plugin's answer to initialize.
type Hello struct {
	API     string `json:"api"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    Kind   `json:"kind"`
}

type initParams struct {
	API    string     `json:"api"`
	Host   hostInfo   `json:"host"`
	Plugin pluginInfo `json:"plugin"`
	Limits wireLimits `json:"limits"`
}

type hostInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type pluginInfo struct {
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
}

type wireLimits struct {
	TimeoutMS       int `json:"timeout_ms"`
	MemoryMB        int `json:"memory_mb"`
	MaxMessageBytes int `json:"max_message_bytes"`
	MaxReadBytes    int `json:"max_read_bytes"`
	MaxDataBytes    int `json:"max_data_bytes"`
}

// Proc is a running plugin.
type Proc struct {
	m     *Manifest
	o     Options
	cmd   *exec.Cmd
	conn  *rpc.Conn
	stdin *os.File
	hello Hello
	tail  *tail
	build string // the sha256 of the entry that runs (Build)

	exited  chan struct{} // closed when the process has been waited for
	waitErr error         // its exit, valid after exited
	errRead chan struct{} // closed when its standard error has been read to the end

	killMu sync.Mutex
	gone   bool // waited for: its pid is no longer ours to signal

	mu      sync.Mutex
	err     error // why it was stopped: a *Fault, ErrClosed or a context's error
	done    chan struct{}
	closing bool
	open    []string // the calls in flight
}

// Start runs the plugin and shakes hands with it. The process lives
// until Close, a fault, or the end of ctx. An error is a *Fault (or
// ErrWASM), and then no process is left.
func Start(ctx context.Context, m *Manifest, o Options) (*Proc, error) {
	if m.Runtime != Exec {
		return nil, ErrWASM
	}
	fail := func(err error) (*Proc, error) {
		return nil, &Fault{Plugin: m.Name, Kind: FaultStart, Detail: err.Error()}
	}
	// The entry that runs is a private copy of the checked file
	// (entrycopy.go); a program of staticbench's own runs
	// where it is.
	var entry, build string
	var removeEntry func()
	var err error
	if len(o.Program) > 0 {
		entry, removeEntry = o.Program[0], func() {}
	} else if entry, build, removeEntry, err = m.privateEntry(); err != nil {
		return fail(err)
	}
	fail = func(err error) (*Proc, error) {
		removeEntry()
		return nil, &Fault{Plugin: m.Name, Kind: FaultStart, Detail: err.Error()}
	}
	if o.Host == nil {
		o.Host = NoHost{}
	}
	if o.MaxMessage <= 0 {
		o.MaxMessage = rpc.DefaultMaxMessage
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = 5 * time.Second
	}
	if o.MemoryEvery <= 0 {
		o.MemoryEvery = 100 * time.Millisecond
	}

	// Three pipes of our own, not exec's: the readers go on after Wait.
	var files []*os.File
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	pipe := func() (r, w *os.File, err error) {
		r, w, err = os.Pipe()
		if err == nil {
			files = append(files, r, w)
		}
		return
	}
	inR, inW, err := pipe()
	if err != nil {
		return fail(err)
	}
	outR, outW, err := pipe()
	if err != nil {
		closeAll()
		return fail(err)
	}
	errR, errW, err := pipe()
	if err != nil {
		closeAll()
		return fail(err)
	}

	newCmd := func() *exec.Cmd {
		cmd := &exec.Cmd{Path: entry, Args: []string{entry}, Dir: m.Dir, Env: environ(m), Stdin: inR, Stdout: outW, Stderr: errW}
		if len(o.Program) > 0 {
			cmd.Args, cmd.ExtraFiles = o.Program, o.ExtraFiles
			if o.Env != nil {
				cmd.Env = o.Env
			}
			if o.Dir != "" {
				cmd.Dir = o.Dir
			}
		}
		ownGroup(cmd)
		return cmd
	}
	// Linux does not run a file that any process has open for writing
	// ("text file busy"), and a child that another goroutine forked while
	// the private copy was being written holds the copy's descriptor until
	// its own exec. That is a moment, so the start is tried again; seen on
	// Linux in TestFaults, where the tests start programs side by side.
	cmd := newCmd()
	for wait := 5 * time.Millisecond; ; wait *= 2 {
		err := cmd.Start()
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.ETXTBSY) || wait > 200*time.Millisecond {
			closeAll()
			return fail(err)
		}
		time.Sleep(wait)
		cmd = newCmd()
	}
	for _, f := range []*os.File{inR, outW, errW} { // the child's ends
		_ = f.Close()
	}

	p := &Proc{m: m, o: o, cmd: cmd, build: build, stdin: inW, tail: &tail{}, exited: make(chan struct{}), errRead: make(chan struct{}), done: make(chan struct{})}
	p.conn = rpc.NewConn(outR, inW, rpc.Options{MaxMessage: o.MaxMessage, Handler: Handler(m.Kind, o.Host)})
	go p.readStderr(errR)
	go func() { // the waiter
		err := cmd.Wait()
		p.killMu.Lock()
		killGroup(cmd) // what it started and left behind
		p.gone = true
		p.killMu.Unlock()
		removeEntry()
		p.waitErr = err
		close(p.exited)
		// Whatever still holds the pipes is not the plugin: stop reading.
		time.AfterFunc(2*time.Second, func() { _ = outR.Close(); _ = errR.Close() })
	}()
	go func() { // the connection's end is the plugin's
		<-p.conn.Done()
		_ = p.stop(p.connFault(p.conn.Err()))
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = p.stop(ctx.Err())
		case <-p.done:
		}
	}()
	go p.watchMemory()

	if err := p.handshake(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// environ is what a plugin is given of the environment: enough to run a
// program, and none of what the analyst's shell holds besides (tokens
// and keys live there).
func environ(m *Manifest) []string {
	env := []string{"STATICBENCH_PLUGIN=" + m.Name, "STATICBENCH_PLUGIN_API=" + API}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SystemRoot"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (p *Proc) handshake(ctx context.Context) error {
	params := initParams{
		API: API, Host: hostInfo{Name: "staticbench", Version: p.o.HostVersion},
		Plugin: pluginInfo{Name: p.m.Name, Kind: p.m.Kind},
		Limits: wireLimits{TimeoutMS: p.m.Limits.TimeoutMS, MemoryMB: p.m.Limits.MemoryMB, MaxMessageBytes: p.o.MaxMessage, MaxReadBytes: MaxRead, MaxDataBytes: MaxData},
	}
	var h Hello
	err := p.call(ctx, "initialize", params, &h, p.o.HandshakeTimeout)
	var ce *CallError
	switch {
	case errors.As(err, &ce):
		return p.stop(&Fault{Plugin: p.m.Name, Kind: FaultHandshake, Detail: "it answered initialize with an error: " + ce.Message})
	case err != nil:
		return err
	case h.API != API:
		err = fmt.Errorf("it speaks api %q and this staticbench speaks api %s", clip(h.API, 16), API)
	case h.Name != p.m.Name:
		err = fmt.Errorf("it says it is %q, and its plugin.toml says %s", clip(h.Name, 40), p.m.Name)
	case h.Kind != p.m.Kind:
		err = fmt.Errorf("it says it is a %q plugin, and its plugin.toml says %s", clip(string(h.Kind), 16), p.m.Kind)
	}
	if err != nil {
		return p.stop(&Fault{Plugin: p.m.Name, Kind: FaultHandshake, Detail: err.Error()})
	}
	h.Version = clip(h.Version, 32)
	p.hello = h
	return nil
}

// Hello is what the plugin answered to initialize.
func (p *Proc) Hello() Hello { return p.hello }

// Manifest is the plugin's manifest.
func (p *Proc) Manifest() *Manifest { return p.m }

// Done is closed when the plugin has been stopped, for any reason.
func (p *Proc) Done() <-chan struct{} { return p.done }

// Err is why the plugin was stopped: nil while it runs, a *Fault when it
// went wrong, ErrClosed after Close.
func (p *Proc) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// CallError is a plugin's own answer that a call failed: the plugin is
// well and goes on running.
type CallError struct {
	Plugin  string
	Method  string
	Code    int
	Message string
}

func (e *CallError) Error() string {
	return fmt.Sprintf("plugin %s: %s: %s", e.Plugin, e.Method, e.Message)
}

// Call asks the plugin and waits for its answer, for no longer than the
// manifest's timeout_ms. It returns a *CallError when the plugin
// answered with an error, a *Fault when the plugin went wrong (it is
// stopped by then), and ctx's error when ctx ended first (the plugin is
// left running).
func (p *Proc) Call(ctx context.Context, method string, params, result any) error {
	return p.call(ctx, method, params, result, p.m.Limits.Timeout())
}

// CallWithin is Call with its own time limit instead of the manifest's:
// the scan worker's calls are bounded by the sample's deadline.
func (p *Proc) CallWithin(ctx context.Context, timeout time.Duration, method string, params, result any) error {
	return p.call(ctx, method, params, result, timeout)
}

// Pid is the process's id.
func (p *Proc) Pid() int { return p.cmd.Process.Pid }

func (p *Proc) call(ctx context.Context, method string, params, result any, timeout time.Duration) error {
	p.mu.Lock()
	if p.err != nil {
		err := p.err
		p.mu.Unlock()
		return err
	}
	p.open = append(p.open, method)
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		for i, m := range p.open {
			if m == method {
				p.open = append(p.open[:i], p.open[i+1:]...)
				break
			}
		}
		p.mu.Unlock()
	}()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := p.conn.Call(cctx, method, params, result)
	var re *rpc.Error
	var tl *rpc.TooLargeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &re):
		return &CallError{Plugin: p.m.Name, Method: method, Code: re.Code, Message: clip(re.Message, 400)}
	case errors.As(err, &tl) && tl.Sent:
		return fmt.Errorf("plugin %s: %s: what it was to be sent is over the message limit of %s", p.m.Name, method, sizeText(int64(tl.Limit)))
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return p.stop(&Fault{Plugin: p.m.Name, Kind: FaultTimeout, Method: method, Detail: timeout.String()})
	}
	// The connection ended under the call. Why is the watcher's to say
	// (it may be waiting for the process's exit status).
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		return p.stop(&Fault{Plugin: p.m.Name, Kind: FaultCrashed, Method: method, Detail: err.Error()})
	}
	return p.Err()
}

// stop records why the plugin is stopped, the first reason only, and
// kills it. It returns the recorded reason.
func (p *Proc) stop(why error) error {
	p.mu.Lock()
	if p.err == nil {
		if p.closing {
			why = ErrClosed
		}
		p.err = why
		close(p.done)
	}
	err := p.err
	p.mu.Unlock()
	p.kill()
	p.conn.Close()
	return err
}

func (p *Proc) kill() {
	p.killMu.Lock()
	if !p.gone {
		killGroup(p.cmd)
	}
	p.killMu.Unlock()
	_ = p.stdin.Close()
}

// connFault says why the connection's end is the plugin's fault.
func (p *Proc) connFault(err error) error {
	p.mu.Lock()
	method := ""
	if len(p.open) > 0 {
		method = p.open[0]
	}
	p.mu.Unlock()
	f := &Fault{Plugin: p.m.Name, Method: method}
	var tl *rpc.TooLargeError
	var g *rpc.GarbageError
	switch {
	case errors.As(err, &tl):
		f.Kind, f.Detail = FaultTooLarge, sizeText(int64(tl.Limit))
		return f
	case errors.As(err, &g):
		f.Kind, f.Detail = FaultGarbage, fmt.Sprintf("%q", g.Head)
		return f
	}
	// Its output ended. With the process: a crash, and how it exited
	// says more than the read error does.
	f.Kind = FaultCrashed
	select {
	case <-p.exited:
		select {
		case <-p.errRead:
		case <-time.After(500 * time.Millisecond):
		}
		f.Detail = exitText(p.waitErr)
	case <-time.After(2 * time.Second):
		f.Detail = "it closed its standard output"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		f.Detail += ", in the middle of a message"
	}
	if last := p.tail.last(); last != "" {
		f.Detail += "; it last wrote: " + last
	}
	return f
}

func exitText(err error) string {
	if err == nil {
		return "it exited (status 0)"
	}
	return "it ended with " + err.Error()
}

func sizeText(n int64) string {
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

// Close stops the plugin: it is asked to shut down, its input is closed,
// and it is killed if it has not exited a moment later. Close returns
// when the process is gone.
func (p *Proc) Close() error {
	p.mu.Lock()
	running := p.err == nil
	p.closing = true
	p.mu.Unlock()
	if running {
		ctx, cancel := context.WithTimeout(context.Background(), closeGrace)
		_ = p.conn.Call(ctx, "shutdown", nil, nil)
		cancel()
		_ = p.stdin.Close()
		select {
		case <-p.exited:
		case <-time.After(closeGrace):
		}
	}
	_ = p.stop(ErrClosed)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second): // a killed process is reaped at once; this is not waited out
	}
	return nil
}

// watchMemory stops the plugin when its process holds more memory than
// the manifest allows. The measure is the process's own resident memory,
// taken every MemoryEvery: a guard against a plugin that runs away, not
// a sandbox (a process can allocate faster than it is measured).
func (p *Proc) watchMemory() {
	if !MemoryCapped {
		return
	}
	limit := int64(p.m.Limits.MemoryMB) << 20
	t := time.NewTicker(p.o.MemoryEvery)
	defer t.Stop()
	for {
		select {
		case <-p.exited:
			return
		case <-p.done:
			return
		case <-t.C:
			if used, ok := processMemory(p.cmd.Process.Pid); ok && used > limit {
				p.mu.Lock()
				method := ""
				if len(p.open) > 0 {
					method = p.open[0]
				}
				p.mu.Unlock()
				_ = p.stop(&Fault{Plugin: p.m.Name, Kind: FaultMemory, Method: method,
					Detail: fmt.Sprintf("%d MB of memory, over its limit of %d MB", used>>20, p.m.Limits.MemoryMB)})
				return
			}
		}
	}
}

// readStderr keeps the end of the plugin's standard error for a crash's
// message and hands each line to the host's log.
func (p *Proc) readStderr(r io.Reader) {
	defer close(p.errRead)
	br := bufio.NewReaderSize(r, 4096)
	for {
		line, err := br.ReadSlice('\n') // a longer line arrives in pieces
		if s := strings.TrimSpace(clip(string(line), 400)); s != "" {
			p.tail.add(s)
			p.o.Host.Log("stderr", s)
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// tail is the last lines of a plugin's standard error.
type tail struct {
	mu    sync.Mutex
	lines []string
}

func (t *tail) add(s string) {
	t.mu.Lock()
	t.lines = append(t.lines, s)
	if len(t.lines) > 8 {
		t.lines = t.lines[len(t.lines)-8:]
	}
	t.mu.Unlock()
}

func (t *tail) last() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.lines) == 0 {
		return ""
	}
	return t.lines[len(t.lines)-1]
}

// Lines returns the last lines the plugin wrote on its standard error.
func (p *Proc) Lines() []string {
	p.tail.mu.Lock()
	defer p.tail.mu.Unlock()
	return append([]string(nil), p.tail.lines...)
}

// CheckResult is a plugin that shook hands.
type CheckResult struct {
	Hello Hello
	Took  time.Duration // from the start of the process to its answer
	// Build is the sha256 of the entry that answered, in hex.
	Build string
}

// Build is the sha256 of the entry that runs, in hex: the copy of the
// checked file that was started.
func (p *Proc) Build() string { return p.build }

// Check starts the plugin, shakes hands and stops it: whether it
// answers, and as what.
func Check(ctx context.Context, m *Manifest, o Options) (CheckResult, error) {
	t0 := time.Now()
	p, err := Start(ctx, m, o)
	if err != nil {
		return CheckResult{}, err
	}
	res := CheckResult{Hello: p.Hello(), Took: time.Since(t0), Build: p.Build()}
	_ = p.Close()
	return res, nil
}
