package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/deadline"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/rulesets"
)

// Config configures a Pool.
type Config struct {
	// Program is the worker's command line; nil is this executable with
	// the worker subcommand. Tests give their own test binary (workertest).
	Program []string
	// Size is how many workers run at once; 0 is DefaultSize. A command
	// gives its own worker count.
	Size int
	// MemoryMB is one worker's memory limit (polled); 0 is DefaultMemoryMB.
	MemoryMB int
	// Timeout is one sample's deadline in a worker; 0 is the default
	// sample deadline (deadline.DefaultSample, ui.toml's [limits]
	// sample_timeout). The worker is killed Grace after it.
	Timeout time.Duration
	// Grace is how long past the deadline a call may run before its
	// worker is killed; 0 is DefaultGrace.
	Grace time.Duration
	// NoSandbox runs the worker without sandbox-exec (its own rlimits
	// stay): for a test that needs to see past the sandbox.
	NoSandbox bool
	// Env is added to the worker's environment.
	Env []string
	// Log is given the worker's standard error, a line at a time.
	Log func(line string)
}

// Defaults of a pool.
const (
	DefaultSize     = 4
	DefaultMemoryMB = 4096
	// DefaultGrace is how long past the sample's deadline a call may take
	// before its worker is killed: the worker stops at the deadline by
	// itself where Go code can, and is killed where it cannot.
	DefaultGrace = 5 * time.Second
	// recycleAfter is how many calls one worker answers before it is
	// replaced, so a long run does not keep one heap for its whole life.
	recycleAfter = 20_000
)

// Fault is a sample that cost its worker: it crashed, ran past the
// sample's deadline, or used more than its memory, and was killed. The
// sample's run is recorded with Status; the next sample gets a new
// worker.
type Fault struct {
	Kind   plugin.FaultKind
	Detail string
}

// StartError is a worker that could not be started: the worker's
// trouble (no sandbox-exec, a binary that does not answer), not the
// sample's. Analyze and ingest check for it before they start (Check).
type StartError struct{ Err error }

func (e *StartError) Error() string {
	return "the scan worker could not be started: " + e.Err.Error() + " ([limits] in_process = true in ui.toml runs without it)"
}

func (e *StartError) Unwrap() error { return e.Err }

func (f *Fault) Error() string {
	switch f.Kind {
	case plugin.FaultTimeout:
		return "the scan worker ran past the sample's deadline (" + f.Detail + ") and was killed"
	case plugin.FaultMemory:
		return "the scan worker used " + f.Detail + " and was killed"
	}
	return "the scan worker crashed on this sample: " + f.Detail
}

// Status is the run status of the sample a worker died on: "timeout"
// for a deadline, "crashed" otherwise (index.RunTimeout, RunCrashed).
func (f *Fault) Status() string {
	if f.Kind == plugin.FaultTimeout {
		return "timeout"
	}
	return "crashed"
}

// IsFault reports whether err is a worker's Fault.
func IsFault(err error) bool {
	var f *Fault
	return errors.As(err, &f)
}

// Pool runs up to Size workers and hands each call to an idle one,
// starting one when none is idle. A worker that faults is gone: the next
// call starts a new one. Safe for concurrent use.
type Pool struct {
	cfg    Config
	ctx    context.Context // the workers' lives
	cancel context.CancelFunc
	slots  chan struct{}

	mu     sync.Mutex
	idle   []*proc
	closed bool
	rules  map[uint64]*rulesFile
	order  []uint64 // rules files, oldest first
	starts int
	faults int
}

// New makes a pool; no worker starts until the first call.
func New(cfg Config) *Pool {
	if cfg.Size <= 0 {
		cfg.Size = DefaultSize
	}
	if cfg.MemoryMB <= 0 {
		cfg.MemoryMB = DefaultMemoryMB
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = deadline.DefaultSample
	}
	if cfg.Grace <= 0 {
		cfg.Grace = DefaultGrace
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{cfg: cfg, ctx: ctx, cancel: cancel, slots: make(chan struct{}, cfg.Size), rules: map[uint64]*rulesFile{}}
}

// Size is how many workers run at once.
func (pl *Pool) Size() int { return pl.cfg.Size }

// Timeout is one sample's deadline in a worker.
func (pl *Pool) Timeout() time.Duration { return pl.cfg.Timeout }

// Stats count the workers a pool started and the ones it lost.
type Stats struct {
	Started int `json:"started"`
	Faults  int `json:"faults"`
}

// Stats is how many workers were started, and how many were lost to a
// fault.
func (pl *Pool) Stats() Stats {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	return Stats{Started: pl.starts, Faults: pl.faults}
}

// Close stops every worker and forgets the rules. Calls under way end
// with a fault.
func (pl *Pool) Close() {
	pl.mu.Lock()
	pl.closed = true
	idle := pl.idle
	pl.idle = nil
	for _, rf := range pl.rules {
		rf.dead = true
		if rf.users == 0 {
			_ = rf.f.Close()
		}
	}
	pl.rules = map[uint64]*rulesFile{}
	pl.order = nil
	pl.mu.Unlock()
	// All at once: a worker that is slow to go (a race-detector build
	// takes its whole second of grace or two) is waited for beside the
	// others, not after them. Sixteen in turn made the command tests'
	// race run 670 s, past go test's ten minutes.
	var wg sync.WaitGroup
	for _, p := range idle {
		wg.Go(p.close)
	}
	wg.Wait()
	pl.cancel()
}

// Check starts a worker, if none is idle, and gives it back: a pass that
// would record every sample's run as the worker's failure checks first
// that there is a worker at all.
func (pl *Pool) Check(ctx context.Context) error {
	w, err := pl.acquire(ctx)
	if err != nil {
		return err
	}
	pl.release(w, true)
	return nil
}

// errPoolClosed is a call on a closed pool.
var errPoolClosed = errors.New("worker: the pool is closed")

// proc is one running worker.
type proc struct {
	p      *plugin.Proc
	fds    *sender
	tmp    string
	loaded map[uint64]bool // rules it holds
	lru    []uint64        // ... oldest first
	calls  int
}

// maxLoaded is how many rule sets one worker holds: a rule profile loads
// one per rule.
const maxLoaded = 8

func (w *proc) close() {
	_ = w.p.Close()
	w.fds.close()
	_ = os.RemoveAll(w.tmp)
}

func (pl *Pool) program() ([]string, error) {
	if len(pl.cfg.Program) > 0 {
		return pl.cfg.Program, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return []string{exe, SubCommand}, nil
}

// environ is the worker's environment: what runs a program, its own
// folder as the temporary one, and none of what the analyst's shell
// holds besides.
func (pl *Pool) environ(tmp string) []string {
	env := []string{"TMPDIR=" + tmp, "STATICBENCH_WORKER=1"}
	for _, k := range []string{"PATH", "LANG", "LC_ALL"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, pl.cfg.Env...)
}

func (pl *Pool) start() (*proc, error) {
	argv, err := pl.program()
	if err != nil {
		return nil, &StartError{Err: err}
	}
	tmp, err := os.MkdirTemp("", "staticbench-worker-")
	if err != nil {
		return nil, &StartError{Err: err}
	}
	host, child, err := socketPair()
	if err != nil {
		_ = os.RemoveAll(tmp)
		return nil, &StartError{Err: err}
	}
	defer func() { _ = child.Close() }()
	if !pl.cfg.NoSandbox {
		argv, _ = sandboxed(argv, tmp)
	}
	m := &plugin.Manifest{Name: Name, Kind: Kind, Runtime: plugin.Exec,
		Limits: plugin.Limits{MemoryMB: pl.cfg.MemoryMB, TimeoutMS: int(pl.cfg.Timeout.Milliseconds())}}
	log := pl.cfg.Log
	p, err := plugin.Start(pl.ctx, m, plugin.Options{
		Host: logHost{log: log}, Program: argv, ExtraFiles: []*os.File{child},
		Env: pl.environ(tmp), Dir: tmp, MaxMessage: MaxMessage, HandshakeTimeout: 15 * time.Second,
	})
	if err != nil {
		_ = host.Close()
		_ = os.RemoveAll(tmp)
		return nil, &StartError{Err: err}
	}
	fds, err := newSender(host)
	_ = host.Close()
	if err != nil {
		_ = p.Close()
		_ = os.RemoveAll(tmp)
		return nil, &StartError{Err: err}
	}
	pl.mu.Lock()
	pl.starts++
	pl.mu.Unlock()
	return &proc{p: p, fds: fds, tmp: tmp, loaded: map[uint64]bool{}}, nil
}

// logHost hands the worker's standard error to the pool's Log.
type logHost struct {
	plugin.NoHost
	log func(string)
}

func (h logHost) Log(_, msg string) {
	if h.log != nil {
		h.log(msg)
	}
}

// acquire takes an idle worker, or starts one, once a slot is free.
func (pl *Pool) acquire(ctx context.Context) (*proc, error) {
	select {
	case pl.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	pl.mu.Lock()
	if pl.closed {
		pl.mu.Unlock()
		<-pl.slots
		return nil, errPoolClosed
	}
	if n := len(pl.idle); n > 0 {
		w := pl.idle[n-1]
		pl.idle = pl.idle[:n-1]
		pl.mu.Unlock()
		return w, nil
	}
	pl.mu.Unlock()
	w, err := pl.start()
	if err != nil {
		<-pl.slots
		return nil, err
	}
	return w, nil
}

// release gives w back, or stops it when it is no longer fit for the
// next call: it faulted, a call on it was given up, or it is old.
func (pl *Pool) release(w *proc, keep bool) {
	defer func() { <-pl.slots }()
	if keep && w.p.Err() == nil && w.calls < recycleAfter {
		pl.mu.Lock()
		if !pl.closed {
			pl.idle = append(pl.idle, w)
			pl.mu.Unlock()
			return
		}
		pl.mu.Unlock()
	}
	if !keep && w.p.Err() != nil {
		pl.mu.Lock()
		pl.faults++
		pl.mu.Unlock()
	}
	w.close()
}

// asFault is err as the caller is to see it: a worker's fault is a
// *Fault (the sample's), anything else is as it is.
func asFault(err error) error {
	var pf *plugin.Fault
	if errors.As(err, &pf) {
		detail := pf.Detail
		if pf.Kind == plugin.FaultCrashed {
			detail = strings.TrimPrefix(detail, "it ")
		}
		return &Fault{Kind: pf.Kind, Detail: detail}
	}
	return err
}

// callTimeout is a call's limit: the sample's deadline (ctx's, when it
// is sooner) and the grace.
func (pl *Pool) callTimeout(ctx context.Context) (sample time.Duration) {
	sample = pl.cfg.Timeout
	if d, ok := ctx.Deadline(); ok {
		if left := time.Until(d); left < sample {
			sample = max(left, time.Millisecond)
		}
	}
	return sample
}

// do runs method on a worker with sample's descriptor, if sample is not
// nil, named in params by set(token). prep runs first on the worker
// (loading rules).
func (pl *Pool) do(ctx context.Context, sample *os.File, prep func(*proc) error, call func(w *proc, tok uint64, timeout time.Duration) error) error {
	w, err := pl.acquire(ctx)
	if err != nil {
		return err
	}
	keep := false
	defer func() { pl.release(w, keep) }()
	if prep != nil {
		if err := prep(w); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return asFault(err)
		}
	}
	var tok uint64
	if sample != nil {
		if tok, err = w.fds.send(sample); err != nil {
			return err
		}
	}
	w.calls++
	timeout := pl.callTimeout(ctx)
	err = call(w, tok, timeout)
	switch {
	case err == nil:
		keep = true
		return nil
	case ctx.Err() != nil && w.p.Err() == nil:
		// Given up on: the worker may still be at it. It is stopped,
		// and the call is the caller's cancellation, not the sample's.
		return ctx.Err()
	}
	var ce *plugin.CallError
	if errors.As(err, &ce) {
		keep = true // the worker answered: it is well
		return errors.New(ce.Message)
	}
	return asFault(err)
}

// Sniff is format.Sniff of the file at path, in a worker: the format a
// sample's row records (ingest, analyze).
func (pl *Pool) Sniff(ctx context.Context, path string) (evidence.FormatInfo, error) {
	f, err := buffer.OpenFile(path)
	if err != nil {
		return evidence.FormatInfo{}, err
	}
	defer func() { _ = f.Close() }()
	var res parseResult
	err = pl.do(ctx, f, nil, func(w *proc, tok uint64, timeout time.Duration) error {
		return w.p.CallWithin(ctx, timeout+pl.cfg.Grace, "parse", parseParams{FD: tok}, &res)
	})
	return res.Format, err
}

// rulesFile is a pool's rules written once for the workers: a file in
// the temporary folder, unlinked at once, kept open while it is cached
// or being sent.
type rulesFile struct {
	f     *os.File
	size  int64
	opts  rulesets.PoolOptions
	users int  // callers sending it now
	dead  bool // dropped from the cache: closed when the last user is done
}

// maxRulesFiles is how many pools' rules files are kept open.
const maxRulesFiles = 16

// rulesFor is p's rules file, written on first use, and what the caller
// calls once it has sent it.
func (pl *Pool) rulesFor(p *rulesets.Pool) (*rulesFile, func(), error) {
	id := p.ID()
	pl.mu.Lock()
	if rf := pl.rules[id]; rf != nil {
		rf.users++
		pl.touchRules(id)
		pl.mu.Unlock()
		return rf, func() { pl.doneRules(rf) }, nil
	}
	pl.mu.Unlock()
	f, err := os.CreateTemp("", "staticbench-rules-")
	if err != nil {
		return nil, nil, err
	}
	_ = os.Remove(f.Name())
	if err := p.WriteRules(f); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	rf := &rulesFile{f: f, size: st.Size(), opts: p.Options(), users: 1}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if old := pl.rules[id]; old != nil { // written twice at once: keep one
		_ = f.Close()
		old.users++
		return old, func() { pl.doneRules(old) }, nil
	}
	if pl.closed {
		rf.dead = true
	} else {
		pl.rules[id] = rf
		pl.order = append(pl.order, id)
	}
	for len(pl.order) > maxRulesFiles {
		old := pl.rules[pl.order[0]]
		delete(pl.rules, pl.order[0])
		pl.order = pl.order[1:]
		old.dead = true
		if old.users == 0 {
			_ = old.f.Close()
		}
	}
	return rf, func() { pl.doneRules(rf) }, nil
}

// touchRules makes id the most recently used. pl.mu is held.
func (pl *Pool) touchRules(id uint64) {
	if i := slices.Index(pl.order, id); i >= 0 {
		pl.order = append(slices.Delete(pl.order, i, i+1), id)
	}
}

func (pl *Pool) doneRules(rf *rulesFile) {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	rf.users--
	if rf.dead && rf.users == 0 {
		_ = rf.f.Close()
	}
}

// load makes sure w holds p's rules.
func (pl *Pool) load(ctx context.Context, w *proc, p *rulesets.Pool) error {
	id := p.ID()
	if w.loaded[id] {
		// The most recently used is dropped last.
		if i := slices.Index(w.lru, id); i >= 0 {
			w.lru = append(slices.Delete(w.lru, i, i+1), id)
		}
		return nil
	}
	rf, done, err := pl.rulesFor(p)
	if err != nil {
		return fmt.Errorf("worker: writing the rules: %w", err)
	}
	defer done()
	if len(w.lru) >= maxLoaded {
		old := w.lru[0]
		w.lru = w.lru[1:]
		delete(w.loaded, old)
		if err := w.p.CallWithin(ctx, 10*time.Second, "rules.drop", rulesDropParams{ID: old}, nil); err != nil {
			return err
		}
	}
	tok, err := w.fds.send(rf.f)
	if err != nil {
		return err
	}
	// Loading 10,000 rules is about a third of a second (RuleSets).
	if err := w.p.CallWithin(ctx, time.Minute, "rules.load", rulesLoadParams{ID: id, FD: tok, Size: rf.size, Opts: poolOptions(rf.opts)}, nil); err != nil {
		return err
	}
	w.loaded[id] = true
	w.lru = append(w.lru, id)
	return nil
}
