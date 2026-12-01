// Package bus carries engine results to the UI:
// jobs run on their own goroutines and publish typed messages,
// which a single forwarder delivers to the Bubble Tea program in order.
// Nothing on the UI goroutine does I/O or scanning; it only receives.
//
// Publish never blocks. tea.Program.Send blocks until the program's loop
// takes the message, so calling it from Update would deadlock; the bus
// queues instead and forwards from its own goroutine.
package bus

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/chaff/verdict"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

// Sender receives messages; *tea.Program satisfies it.
type Sender interface{ Send(tea.Msg) }

// JobID identifies a job for its lifetime.
type JobID uint64

// JobStarted is published before a job's first message. Owner is what
// the job's context names as its owner (WithOwner: a sample tab), nil
// for the App's own work. Cancel ends the job's context, and only its:
// the jobs tray's Cancel. It is safe from any goroutine and
// does nothing once the job has ended.
type JobStarted struct {
	ID     JobID
	Name   string
	Owner  any
	Cancel func()
}

// JobProgress is how far a job is (Report): Done of Total units, Total
// 0 when the job does not know its end. It is published at most every
// ProgressEvery for a job, and always when Done reaches Total.
type JobProgress struct {
	ID          JobID
	Done, Total int64
}

// ProgressEvery is the least time between two JobProgress of a job: a
// few frames, so a percent moves without flooding the program.
const ProgressEvery = 40 * time.Millisecond

// JobDone is published after a job's last message. Err is the job's error,
// context.Canceled when the bus closed under it.
type JobDone struct {
	ID      JobID
	Name    string
	Err     error
	Elapsed time.Duration
}

// Bus queues messages until a Sender is attached, then forwards them in
// publish order.
type Bus struct {
	ctx    context.Context
	cancel context.CancelFunc
	jobs   sync.WaitGroup
	nextID atomic.Uint64

	mu      sync.Mutex
	cond    *sync.Cond
	queue   []tea.Msg
	out     Sender
	closed  bool
	stopped chan struct{} // closed when the forwarder exits
}

// New makes a bus whose jobs are cancelled when ctx is, or on Close.
func New(ctx context.Context) *Bus {
	b := &Bus{stopped: make(chan struct{})}
	b.ctx, b.cancel = context.WithCancel(ctx)
	b.cond = sync.NewCond(&b.mu)
	return b
}

// Attach starts forwarding to s, beginning with anything already queued.
// Call it once, after tea.NewProgram and before (or as) the program runs.
func (b *Bus) Attach(s Sender) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.out != nil {
		panic("bus: Attach called twice")
	}
	b.out = s
	go b.forward()
}

func (b *Bus) forward() {
	defer close(b.stopped)
	for {
		b.mu.Lock()
		for len(b.queue) == 0 && !b.closed {
			b.cond.Wait()
		}
		batch := b.queue
		b.queue = nil
		out, closed := b.out, b.closed
		b.mu.Unlock()
		for _, m := range batch {
			out.Send(m)
		}
		if closed && len(batch) == 0 {
			return
		}
	}
}

// Publish queues msg for the program. It never blocks and is safe from any
// goroutine, including the UI's. After Close it is a no-op.
func (b *Bus) Publish(msg tea.Msg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.queue = append(b.queue, msg)
	b.cond.Signal()
}

// Go runs fn as a job on its own goroutine, bracketed by JobStarted and
// JobDone. The job's context is ctx's, also cancelled when the bus
// closes, and it ends with the job: a job a job starts takes the context
// its starter was given (a sample tab's, ADR 0001), not its own. fn
// should return promptly once its context is done. A job started under a
// context made by Track is counted there until it returns.
func (b *Bus) Go(ctx context.Context, name string, fn func(ctx context.Context, publish func(tea.Msg)) error) JobID {
	id := JobID(b.nextID.Add(1))
	tr, _ := ctx.Value(trackKey{}).(*Tracker)
	if tr != nil && !tr.Enter() {
		return id // its tracker is closed (the tab is gone): the job never starts
	}
	b.jobs.Add(1)
	jctx, cancel := context.WithCancel(ctx)
	jctx = Reporting(jctx, id, b.Publish)
	b.Publish(JobStarted{ID: id, Name: name, Owner: OwnerOf(ctx), Cancel: cancel})
	go func() {
		defer b.jobs.Done()
		if tr != nil {
			defer tr.Exit()
		}
		stop := context.AfterFunc(b.ctx, cancel)
		defer func() { stop(); cancel() }()
		start := time.Now()
		err := runJob(jctx, name, fn, b.Publish)
		if err == nil && jctx.Err() != nil { // ctx or the bus ended under it
			err = jctx.Err()
		}
		b.Publish(JobDone{ID: id, Name: name, Err: err, Elapsed: time.Since(start)})
	}()
	return id
}

// runJob runs fn, turning a panic into the job's error. Jobs parse
// hostile bytes, and a panic on a goroutine of the bus is not the
// program's: nothing would restore the terminal (a
// malformed file never crashes the TUI). The error names the panic and
// the frame that raised it, so the status line can be reported.
func runJob(ctx context.Context, name string, fn func(context.Context, func(tea.Msg)) error, publish func(tea.Msg)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("job %q panicked: %v (%s)", name, r, panicSite())
		}
	}()
	return fn(ctx, publish)
}

// panicSite is the file:line of the first frame outside the runtime
// under a recovering defer: where the panic was raised.
func panicSite() string {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "runtime.") && f.File != "" {
			return fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
		}
		if !more {
			return "unknown site"
		}
	}
}

// Tracker counts the work running under a context made by Track (a
// sample tab's, ADR 0001): the jobs Go starts, and the commands that
// Enter it. Once it is closed nothing more enters, and Close returns
// when what had entered has left, so the tab's mapping can be unmapped
// (ADR 0001 step 5).
type Tracker struct {
	mu     sync.Mutex
	cond   *sync.Cond
	n      int
	closed bool
}

func (t *Tracker) init() {
	if t.cond == nil {
		t.cond = sync.NewCond(&t.mu)
	}
}

// Enter counts one more piece of work, or reports false when t is closed.
func (t *Tracker) Enter() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.n++
	return true
}

// Exit ends a piece of work Enter counted.
func (t *Tracker) Exit() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	t.n--
	if t.n == 0 {
		t.cond.Broadcast()
	}
}

// Close lets nothing more enter and waits for what is running to leave.
func (t *Tracker) Close() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.Wait()
}

// CloseWithin is Close that gives up waiting after d, and reports
// whether everything left in time. What is still running goes on.
func (t *Tracker) CloseWithin(d time.Duration) bool {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	done := make(chan struct{})
	go func() { t.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// Running is how much work is counted now.
func (t *Tracker) Running() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}

type trackKey struct{}

type ownerKey struct{}

// WithOwner returns ctx naming owner as the owner of the jobs started
// under it (a sample tab: the jobs tray lists the tab beside each job).
func WithOwner(ctx context.Context, owner any) context.Context {
	return context.WithValue(ctx, ownerKey{}, owner)
}

// OwnerOf is the owner ctx names (WithOwner), or nil.
func OwnerOf(ctx context.Context) any { return ctx.Value(ownerKey{}) }

type reportKey struct{}

// reporter publishes one job's progress, throttled to ProgressEvery.
type reporter struct {
	id      JobID
	publish func(tea.Msg)
	mu      sync.Mutex
	last    time.Time
}

// Reporting returns ctx carrying job id's progress reporter, which
// publishes JobProgress through publish: Go does it for its jobs, and
// the engine scheduler for its own, so an engine reports through the
// context Run is given.
func Reporting(ctx context.Context, id JobID, publish func(tea.Msg)) context.Context {
	return context.WithValue(ctx, reportKey{}, &reporter{id: id, publish: publish})
}

// Report says how far the job ctx belongs to is: done of total units
// (bytes, functions, files), total 0 when the end is not known. It is
// cheap to call often: a report sooner than ProgressEvery after the last
// is dropped, unless it is the last one (done == total). Outside a job,
// or once ctx is done, it does nothing.
func Report(ctx context.Context, done, total int64) {
	r, _ := ctx.Value(reportKey{}).(*reporter)
	if r == nil || ctx.Err() != nil {
		return
	}
	now := time.Now()
	r.mu.Lock()
	if now.Sub(r.last) < ProgressEvery && (total == 0 || done < total) {
		r.mu.Unlock()
		return
	}
	r.last = now
	r.mu.Unlock()
	r.publish(JobProgress{ID: r.id, Done: done, Total: total})
}

// Track returns ctx carrying t: every job Go starts under it, or under a
// context derived from it, is counted by t until it returns.
func Track(ctx context.Context, t *Tracker) context.Context {
	return context.WithValue(ctx, trackKey{}, t)
}

// Wait blocks until nothing counted by t is running.
func (t *Tracker) Wait() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	for t.n > 0 {
		t.cond.Wait()
	}
}

// Enter counts a piece of work in the Tracker ctx carries (none: always
// true, nothing to count). A command that reads a tab's buffer enters its
// tab's (tui's tabCmd) and calls done when it ends; false means the tab
// is closed and the command must not run.
func Enter(ctx context.Context) (done func(), ok bool) {
	tr, _ := ctx.Value(trackKey{}).(*Tracker)
	if tr == nil {
		return func() {}, true
	}
	if !tr.Enter() {
		return nil, false
	}
	return tr.Exit, true
}

// Close cancels every job, waits for them to return, and stops forwarding
// once the queue is delivered. It does not wait for delivery: a program
// that has exited takes nothing more.
func (b *Bus) Close() {
	b.cancel()
	b.jobs.Wait()
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

// Stopped is closed when the forwarder has delivered everything and exited.
func (b *Bus) Stopped() <-chan struct{} { return b.stopped }

// DigestsMsg carries md5, sha1 and TLSH for an open buffer. ID is the
// buffer's ID when the job started; for a provisional ID, Digests.SHA256 is
// the real one.
type DigestsMsg struct{ buffer.DigestResult }

// Digests computes md5, sha1 and TLSH for buf as a job (only
// sha256 runs before the first paint). With withSHA256 it also computes the
// sha256, for buffers opened with a provisional ID (files over
// buffer.ProvisionalThreshold). buf must stay open until JobDone.
func (b *Bus) Digests(ctx context.Context, buf *evidence.Buffer, withSHA256 bool) JobID {
	id, data := buf.ID, buf.Data
	return b.Go(ctx, "digests", func(ctx context.Context, publish func(tea.Msg)) error {
		d, err := buffer.ComputeDigests(ctx, data, withSHA256)
		if !withSHA256 {
			d.SHA256 = id
		}
		if err == nil {
			publish(DigestsMsg{buffer.DigestResult{ID: id, Digests: d}})
		}
		return err
	})
}

// Scorer judges strings against the goodware chaff filter (*chaff.Filter).
// It must be safe from any goroutine.
type Scorer interface {
	Score(s string) verdict.Score
}

// NewJobID allocates a JobID from the bus's sequence, for job runners other
// than Go (the engine scheduler) whose JobStarted and JobDone share the
// TUI's job table.
func (b *Bus) NewJobID() JobID { return JobID(b.nextID.Add(1)) }

// EvidenceBatch is a run of Evidence from one engine for one buffer.
// An engine's batches for a buffer
// arrive in Seq order, starting at 0, and the last one has Done set; a run
// that was cancelled or failed may end without a Done batch, which JobDone
// reports. A Done batch may carry no Evidence.
//
// Gap is set when the engine does not (fully) cover the buffer. A gap batch
// for an unsupported or not-enabled engine is the only batch it sends.
type EvidenceBatch struct {
	Buffer   evidence.BufferID
	Engine   string // slot, e.g. "yara-x", "features", "capa"
	Impl     string // adapter name, e.g. "yara-x", "floss"
	Version  string // adapter version, recorded with index rows
	Seq      int
	Evidence []evidence.Evidence
	Gap      *evidence.Gap
	Done     bool
	Err      error // set on the Done batch when the run failed
	Cached   bool  // replayed from the per-sample result cache
	// Steps are the engine's own records for the ledger (runlog): a step
	// replaces an earlier one with its ID. Elapsed, on the Done batch,
	// is how long the run (or the replay) took.
	Steps   []runlog.Step
	Elapsed time.Duration
}

// PrevalenceBatch answers one coalesced prevalence lookup. Keys lists every
// key the batch covers; a key in Keys but not in Results is not in the index
// and has zero prevalence. Err is set when the lookup failed, in which case
// Results is nil and the keys stay unresolved.
type PrevalenceBatch struct {
	Keys    []string
	Results map[string]evidence.Prevalence
	Err     error
}

// ChaffVerdicts carries the chaff scores of string Evidence
// (a string's prevalence is its chaff verdict, since strings
// are never indexed). Scores[i] belongs to Keys[i].
type ChaffVerdicts struct {
	Buffer evidence.BufferID
	Keys   []string
	Scores []verdict.Score
}

// ScoreStrings scores string Evidence values against the chaff filter as a
// "chaff" job and publishes one ChaffVerdicts. keys[i] is the Evidence key
// of values[i]. The scorer must stay open until the job is done (Close).
func (b *Bus) ScoreStrings(ctx context.Context, id evidence.BufferID, keys, values []string, scorer Scorer) JobID {
	return b.Go(ctx, "chaff", func(ctx context.Context, publish func(tea.Msg)) error {
		scores := make([]verdict.Score, len(values))
		for i, v := range values {
			if i&255 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			scores[i] = scorer.Score(v)
		}
		publish(ChaffVerdicts{Buffer: id, Keys: keys, Scores: scores})
		return nil
	})
}
