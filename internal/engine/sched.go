package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/guard"
)

// Priority orders queued jobs. A free worker
// always takes the oldest job of the highest priority; there is no
// preemption, so a running background job finishes before its worker moves
// on.
type Priority uint8

const (
	// Interactive is work for the current view: a selection's disassembly,
	// a jump target's lookup.
	Interactive Priority = iota
	// Foreground is the open sample's engines.
	Foreground
	// Background is prefetching pivot samples and ingest.
	Background

	numPriorities
)

func (p Priority) String() string {
	switch p {
	case Interactive:
		return "interactive"
	case Foreground:
		return "foreground"
	case Background:
		return "background"
	}
	return fmt.Sprintf("priority(%d)", uint8(p))
}

// ErrSchedulerClosed finishes jobs submitted after, or queued at, Close.
var ErrSchedulerClosed = errors.New("engine: scheduler closed")

// Publisher is where the scheduler reports jobs; *bus.Bus satisfies it.
// JobIDs come from the bus so scheduler jobs and bus.Go jobs share the
// TUI's job table.
type Publisher interface {
	Publish(tea.Msg)
	NewJobID() bus.JobID
}

// Scheduler runs jobs on a bounded worker pool. Jobs belong to a Group (one
// per tab or open sample), and cancelling the group cancels its running
// jobs and drops its queued ones. Every job takes a context and should
// return promptly once it is done.
//
// A job must not wait for another job of the same scheduler: with every
// worker waiting, nothing runs. Submit follow-up work and return instead.
type Scheduler struct {
	ctx     context.Context
	cancel  context.CancelFunc
	pub     Publisher // may be nil
	workers int
	wg      sync.WaitGroup

	mu     sync.Mutex
	cond   *sync.Cond
	queues [numPriorities][]*Job
	closed bool
}

// NewScheduler starts workers goroutines (0 means GOMAXPROCS). Jobs are
// cancelled when ctx is, or on Close. pub may be nil.
func NewScheduler(ctx context.Context, workers int, pub Publisher) *Scheduler {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	s := &Scheduler{pub: pub, workers: workers}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.cond = sync.NewCond(&s.mu)
	s.wg.Add(workers)
	for range workers {
		go s.work()
	}
	return s
}

// Workers is the pool size.
func (s *Scheduler) Workers() int { return s.workers }

// Group is a set of jobs cancelled together: a tab, an open sample, an
// ingest run.
type Group struct {
	s      *Scheduler
	name   string
	owner  any // the jobs' bus.JobStarted.Owner
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewGroup makes a group whose jobs run under a context derived from the
// scheduler's.
func (s *Scheduler) NewGroup(name string) *Group {
	g := &Group{s: s, name: name}
	g.ctx, g.cancel = context.WithCancel(s.ctx)
	return g
}

// NewGroupFor is NewGroup whose jobs name owner as theirs
// (bus.JobStarted.Owner): a sample tab, so the jobs tray lists the tab
// beside each engine job.
func (s *Scheduler) NewGroupFor(name string, owner any) *Group {
	g := s.NewGroup(name)
	g.owner = owner
	return g
}

// Name is the group's name.
func (g *Group) Name() string { return g.name }

// Context is done once the group is cancelled.
func (g *Group) Context() context.Context { return g.ctx }

// Job is one unit of scheduled work.
type Job struct {
	ID       bus.JobID // 0 when the scheduler has no Publisher
	Name     string
	Priority Priority
	group    *Group
	fn       func(context.Context) error
	done     chan struct{}
	err      error
}

// Done is closed when the job has finished, run or not.
func (j *Job) Done() <-chan struct{} { return j.done }

// Err is the job's result once Done is closed: its own error, the
// context error when its group or the job alone (JobStarted.Cancel) was
// cancelled before or while it ran, or ErrSchedulerClosed.
func (j *Job) Err() error {
	<-j.done
	return j.err
}

func (j *Job) finish(err error) {
	j.err = err
	close(j.done)
	j.group.wg.Done()
}

// Submit queues fn at priority p. It never blocks. A job submitted to a
// cancelled group or a closed scheduler finishes at once without running.
func (g *Group) Submit(p Priority, name string, fn func(ctx context.Context) error) *Job {
	if p >= numPriorities {
		p = Background
	}
	j := &Job{Name: name, Priority: p, group: g, fn: fn, done: make(chan struct{})}
	if g.s.pub != nil {
		j.ID = g.s.pub.NewJobID()
	}
	g.wg.Add(1)
	s := g.s
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		j.finish(ErrSchedulerClosed)
		return j
	case g.ctx.Err() != nil:
		s.mu.Unlock()
		j.finish(g.ctx.Err())
		return j
	}
	s.queues[p] = append(s.queues[p], j)
	s.cond.Signal()
	s.mu.Unlock()
	return j
}

// Cancel cancels the group's running jobs and drops its queued ones, which
// finish with context.Canceled without publishing JobStarted or JobDone.
// It does not wait; use Wait.
func (g *Group) Cancel() {
	g.cancel()
	s := g.s
	var dropped []*Job
	s.mu.Lock()
	for p := range s.queues {
		q := s.queues[p][:0]
		for _, j := range s.queues[p] {
			if j.group == g {
				dropped = append(dropped, j)
			} else {
				q = append(q, j)
			}
		}
		clear(s.queues[p][len(q):])
		s.queues[p] = q
	}
	s.mu.Unlock()
	for _, j := range dropped {
		j.finish(g.ctx.Err())
	}
}

// Wait blocks until every job submitted to the group so far has finished.
func (g *Group) Wait() { g.wg.Wait() }

// Pending counts the queued (not running) jobs at each priority.
func (s *Scheduler) Pending() [numPriorities]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n [numPriorities]int
	for p := range s.queues {
		n[p] = len(s.queues[p])
	}
	return n
}

func (s *Scheduler) next() *Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		for p := range s.queues {
			if q := s.queues[p]; len(q) > 0 {
				j := q[0]
				q[0] = nil
				s.queues[p] = q[1:]
				return j
			}
		}
		if s.closed {
			return nil
		}
		s.cond.Wait()
	}
}

func (s *Scheduler) work() {
	defer s.wg.Done()
	for {
		j := s.next()
		if j == nil {
			return
		}
		s.run(j)
	}
}

// run runs j under a context of its own, so the jobs tray can cancel
// it alone (JobStarted.Cancel); it reports its progress through it
// (bus.Report).
func (s *Scheduler) run(j *Job) {
	if err := j.group.ctx.Err(); err != nil {
		j.finish(err)
		return
	}
	ctx, cancel := context.WithCancel(j.group.ctx)
	defer cancel()
	if s.pub != nil {
		ctx = bus.Reporting(ctx, j.ID, s.pub.Publish)
		s.pub.Publish(bus.JobStarted{ID: j.ID, Name: j.Name, Owner: j.group.owner, Cancel: cancel})
	}
	start := time.Now()
	err := runGuarded(ctx, j)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if s.pub != nil {
		s.pub.Publish(bus.JobDone{ID: j.ID, Name: j.Name, Err: err, Elapsed: time.Since(start)})
	}
	j.finish(err)
}

// runGuarded turns a panicking job into an error: jobs parse hostile
// bytes, and one bad sample must not take the UI down. An engine's run
// recovers its own panic (run, pipeline.go), so Run's headless callers
// have it too; this is the net under every other job.
func runGuarded(ctx context.Context, j *Job) error {
	return guard.Call("engine: job "+fmt.Sprintf("%q", j.Name), func() error { return j.fn(ctx) })
}

// Close cancels every job, finishes the queued ones with
// ErrSchedulerClosed, and waits for the workers to exit.
func (s *Scheduler) Close() {
	s.cancel()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return
	}
	s.closed = true
	var dropped []*Job
	for p := range s.queues {
		dropped = append(dropped, s.queues[p]...)
		s.queues[p] = nil
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	for _, j := range dropped {
		j.finish(ErrSchedulerClosed)
	}
	s.wg.Wait()
}
