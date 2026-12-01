package session

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
)

// Lookup is the index query the resolver batches; *index.DB satisfies it.
type Lookup interface {
	Prevalence(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error)
}

// DefaultWindow is the coalescing window: keys
// requested within 10 ms go into one query.
const DefaultWindow = 10 * time.Millisecond

// MaxBatch caps one query's keys; a window that reaches it flushes at once.
const MaxBatch = 32768

// ErrResolverClosed answers requests made after, or pending at, Close.
var ErrResolverClosed = errors.New("session: prevalence resolver closed")

type waiter struct {
	ch chan<- answer
}

type answer struct {
	res map[string]evidence.Prevalence
	err error
}

// Resolver is the coalesced prevalence lookup, the only part of the session
// core that reads index.db while a sample is open. The first request of a
// window starts a timer; every key requested until it fires (deduplicated)
// goes into one Lookup call, whose answer is published as one
// bus.PrevalenceBatch and handed to any Resolve callers in the window.
// Request never blocks and does no I/O, so the UI goroutine may call it.
type Resolver struct {
	db      Lookup
	window  time.Duration
	publish func(tea.Msg) // nil: no batches published
	ctx     context.Context
	cancel  context.CancelFunc
	flights sync.WaitGroup
	calls   atomic.Int64

	mu      sync.Mutex
	keys    []string
	seen    map[string]struct{}
	waiters []waiter
	async   bool // some key in the window came from Request
	timer   *time.Timer
	closed  bool
}

// NewResolver batches lookups against db. window 0 means DefaultWindow.
// publish receives each PrevalenceBatch (usually bus.Bus.Publish); it may
// be nil for callers that only use Resolve. Queries run under ctx.
func NewResolver(ctx context.Context, db Lookup, window time.Duration, publish func(tea.Msg)) *Resolver {
	if window <= 0 {
		window = DefaultWindow
	}
	r := &Resolver{db: db, window: window, publish: publish, seen: map[string]struct{}{}}
	r.ctx, r.cancel = context.WithCancel(ctx)
	return r
}

// Calls is the number of Lookup queries made so far.
func (r *Resolver) Calls() int64 { return r.calls.Load() }

// add queues keys under r.mu and arms the window.
func (r *Resolver) add(keys []string) {
	for _, k := range keys {
		if _, ok := r.seen[k]; ok {
			continue
		}
		r.seen[k] = struct{}{}
		r.keys = append(r.keys, k)
	}
	if len(r.keys) >= MaxBatch {
		if r.timer != nil {
			r.timer.Stop()
		}
		r.startFlight()
		return
	}
	if r.timer == nil && (len(r.keys) > 0 || len(r.waiters) > 0) {
		r.timer = time.AfterFunc(r.window, r.fire)
	}
}

// Request queues keys for the current window; the answer arrives as a
// bus.PrevalenceBatch. It never blocks.
func (r *Resolver) Request(keys []string) {
	if len(keys) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.async = true
	r.add(keys)
}

// Resolve joins keys to the current window and waits for its answer. The
// map holds every key of the window that the index has (not just these)
// and must not be modified. Keys absent from it have zero prevalence.
func (r *Resolver) Resolve(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	ch := make(chan answer, 1)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, ErrResolverClosed
	}
	r.waiters = append(r.waiters, waiter{ch: ch})
	r.add(keys)
	r.mu.Unlock()
	select {
	case a := <-ch:
		return a.res, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Resolver) fire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.startFlight()
}

// startFlight takes the window under r.mu and queries it on its own
// goroutine; a new window can open while the query runs.
func (r *Resolver) startFlight() {
	keys, waiters, async := r.keys, r.waiters, r.async
	r.keys, r.waiters, r.async, r.timer = nil, nil, false, nil
	r.seen = map[string]struct{}{}
	if len(keys) == 0 && len(waiters) == 0 {
		return
	}
	r.flights.Add(1)
	go func() {
		defer r.flights.Done()
		var res map[string]evidence.Prevalence
		var err error
		if len(keys) > 0 {
			r.calls.Add(1)
			res, err = r.db.Prevalence(r.ctx, keys)
		} else {
			res = map[string]evidence.Prevalence{}
		}
		if err != nil {
			res = nil
		}
		if async && r.publish != nil {
			r.publish(bus.PrevalenceBatch{Keys: keys, Results: res, Err: err})
		}
		for _, w := range waiters {
			w.ch <- answer{res: res, err: err}
		}
	}()
}

// Close stops taking requests, flushes the open window with the query
// context cancelled (its waiters get an error), and waits for queries in
// flight.
func (r *Resolver) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.flights.Wait()
		return
	}
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	waiters := r.waiters
	r.keys, r.waiters, r.timer = nil, nil, nil
	r.mu.Unlock()
	r.cancel()
	for _, w := range waiters {
		w.ch <- answer{err: ErrResolverClosed}
	}
	r.flights.Wait()
}
