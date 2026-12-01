// Package deadline is how staticbench's long loops over a sample's bytes
// stop. A hostile file can make a walk cost minutes
// (its tables' numbers, not its size, set the work), so each one takes a
// ctx and asks it now and then, and each open of a sample has a deadline:
// SampleTimeout unless ui.toml's [limits] sample_timeout says otherwise.
package deadline

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// DefaultSample is a sample's deadline when ui.toml sets none.
const DefaultSample = 60 * time.Second

// Every is how many turns of a loop pass between two looks at its ctx.
const Every = 4096

// Ticker asks a ctx every Every turns of a loop. A nil *Ticker, or one
// over a ctx that cannot end, never stops. Not safe for concurrent use:
// one per loop (or per goroutine).
type Ticker struct {
	ctx     context.Context
	n       int
	stopped bool
}

// New is a Ticker over ctx; nil when ctx cannot end, so the loops of a
// call with no deadline cost a nil check.
func New(ctx context.Context) *Ticker {
	if ctx == nil || ctx.Done() == nil {
		return nil
	}
	return &Ticker{ctx: ctx}
}

// Stop counts one turn and reports whether the loop must end: true from
// the turn the ctx is seen ended, and on every turn after.
func (t *Ticker) Stop() bool {
	if t == nil {
		return false
	}
	if t.stopped {
		return true
	}
	t.n++
	if t.n%Every != 0 {
		return false
	}
	t.stopped = t.ctx.Err() != nil
	return t.stopped
}

// Now looks at the ctx at once (between steps, not inside a loop).
func (t *Ticker) Now() bool {
	if t == nil {
		return false
	}
	if !t.stopped {
		t.stopped = t.ctx.Err() != nil
	}
	return t.stopped
}

// Err is the ctx's error once Stop or Now has said true, else nil.
func (t *Ticker) Err() error {
	if t == nil || !t.stopped {
		return nil
	}
	return t.ctx.Err()
}

// ErrSample is a sample's work that ran past its deadline. It wraps
// context.DeadlineExceeded too.
var ErrSample = errors.New("stopped at the sample deadline ([limits] sample_timeout)")

// Name is err said as the sample's deadline when it is a deadline
// passing (a ctx under Sample whose parent has none of its own), else
// err.
func Name(err error) error {
	if err == nil || errors.Is(err, ErrSample) || !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrSample, context.DeadlineExceeded)
}

// Over is err as the sample's deadline when it is ctx's deadline passing
// and parent has not ended (an interrupt, a closed tab, is parent's own
// error); otherwise err.
func Over(parent, ctx context.Context, err error) error {
	if parent.Err() == nil && ctx.Err() != nil {
		return Name(err)
	}
	return err
}

// Limit is a sample's deadline that Settings may change while the app
// runs: the TUI puts one in its root ctx (WithLimit), and every tab's
// job and command reads it when it starts. The zero Limit is
// DefaultSample. Safe for concurrent use.
type Limit struct{ d atomic.Int64 }

// Set changes the deadline; d <= 0 is DefaultSample.
func (l *Limit) Set(d time.Duration) { l.d.Store(int64(d)) }

// Get is the deadline.
func (l *Limit) Get() time.Duration {
	if l == nil || l.d.Load() <= 0 {
		return DefaultSample
	}
	return time.Duration(l.d.Load())
}

type limitKey struct{}

// WithLimit is ctx carrying l: Sample under it, with no d of its own,
// uses l's deadline.
func WithLimit(ctx context.Context, l *Limit) context.Context {
	return context.WithValue(ctx, limitKey{}, l)
}

// Sample is ctx with a sample's deadline: d, or for d <= 0 the Limit ctx
// carries, else DefaultSample. The error once it passes is ctx's
// context.DeadlineExceeded; Explain names it for a message.
func Sample(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		l, _ := ctx.Value(limitKey{}).(*Limit)
		d = l.Get()
	}
	return context.WithTimeout(ctx, d)
}

// Explain is err for a message: a sample's deadline passing is said as
// such (with the deadline, when ctx has one), anything else is err's
// own text. nil is "".
func Explain(ctx context.Context, err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if l, ok := ctx.Value(limitKey{}).(*Limit); ok {
			return "stopped at the sample deadline (" + l.Get().String() + ", [limits] sample_timeout)"
		}
		return "stopped at the sample deadline ([limits] sample_timeout)"
	}
	return err.Error()
}
