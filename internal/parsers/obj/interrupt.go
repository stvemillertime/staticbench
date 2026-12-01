package obj

import (
	"context"
	"slices"
)

// The interrupt. A parser's loops run over the numbers in
// a file's tables, and a hostile file can make those numbers cost minutes
// within the output budget (a walk that keeps nothing, a check over every
// pair). The parsers keep their signatures; a File made by NewFileStop
// carries stop, and every 4,096th Spend, Add, AddRegion or Tick asks it.
// Once it says yes the parse is over: the File is marked Capped
// "deadline", nothing more is kept (Spent is true, as when the budget is
// used up), and every later Tick is true, so the walks stop and the
// parse returns what it has.

// tickEvery is how many spends and ticks pass between two calls of stop.
const tickEvery = 4096

// Stop is the interrupt of ctx: nil (never stop) for a ctx that cannot
// end, else whether ctx has ended.
func Stop(ctx context.Context) func() bool {
	if ctx == nil || ctx.Done() == nil {
		return nil
	}
	return func() bool { return ctx.Err() != nil }
}

// NewFileStop is NewFile with stop as its interrupt (nil: none).
func NewFileStop(size int64, stop func() bool) *File {
	f := NewFile(size)
	f.stop = stop
	return f
}

// Tick counts one turn of a parser's walk over a table and reports
// whether the parse must stop: the walk breaks on true. Only every
// 4,096th turn asks the interrupt, so a tick costs a counter.
func (f *File) Tick() bool {
	if f.stopped {
		return true
	}
	if f.stop == nil {
		return false
	}
	f.ticks++
	if f.ticks%tickEvery != 0 || !f.stop() {
		return false
	}
	f.Halt()
	return true
}

// Stopped reports whether the interrupt ended the parse.
func (f *File) Stopped() bool { return f.stopped }

// unhalt is Finish's: the Parts tree and the methods a stopped parse
// built are held to the budget as any parse's are, not dropped whole.
func (f *File) unhalt() {
	if f.stopped {
		f.over, f.stop = f.budgetOver, nil
	}
}

// Halt ends the parse as the interrupt does: a fat parse whose slice
// stopped stops too.
func (f *File) Halt() {
	if f.stopped {
		return
	}
	f.budgetOver = f.over
	f.stopped, f.over = true, true
	if !slices.Contains(f.Capped, "deadline") {
		f.Capped = append(f.Capped, "deadline")
	}
}
