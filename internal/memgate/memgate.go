// Package memgate bounds what the work on several samples at once may
// cost in memory: the
// Queue's workers, analyze's and ingest's, and the TUI's open of a tab.
package memgate

import (
	"context"
	"runtime/metrics"
	"sync"
)

// The gate bounds what the workers triage at
// once by what it costs, not only by how many files. Six workers on six
// large files add up: eight store samples of 146 to 243 MB peaked at
// 3.5 GB of heap together, where the largest alone takes about 1 GB.
//
// A file's weight is its estimate, estimateBase plus estimatePerByte of
// its size: about what a triage's heap peaked at on the store's samples
// (a 350 KB file 16 MB; 7 MB: 49 MB; 32 MB: 116 MB; 40 to 120 MB files
// 2.5 to 5 times their size, 174 MB: 1.07 GB). The files in flight weigh
// at most the budget, so six ordinary files (under 100 MB together)
// never wait, and a folder of large files runs a few at a time: those
// eight in 1.2 GB of heap and 39 s, against 3.5 GB and 15 s ungated.
//
// A file whose size says nothing of its cost (a hostile resource tree in
// a 353 KB file, 33ab87d5…, before its parser fix took 1.4 GB) is caught
// by the heap: while the live heap has grown by more than the budget
// since the run began, no file starts beside the ones in flight. One
// file is always let in, so the gate never stops a run, and a file over
// the budget runs on its own.
const (
	// DefaultBudget is a gate's budget when its user sets none.
	DefaultBudget   = 1 << 30
	estimateBase    = 16 << 20
	estimatePerByte = 3
)

// Estimate is a file's weight at the gate: about what its triage costs.
func Estimate(size int64) int64 { return estimateBase + estimatePerByte*max(size, 0) }

// Gate is a weighted semaphore that also looks at the heap. Safe for
// concurrent use.
type Gate struct {
	budget int64
	// heap is the live heap in bytes; base is what it was at the start.
	heap func() uint64
	base uint64

	mu     sync.Mutex
	used   int64 // the weights in flight
	n      int   // the files in flight
	change chan struct{}
}

// New is a gate of budget bytes (DefaultBudget for 0 or less) over heap,
// the live heap in bytes (nil: LiveHeap).
func New(budget int64, heap func() uint64) *Gate {
	if budget <= 0 {
		budget = DefaultBudget
	}
	if heap == nil {
		heap = LiveHeap
	}
	return &Gate{budget: budget, heap: heap, base: heap(), change: make(chan struct{})}
}

// Acquire waits until a file of weight w may start, or ctx ends (false).
func (g *Gate) Acquire(ctx context.Context, w int64) bool {
	w = min(w, g.budget)
	for {
		g.mu.Lock()
		if g.n == 0 || (g.used+w <= g.budget && !g.heapHigh()) {
			g.used += w
			g.n++
			g.mu.Unlock()
			return true
		}
		ch := g.change
		g.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

// Release ends a file that Acquire let in with weight w.
func (g *Gate) Release(w int64) {
	w = min(w, g.budget)
	g.mu.Lock()
	g.used -= w
	g.n--
	close(g.change)
	g.change = make(chan struct{})
	g.mu.Unlock()
}

func (g *Gate) heapHigh() bool {
	h := g.heap()
	return h > g.base && int64(h-g.base) > g.budget //nolint:gosec // a heap is far below 2^63
}

var heapSample = []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
var heapMu sync.Mutex

// LiveHeap is the heap the last GC found live.
func LiveHeap() uint64 {
	heapMu.Lock()
	defer heapMu.Unlock()
	metrics.Read(heapSample)
	if heapSample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return heapSample[0].Value.Uint64()
}
