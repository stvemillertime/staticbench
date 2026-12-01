package memgate

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// admitted reports whether acquire returns within a short wait.
func admitted(g *Gate, w int64) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	return g.Acquire(ctx, w)
}

// Six ordinary files (the default workers) never wait: their estimates
// together are far under the budget.
func TestMemGateOrdinaryFilesNeverWait(t *testing.T) {
	g := New(DefaultBudget, func() uint64 { return 0 })
	for i := range 6 {
		if !admitted(g, Estimate(2<<20)) {
			t.Fatalf("file %d of 2 MB waited: %d of %d in flight", i+1, g.used, g.budget)
		}
	}
}

// Large files run as many at a time as fit the budget; the rest wait for
// a release. A file over the budget runs on its own: the first file
// always starts.
func TestMemGateWeighsFiles(t *testing.T) {
	g := New(DefaultBudget, func() uint64 { return 0 })
	big := Estimate(80 << 20) // 256 MiB
	fit := int(DefaultBudget / big)
	if fit != 4 {
		t.Fatalf("%d files of 80 MB fit the budget, want 4", fit)
	}
	for i := range fit {
		if !admitted(g, big) {
			t.Fatalf("large file %d of %d waited", i+1, fit)
		}
	}
	if admitted(g, big) {
		t.Fatal("one more large file started: over the budget")
	}
	g.Release(big)
	if !admitted(g, big) {
		t.Fatal("a large file still waits after a release")
	}
	for range fit {
		g.Release(big)
	}

	// With a smaller budget, a file over it runs on its own.
	g = New(256<<20, func() uint64 { return 0 })
	huge := Estimate(250 << 20)
	if !admitted(g, huge) {
		t.Fatal("a file over the budget never starts on an idle gate")
	}
	if admitted(g, Estimate(1<<10)) {
		t.Fatal("a file started beside one over the budget")
	}
	g.Release(huge)
	if g.used != 0 || g.n != 0 {
		t.Fatalf("after every release: used %d, n %d", g.used, g.n)
	}
}

// A file whose size says nothing of its cost is caught by the heap: while
// the heap has grown by more than the budget, only one file runs.
func TestMemGateHeapGrowthHoldsFiles(t *testing.T) {
	var heap atomic.Uint64
	heap.Store(300 << 20) // the screen's own heap: not the queue's
	g := New(DefaultBudget, heap.Load)
	small := Estimate(350 << 10)
	if !admitted(g, small) {
		t.Fatal("the first file waited")
	}
	heap.Store((300 + 1400) << 20) // that file costs 1.4 GB
	if admitted(g, small) {
		t.Fatal("a file started while the heap had grown past the budget")
	}
	heap.Store(320 << 20) // it ended and a GC ran
	g.Release(small)
	for i := range 2 {
		if !admitted(g, small) {
			t.Fatalf("file %d still waits once the heap is back", i+1)
		}
	}
}

// A waiting file gives up when the run is cancelled, and a release wakes
// one that waits.
func TestMemGateWaitEnds(t *testing.T) {
	g := New(Estimate(0), func() uint64 { return 0 })
	if !admitted(g, Estimate(0)) {
		t.Fatal("the first file waited")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- g.Acquire(ctx, Estimate(0)) }()
	cancel()
	if <-done {
		t.Fatal("acquire let a file in after its run was cancelled")
	}
	go func() { done <- g.Acquire(context.Background(), Estimate(0)) }()
	time.Sleep(10 * time.Millisecond)
	g.Release(Estimate(0))
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("acquire failed after a release")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a release did not wake a waiting file")
	}
}

// LiveHeap reads the runtime's live heap (0 until a GC has run).
func TestLiveHeap(t *testing.T) {
	runtime.GC()
	if LiveHeap() == 0 {
		t.Fatal("no live heap reading")
	}
}
