package engine

import (
	"context"
	"errors"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/guard"
)

// panicky is an adapter that panics part-way through its run.
type panicky struct{ fake }

func (p *panicky) Run(ctx context.Context, buf *evidence.Buffer, h Hints, emit Emit) error {
	_ = emit(Batch{Evidence: p.ev})
	panic("index out of range on a hostile table")
}

// TestRunRecoversPanic: the headless Run (analyze, triage) turns an
// adapter's panic into its error and a Done batch with it, caches
// nothing, and the next run goes on.
func TestRunRecoversPanic(t *testing.T) {
	buf := testBuffer(3)
	cache := NewResultCache(t.TempDir())
	p := &panicky{fake{info: Info{Slot: "yara", Name: "boom", Version: "1"}, ev: []evidence.Evidence{feature(t, buf.ID, "pe.machine", "x", 0)}}}
	var batches []bus.EvidenceBatch
	_, err := Run(context.Background(), p, cache, buf, Hints{}, func(m tea.Msg) {
		if b, ok := m.(bus.EvidenceBatch); ok {
			batches = append(batches, b)
		}
	})
	var pe *guard.PanicError
	if !errors.As(err, &pe) || pe.Name != "engine yara" {
		t.Fatalf("err = %v, want a recovered panic", err)
	}
	if n := len(batches); n == 0 || !batches[n-1].Done || batches[n-1].Err == nil {
		t.Fatalf("last batch %+v, want Done with Err", batches)
	}
	if _, ok, _ := cache.Get(ResultKey{Sample: buf.ID, Slot: "yara", Name: "boom", Version: "1"}); ok {
		t.Fatal("a panicked run was cached")
	}
	ok := &fake{info: Info{Slot: "yara", Name: "ok", Version: "1"}}
	if _, err := Run(context.Background(), ok, cache, buf, Hints{}, nil); err != nil {
		t.Fatalf("next run: %v", err)
	}
}
