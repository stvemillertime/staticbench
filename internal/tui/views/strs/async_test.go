package strs

import (
	"fmt"
	"slices"
	"testing"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
)

// TestRebuildAsync: on a large buffer a chip change reads every string
// in a job; the table keeps what it listed until the result lands, then
// lists what a rebuild in place lists, with what landed meanwhile.
// A superseded job's result is dropped.
func TestRebuildAsync(t *testing.T) {
	ts := &testStore{st: session.NewStore(buf, 1<<30)}
	var ev []evidence.Evidence
	for i := range asyncMin + 3000 {
		ev = append(ev, str(int64(i)*32, ascii, fmt.Sprintf("s%0*d", 4+i%9, i)))
	}
	ts.add(true, ev...)
	scores := make([]chaff.Score, len(ev))
	for i := range scores {
		if i%4 == 0 {
			scores[i] = chaff.Score{Verdict: chaff.ExactHit, Files: 9}
		}
	}
	ts.score(ev, scores...)

	inPlace := New(ts.get, 1<<30, true)
	async := New(ts.get, 1<<30, true)
	var queue []func() func()
	async.SetAsync(func(_ string, work func() func()) { queue = append(queue, work) })
	rows := func(v *View) []int32 { v.sync(); return slices.Clone(v.rows) }
	if !slices.Equal(rows(async), rows(inPlace)) {
		t.Fatal("first look differs")
	}
	before := rows(async)
	hide(inPlace, views.Uncommon)
	hide(async, views.Uncommon)
	if len(queue) != 1 || !slices.Equal(rows(async), before) || !async.stale {
		t.Fatalf("queued %d, stale %v: the table should keep its rows while the job runs", len(queue), async.stale)
	}
	ts.add(true, str(1<<29, ascii, "late string")) // lands while the job runs
	ts.score([]evidence.Evidence{ev[1]}, chaff.Score{Verdict: chaff.ExactHit})
	queue[0]()()
	queue = nil
	if a, b := rows(async), rows(inPlace); !slices.Equal(a, b) {
		t.Fatalf("after the job: %d rows, in place %d", len(a), len(b))
	}
	inPlace.StepMinLen(1)
	async.StepMinLen(1)
	inPlace.CycleSort()
	async.CycleSort()
	if len(queue) != 2 {
		t.Fatalf("queued %d, want 2", len(queue))
	}
	queue[1]()()
	queue[0]()() // older: dropped
	if a, b := rows(async), rows(inPlace); !slices.Equal(a, b) || async.stale {
		t.Fatalf("after two jobs: %d rows, in place %d (stale %v)", len(a), len(b), async.stale)
	}
}
