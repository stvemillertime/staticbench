package chaff

import (
	"math/rand/v2"
	"os"
	"slices"
	"testing"
)

// A file with more distinct keys than its buffer spills runs and still
// emits each distinct key exactly once, in order, in bounded chunks.
func TestFileSetSpills(t *testing.T) {
	dir := t.TempDir()
	s := newFileSet(dir, "k", 64)
	r := rand.New(rand.NewPCG(1, 2))
	want := map[uint64]bool{}
	for range 5000 {
		k := r.Uint64() % 1500 // plenty of repeats across runs
		want[k] = true
		if err := s.add(k); err != nil {
			t.Fatal(err)
		}
	}
	if !s.spilled() {
		t.Fatal("no runs spilled")
	}
	var got []uint64
	err := s.emit(func(chunk []uint64) error {
		if len(chunk) > 32 {
			t.Errorf("chunk of %d keys", len(chunk))
		}
		got = append(got, chunk...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) || len(got) != len(want) {
		t.Errorf("emitted %d keys (sorted %v), want %d distinct", len(got), slices.IsSorted(got), len(want))
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 || s.spilled() {
		t.Errorf("%d run files left", len(ents))
	}
	// A small file never spills and hands over its sorted distinct keys.
	for _, k := range []uint64{9, 3, 9, 1} {
		_ = s.add(k)
	}
	if s.spilled() || !slices.Equal(s.take(), []uint64{1, 3, 9}) {
		t.Error("small file")
	}
}
