package triage

import (
	"context"
	"testing"

	"staticbench/internal/code/hood"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// A 32-bit PE states one start, its entry point. The functions it calls
// are starts too (the targets of its direct calls), so the entry's
// neighborhood ends where the first of them begins and each string is in
// the neighborhood of the function that pushes it. Before, the entry's
// neighborhood ran to the end of the section and held every string, and
// the function view (which descends to the entry's ret) listed strings no
// instruction of it names.
func TestCallTargetsBoundNeighborhoods(t *testing.T) {
	data, in := gen.CallsPE32()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	fm := BuildFuncMaps(context.Background(), data, f)
	x := ScanXrefs(context.Background(), evidence.BufferID{}, fm, data, f)
	if x.Hoods == nil {
		t.Fatalf("no neighborhoods: %v", x.Err)
	}
	strs := func(va uint64) []string {
		h, ok := x.Hoods.At(va)
		if !ok {
			t.Fatalf("no neighborhood at %#x", va)
		}
		var out []string
		for _, u := range h.Members {
			if o := x.Hoods.Objs[u.Obj]; o.Kind == hood.KString {
				out = append(out, o.Raw)
			}
		}
		return out
	}
	if h, _ := x.Hoods.At(in.A); h.Func.End != in.B {
		t.Errorf("the entry's neighborhood ends at %#x, want %#x (the first function it calls)", h.Func.End, in.B)
	}
	if got := strs(in.A); len(got) != 0 {
		t.Errorf("the entry's strings: %q, want none (B and C push them)", got)
	}
	if got := strs(in.B); len(got) != 1 || got[0] != "calls.fixture.b" {
		t.Errorf("B's strings: %q", got)
	}
	if got := strs(in.C); len(got) != 1 || got[0] != "calls.fixture.c" {
		t.Errorf("C's strings: %q", got)
	}
	for _, va := range []uint64{in.Decoy, in.Self} {
		if _, ok := x.Hoods.At(va); ok {
			t.Errorf("a neighborhood starts at %#x, which no call names", va)
		}
	}
}
