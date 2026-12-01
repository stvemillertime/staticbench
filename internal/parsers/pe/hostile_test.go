package pe

import (
	"testing"
	"time"

	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// TestRepeatedSectionsHashOnce: 65,535 section headers that all cover
// the whole 2.6 MB file are hashed once, not 65,535 times (170 GB of
// md5 before the fix).
func TestRepeatedSectionsHashOnce(t *testing.T) {
	data := gen.PERepeatedSections(0xFFFF)
	var f *obj.File
	alloc, took := parsetest.Alloc(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	if n := len(f.Sections); n == 0 {
		t.Fatal("no sections")
	}
	if alloc > 256<<20 {
		t.Errorf("parse allocated %d MiB", alloc>>20)
	}
	if took > 5*time.Second {
		t.Errorf("parse took %v", took)
	}
	if most := obj.MaxCost(int64(len(data))); f.Cost().Over(most) {
		t.Errorf("cost %+v over %+v", f.Cost(), most)
	}
	t.Logf("%d sections, %d features, %d MiB, %v", len(f.Sections), len(f.Features), alloc>>20, took)
}
