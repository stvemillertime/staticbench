package macho

import (
	"testing"

	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// TestRepeatedSymtabReadOnce: 5,000 LC_SYMTAB commands that name one
// table list its symbols once (5 million symbols before
// the fix), and the imports cap counts over the whole file.
func TestRepeatedSymtabReadOnce(t *testing.T) {
	data := gen.MachORepeatedSymtab(1000, 5000)
	var f *obj.File
	alloc, took := parsetest.Alloc(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	if n := len(f.Symbols); n != 1000 {
		t.Errorf("%d symbols, want 1000", n)
	}
	if got := parsetest.Feature(f, "sb.macho.imports"); len(got) != 1000 {
		t.Errorf("%d import features, want 1000", len(got))
	}
	if !parsetest.HasAnomaly(f, "symbol-table-repeated") {
		t.Error("no symbol-table-repeated anomaly")
	}
	if alloc > 32<<20 {
		t.Errorf("parse allocated %d MiB", alloc>>20)
	}
	t.Logf("%d MiB, %v", alloc>>20, took)
}
