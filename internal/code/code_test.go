package code

import "testing"

func TestFuncAt(t *testing.T) {
	m := &Model{Funcs: []Func{
		{Start: 0x1000, End: 0x1100, Chunks: []Chunk{{Start: 0x3000, End: 0x3010}}},
		{Start: 0x1010, End: 0x1020, Name: "inner"},
		{Start: 0x2000, End: 0x2010},
	}}
	m.Index()
	for _, tc := range []struct {
		va    uint64
		start uint64
		ok    bool
	}{
		{0x0fff, 0, false}, {0x1000, 0x1000, true}, {0x1015, 0x1010, true}, {0x1020, 0x1000, true},
		{0x10ff, 0x1000, true}, {0x1100, 0, false}, {0x2008, 0x2000, true}, {0x2010, 0, false},
		{0x3008, 0x1000, true}, {0x3010, 0, false},
	} {
		g, ok := m.FuncAt(tc.va)
		if ok != tc.ok || (ok && g.Start != tc.start) {
			t.Errorf("FuncAt(%#x) = %#x %v, want %#x %v", tc.va, g.Start, ok, tc.start, tc.ok)
		}
	}
	var nilModel *Model
	if _, ok := nilModel.FuncAt(1); ok {
		t.Error("nil model found a function")
	}
	if got := (Func{Start: 0x401000}).Label(); got != "sub_401000" {
		t.Errorf("Label = %q", got)
	}
	if got := (SrcPdata | SrcExport).String(); got != "export+pdata" {
		t.Errorf("String = %q", got)
	}
	if !(SrcFDE).Exact() || (SrcEntry | SrcTLS).Exact() {
		t.Error("Exact")
	}
}
