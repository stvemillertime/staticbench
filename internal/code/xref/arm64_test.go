package xref

import (
	"slices"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/code/a64"
	"staticbench/testdata/gen"
)

// TestScanARM64 is the ARM64 pass on both formats: ADRP pairs,
// ADR and LDR (literal) reach strings, a global and a literal, a strings
// table in data is a table, BL and B to the import stubs and an LDR of a
// slot list under their imports, and every reference is tagged.
func TestScanARM64(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(...gen.Option) []byte
		exact Conf // import references: both formats name their slots in loader metadata
	}{
		{"ELF", gen.ELF, Exact},
		{"MachO", gen.MachO, Exact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, in := gen.XrefARM64(tc.build)
			f, m, x := scan(t, data)
			if f.Arch != "arm64" {
				t.Fatalf("arch %q", f.Arch)
			}
			r := in.Refs
			// adrp x0 + add x0: lea of "krnl32.dll", From is the add, Page the adrp.
			if g := refTo(t, x, r[1], in.Str); g.Kind != KindPage || g.Conf != Pattern || g.Op != OpLea || g.Page != r[0] || g.At != r[1] {
				t.Errorf("adrp+add str: %+v", g)
			}
			if g := refTo(t, x, r[2], in.Slot); g.Kind != KindImport || g.Op != OpCall || g.Conf != tc.exact {
				t.Errorf("bl dlsym stub: %+v", g)
			}
			if g := refTo(t, x, r[3], in.GData); g.Kind != KindPage || g.Op != OpLoad {
				t.Errorf("adrp+ldr gdata: %+v", g)
			}
			if g := refTo(t, x, r[5], in.Str2); g.Page != r[4] {
				t.Errorf("adrp ... add (4 apart): %+v", g)
			}
			if g := refTo(t, x, r[6], in.Wide); g.Kind != KindPCRel || g.Op != OpLea {
				t.Errorf("adr wide: %+v", g)
			}
			if g := refTo(t, x, r[7], in.Lit); g.Kind != KindPCRel || g.Op != OpLoad {
				t.Errorf("ldr literal: %+v", g)
			}
			if g := refTo(t, x, r[8]+4, in.Slot2); g.Kind != KindImport || g.Op != OpLoad || g.Conf != tc.exact {
				t.Errorf("ldr printf slot: %+v", g)
			}
			refTo(t, x, r[10], in.Str)
			if g := refTo(t, x, r[11], in.Slot2); g.Kind != KindImport || g.Op != OpJmp {
				t.Errorf("b printf stub (tail call): %+v", g)
			}
			// The decoy add (off a register no ADRP loaded) references nothing.
			if refs := x.From(in.Decoy, in.Decoy+4); len(refs) != 0 {
				t.Errorf("decoy paired: %+v", refs)
			}
			// The objects: the strings, the slots, the table.
			for va, want := range map[uint64]string{in.Str: `"krnl32.dll"`, in.Str2: `"second.str"`, in.Wide: `u"cfgdata"`} {
				if got := x.Describe(va); got != want {
					t.Errorf("Describe(%#x) = %q, want %q", va, got, want)
				}
			}
			if o, ok := x.ObjAt(in.Slot); !ok || o.Kind != TSlot {
				t.Errorf("dlsym slot: %+v %v", o, ok)
			}
			if o, ok := x.ObjAt(in.Table); !ok || o.Kind != TTable || o.Text != "strings[3]" {
				t.Errorf("table: %+v %v", o, ok)
			}
			// Each import lists its callers, through the stub: dlsym from F0,
			// printf from F0 (the slot load) and F1 (the tail call); and the
			// stub's own load through its slot.
			var callers []uint64
			jmps := 0
			for _, g := range x.To(in.Slot2, in.Slot2+1) {
				if g.From >= in.Stub2 && g.From < in.Stub2+16 {
					if g.Op == OpJmp { // the stub's ldr (an ELF PLT entry also adds the slot to x16)
						jmps++
					}
					continue
				}
				callers = append(callers, g.From)
			}
			if want := []uint64{r[8] + 4, r[11]}; !slices.Equal(callers, want) {
				t.Errorf("printf callers %#x, want %#x", callers, want)
			}
			if jmps != 1 {
				t.Errorf("printf stub: %d jumps through the slot, want 1", jmps)
			}
			if tc.name == "ELF" { // .eh_frame gives the functions
				for _, from := range []uint64{r[1], r[2], r[11]} {
					if _, ok := m.FuncAt(from); !ok {
						t.Errorf("%#x is in no function", from)
					}
				}
			}
			checkIndex(t, tc.name, x)
		})
	}
}

// TestPLTNamesARM64: the funcmap names AArch64 PLT stubs and Mach-O
// __stubs from the slot their ADRP+LDR forms.
func TestPLTNamesARM64(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(...gen.Option) []byte
		dlsym string
	}{
		{"ELF", gen.ELF, "dlsym@plt"},
		{"MachO", gen.MachO, "_dlsym@stub"},
	} {
		data, in := gen.XrefARM64(tc.build)
		_, m, _ := scan(t, data)
		fn, ok := m.FuncAt(in.Stub)
		if !ok || fn.Start != in.Stub || fn.Name != tc.dlsym {
			t.Errorf("%s: stub %#x: %+v %v", tc.name, in.Stub, fn, ok)
		}
		var slot bool
		for _, s := range m.Slots {
			if s.VA == in.Slot {
				slot = true
			}
		}
		if !slot {
			t.Errorf("%s: no slot at %#x: %+v", tc.name, in.Slot, m.Slots)
		}
	}
}

// TestPairWindow: an ADRP pairs only while its register holds the page.
func TestPairWindow(t *testing.T) {
	le := func(ws ...uint32) []byte {
		var b []byte
		for _, w := range ws {
			b = append(b, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		return b
	}
	const base = 0x10000
	// adrp x0, 0x10000; ldr x0, [x0, #8] (overwrites x0); add x1, x0, #0x10.
	b := le(0x90000000, 0xf9400400, 0x91004001)
	s := &scanner{data: b, x: &Index{}, slots: map[uint64]code.Slot{}, thunks: map[uint64]uint64{}}
	s.secs = []sec{{name: ".text", lo: base, hi: base + 0x1000, exec: true}}
	s.pages(b, base)
	if len(s.refs) != 1 || s.refs[0].To != base+8 {
		t.Errorf("ldr overwrote x0, so only it pairs: %+v", s.refs)
	}
	// bl in between: x0 is caller-saved, the pair ends; x19 survives.
	s.refs = nil
	b = le(0x90000000, 0x90000013, 0x94000010, 0x91004000, 0x91004273)
	s.data = b
	s.pages(b, base)
	if len(s.refs) != 1 || s.refs[0].From != base+16 {
		t.Errorf("x19 pairs across bl, x0 does not: %+v", s.refs)
	}
	if w, _ := a64.Word(b[8:]); !a64.Call(w) {
		t.Fatal("fixture: bl")
	}
}
