package xref

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
	"staticbench/testdata/gen"
)

func scan(t *testing.T, data []byte) (*obj.File, *code.Model, *Index) {
	t.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatalf("funcmap: %v", err)
	}
	x, err := Scan(data, f, m)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(x.Anomalies) > 0 {
		t.Errorf("anomalies: %+v", x.Anomalies)
	}
	return f, m, x
}

// refTo finds the reference from instruction from to va.
func refTo(t *testing.T, x *Index, from, to uint64) Xref {
	t.Helper()
	for _, r := range x.To(to, to+1) {
		if r.From == from {
			return r
		}
	}
	t.Fatalf("no xref %#x → %#x; refs to it: %+v", from, to, x.To(to, to+1))
	return Xref{}
}

func TestScanPE64(t *testing.T) {
	data, in := gen.XrefPE(64)
	_, m, x := scan(t, data)
	// RIP-relative, pattern.
	if r := refTo(t, x, in.Refs[0], in.Str); r.Kind != KindRIP || r.Conf != Pattern || r.Op != OpLea || r.At != in.Refs[0]+3 {
		t.Errorf("lea str: %+v", r)
	}
	if r := refTo(t, x, in.Refs[2], in.GData); r.Kind != KindRIP || r.Op != OpLoad {
		t.Errorf("mov gdata: %+v", r)
	}
	refTo(t, x, in.Refs[3], in.Str)
	// Call [rip+slot], and a call to the thunk that jumps through
	// a slot.
	if r := refTo(t, x, in.Refs[1], in.SlotAlloc); r.Kind != KindImport || r.Op != OpCall || r.Conf != Pattern {
		t.Errorf("call [VirtualAlloc]: %+v", r)
	}
	if r := refTo(t, x, in.Refs[4], in.SlotGPA); r.Kind != KindImport || r.Op != OpCall {
		t.Errorf("call thunk: %+v", r)
	}
	if r := refTo(t, x, in.Refs[5], in.SlotGPA); r.Kind != KindImport || r.Op != OpJmp {
		t.Errorf("thunk jmp: %+v", r)
	}
	// The done-when: each import lists its calling functions.
	callers := func(slot uint64) []string {
		var out []string
		for _, r := range x.To(slot, slot+1) {
			f, ok := m.FuncAt(r.From)
			if !ok {
				t.Errorf("import ref from %#x is in no function", r.From)
				continue
			}
			out = append(out, f.Label())
		}
		return out
	}
	if got := strings.Join(callers(in.SlotAlloc), ","); got != "entry" {
		t.Errorf("VirtualAlloc callers %s", got)
	}
	if got := strings.Join(callers(in.SlotGPA), ","); got != "sub_"+hex(in.F1)+",sub_"+hex(in.Thunk) {
		t.Errorf("GetProcAddress callers %s", got)
	}
	// Relocated tables, exact.
	if len(x.Tables) != 2 {
		t.Fatalf("tables %+v", x.Tables)
	}
	if tb := x.Tables[0]; tb.Start != in.VTable || tb.Entries != 3 || tb.Label != "vtable" || !tb.Exact {
		t.Errorf("vtable %+v", tb)
	}
	if tb := x.Tables[1]; tb.Start != in.StrTable || tb.Label != "strings" || !tb.Exact {
		t.Errorf("string table %+v", tb)
	}
	if r := refTo(t, x, in.StrTable+16, in.Wide); r.Kind != KindTable || r.Conf != Exact || r.InCode {
		t.Errorf("table entry %+v", r)
	}
	if r := refTo(t, x, in.DataPtr, in.Loose); r.Kind != KindReloc || r.Conf != Exact || r.Op != OpPtr {
		t.Errorf("data pointer %+v", r)
	}
	// Code pointers in data: the vtable's three and the loose one.
	var ptrs []uint64
	for _, p := range x.CodePtrs {
		ptrs = append(ptrs, p.VA)
	}
	if want := []uint64{in.F0, in.F1, in.Thunk, in.Loose}; !equal(ptrs, want) {
		t.Errorf("code pointers %#x, want %#x", ptrs, want)
	}
	// Objects and annotations.
	for va, want := range map[uint64]string{
		in.Str: `"krnl32.dll"`, in.Wide: `u"cfgdata"`, in.SlotAlloc: "kernel32.dll!VirtualAlloc",
		in.VTable: "vtable[3]", in.F0: "entry", in.Str + 2: `"krnl32.dll"+0x2`, in.GData: "",
	} {
		if got := x.Describe(va); got != want {
			t.Errorf("Describe(%#x) = %q, want %q", va, got, want)
		}
	}
	if o, ok := x.ObjContaining(in.Str + 4); !ok || o.VA != in.Str || o.Short() != `"krnl32.dll" str` {
		t.Errorf("ObjContaining %+v", o)
	}
	if o, _ := x.ObjAt(in.SlotAlloc); o.Short() != "VirtualAlloc iat" {
		t.Errorf("slot short %q", o.Short())
	}
	// From a function: f0 has three references.
	f0, _ := m.FuncAt(in.F0)
	if got := x.FromRanges([2]uint64{f0.Start, f0.End}); len(got) != 3 {
		t.Errorf("from f0: %+v", got)
	}
	// Every reference is tagged, and the stats add up.
	if x.Stats.Exact+x.Stats.Pattern != x.Len() || x.Stats.Exact == 0 || x.Stats.Pattern == 0 {
		t.Errorf("stats %+v of %d", x.Stats, x.Len())
	}
	if !strings.Contains(x.Summary(), "exact") {
		t.Errorf("summary %q", x.Summary())
	}
}

func TestScanPE32(t *testing.T) {
	data, in := gen.XrefPE(32)
	_, _, x := scan(t, data)
	// Pattern and relocation merge into one exact reference.
	if r := refTo(t, x, in.Refs[0], in.Str); r.Kind != KindAbs || r.Conf != Exact || r.Op != OpPush {
		t.Errorf("push offset str: %+v", r)
	}
	if r := refTo(t, x, in.Refs[1], in.SlotAlloc); r.Kind != KindImport || r.Conf != Exact || r.Op != OpCall {
		t.Errorf("call [VirtualAlloc]: %+v", r)
	}
	if r := refTo(t, x, in.Refs[2], in.GData); r.Kind != KindAbs || r.Conf != Exact || r.Op != OpLoad {
		t.Errorf("mov eax, [gdata]: %+v", r)
	}
	if r := refTo(t, x, in.Refs[4], in.SlotGPA); r.Kind != KindImport || r.Op != OpCall {
		t.Errorf("call thunk: %+v", r)
	}
	if len(x.To(in.Str, in.Str+1)) != 3 { // two pushes and the string table
		t.Errorf("refs to str: %+v", x.To(in.Str, in.Str+1))
	}
	if len(x.Tables) != 2 || x.Tables[0].Label != "vtable" || x.Tables[1].Label != "strings" {
		t.Errorf("tables %+v", x.Tables)
	}
	for _, r := range x.Refs {
		if r.Kind == KindReloc && r.InCode {
			t.Errorf("relocation in code no pattern claimed: %+v", r)
		}
	}
}

// With a .reloc, an unrelocated pointer immediate is never a reference,
// even when it lands on a string.
func TestScanPE32RelocStrict(t *testing.T) {
	data, in := gen.XrefPE(32)
	_, _, x := scan(t, data)
	for _, at := range append(slices.Clone(in.StrImms), in.Decoys...) {
		if rs := x.From(at, at+5); len(rs) > 0 {
			t.Errorf("unrelocated immediate at %#x referenced: %+v", at, rs)
		}
	}
}

// An x86 PE without .reloc: push imm32 / mov r32, imm32
// landing on a string's start in a non-executable section is a pattern
// string reference; inside a string, in code or on plain data it is not.
func TestScanPE32NoReloc(t *testing.T) {
	data, in := gen.XrefPE32NoReloc()
	_, _, x := scan(t, data)
	if _, _, ok := pe.Directory(data, pe.DirBaseReloc); ok || x.Stats.Relocs != 0 {
		t.Fatalf("fixture has relocations (%d)", x.Stats.Relocs)
	}
	cases := []struct {
		from, to uint64
		op       Op
		text     string
	}{
		{in.Refs[0], in.Str, OpPush, `"krnl32.dll"`},
		{in.Refs[3], in.Str, OpPush, `"krnl32.dll"`},
		{in.StrImms[0], in.Str2, OpImm, `"second.str"`},
		{in.StrImms[1], in.Wide, OpPush, `u"cfgdata"`},
	}
	for _, c := range cases {
		r := refTo(t, x, c.from, c.to)
		if r.Kind != KindAbs || r.Conf != Pattern || r.Op != c.op || !r.InCode || r.At != c.from+1 {
			t.Errorf("%#x → %#x: %+v", c.from, c.to, r)
		}
		if d := x.Describe(c.to); d != c.text {
			t.Errorf("Describe(%#x) = %q, want %q", c.to, d, c.text)
		}
	}
	for _, at := range in.Decoys {
		if rs := x.From(at, at+5); len(rs) > 0 {
			t.Errorf("decoy immediate at %#x referenced: %+v", at, rs)
		}
	}
	// The memory operands and import calls are still found, as patterns.
	if r := refTo(t, x, in.Refs[1], in.SlotAlloc); r.Kind != KindImport || r.Conf != Pattern {
		t.Errorf("call [VirtualAlloc]: %+v", r)
	}
	if r := refTo(t, x, in.Refs[2], in.GData); r.Kind != KindAbs || r.Conf != Pattern {
		t.Errorf("mov eax, [gdata]: %+v", r)
	}
	for _, r := range x.Refs {
		if r.Conf == Exact {
			t.Errorf("exact reference with no relocations: %+v", r)
		}
	}
}

// strImmTo on its own: section start, after NUL, mid-string, wide
// mid-string, odd wide offset, code and unloaded addresses.
func TestStrImmTo(t *testing.T) {
	data, in := gen.XrefPE32NoReloc()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	s := &scanner{data: data, f: f, sp: f.Space(), x: &Index{}}
	s.sections()
	for _, c := range []struct {
		va   uint64
		want bool
	}{
		{in.Str, true}, {in.Str2, true}, {in.Wide, true},
		{in.Str + 1, false}, {in.Str2 + 4, false}, {in.Wide + 2, false}, {in.Wide + 1, false},
		{in.F0, false}, {in.GData, false}, {in.Rdata + 0x0b, false}, {0x7fff0000, false},
	} {
		if got := s.strImmTo(c.va); got != c.want {
			t.Errorf("strImmTo(%#x) = %v, want %v", c.va, got, c.want)
		}
	}
}

// An ELF's calls to PLT stubs are calls through their GOT slots.
func TestScanELFPLT(t *testing.T) {
	var lay gen.Layout
	gen.ELF(gen.ELF64, gen.PLT("puts", "exit"), gen.Record(&lay))
	plt, _ := lay.Section(".plt")
	text := make([]byte, 256) // as long as the default .text, so the layout holds
	for i := range text {
		text[i] = 0xcc
	}
	tsec, _ := lay.Section(".text")
	// call puts@plt (stub 1, after PLT0).
	stub := plt.Addr + 16
	text[0] = 0xe8
	rel := int32(int64(stub) - int64(tsec.Addr+5)) //nolint:gosec // small
	text[1], text[2], text[3], text[4] = byte(rel), byte(rel>>8), byte(rel>>16), byte(rel>>24)
	data := gen.ELF(gen.ELF64, gen.Section(".text", text), gen.PLT("puts", "exit"))
	_, m, x := scan(t, data)
	var slot code.Slot
	for _, s := range m.Slots {
		if s.Name == "puts" {
			slot = s
		}
	}
	if slot.VA == 0 {
		t.Fatalf("no puts slot: %+v", m.Slots)
	}
	rs := x.To(slot.VA, slot.VA+1)
	found := false
	for _, r := range rs {
		if r.From == tsec.Addr && r.Kind == KindImport && r.Conf == Exact {
			found = true
		}
	}
	if !found {
		t.Errorf("call puts@plt: refs to the slot %+v (text %#x, stub %#x)", rs, tsec.Addr, stub)
	}
}

// Every well-formed and malformed fixture scans without a panic, and
// every reference is consistent.
func TestScanFixtures(t *testing.T) {
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		f, err := parsers.Parse(v.Data)
		if f == nil || f.Slices != nil {
			_ = err
			continue
		}
		m, _ := funcmap.Build(context.Background(), v.Data, f)
		x, err := Scan(v.Data, f, m)
		if err != nil {
			continue
		}
		checkIndex(t, v.Name, x)
	}
}

func checkIndex(t *testing.T, name string, x *Index) {
	t.Helper()
	for i, r := range x.Refs {
		if i > 0 && (x.Refs[i-1].To > r.To || x.Refs[i-1].To == r.To && x.Refs[i-1].At > r.At) {
			t.Fatalf("%s: refs unsorted at %d", name, i)
		}
		if r.At < r.From || r.At-r.From >= 15 {
			t.Fatalf("%s: At %#x not in the instruction at %#x", name, r.At, r.From)
		}
		if r.Conf != Exact && r.Conf != Pattern {
			t.Fatalf("%s: untagged %+v", name, r)
		}
	}
	if len(x.byAt) != len(x.Refs) {
		t.Fatalf("%s: %d by At, %d by To", name, len(x.byAt), len(x.Refs))
	}
	for i := 1; i < len(x.Objs); i++ {
		if x.Objs[i-1].VA >= x.Objs[i].VA {
			t.Fatalf("%s: objects unsorted", name)
		}
	}
}

func TestScanNil(t *testing.T) {
	if _, err := Scan(nil, nil, nil); !errors.Is(err, ErrNoParse) {
		t.Errorf("nil: %v", err)
	}
	var x *Index
	if x.To(0, 10) != nil || x.From(0, 10) != nil || x.Len() != 0 || x.Describe(1) != "" {
		t.Error("nil index")
	}
}

func equal(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hex(v uint64) string { return strings.TrimPrefix(strings.ToLower(uint64Hex(v)), "0x") }

func uint64Hex(v uint64) string {
	const d = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v >>= 4 {
		b = append([]byte{d[v&15]}, b...)
	}
	return string(b)
}

// Direct calls name function starts no metadata states (most of a 32-bit
// PE's). A target is kept when two calls name it or the bytes before it
// end a function; the e8 inside another instruction and call $+5 name
// none.
func TestCallTargets(t *testing.T) {
	data, in := gen.CallsPE32()
	_, _, x := scan(t, data)
	var got []uint64
	for _, p := range x.CallTargets {
		got = append(got, p.VA)
		if p.Conf != Pattern {
			t.Errorf("call target %#x is %v, want a pattern", p.VA, p.Conf)
		}
	}
	if want := []uint64{in.B, in.C, in.D, in.E}; !equal(got, want) {
		t.Fatalf("call targets %#x, want %#x", got, want)
	}
	if p := x.CallTargets[0]; p.From != in.A+3 {
		t.Errorf("B's first call is at %#x, want %#x", p.From, in.A+3)
	}
	// The pushes of the two strings are still the only references from B and C.
	refTo(t, x, in.B, in.StrB)
	refTo(t, x, in.C, in.StrC)
	// The x64 fixture's one call (f1 to the thunk) is a target too.
	data, pin := gen.XrefPE(64)
	_, _, x = scan(t, data)
	if len(x.CallTargets) != 1 || x.CallTargets[0].VA != pin.Thunk {
		t.Errorf("PE32+ call targets %+v, want the thunk at %#x", x.CallTargets, pin.Thunk)
	}
}
