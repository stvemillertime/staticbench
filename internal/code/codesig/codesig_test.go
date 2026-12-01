package codesig

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/addr"
	"staticbench/internal/code"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNormalizeX86(t *testing.T) {
	image := func(v uint64) bool { return v >= 0x400000 && v < 0x500000 }
	cases := []struct {
		arch, in   string
		ops, addrs string // the pattern at each level
	}{
		{"x86_64", "55", "55", "55"},
		{"x86_64", "48 89 E5", "48 89 E5", "48 89 E5"},
		{"x86_64", "48 83 EC 20", "48 83 EC ??", "48 83 EC 20"},
		{"x86_64", "48 8D 0D 10 00 00 00", "48 8D 0D ?? ?? ?? ??", "48 8D 0D ?? ?? ?? ??"},
		{"x86_64", "E8 10 20 30 40", "E8 ?? ?? ?? ??", "E8 ?? ?? ?? ??"},
		{"x86_64", "8B 45 F8", "8B 45 ??", "8B 45 F8"},
		{"x86_64", "C7 45 FC 00 01 00 00", "C7 45 [5]", "C7 45 FC 00 01 00 00"},
		{"x86_64", "48 8B 04 25 00 10 40 00", "48 8B 04 25 ?? ?? ?? ??", "48 8B 04 25 ?? ?? ?? ??"},
		{"x86_64", "74 05", "74 ??", "74 ??"},
		{"x86_64", "0F 84 10 00 00 00", "0F 84 ?? ?? ?? ??", "0F 84 ?? ?? ?? ??"},
		{"x86_64", "48 B8 88 77 66 55 44 33 22 11", "48 B8 [8]", "48 B8 88 77 66 55 44 33 22 11"},
		{"x86_64", "48 B8 00 10 40 00 00 00 00 00", "48 B8 [8]", "48 B8 [8]"}, // an image address
		{"x86_64", "C5 F8 77", "C5 F8 77", "C5 F8 77"},
		{"x86_64", "C5 F9 6F 45 10", "C5 F9 6F 45 ??", "C5 F9 6F 45 10"},
		{"x86_64", "66 0F 3A 0F C1 08", "66 0F 3A 0F C1 ??", "66 0F 3A 0F C1 08"},
		{"x86_64", "F3 0F 1E FA", "F3 0F 1E FA", "F3 0F 1E FA"},
		{"x86_64", "FF 15 00 10 00 00", "FF 15 ?? ?? ?? ??", "FF 15 ?? ?? ?? ??"},
		{"x86_64", "41 FF D0", "41 FF D0", "41 FF D0"},
		{"x86_64", "C3", "C3", "C3"},
		{"x86_64", "CC", "CC", "CC"},
		{"x86_64", "D1 E0", "D1 E0", "D1 E0"},
		{"x86_64", "C8 10 00 00", "C8 ?? ?? ??", "C8 10 00 00"},
		{"x86_64", "F6 C1 01", "F6 C1 ??", "F6 C1 01"},
		{"x86_64", "48 C1 E0 04", "48 C1 E0 ??", "48 C1 E0 04"},
		{"x86_64", "0F B6 44 24 08", "0F B6 44 24 ??", "0F B6 44 24 08"},
		{"x86_64", "4C 8B 84 24 00 01 00 00", "4C 8B 84 24 ?? ?? ?? ??", "4C 8B 84 24 00 01 00 00"},
		{"x86", "A1 00 10 40 00", "A1 ?? ?? ?? ??", "A1 ?? ?? ?? ??"},
		{"x86", "68 00 10 40 00", "68 ?? ?? ?? ??", "68 ?? ?? ?? ??"},
		{"x86", "68 00 01 00 00", "68 ?? ?? ?? ??", "68 00 01 00 00"},
		{"x86", "6A 01", "6A ??", "6A 01"},
		{"x86", "8B 0D 00 20 40 00", "8B 0D ?? ?? ?? ??", "8B 0D ?? ?? ?? ??"},
		{"x86", "67 8B 46 08", "67 8B 46 ??", "67 8B 46 08"},
		{"x86", "8B 44 24 04", "8B 44 24 ??", "8B 44 24 04"},
		{"x86", "E9 00 00 00 00", "E9 ?? ?? ?? ??", "E9 ?? ?? ?? ??"},
		{"x86", "9A 00 10 40 00 08 00", "9A [6]", "9A [6]"},
	}
	for _, c := range cases {
		b := unhex(t, c.in)
		for lvl, want := range []string{c.ops, c.addrs} {
			n := Normalizer{Arch: c.arch, Level: Level(lvl), IsAddr: image}
			p, st := n.Inst(b, 0x401000)
			if got := p.Hex(); got != want || st.Fallback != 0 || st.Invalid != 0 || p.Len() != len(b) {
				t.Errorf("%s %s at %s: %q (stats %+v), want %q", c.arch, c.in, Level(lvl), got, st, want)
			}
			if !p.Match(b) {
				t.Errorf("%s %s: pattern does not match its own bytes", c.arch, c.in)
			}
		}
	}
}

func TestNormalizeRefsAndInvalid(t *testing.T) {
	// A relocated push imm32 the image check would miss: the xref index
	// names its operand, so even the strict level masks it.
	b := unhex(t, "68 00 00 01 00")
	n := Normalizer{Arch: "x86", Level: MaskAddresses, Refs: func(lo, hi uint64) []Range {
		if lo <= 0x1001 && hi > 0x1001 {
			return []Range{{0x1001, 0x1005}}
		}
		return nil
	}}
	if p, _ := n.Inst(b, 0x1000); p.Hex() != "68 ?? ?? ?? ??" {
		t.Fatalf("reloc: %q", p.Hex())
	}
	// Bytes that do not decode are one wildcard step each, and a linear
	// pass goes on after them.
	n = Normalizer{Arch: "x86_64"}
	p, st := n.Linear(unhex(t, "06 55 C3"), 0x1000) // 06 is invalid in 64-bit mode
	if p.Hex() != "?? 55 C3" || st.Invalid != 1 || st.Insts != 2 {
		t.Fatalf("invalid: %q %+v", p.Hex(), st)
	}
	// A truncated instruction at the end.
	p, st = n.Linear(unhex(t, "55 48 8B"), 0x1000)
	if p.Len() != 3 || st.Invalid != 2 {
		t.Fatalf("truncated: %q %+v", p.Hex(), st)
	}
}

func TestNormalizeARM64(t *testing.T) {
	cases := []struct{ in, ops, addrs string }{
		{"10 00 00 94", "?? ?? ?? 9?", "?? ?? ?? 9?"}, // bl
		{"FD 7B BF A9", "FD ?B ?? A9", "FD 7B BF A9"}, // stp x29, x30, [sp, #-16]!
		{"C0 03 5F D6", "C0 03 5F D6", "C0 03 5F D6"}, // ret
		{"FD 03 00 91", "FD ?? ?? 91", "FD 03 00 91"}, // mov x29, sp (add #0)
		{"20 00 80 52", "?0 ?? ?? 52", "20 00 80 52"}, // mov w0, #1 (movz)
		{"E0 07 00 B4", "?0 ?? ?? B4", "?0 ?? ?? B4"}, // cbz x0
		{"00 00 00 90", "?0 ?? ?? ?0", "?0 ?? ?? ?0"}, // adrp x0
		{"1F 20 03 D5", "1F 20 03 D5", "1F 20 03 D5"}, // nop
	}
	for _, c := range cases {
		b := unhex(t, c.in)
		for lvl, want := range []string{c.ops, c.addrs} {
			n := Normalizer{Arch: "arm64", Level: Level(lvl)}
			if p, _ := n.Inst(b, 0x1000); p.Hex() != want || !p.Match(b) {
				t.Errorf("%s at %s: %q, want %q", c.in, Level(lvl), p.Hex(), want)
			}
		}
	}
	// adrp x1, then add x1, x1, #lo12: the page offset is an address, so
	// the strict level masks the add's immediate too.
	n := Normalizer{Arch: "arm64", Level: MaskAddresses}
	p, _ := n.Linear(unhex(t, "01 00 00 90 21 40 0D 91"), 0x1000)
	if got := p.Hex(); got != "?1 ?? ?? ?0 21 ?? ?? 91" {
		t.Fatalf("adrp+add: %q", got)
	}
	if p, st := n.Inst([]byte{0, 0, 0, 0}, 0); st.Invalid != 4 || p.Hex() != "?? ?? ?? ??" {
		t.Fatalf("udf: %q %+v", p.Hex(), st)
	}
}

func TestLevels(t *testing.T) {
	if MaskOperands.Next(1) != MaskAddresses || MaskAddresses.Next(1) != MaskOperands || MaskOperands.Next(-1) != MaskAddresses {
		t.Fatal("cycle")
	}
	for _, l := range []Level{MaskOperands, MaskAddresses} {
		if got, err := ParseLevel(l.String()); err != nil || got != l {
			t.Fatalf("%s: %v %v", l, got, err)
		}
	}
	if _, err := ParseLevel("bits"); err == nil {
		t.Fatal("bad level parsed")
	}
}

func TestPatternHex(t *testing.T) {
	p := fixed([]byte{0x55, 1, 2, 3, 4, 5, 6, 0xAB})
	p.wild(1, 7)
	if p.Hex() != "55 [6] AB" {
		t.Fatal(p.Hex())
	}
	q := fixed([]byte{0x12, 0x34})
	q.clear(0, 0x0F)
	q.clear(1, 0xF0)
	if q.Hex() != "1? ?4" || q.Fixed() != 0 || q.LongestFixed() != 0 {
		t.Fatal(q.Hex())
	}
	r, lead := fixed([]byte{1, 2, 3}).Trim()
	if r.Len() != 3 || lead != 0 {
		t.Fatal("trim")
	}
	q.Append(fixed([]byte{9, 9}))
	if r, lead := q.Trim(); r.Hex() != "09 09" || lead != 2 {
		t.Fatalf("trim %q %d", r.Hex(), lead)
	}
}

// fn is a hand-assembled x64 function at 0x1000 with three blocks:
//
//	0x1000: push rbp; mov rbp, rsp; sub rsp, 0x20; mov eax, [rbp-8];
//	        cmp eax, 0x100; jz 0x1020
//	0x1014: lea rcx, [rip+0x200]; call 0x2000; jmp 0x1028
//	0x1020: (int3 padding × 4) — not a block
//	0x1024: — the jz target is the block at 0x1024
//	0x1024: mov eax, 1; add rsp, 0x20; pop rbp; ret
const fnHex = "55 48 89 E5 48 83 EC 20 8B 45 F8 3D 00 01 00 00 74 14" + // 0x1000..0x1012
	" 48 8D 0D 00 02 00 00 E8 E2 0F 00 00 EB 06" + // 0x1012..0x1020
	" CC CC CC CC CC CC" + // 0x1020..0x1026 (padding)
	" B8 01 00 00 00 48 83 C4 20 5D C3" // 0x1026..0x1031

func fnInput(t testing.TB) Input {
	t.Helper()
	b := unhex(t, fnHex)
	d, _ := disasm.For("x86_64")
	l := disasm.Sweep(d, b, 0, addr.Flat(0x1000, int64(len(b))), 0)
	g := &code.Graph{Func: code.Func{Start: 0x1000, End: 0x1031, Source: code.SrcPdata}, Blocks: []code.Block{
		{Start: 0x1000, End: 0x1012, Offset: 0, Insts: 6},
		{Start: 0x1012, End: 0x1020, Offset: 0x12, Insts: 3},
		{Start: 0x1026, End: 0x1031, Offset: 0x26, Insts: 4},
	}}
	var sha evidence.BufferID
	sha[0], sha[1] = 0xAB, 0xCD
	return Input{Graph: g, Listing: &l, Norm: Normalizer{Arch: "x86_64"}, Sample: sha}
}

func TestBuildFunction(t *testing.T) {
	in := fnInput(t)
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Strings) != 1 || s.Blocks != 3 || s.Insts != 13 || s.Trimmed || s.Name != "CODE_sub_1000_abcd0000" {
		t.Fatalf("sig %+v", s)
	}
	want := "55 48 89 E5 48 83 EC ?? 8B 45 ?? 3D ?? ?? ?? ?? 74 ?? 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? EB ?? [5-10] B8 ?? ?? ?? ?? 48 83 C4 ?? 5D C3"
	if got := strings.Join(strings.Fields(s.Strings[0].Hex), " "); got != want {
		t.Fatalf("hex\n got %s\nwant %s", got, want)
	}
	if !strings.Contains(s.Rule, "condition:\n    all of them") || strings.Contains(s.Rule, "import") {
		t.Fatalf("rule:\n%s", s.Rule)
	}
	// The rule compiles against the prelude, and matches the code it came
	// from, also moved and relinked (other call target, other padding).
	data := unhex(t, "00 11 22 "+fnHex+" 99")
	moved := unhex(t, "55 48 89 E5 48 83 EC 30 8B 45 F0 3D 00 02 00 00 74 16"+
		" 48 8D 0D 40 12 00 00 E8 00 00 10 00 EB 08"+" 90 90 90 90 90 90 90 90"+" B8 07 00 00 00 48 83 C4 30 5D C3")
	other := unhex(t, "55 48 89 E5 48 83 EC 20 8B 45 F8 3D 00 01 00 00 75 12 C3")
	for name, c := range map[string]struct {
		data []byte
		want bool
	}{"self": {data, true}, "moved": {moved, true}, "other": {other, false}} {
		if got := scanRule(t, s.Rule, c.data); got != c.want {
			t.Errorf("%s: matched %v", name, got)
		}
	}
	// The strict level keeps the constants: "moved" no longer matches.
	in.Norm.Level = MaskAddresses
	s2, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if scanRule(t, s2.Rule, moved) || !scanRule(t, s2.Rule, data) || !strings.Contains(s2.Strings[0].Hex, "3D 00 01 00 00") {
		t.Fatalf("addresses level:\n%s", s2.Rule)
	}
}

func scanRule(t testing.TB, rule string, data []byte) bool {
	t.Helper()
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, rule)
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, rule)
	}
	pool := rulesets.NewPool(c.Yara, 1, 5*time.Second)
	defer pool.Close()
	rs, err := pool.Scan(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	return len(rs) > 0
}

func TestBuildBlocksAndGaps(t *testing.T) {
	in := fnInput(t)
	in.Blocks = []uint64{0x1000, 0x1026} // skip the middle block: a 0x14-byte gap is a bounded jump
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if s.Blocks != 2 || s.Of != 3 || len(s.Strings) != 1 || !strings.Contains(s.Strings[0].Hex, "[15-25]") {
		t.Fatalf("%+v", s)
	}
	if s.Lo != 0x1000 || s.Hi != 0x1031 || s.Off != 0 {
		t.Fatalf("envelope %#x-%#x @%#x", s.Lo, s.Hi, s.Off)
	}
	// The parts are the two blocks; of the whole function, the two
	// stretches either side of the padding (blocks that touch are one).
	if want := []Part{{0, 0x12}, {0x26, 0xb}}; !slices.Equal(s.Parts, want) {
		t.Fatalf("parts %+v, want %+v", s.Parts, want)
	}
	in.Blocks = nil
	if s, err := Build(in); err != nil || !slices.Equal(s.Parts, []Part{{0, 0x20}, {0x26, 0xb}}) {
		t.Fatalf("parts of the function %+v %v", s, err)
	}
	// The middle block alone (lea, call, jmp: 5 fixed bytes once the
	// operands are masked) has too little fixed code for a string.
	in.Blocks = []uint64{0x1012}
	if _, err := Build(in); !errors.Is(err, ErrTooLittle) {
		t.Fatalf("middle block: %v", err)
	}
	if _, err := Build(Input{Graph: &code.Graph{Blocks: nil}}); !errors.Is(err, ErrNoBlocks) {
		t.Fatalf("no blocks: %v", err)
	}
}

func TestBuildTooLittle(t *testing.T) {
	b := unhex(t, "E8 00 00 00 00 E9 00 00 00 00 C3")
	d, _ := disasm.For("x86_64")
	l := disasm.Sweep(d, b, 0, addr.Flat(0x1000, int64(len(b))), 0)
	g := &code.Graph{Func: code.Func{Start: 0x1000, End: 0x100b}, Blocks: []code.Block{{Start: 0x1000, End: 0x100b, Insts: 3}}}
	s, err := Build(Input{Graph: g, Listing: &l, Norm: Normalizer{Arch: "x86_64"}})
	if !errors.Is(err, ErrTooLittle) || s.Dropped != 1 {
		t.Fatalf("%v %+v", err, s)
	}
}

func TestBuildWindow(t *testing.T) {
	// 600 blocks of "push rbp; mov rbp, rsp; pop rbp; ret" (6 bytes):
	// 3,600 bytes, over MaxBytes, so the signature is the window around
	// the hit.
	unit := unhex(t, "55 48 89 E5 5D C3")
	var b []byte
	var blocks []code.Block
	for i := range 600 {
		blocks = append(blocks, code.Block{Start: 0x1000 + uint64(len(b)), End: 0x1000 + uint64(len(b)+6), Offset: int64(len(b)), Insts: 4})
		_ = i
		b = append(b, unit...)
	}
	d, _ := disasm.For("x86_64")
	l := disasm.Sweep(d, b, 0, addr.Flat(0x1000, int64(len(b))), 0)
	g := &code.Graph{Func: code.Func{Start: 0x1000, End: 0x1000 + uint64(len(b))}, Blocks: blocks}
	s, err := Build(Input{Graph: g, Listing: &l, Norm: Normalizer{Arch: "x86_64"}, Hit: 0x1000 + 3000, Format: "pe"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Trimmed || s.Bytes > MaxBytes || s.Lo > 0x1000+3000 || s.Hi <= 0x1000+3000 || s.Guard != "is_pe" {
		t.Fatalf("window %#x-%#x %d B trimmed %v", s.Lo, s.Hi, s.Bytes, s.Trimmed)
	}
	if chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, s.Rule); err != nil || len(chk.Errors) > 0 {
		t.Fatalf("check: %v %+v", err, chk)
	}
}

func TestRuleName(t *testing.T) {
	var sha evidence.BufferID
	for in, want := range map[string]string{
		"sub_140001000":             "CODE_sub_140001000_00000000",
		"kernel32.dll!VirtualAlloc": "CODE_kernel32_dll_VirtualAlloc_00000000",
		"??0Foo@@QAE@XZ":            "CODE_0Foo_QAE_XZ_00000000",
		"...":                       "CODE_fn_00000000",
	} {
		if got := RuleName(in, sha); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// One block longer than MaxBytes is signed as its first MaxBytes. It
// crashed (found on the real store): the pieces the
// window is first sized with had no mask to cut.
func TestBuildOneLongBlock(t *testing.T) {
	var b []byte
	for range 500 {
		b = append(b, unhex(t, "48 89 E5 85 C0")...) // mov rbp, rsp; test eax, eax
	}
	d, _ := disasm.For("x86_64")
	l := disasm.Sweep(d, b, 0, addr.Flat(0x1000, int64(len(b))), 0)
	end := 0x1000 + uint64(len(b))
	g := &code.Graph{Func: code.Func{Start: 0x1000, End: end}, Blocks: []code.Block{{Start: 0x1000, End: end, Insts: 1000}}}
	s, err := Build(Input{Graph: g, Listing: &l, Norm: Normalizer{Arch: "x86_64"}})
	if err != nil || !s.Trimmed || s.Bytes != MaxBytes || len(s.Parts) != 1 || s.Parts[0].Len != MaxBytes {
		t.Fatalf("%v %+v", err, s)
	}
}
