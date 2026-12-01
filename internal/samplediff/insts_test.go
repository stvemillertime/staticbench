package samplediff

import (
	"context"
	"slices"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

func diffOf(t *testing.T, a, b []byte) *Result {
	t.Helper()
	r, err := Run(context.Background(), input(t, a), input(t, b))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// In code read as instructions, a change is an address that moved when
// its instructions are otherwise the same, whatever its length; an
// inverted branch and a changed constant are changes of the code though
// they are one byte.
func TestMovedByInstruction(t *testing.T) {
	c := gen.Recompiled(5)
	text := section(t, diffOf(t, c.A, c.B), ".text")
	if !text.Insts {
		t.Fatal(".text was not read as instructions")
	}
	small, larger := Mix(text.Ops)
	if small != c.Small || larger != c.Larger {
		t.Fatalf("%d moved and %d changed, want %d and %d", small, larger, c.Small, c.Larger)
	}
	kind := func(at int) (Kind, int64) {
		off := text.A.Offset + int64(at)
		for i := range text.Ops {
			if o := &text.Ops[i]; o.AOff <= off && off < o.AOff+max(o.ALen, 1) {
				return o.Kind, o.ALen
			}
		}
		t.Fatalf("no change at %#x", at)
		return 0, 0
	}
	for _, at := range slices.Concat(c.FlipAt, c.ConstAt) {
		if k, n := kind(at); k != KindCode || n != 1 {
			t.Errorf("the change at %#x: kind %d over %d bytes, want one byte of changed code", at, k, n)
		}
	}
	if k, n := kind(c.FirstSmall); k != KindMoved || n != 4 {
		t.Errorf("the first rewritten operand: kind %d over %d bytes, want a moved address of 4", k, n)
	}
	for _, at := range []int{c.InsertAt, c.ReplaceAt} {
		if k, _ := kind(at); k != KindCode {
			t.Errorf("the change at %#x is kind %d, want changed code", at, k)
		}
	}
	// By size alone the six short changes of the code were moved
	// addresses.
	bySize := 0
	for _, o := range text.Ops {
		o.Kind = KindUnread
		if o.Small() {
			bySize++
		}
	}
	// (c.Small counts the section's end, which is fill pushed out and
	// longer than a small change.)
	if want := c.Small - 1 + c.Flipped + c.Consts; bySize != want {
		t.Errorf("by size %d changes are small, want %d", bySize, want)
	}
}

// Two adjacent operands that both moved are one change of more than
// SmallOp bytes, and still an address that moved.
func TestMovedLongerThanSmallOp(t *testing.T) {
	// call rel32; call rel32; then filler the two builds share.
	code := func(t1, t2 byte) []byte {
		return slices.Concat([]byte{0x55, 0x48, 0x89, 0xe5, 0xe8, t1, t1, t1, t1, 0xe8, t2, t2, t2, t2, 0x5d, 0xc3}, gen.CodeX64(0x400, 9))
	}
	pe := func(text []byte) []byte {
		return gen.PE(gen.PE64, gen.Section(".text", text), gen.Imports("KERNEL32.dll", "Sleep"))
	}
	text := section(t, diffOf(t, pe(code(0x11, 0x22)), pe(code(0x33, 0x44))), ".text")
	if len(text.Ops) != 1 || text.Ops[0].ALen != 9 || text.Ops[0].Kind != KindMoved || !text.Ops[0].Small() {
		t.Fatalf("ops %+v, want one moved change of 9 bytes", text.Ops)
	}
	// The same bytes with the second call made a jump: the code changed
	// there, and the first call is still an address that moved. The byte
	// diff gives one change of 6 bytes; read instruction by instruction
	// it is the two.
	b := code(0x33, 0x22)
	b[9] = 0xe9
	text = section(t, diffOf(t, pe(code(0x11, 0x22)), pe(b)), ".text")
	if len(text.Ops) != 2 || text.Ops[0].Kind != KindMoved || text.Ops[1].Kind != KindCode || text.Ops[1].Small() {
		t.Fatalf("ops %+v, want a moved address and then a change of the code", text.Ops)
	}
	if o := text.Ops[1]; len(o.TextA) != 1 || len(o.TextB) != 1 || !strings.HasPrefix(o.TextA[0], "call ") || !strings.HasPrefix(o.TextB[0], "jmp ") {
		t.Fatalf("the change reads %q → %q, want a call made a jmp", o.TextA, o.TextB)
	}
}

// A section that is not code, or whose bytes do not decode, is not read
// as instructions, and its changes go by size as before.
func TestUnreadSections(t *testing.T) {
	c := gen.Builds(11)
	r := diffOf(t, c.A, c.B)
	for i := range r.Sections {
		s := &r.Sections[i]
		if s.Name == ".text" || !s.Insts {
			continue
		}
		t.Errorf("%s, which is not executable, was read as instructions", s.Name)
	}
	junk := func(seed uint64) []byte {
		b := slices.Repeat([]byte{0x06, 0x07, 0x0e, 0x16}, 0x100) // push es, pop es, ...: invalid in 64-bit mode
		b[int(seed)] = 0x17
		return gen.PE(gen.PE64, gen.Section(".text", b), gen.Imports("KERNEL32.dll", "Sleep"))
	}
	// A .NET assembly's .text is IL and metadata, whatever decodes there.
	code := gen.CodeX64(0x800, 4)
	code2 := slices.Clone(code)
	code2[0x400] ^= 0x01
	net := func(text []byte) []byte {
		b, _ := gen.DotNet(gen.DotNetSpec{Name: "m.dll"}, gen.Section(".text", text))
		return b
	}
	if s := section(t, diffOf(t, net(code), net(code2)), ".text"); s.Insts || len(s.Ops) != 1 || s.Ops[0].Kind != KindUnread {
		t.Errorf("a .NET assembly's .text: read %v, ops %+v", s.Insts, s.Ops)
	}
	text := section(t, diffOf(t, junk(40), junk(80)), ".text")
	if text.Insts || len(text.Ops) == 0 || text.Ops[0].Kind != KindUnread || !text.Ops[0].Small() {
		t.Errorf("an executable section of bytes that do not decode: read %v, ops %+v", text.Insts, text.Ops)
	}
}

// ARM64: a bl whose target moved is a moved address, another immediate
// is a change of the code.
func TestMovedARM64(t *testing.T) {
	code := gen.CodeARM64(0x800, 3)
	bl, other := -1, -1
	for i := 0; i+4 <= len(code); i += 4 {
		switch {
		case code[i+3]>>2 == 0x25 && bl < 0: // bl imm26
			bl = i
		case code[i+3] == 0xa9 && other < 0 && i > 8: // stp: its register fields
			other = i
		}
	}
	if bl < 0 || other < 0 {
		t.Fatalf("the generated code has no bl (%d) or stp (%d)", bl, other)
	}
	b := slices.Clone(code)
	b[bl] ^= 0x3c
	b[other] ^= 0x01
	elf := func(text []byte) []byte { return gen.ELF(gen.AArch64, gen.ELF64, gen.Section(".text", text)) }
	text := section(t, diffOf(t, elf(code), elf(b)), ".text")
	if !text.Insts || len(text.Ops) != 2 {
		t.Fatalf("read %v, ops %+v", text.Insts, text.Ops)
	}
	for _, o := range text.Ops {
		want := KindCode
		if o.AOff == text.A.Offset+int64(bl) {
			want = KindMoved
		}
		if o.Kind != want {
			t.Errorf("the change at %#x is kind %d, want %d", o.AOff, o.Kind, want)
		}
	}
}
