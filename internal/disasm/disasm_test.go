package disasm

import (
	"errors"
	"slices"
	"testing"

	"staticbench/internal/addr"
	"staticbench/internal/parsers/obj"
)

type want struct {
	text   string
	flow   Flow
	target uint64 // 0: no target
	ref    uint64 // 0: no operand ref expected
	n      int
}

func check(t *testing.T, arch string, at uint64, code []byte, w want) {
	t.Helper()
	d, ok := For(arch)
	if !ok {
		t.Fatalf("no decoder for %s", arch)
	}
	inst, err := d.Decode(code, at)
	if err != nil {
		t.Fatalf("%s % x: %v", arch, code, err)
	}
	if got := inst.Text(); got != w.text {
		t.Errorf("%s % x: text %q, want %q", arch, code, got, w.text)
	}
	if inst.Flow != w.flow {
		t.Errorf("%s % x: flow %v, want %v", arch, code, inst.Flow, w.flow)
	}
	if w.target != 0 && (!inst.HasTarget || inst.Target != w.target) {
		t.Errorf("%s % x: target %#x (%v), want %#x", arch, code, inst.Target, inst.HasTarget, w.target)
	}
	if w.target == 0 && inst.HasTarget {
		t.Errorf("%s % x: unexpected target %#x", arch, code, inst.Target)
	}
	if w.ref != 0 {
		found := false
		for _, o := range inst.Operands {
			if o.HasRef && o.Ref == w.ref {
				found = true
			}
		}
		if !found {
			t.Errorf("%s % x: no operand refers to %#x: %+v", arch, code, w.ref, inst.Operands)
		}
	}
	n := w.n
	if n == 0 {
		n = len(code)
	}
	if inst.Len != n {
		t.Errorf("%s % x: len %d, want %d", arch, code, inst.Len, n)
	}
}

func TestX64(t *testing.T) {
	const at = 0x180002610
	for _, c := range []struct {
		code []byte
		w    want
	}{
		{[]byte{0x48, 0x89, 0x5c, 0x24, 0x08}, want{text: "mov qword ptr [rsp+0x8], rbx"}},
		{[]byte{0x57}, want{text: "push rdi"}},
		{[]byte{0x48, 0x8d, 0x0d, 0x10, 0x00, 0x00, 0x00}, want{text: "lea rcx, [rip+0x10]", ref: at + 7 + 0x10}},
		{[]byte{0xff, 0x15, 0xc9, 0x2a, 0x00, 0x00}, want{text: "call qword ptr [rip+0x2ac9]", flow: Call, ref: at + 6 + 0x2ac9}},
		{[]byte{0x74, 0x0a}, want{text: "jz 0x18000261c", flow: CondJump, target: at + 2 + 0x0a}},
		{[]byte{0xe8, 0x00, 0x00, 0x00, 0x00}, want{text: "call 0x180002615", flow: Call, target: at + 5}},
		{[]byte{0xeb, 0xfe}, want{text: "jmp 0x180002610", flow: Jump, target: at}},
		{[]byte{0xff, 0xe0}, want{text: "jmp rax", flow: Indirect}},
		{[]byte{0xc3}, want{text: "ret", flow: Return}},
		{[]byte{0xcc}, want{text: "int3", flow: Stop}},
		{[]byte{0x0f, 0x0b}, want{text: "ud2", flow: Stop}},
		{[]byte{0xf3, 0xa4}, want{text: "rep movsb byte ptr [rdi], byte ptr [rsi]"}},
		{[]byte{0x90, 0x90}, want{text: "nop", n: 1}},
	} {
		check(t, "x86_64", at, c.code, c.w)
	}
}

func TestX86(t *testing.T) {
	// A call back to itself at the top of the 32-bit space wraps.
	check(t, "x86", 0xfffffffb, []byte{0xe8, 0xfb, 0xff, 0xff, 0xff}, want{text: "call 0xfffffffb", flow: Call, target: 0xfffffffb})
	check(t, "x86", 0x401000, []byte{0xa1, 0x00, 0x30, 0x40, 0x00}, want{text: "mov eax, dword ptr [0x403000]", ref: 0x403000})
	check(t, "x86", 0x401000, []byte{0x55}, want{text: "push ebp"})
	check(t, "x86", 0x401000, []byte{0xc2, 0x08, 0x00}, want{text: "ret 0x8", flow: Return})
}

func TestARM64(t *testing.T) {
	const at = 0x100003f20
	for _, c := range []struct {
		code []byte
		w    want
	}{
		{[]byte{0xc0, 0x03, 0x5f, 0xd6}, want{text: "ret", flow: Return}},
		{[]byte{0x02, 0x00, 0x00, 0x94}, want{text: "bl 0x100003f28", flow: Call, target: at + 8}},
		{[]byte{0x41, 0x00, 0x00, 0x54}, want{text: "b.ne 0x100003f28", flow: CondJump, target: at + 8}},
		{[]byte{0x40, 0x00, 0x00, 0xb4}, want{text: "cbz x0, 0x100003f28", flow: CondJump, target: at + 8}},
		{[]byte{0xff, 0xff, 0xff, 0x17}, want{text: "b 0x100003f1c", flow: Jump, target: at - 4}},
		{[]byte{0x00, 0x02, 0x1f, 0xd6}, want{text: "br x16", flow: Indirect}},
		{[]byte{0x00, 0x01, 0x3f, 0xd6}, want{text: "blr x8", flow: Call}},
		{[]byte{0x00, 0x00, 0x00, 0xb0}, want{text: "adrp x0, 0x100004000", ref: 0x100004000}},
		{[]byte{0x00, 0x00, 0x20, 0xd4}, want{text: "brk #0x0", flow: Stop}},
		{[]byte{0x1f, 0x20, 0x03, 0xd5}, want{text: "nop"}},
		{[]byte{0xfd, 0x7b, 0xbf, 0xa9}, want{text: "stp x29, x30, [sp,#-16]!"}},
	} {
		check(t, "arm64", at, c.code, c.w)
	}
}

// The extra decoders: flows, absolute targets, PC-relative pages,
// both ppc64 byte orders, RISC-V compressed forms, s390x lengths.
func TestPPC(t *testing.T) {
	const at = 0x10000
	be := func(w uint32) []byte { return []byte{byte(w >> 24), byte(w >> 16), byte(w >> 8), byte(w)} }
	le := func(w uint32) []byte { return []byte{byte(w), byte(w >> 8), byte(w >> 16), byte(w >> 24)} }
	for _, c := range []struct {
		w uint32
		want
	}{
		{0x7c0802a6, want{text: "mflr r0"}},
		{0x48000011, want{text: "bl 0x10010", flow: Call, target: at + 0x10}},
		{0x4e800020, want{text: "blr", flow: Return}},
		{0x4d820020, want{text: "beqlr"}}, // a conditional return falls through
		{0x41820008, want{text: "beq 0x10008", flow: CondJump, target: at + 8}},
		{0x42000008, want{text: "bdnz 0x10008", flow: CondJump, target: at + 8}},
		{0x4bfffffc, want{text: "b 0xfffc", flow: Jump, target: at - 4}},
		{0x48000102, want{text: "ba 0x100", flow: Jump, target: 0x100}}, // absolute
		{0x4e800420, want{text: "bctr", flow: Indirect}},
		{0x4e800421, want{text: "bctrl", flow: Call}},
		{0x7fe00008, want{text: "tw 31, r0, r0", flow: Stop}},
		{0xe8610008, want{text: "ld r3, 8(r1)"}},
	} {
		check(t, "ppc64", at, be(c.w), c.want)
		check(t, "ppc64le", at, le(c.w), c.want)
		check(t, "ppc", at, be(c.w), c.want)
	}
	// A word in the wrong byte order is something else, or nothing.
	if in, _ := mustFor(t, "ppc64le").Decode(be(0x4e800020), at); in.Flow == Return {
		t.Error("ppc64le decoded a big-endian blr")
	}
}

func TestRISCV64(t *testing.T) {
	const at = 0x10000
	for _, c := range []struct {
		code []byte
		w    want
	}{
		{[]byte{0x13, 0x01, 0x01, 0xff}, want{text: "addi x2, x2, -16"}},
		{[]byte{0x41, 0x11}, want{text: "addi x2, x2, -16"}}, // c.addi16sp
		{[]byte{0xef, 0x00, 0x00, 0x01}, want{text: "jal 0x10010", flow: Call, target: at + 16}},
		{[]byte{0x6f, 0x00, 0x00, 0x02}, want{text: "j 0x10020", flow: Jump, target: at + 32}},
		{[]byte{0x67, 0x80, 0x00, 0x00}, want{text: "ret", flow: Return}},
		{[]byte{0x82, 0x80}, want{text: "ret", flow: Return}}, // c.jr ra
		{[]byte{0x02, 0x85}, want{text: "jr x10", flow: Indirect}},
		{[]byte{0x82, 0x95}, want{text: "jalr x11", flow: Call}},
		{[]byte{0x63, 0x04, 0xb5, 0x00}, want{text: "beq x10, x11, 0x10008", flow: CondJump, target: at + 8}},
		{[]byte{0x17, 0x25, 0x00, 0x00}, want{text: "auipc x10, 0x12000", ref: at + 0x2000}},
		{[]byte{0x73, 0x00, 0x10, 0x00}, want{text: "ebreak", flow: Stop}},
		{[]byte{0x02, 0x90}, want{text: "ebreak", flow: Stop}},
	} {
		check(t, "riscv64", at, c.code, c.w)
	}
	// A 32-bit encoding with two bytes left is cut off.
	if _, err := mustFor(t, "riscv64").Decode([]byte{0x13, 0x01}, at); !errors.Is(err, ErrTruncated) {
		t.Errorf("cut addi: %v", err)
	}
}

func TestS390X(t *testing.T) {
	const at = 0x10000
	for _, c := range []struct {
		code []byte
		w    want
	}{
		{[]byte{0xc0, 0xe5, 0x00, 0x00, 0x00, 0x80}, want{text: "brasl %r14, 0x10100", flow: Call, target: at + 0x100}},
		{[]byte{0x07, 0xfe}, want{text: "br %r14", flow: Return}},
		{[]byte{0x07, 0xf1}, want{text: "br %r1", flow: Indirect}},
		{[]byte{0xa7, 0xf4, 0x00, 0x04}, want{text: "j 0x10008", flow: Jump, target: at + 8}},
		{[]byte{0xa7, 0x74, 0x00, 0x04}, want{text: "jne 0x10008", flow: CondJump, target: at + 8}},
		{[]byte{0xa7, 0xf4, 0xff, 0xfe}, want{text: "j 0xfffc", flow: Jump, target: at - 4}},
		{[]byte{0xc0, 0xf4, 0x00, 0x00, 0x00, 0x10}, want{text: "jg 0x10020", flow: Jump, target: at + 0x20}},
		{[]byte{0xc0, 0x10, 0x00, 0x00, 0x00, 0x08}, want{text: "larl %r1, 0x10010", ref: at + 0x10}},
		{[]byte{0x0d, 0xe1}, want{text: "basr %r14, %r1", flow: Call}},
		{[]byte{0xe3, 0x10, 0xf0, 0x08, 0x00, 0x04}, want{text: "lg %r1, 8(%r15)"}},
		{[]byte{0xec, 0xab, 0x00, 0x04, 0x00, 0x7e}, want{text: "cij %r10, 0, 11, 0x10008", flow: CondJump, target: at + 8}},
		{[]byte{0x07, 0x00}, want{text: "nopr %r0"}},
	} {
		check(t, "s390x", at, c.code, c.w)
	}
	for _, cut := range [][]byte{{0xc0, 0xe5, 0x00, 0x00}, {0xa7}} {
		if _, err := mustFor(t, "s390x").Decode(cut, at); !errors.Is(err, ErrTruncated) {
			t.Errorf("% x: %v", cut, err)
		}
	}
	if in, err := mustFor(t, "s390x").Decode([]byte{0, 0}, at); in.Flow != Invalid || err == nil {
		t.Errorf("0000: %+v %v", in, err)
	}
}

func mustFor(t *testing.T, arch string) Decoder {
	t.Helper()
	d, ok := For(arch)
	if !ok {
		t.Fatalf("no %s decoder", arch)
	}
	return d
}

// Bad and short bytes come back invalid with the architecture's step, and
// the error says which.
func TestInvalid(t *testing.T) {
	for _, c := range []struct {
		arch string
		code []byte
		n    int
		err  error
	}{
		{"x86_64", []byte{0x48, 0x8d}, 1, ErrTruncated},
		{"x86_64", []byte{0x06}, 1, ErrInvalid}, // push es: not in 64-bit mode
		{"arm64", []byte{0x00, 0x00, 0x00, 0x00}, 4, ErrInvalid},
		{"arm64", []byte{0xc0, 0x03}, 2, ErrTruncated}, // clamped to the bytes given
	} {
		d, _ := For(c.arch)
		inst, err := d.Decode(c.code, 0x1000)
		if !errors.Is(err, c.err) || inst.Flow != Invalid || inst.Len != c.n || inst.Addr != 0x1000 {
			t.Errorf("%s % x: %+v, %v", c.arch, c.code, inst, err)
		}
	}
}

type panicky struct{}

func (panicky) Arch() string                        { return "boom" }
func (panicky) Step() int                           { return 2 }
func (panicky) MaxLen() int                         { return 2 }
func (panicky) Decode([]byte, uint64) (Inst, error) { panic("hostile bytes") }

type liar struct{}

func (liar) Arch() string { return "liar" }
func (liar) Step() int    { return 0 }
func (liar) MaxLen() int  { return 0 }
func (liar) Decode(_ []byte, a uint64) (Inst, error) {
	return Inst{Addr: a + 7, Len: 99, Mnemonic: "nop"}, nil
}

// The guard turns a panic into an invalid instruction and clamps a
// decoder that claims more bytes than it was given.
func TestGuard(t *testing.T) {
	g := Guard(panicky{})
	inst, err := g.Decode([]byte{1, 2, 3}, 5)
	if !errors.Is(err, ErrPanic) || inst.Flow != Invalid || inst.Len != 2 || inst.Addr != 5 {
		t.Errorf("panic: %+v, %v", inst, err)
	}
	if Guard(g) != g {
		t.Error("Guard is not idempotent")
	}
	inst, err = Guard(liar{}).Decode([]byte{1, 2, 3}, 5)
	if !errors.Is(err, ErrTruncated) || inst.Len != 1 || inst.Addr != 5 {
		t.Errorf("liar: %+v, %v", inst, err)
	}
	if inst, err := g.Decode(nil, 5); inst.Len != 0 || !errors.Is(err, ErrTruncated) {
		t.Errorf("empty: %+v, %v", inst, err)
	}
	l := Linear(panicky{}, []byte{1, 2, 3, 4, 5}, nil, 0, 5, 0)
	if len(l.Lines) != 3 || l.Lines[2].Len != 1 {
		t.Errorf("linear over a panicking decoder: %+v", l.Lines)
	}
}

func TestRegistry(t *testing.T) {
	if got := Arches(); !slices.Equal(got, []string{"arm64", "ppc", "ppc64", "ppc64le", "riscv64", "s390x", "x86", "x86_64"}) {
		t.Errorf("arches %v", got)
	}
	if _, ok := For("mips"); ok {
		t.Error("mips decoder")
	}
	defer func() {
		if recover() == nil {
			t.Error("duplicate Register did not panic")
		}
	}()
	Register("x86", func() Decoder { return x86Dec{mode: 32} })
}

// Linear places instructions at the space's VAs, covers the range back to
// back, and never decodes past its end.
func TestLinear(t *testing.T) {
	code := []byte{0x55, 0x48, 0x89, 0xe5, 0x74, 0x00, 0xc3, 0x48, 0x8d} // push; mov; jz; ret; cut lea
	data := append(make([]byte, 0x400), code...)
	sp := addr.New(0x400000, []addr.Mapping{{Addr: 0x401000, Offset: 0x400, Size: int64(len(code))}})
	d, _ := For("x86_64")
	l := Linear(d, data, sp, 0x400, int64(len(code)), 0)
	var texts []string
	for _, ln := range l.Lines {
		texts = append(texts, ln.Text())
	}
	wantT := []string{"push rbp", "mov rbp, rsp", "jz 0x401006", "ret", "(bad)", "(bad)"}
	if !slices.Equal(texts, wantT) {
		t.Fatalf("lines %q", texts)
	}
	if l.Lines[0].Addr != 0x401000 || !l.Lines[0].Mapped || l.Lines[3].Addr != 0x401006 {
		t.Errorf("addresses %+v", l.Lines[:4])
	}
	if !errors.Is(l.Lines[4].Err, ErrTruncated) {
		t.Errorf("cut lea: %v", l.Lines[4].Err)
	}
	if b := l.LineBytes(1); len(b) != 3 || b[0] != 0x48 || l.LineBytes(99) != nil {
		t.Errorf("LineBytes(1) = % x", b)
	}
	if i, ok := l.Index(0x402); !ok || i != 1 {
		t.Errorf("Index(0x402) = %d %v", i, ok)
	}
	if i, ok := l.IndexVA(0x401006); !ok || i != 3 {
		t.Errorf("IndexVA = %d %v", i, ok)
	}
	// Unmapped bytes take their offset as the address; the cap truncates.
	l = Linear(d, data, sp, 0, 6, 2)
	if len(l.Lines) != 2 || !l.Truncated || l.Lines[0].Mapped || l.Lines[1].Addr != 2 {
		t.Errorf("unmapped/capped: %+v", l)
	}
	// Out-of-range requests clamp.
	if l := Linear(d, data, sp, -5, 1<<40, 0); l.Off != 0 || l.Len != int64(len(data)) {
		t.Errorf("clamp: off %d len %d", l.Off, l.Len)
	}
	if l := Linear(d, data, sp, int64(len(data))+10, 10, 0); len(l.Lines) != 0 {
		t.Errorf("past end: %+v", l.Lines)
	}
}

func TestForFile(t *testing.T) {
	if _, _, err := ForFile(nil, 0); !errors.Is(err, ErrNoDecoder) {
		t.Errorf("nil file: %v", err)
	}
	f := &obj.File{Arch: "x86_64", ImageBase: 0x140000000, Mappings: []obj.Mapping{{Addr: 0x140001000, Offset: 0x400, Size: 0x100}}}
	d, sp, err := ForFile(f, 0x400)
	if err != nil || d.Arch() != "x86_64" {
		t.Fatalf("pe: %v", err)
	}
	if va, ok := sp.OffsetToVA(0x410); !ok || va != 0x140001010 {
		t.Errorf("space: %#x %v", va, ok)
	}
	if _, _, err := ForFile(&obj.File{Arch: "mips"}, 0); !errors.Is(err, ErrNoDecoder) {
		t.Errorf("mips: %v", err)
	}
	for endian, want := range map[string]string{"le": "ppc64le", "be": "ppc64", "": "ppc64"} {
		if d, _, err := ForFile(&obj.File{Arch: "ppc64", Endian: endian}, 0); err != nil || d.Arch() != want {
			t.Errorf("ppc64 %q: %v %v", endian, d, err)
		}
	}
	a64 := &obj.File{Arch: "arm64", ImageBase: 0x100000000, SliceRange: obj.Range{Offset: 0x4000, Length: 0x1000},
		Mappings: []obj.Mapping{{Addr: 0x100000000, Offset: 0x4000, Size: 0x1000}}}
	a64.SealSpace()
	x64 := &obj.File{Arch: "x86_64", ImageBase: 0x100000000, SliceRange: obj.Range{Offset: 0x1000, Length: 0x1000},
		Mappings: []obj.Mapping{{Addr: 0x100000000, Offset: 0x1000, Size: 0x1000}}}
	x64.SealSpace()
	fat := &obj.File{Slices: []*obj.File{x64, a64}}
	fat.SealSpace()
	d, sp, err = ForFile(fat, 0x4010)
	if err != nil || d.Arch() != "arm64" {
		t.Fatalf("fat arm64 slice: %v", err)
	}
	if va, _ := sp.OffsetToVA(0x4010); va != 0x100000010 {
		t.Errorf("fat slice va %#x", va)
	}
	if _, _, err := ForFile(fat, 0x10); !errors.Is(err, ErrNoDecoder) {
		t.Errorf("fat header: %v", err)
	}
}
