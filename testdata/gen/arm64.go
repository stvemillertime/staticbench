package gen

import (
	"encoding/binary"
	"fmt"
)

// AArch64 encoders for the fixtures. Each returns one instruction word;
// none of the code they build is ever run.

func a64Adrp(rd int, pc, to uint64) uint32 {
	d := int64(to&^0xfff) - int64(pc&^0xfff) //nolint:gosec // fixture addresses are small
	imm := uint32(d>>12) & 0x1fffff          //nolint:gosec // 21 bits
	return 0x90000000 | (imm&3)<<29 | (imm>>2)<<5 | uint32(rd)
}

func a64Adr(rd int, pc, to uint64) uint32 {
	imm := uint32(int64(to)-int64(pc)) & 0x1fffff //nolint:gosec // 21 bits
	return 0x10000000 | (imm&3)<<29 | (imm>>2)<<5 | uint32(rd)
}

func a64AddLo(rd, rn int, to uint64) uint32 {
	return 0x91000000 | uint32(to&0xfff)<<10 | uint32(rn)<<5 | uint32(rd) //nolint:gosec // 12 bits
}

// a64LdrX is ldr xt, [xn, #lo12(to)] (to 8-aligned).
func a64LdrX(rt, rn int, to uint64) uint32 {
	return 0xf9400000 | uint32(to&0xfff)>>3<<10 | uint32(rn)<<5 | uint32(rt) //nolint:gosec // 12 bits
}

// a64LdrW is ldr wt, [xn, #lo12(to)] (to 4-aligned).
func a64LdrW(rt, rn int, to uint64) uint32 {
	return 0xb9400000 | uint32(to&0xfff)>>2<<10 | uint32(rn)<<5 | uint32(rt) //nolint:gosec // 12 bits
}

// a64StrX is str xt, [xn, #off] (off 8-aligned).
func a64StrX(rt, rn int, off int) uint32 {
	return 0xf9000000 | uint32(off>>3)<<10 | uint32(rn)<<5 | uint32(rt) //nolint:gosec // small
}

// a64LdrLitX is ldr xt, label.
func a64LdrLitX(rt int, pc, to uint64) uint32 {
	imm := uint32((int64(to)-int64(pc))>>2) & 0x7ffff //nolint:gosec // 19 bits
	return 0x58000000 | imm<<5 | uint32(rt)
}

func a64Bl(pc, to uint64) uint32 {
	return 0x94000000 | uint32((int64(to)-int64(pc))>>2)&0x3ffffff //nolint:gosec // 26 bits
}

func a64B(pc, to uint64) uint32 {
	return 0x14000000 | uint32((int64(to)-int64(pc))>>2)&0x3ffffff //nolint:gosec // 26 bits
}

func a64Br(rn int) uint32  { return 0xd61f0000 | uint32(rn)<<5 }
func a64Blr(rn int) uint32 { return 0xd63f0000 | uint32(rn)<<5 }

// a64Movz is movz wd/xd, #imm16, lsl #16*hw; a64Movk keeps the other bits.
func a64Movz(wide bool, rd int, imm uint16, hw int) uint32 {
	w := 0x52800000 | uint32(hw)<<21 | uint32(imm)<<5 | uint32(rd) //nolint:gosec // hw < 4
	if wide {
		w |= 1 << 31
	}
	return w
}

func a64Movk(wide bool, rd int, imm uint16, hw int) uint32 {
	return a64Movz(wide, rd, imm, hw) | 0x60000000
}

const (
	a64Nop      = 0xd503201f
	a64Ret      = 0xd65f03c0
	a64Prologue = 0xa9bf7bfd // stp x29, x30, [sp, #-16]!
	a64FrameFP  = 0x910003fd // mov x29, sp
	a64Epilogue = 0xa8c17bfd // ldp x29, x30, [sp], #16
	a64SubSP    = 0xd10083ff // sub sp, sp, #0x20
	a64AddSP    = 0x910083ff // add sp, sp, #0x20
)

// a64Code collects instruction words at a VA.
type a64Code struct {
	va uint64
	b  []byte
}

func (c *a64Code) pc() uint64 { return c.va + uint64(len(c.b)) }

func (c *a64Code) w(ws ...uint32) {
	for _, w := range ws {
		c.b = binary.LittleEndian.AppendUint32(c.b, w)
	}
}

// pad fills with NOPs up to n bytes from the start.
func (c *a64Code) pad(n int) {
	if len(c.b) > n {
		panic(fmt.Sprintf("gen: arm64 code %d bytes, room for %d", len(c.b), n))
	}
	for len(c.b) < n {
		c.w(a64Nop)
	}
}

// pltStubARM64 is an ELF AArch64 PLT entry for the GOT slot at slot:
// adrp x16, slot; ldr x17, [x16, #lo]; add x16, x16, #lo; br x17.
func pltStubARM64(va, slot uint64) []byte {
	c := a64Code{va: va}
	c.w(a64Adrp(16, va, slot), a64LdrX(17, 16, slot), a64AddLo(16, 16, slot), a64Br(17))
	return c.b
}

// machoStubARM64 is a Mach-O arm64 __stubs entry: adrp x16, slot; ldr
// x16, [x16, #lo]; br x16 (12 bytes).
func machoStubARM64(va, slot uint64) []byte {
	c := a64Code{va: va}
	c.w(a64Adrp(16, va, slot), a64LdrX(16, 16, slot), a64Br(16))
	return c.b
}

// machoStubX64 is a Mach-O x86_64 __stubs entry: jmp [rip+slot] (6
// bytes).
func machoStubX64(va, slot uint64) []byte {
	b := []byte{0xff, 0x25, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[2:], uint32(slot-(va+6))) //nolint:gosec // rel32
	return b
}

// XrefARM64Info says where XrefARM64 put things, as VAs.
type XrefARM64Info struct {
	Text            uint64
	F0, F1, F2      uint64 // function starts
	Str, Str2, Wide uint64 // "krnl32.dll", "second.str", u"cfgdata"
	Lit             uint64 // the 8-byte literal F0 loads with ldr (literal)
	GData           uint64 // a global F0 loads through an ADRP pair
	Table           uint64 // a strings table in the data section
	// Stub and Slot are the import stub and slot of "dlsym" (ELF
	// PLT/.got.plt, Mach-O __stubs/__got); Stub2, Slot2 of "printf".
	Stub, Slot, Stub2, Slot2 uint64
	// Refs are the instruction VAs, in order: F0's adrp and add of Str,
	// its bl to the dlsym stub, the ldr of GData, the adrp and the add of
	// Str2 (four instructions apart), the adr of Wide, the ldr (literal)
	// of Lit, the adrp of the printf slot (an ldr and a blr follow), then
	// F1's adrp and add of Str and its b (a tail call) to the printf stub.
	Refs []uint64
	// Decoy is an add off a register a different ADRP loaded, which must
	// not pair.
	Decoy uint64
}

// XrefARM64 builds an inert AArch64 binary (ELF64 with build = ELF, a
// Mach-O arm64 with build = MachO) whose code references strings, a
// global, a literal, a strings table and imports through ADRP pairs,
// ADR, LDR (literal), BL and B to import stubs, and an LDR of a slot
// then BLR: the ARM64 pass's fixture. Functions have .eh_frame ranges on ELF and
// only the entry point (the start of __text) on Mach-O. Nothing in it
// runs.
func XrefARM64(build func(...Option) []byte) ([]byte, XrefARM64Info) {
	elfFile := isELFBuild(build)
	imports := []string{"dlsym", "printf"}
	const fsize = 0x80
	strs := []byte("krnl32.dll\x00\x00\x00\x00\x00\x00second.str\x00\x00\x00\x00\x00\x00")
	wide := []byte("c\x00f\x00g\x00d\x00a\x00t\x00a\x00\x00\x00")
	rodata := append(append([]byte(nil), strs...), wide...)
	rodata = append(rodata, make([]byte, (8-len(rodata)%8)%8)...)
	dataSec := make([]byte, 0x40) // GData at 0, Table (3 pointers) at 0x10
	text := make([]byte, 3*fsize)
	opts := func() []Option {
		o := []Option{AArch64, Section(".text", text), Section(".rodata", rodata), Section(".data", dataSec)}
		if elfFile {
			return append(o, ELF64, PLT(imports...), Functions(Func{Off: 0, Size: fsize}, Func{Off: fsize, Size: fsize}, Func{Off: 2 * fsize, Size: fsize}))
		}
		return append(o, Imports("/usr/lib/libSystem.B.dylib", "_dlsym", "_printf"), MachOStubs)
	}
	var lay Layout
	first := build(append(opts(), Record(&lay))...)
	at := func(name string) uint64 { // ELF and Mach-O layouts give absolute VAs
		s, ok := lay.Section(name)
		if !ok {
			panic("gen.XrefARM64: no section " + name)
		}
		return s.Addr
	}
	textName, roName, dataName := ".text", ".rodata", ".data"
	if !elfFile {
		textName, roName, dataName = "__text", "__rodata", "__data"
	}
	in := XrefARM64Info{Text: at(textName)}
	ro, dv := at(roName), at(dataName)
	in.Str, in.Str2, in.Wide = ro, ro+16, ro+uint64(len(strs))
	in.GData, in.Table = dv, dv+0x10
	if elfFile {
		plt, got := at(".plt"), at(".got.plt")
		in.Stub, in.Stub2 = plt+32, plt+48
		in.Slot, in.Slot2 = got+24, got+32
	} else {
		stubs, got := at("__stubs"), at("__got")
		in.Stub, in.Stub2 = stubs, stubs+12
		in.Slot, in.Slot2 = got, got+8
	}
	in.F0, in.F1, in.F2 = in.Text, in.Text+fsize, in.Text+2*fsize
	le := binary.LittleEndian
	// .data: GData = 0x1234; a strings table of Str, Str2, Str.
	le.PutUint64(dataSec[0:], 0x1234)
	le.PutUint64(dataSec[0x10:], in.Str)
	le.PutUint64(dataSec[0x18:], in.Str2)
	le.PutUint64(dataSec[0x20:], in.Str)

	c := a64Code{va: in.F0}
	mark := func() { in.Refs = append(in.Refs, c.pc()) }
	c.w(a64Prologue, a64FrameFP)
	mark() // 0: adrp x0, str
	c.w(a64Adrp(0, c.pc(), in.Str))
	mark() // 1: add x0, x0, #lo
	c.w(a64AddLo(0, 0, in.Str))
	mark() // 2: bl dlsym stub
	c.w(a64Bl(c.pc(), in.Stub))
	c.w(a64Adrp(8, c.pc(), in.GData))
	mark() // 3: ldr w9, [x8, #lo]
	c.w(a64LdrW(9, 8, in.GData))
	mark() // 4: adrp x1, str2
	c.w(a64Adrp(1, c.pc(), in.Str2), a64Movz(false, 2, 7, 0), a64Movz(false, 3, 9, 0), a64Nop)
	mark() // 5: add x1, x1, #lo, four instructions after its adrp
	c.w(a64AddLo(1, 1, in.Str2))
	mark() // 6: adr x2, wide
	c.w(a64Adr(2, c.pc(), in.Wide))
	litAt := len(c.b)
	mark() // 7: ldr x3, lit
	c.w(0) // patched below
	mark() // 8: adrp x8, printf slot; ldr x8, [x8, #lo]; blr x8
	c.w(a64Adrp(8, c.pc(), in.Slot2), a64LdrX(8, 8, in.Slot2), a64Blr(8))
	// The decoy: x4 gets a page, x5 a small constant; an add off x5 must
	// not pair with x4's page.
	c.w(a64Adrp(4, c.pc(), in.Str), a64Movz(true, 5, 0x40, 0))
	in.Decoy = c.pc()
	c.w(a64AddLo(6, 5, in.Str))
	c.w(a64Epilogue, a64Ret)
	c.pad(fsize - 8)
	in.Lit = c.pc()
	c.b = le.AppendUint64(c.b, 0xfeedfacecafe)
	le.PutUint32(c.b[litAt:], a64LdrLitX(3, in.F0+uint64(litAt), in.Lit)) //nolint:gosec // small
	copy(text, c.b)

	c = a64Code{va: in.F1}
	mark() // 9: adrp x0, str
	c.w(a64Adrp(0, c.pc(), in.Str))
	mark() // 10: add x0, x0, #lo
	c.w(a64AddLo(0, 0, in.Str))
	mark() // 11: b printf stub (a tail call)
	c.w(a64B(c.pc(), in.Stub2))
	c.pad(fsize)
	copy(text[fsize:], c.b)

	c = a64Code{va: in.F2}
	c.w(a64Prologue, a64FrameFP, a64Epilogue, a64Ret)
	c.pad(fsize)
	copy(text[2*fsize:], c.b)

	data := build(append(opts(), Record(&lay))...)
	if len(data) != len(first) {
		panic(fmt.Sprintf("gen.XrefARM64: layout moved (%d → %d bytes)", len(first), len(data)))
	}
	return data, in
}

// isELFBuild tells ELF from MachO among the builders XrefARM64 takes.
func isELFBuild(build func(...Option) []byte) bool {
	b := build(AArch64, ELF64)
	return len(b) > 4 && string(b[:4]) == "\x7fELF"
}

// a64StrhW is strh wt, [xn, #off] (off 2-aligned).
func a64StrhW(rt, rn int, off int) uint32 {
	return 0x79000000 | uint32(off>>1)<<10 | uint32(rn)<<5 | uint32(rt) //nolint:gosec // small
}

// movConst emits movz then movk for each further non-zero halfword of v
// into register rd (x when wide, else w).
func (c *a64Code) movConst(wide bool, rd int, v uint64) {
	n := 2
	if wide {
		n = 4
	}
	c.w(a64Movz(wide, rd, uint16(v), 0)) //nolint:gosec // a halfword
	for hw := 1; hw < n; hw++ {
		if h := uint16(v >> (16 * hw)); h != 0 { //nolint:gosec // a halfword
			c.w(a64Movk(wide, rd, h, hw))
		}
	}
}

// DetectARM64Info says where DetectARM64 put things, as VAs.
type DetectARM64Info struct {
	Main, Other uint64 // function starts
	CRC         uint64 // the CRC32 table in .rodata
	// Strings are the stack strings main builds, ASCII then UTF-16LE.
	Strings []string
	// Ror13 and FNV are the first instructions (movz) building
	// ror13(LoadLibraryA) in w11 and the FNV-1 64 basis in x12.
	Ror13, FNV uint64
}

// DetectARM64 builds an inert AArch64 ELF64 for the detectors on ARM64:
// main builds "cmd.exe /c whoami" and u"kernel32" on its stack with
// movz/movk and str/strh (wzr for the terminators), builds
// ror13(LoadLibraryA) and the FNV-1 64 offset basis in registers, and
// references the CRC32 table in .rodata through an ADRP pair; a second
// function references the table too. .eh_frame gives both ranges.
// Nothing in it runs.
func DetectARM64() ([]byte, DetectARM64Info) {
	const fsize = 0x100
	text := make([]byte, 2*fsize)
	crc := make([]byte, 1024)
	for i := range 256 {
		c := uint32(i)
		for range 8 {
			if c&1 != 0 {
				c = c>>1 ^ 0xedb88320
			} else {
				c >>= 1
			}
		}
		binary.LittleEndian.PutUint32(crc[4*i:], c)
	}
	opts := func() []Option {
		return []Option{AArch64, ELF64, Section(".text", text), Section(".rodata", crc),
			Functions(Func{Off: 0, Size: fsize}, Func{Off: fsize, Size: fsize})}
	}
	var lay Layout
	first := ELF(append(opts(), Record(&lay))...)
	ts, _ := lay.Section(".text")
	rs, _ := lay.Section(".rodata")
	in := DetectARM64Info{Main: ts.Addr, Other: ts.Addr + fsize, CRC: rs.Addr,
		Strings: []string{"cmd.exe /c whoami", "kernel32"}}
	le := binary.LittleEndian
	c := a64Code{va: in.Main}
	c.w(a64Prologue, a64FrameFP, a64SubSP)
	ascii := []byte("cmd.exe /c whoami")
	c.movConst(true, 8, le.Uint64(ascii[0:]))
	c.w(a64StrX(8, 31, 0))
	c.movConst(true, 9, le.Uint64(ascii[8:]))
	c.w(a64StrX(9, 31, 8))
	c.w(a64Movz(false, 10, uint16(ascii[16]), 0), a64StrhW(10, 31, 16)) // "i\0"
	wide := []byte("k\x00e\x00r\x00n\x00e\x00l\x003\x002\x00")
	c.movConst(true, 8, le.Uint64(wide[0:]))
	c.w(a64StrX(8, 29, 0x10)) // x29 frame: a separate run
	c.movConst(true, 9, le.Uint64(wide[8:]))
	c.w(a64StrX(9, 29, 0x18), a64StrhW(31, 29, 0x20))
	in.Ror13 = c.pc()
	c.movConst(false, 11, 0xec0e4e8e)
	in.FNV = c.pc()
	c.movConst(true, 12, 0xcbf29ce484222325)
	c.w(a64Adrp(13, c.pc(), in.CRC), a64AddLo(13, 13, in.CRC))
	c.w(a64AddSP, a64Epilogue, a64Ret)
	c.pad(fsize)
	copy(text, c.b)
	c = a64Code{va: in.Other}
	c.w(a64Adrp(0, c.pc(), in.CRC), a64AddLo(0, 0, in.CRC), a64LdrW(1, 0, in.CRC), a64Ret)
	c.pad(fsize)
	copy(text[fsize:], c.b)
	data := ELF(append(opts(), Record(&lay))...)
	if len(data) != len(first) {
		panic("gen.DetectARM64: layout moved")
	}
	return data, in
}
