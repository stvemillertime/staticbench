// Package a64 decodes the handful of AArch64 encodings the code scanners
// need, by bit pattern and without x/arch: the page-plus-offset address
// pairs (ADRP + ADD/LDR/STR), ADR, LDR (literal), the direct
// branches, BR, and the MOVZ/MOVN/MOVK runs that build constants in a
// register (stack strings and immediates on ARM64).
//
// Every function takes one little-endian instruction word (AArch64
// instructions are little-endian even in a big-endian image) and never
// panics. The x/arch decoder is ~5 MB/s with its syntax formatting;
// these checks are a mask and a compare each, so a
// whole-section pass stays inside the xref budget.
package a64

import "encoding/binary"

// Word reads the instruction at b[0:4]; ok is false when b is short.
func Word(b []byte) (uint32, bool) {
	if len(b) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

func sext(v uint64, bits uint) int64 {
	s := 64 - bits
	return int64(v<<s) >> s //nolint:gosec // two's complement by design
}

// Rd is bits 0..4: the destination (or, for a load/store, Rt).
func Rd(w uint32) int { return int(w & 31) }

// Rn is bits 5..9: the base or first source register.
func Rn(w uint32) int { return int(w >> 5 & 31) }

// ADRP decodes ADRP Xd, page: the page address it puts in Xd for an
// instruction at pc.
func ADRP(w uint32, pc uint64) (rd int, page uint64, ok bool) {
	if w&0x9f000000 != 0x90000000 {
		return 0, 0, false
	}
	imm := uint64(w>>29&3) | uint64(w>>5&0x7ffff)<<2
	return Rd(w), pc&^0xfff + uint64(sext(imm, 21)<<12), true //nolint:gosec // wraps like the CPU
}

// ADR decodes ADR Xd, label.
func ADR(w uint32, pc uint64) (rd int, to uint64, ok bool) {
	if w&0x9f000000 != 0x10000000 {
		return 0, 0, false
	}
	imm := uint64(w>>29&3) | uint64(w>>5&0x7ffff)<<2
	return Rd(w), pc + uint64(sext(imm, 21)), true //nolint:gosec // wraps like the CPU
}

// AddImm decodes ADD (immediate), 32- or 64-bit, not setting flags:
// Rd = Rn + imm (imm already shifted by LSL #12 when the encoding says
// so).
func AddImm(w uint32) (rd, rn int, imm uint64, ok bool) {
	if w&0x7f800000 != 0x11000000 {
		return 0, 0, 0, false
	}
	imm = uint64(w >> 10 & 0xfff)
	if w>>22&1 == 1 {
		imm <<= 12
	}
	return Rd(w), Rn(w), imm, true
}

// MemOp is what a load/store does.
type MemOp uint8

const (
	Load MemOp = iota
	Store
	Prefetch
)

// LdSt is one decoded load or store with an immediate offset.
type LdSt struct {
	Rt, Rn int
	Off    int64 // byte offset from Rn
	Size   int   // bytes moved per register (1, 2, 4, 8, 16)
	Op     MemOp
	SIMD   bool // a SIMD&FP register (Rt is a V register)
	Pair   bool // LDP/STP: Rt2 is the second register
	Rt2    int
	// Writeback is set for pre- and post-indexed forms (Rn changes).
	Writeback bool
	// Post is set for a post-indexed form: the access uses Rn, not
	// Rn+Off.
	Post bool
}

// LdStUimm decodes LDR/STR (unsigned immediate) of any size, integer or
// SIMD: [Xn, #imm12 << size].
func LdStUimm(w uint32) (LdSt, bool) {
	if w&0x3b000000 != 0x39000000 {
		return LdSt{}, false
	}
	size := int(w >> 30)
	simd := w>>26&1 == 1
	opc := w >> 22 & 3
	scale := size
	if simd && opc&2 != 0 {
		if size != 0 {
			return LdSt{}, false // unallocated
		}
		scale = 4 // the 128-bit Q form
	}
	l := LdSt{Rt: Rd(w), Rn: Rn(w), Off: int64(w>>10&0xfff) << scale, Size: 1 << scale, SIMD: simd}
	switch {
	case opc == 0:
		l.Op = Store
	case !simd && size == 3 && opc == 2:
		l.Op = Prefetch
	case simd && opc == 2:
		l.Op = Store // STR Qt
	default:
		l.Op = Load
	}
	return l, true
}

// LdStImm9 decodes the unscaled (STUR/LDUR), pre-indexed and
// post-indexed forms with a signed 9-bit offset, integer or SIMD.
func LdStImm9(w uint32) (LdSt, bool) {
	if w&0x3b200000 != 0x38000000 {
		return LdSt{}, false
	}
	mode := w >> 10 & 3
	if mode == 2 { // unprivileged LDTR/STTR: same shape, treat as unscaled
		mode = 0
	}
	size := int(w >> 30)
	simd := w>>26&1 == 1
	opc := w >> 22 & 3
	scale := size
	if simd && opc&2 != 0 {
		if size != 0 {
			return LdSt{}, false
		}
		scale = 4
	}
	l := LdSt{Rt: Rd(w), Rn: Rn(w), Off: sext(uint64(w>>12&0x1ff), 9), Size: 1 << scale, SIMD: simd}
	switch {
	case opc == 0, simd && opc == 2:
		l.Op = Store
	case !simd && size == 3 && opc == 2:
		l.Op = Prefetch
	default:
		l.Op = Load
	}
	l.Writeback = mode == 1 || mode == 3
	l.Post = mode == 1
	return l, true
}

// LdStPair decodes LDP/STP (signed offset, pre- and post-indexed),
// integer or SIMD, 32- or 64-bit (and 128-bit SIMD).
func LdStPair(w uint32) (LdSt, bool) {
	if w&0x3a000000 != 0x28000000 {
		return LdSt{}, false
	}
	mode := w >> 23 & 3
	if mode == 0 { // no-allocate pair (STNP/LDNP): same layout as offset
		mode = 2
	}
	simd := w>>26&1 == 1
	opc := w >> 30
	var scale int
	switch {
	case simd:
		if opc == 3 {
			return LdSt{}, false
		}
		scale = 2 + int(opc)
	case opc == 0:
		scale = 2
	case opc == 2:
		scale = 3
	case opc == 1: // LDPSW / STGP
		scale = 2
	default:
		return LdSt{}, false
	}
	l := LdSt{Rt: Rd(w), Rn: Rn(w), Rt2: int(w >> 10 & 31), Pair: true, SIMD: simd,
		Off: sext(uint64(w>>15&0x7f), 7) << scale, Size: 1 << scale}
	if w>>22&1 == 0 {
		l.Op = Store
	}
	l.Writeback = mode == 1 || mode == 3
	l.Post = mode == 1
	return l, true
}

// LdrLit decodes LDR (literal): Rt is loaded from pc+imm19*4.
func LdrLit(w uint32, pc uint64) (rt int, to uint64, simd bool, ok bool) {
	if w&0x3b000000 != 0x18000000 {
		return 0, 0, false, false
	}
	off := sext(uint64(w>>5&0x7ffff), 19) * 4
	return Rd(w), pc + uint64(off), w>>26&1 == 1, true //nolint:gosec // wraps like the CPU
}

// Branch decodes B and BL: the target of an instruction at pc.
func Branch(w uint32, pc uint64) (to uint64, link bool, ok bool) {
	if w&0x7c000000 != 0x14000000 {
		return 0, false, false
	}
	off := sext(uint64(w&0x3ffffff), 26) * 4
	return pc + uint64(off), w>>31 == 1, true //nolint:gosec // wraps like the CPU
}

// BR decodes BR Xn (and BRAA/BRAB-style authenticated forms, which keep
// Rn in the same place): an indirect jump through Xn.
func BR(w uint32) (rn int, ok bool) {
	switch {
	case w&0xfffffc1f == 0xd61f0000: // br xn
		return Rn(w), true
	case w&0xfefff800 == 0xd61f0800: // braa/brab/braaz/brabz
		return Rn(w), true
	}
	return 0, false
}

// Ends reports whether w ends straight-line flow: B, BR, RET, ERET, BRK,
// HLT, UDF and the authenticated returns. A pair tracker stops there.
func Ends(w uint32) bool {
	switch {
	case w&0xfc000000 == 0x14000000: // b
		return true
	case w&0xfe1f0000 == 0xd61f0000: // br, blr, ret, eret, drps and their authenticated forms
		return w>>21&0xf != 1 // blr returns here
	case w&0xffe0001f == 0xd4200000, w&0xffe0001f == 0xd4400000: // brk, hlt
		return true
	case w>>16 == 0: // udf
		return true
	}
	return false
}

// Call reports whether w is BL or BLR (a call that clobbers x0..x18 and
// x30 on return).
func Call(w uint32) bool {
	return w&0xfc000000 == 0x94000000 || w&0xfffffc1f == 0xd63f0000 || w&0xfefff800 == 0xd63f0800
}

// Writes reports whether w may write general register r, conservatively:
// most instruction classes put their destination in bits 0..4, so any
// instruction that is not a store, a branch or a compare and has r there
// is taken as a write. Loads also write Rt2 for a pair and Rn on
// writeback. A false positive only ends an address pair early; a false
// negative would pair an ADRP with an unrelated offset, so this errs
// toward true.
func Writes(w uint32, r int) bool {
	if l, ok := ldst(w); ok {
		if l.Writeback && l.Rn == r {
			return true
		}
		if l.Op != Load || l.SIMD {
			return false
		}
		return l.Rt == r || (l.Pair && l.Rt2 == r)
	}
	switch {
	case w&0x7c000000 == 0x14000000: // b, bl (bl writes x30)
		return w>>31 == 1 && r == 30
	case w&0xff000010 == 0x54000000, w&0x7e000000 == 0x34000000, w&0x7e000000 == 0x36000000: // b.cond, cbz/cbnz, tbz/tbnz
		return false
	case w&0xfe000000 == 0xd6000000: // br, blr, ret, eret
		return w>>21&0xf == 1 && r == 30 // blr writes x30
	case w == 0xd503201f: // nop
		return false
	case w&0xfffff01f == 0xd503201f: // hints (nop, yield, bti, paciasp, …)
		return false
	case w&0xff00001f == 0x7100001f, w&0xff00001f == 0xf100001f: // cmp (subs xzr, imm)
		return false
	case w&0x7f20001f == 0x6b00001f, w&0x7f20001f == 0x6b20001f: // cmp (shifted, extended)
		return false
	case w&0x7f20001f == 0x6a00001f: // tst
		return false
	}
	return Rd(w) == r
}

// ldst decodes any of the load/store forms with an immediate or register
// offset that Writes needs to tell apart from data processing.
func ldst(w uint32) (LdSt, bool) {
	if l, ok := LdStUimm(w); ok {
		return l, true
	}
	if l, ok := LdStImm9(w); ok {
		return l, true
	}
	if l, ok := LdStPair(w); ok {
		return l, true
	}
	if _, _, simd, ok := LdrLit(w, 0); ok {
		return LdSt{Rt: Rd(w), Rn: -1, Op: Load, SIMD: simd}, true
	}
	if w&0x3b200c00 == 0x38200800 { // register offset
		opc := w >> 22 & 3
		simd := w>>26&1 == 1
		op := Load
		if opc == 0 || simd && opc == 2 {
			op = Store
		}
		return LdSt{Rt: Rd(w), Rn: Rn(w), Op: op, SIMD: simd}, true
	}
	return LdSt{}, false
}

// Mov is one MOVZ/MOVN/MOVK (or ORR Rd, ZR, #imm and MOV Rd, Rm from
// ZR) seen by a Tracker.
type Mov struct {
	Rd   int
	Wide bool // 64-bit
	Keep bool // MOVK: other bits kept
	Val  uint64
	Mask uint64 // the bits this instruction sets
}

// MovWide decodes MOVZ, MOVN and MOVK.
func MovWide(w uint32) (Mov, bool) {
	if w&0x1f800000 != 0x12800000 {
		return Mov{}, false
	}
	sf := w>>31 == 1
	opc := w >> 29 & 3
	hw := uint(w >> 21 & 3)
	if !sf && hw > 1 {
		return Mov{}, false
	}
	imm := uint64(w>>5&0xffff) << (16 * hw)
	m := Mov{Rd: Rd(w), Wide: sf, Val: imm, Mask: 0xffff << (16 * hw)}
	switch opc {
	case 0: // movn
		m.Val, m.Mask = ^imm, ^uint64(0)
	case 2: // movz
		m.Mask = ^uint64(0)
	case 3: // movk
		m.Keep = true
	default:
		return Mov{}, false
	}
	if !sf {
		m.Val &= 0xffffffff
		m.Mask &= 0xffffffff
	}
	return m, true
}

// Tracker follows the constants MOVZ/MOVN/MOVK build in the general
// registers over a straight run of instructions. A register's value is
// known from its MOVZ/MOVN until something else writes it; each MOVK
// updates it. Steps counts the instructions that built it, so a caller
// can tell a constant built in two or more halves (a hash, two string
// bytes per halfword) from a lone small immediate.
type Tracker struct {
	val   [32]uint64
	steps [32]uint8
	start [32]int // index (in instructions) of the MOVZ/MOVN that began it
	known uint32  // bit r: register r holds a known constant
}

// Mask is the set of registers holding a known constant (bit r).
func (t *Tracker) Mask() uint32 { return t.known }

// Reset forgets every register (a call, a branch target).
func (t *Tracker) Reset() { t.known = 0 }

// Known returns register r's value, how many instructions built it, and
// the instruction index the build began at. Register 31 is the zero
// register (value 0, never built).
func (t *Tracker) Known(r int) (val uint64, steps int, start int, ok bool) {
	if r == 31 {
		return 0, 0, -1, true
	}
	if r < 0 || r > 30 || t.known&(1<<r) == 0 {
		return 0, 0, 0, false
	}
	return t.val[r], int(t.steps[r]), t.start[r], true
}

// Step feeds instruction w (the i-th of the run) to the tracker. It
// reports the Mov it decoded, if any.
func (t *Tracker) Step(w uint32, i int) (Mov, bool) {
	if m, ok := MovWide(w); ok && m.Rd != 31 {
		r := m.Rd
		switch {
		case !m.Keep:
			t.val[r], t.steps[r], t.start[r] = m.Val, 1, i
			t.known |= 1 << r
		case t.known&(1<<r) != 0:
			v := t.val[r]&^m.Mask | m.Val
			if !m.Wide {
				v &= 0xffffffff
			}
			t.val[r] = v
			if t.steps[r] < 255 {
				t.steps[r]++
			}
		}
		return m, true
	}
	if Call(w) {
		// x0..x18 and x30 are caller-saved.
		t.known &= 0x3ff80000 // x19..x29 survive
		return Mov{}, false
	}
	for r := range 31 {
		if t.known&(1<<r) != 0 && Writes(w, r) {
			t.known &^= 1 << r
		}
	}
	return Mov{}, false
}
