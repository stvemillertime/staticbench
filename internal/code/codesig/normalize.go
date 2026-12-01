package codesig

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"staticbench/internal/code/xref"
	"staticbench/third_party/arm64asm"
)

// Level is how much the normalizer wildcards.
type Level uint8

const (
	// MaskOperands is the plan's default: every displacement,
	// immediate, relative branch target, RIP-relative offset and
	// relocated address. Opcodes and registers are kept.
	MaskOperands Level = iota
	// MaskAddresses wildcards only what moves with the load address or
	// the layout: relative branch targets, RIP-relative offsets, absolute
	// [disp32] and moffs addresses, relocated operands, and an immediate
	// or displacement whose value is a loaded address of the image. Stack
	// offsets, field offsets and constants stay fixed, so the pattern is
	// stricter.
	MaskAddresses
	numLevels
	// MaskFrame is for the instructions that build a string on the stack:
	// every displacement goes (a stack offset
	// moves with the function's locals, an SSE load's with the layout),
	// with what every level wildcards, and the immediates stay: they are
	// the string's characters. It is not one of the levels Next cycles
	// through: a function's signature has no use for it.
	MaskFrame = numLevels
)

var levelNames = [...]string{"operands", "addresses", "frame"}

func (l Level) String() string {
	if int(l) < len(levelNames) {
		return levelNames[l]
	}
	return "level?"
}

// Next cycles l by step, through the levels a code signature has.
func (l Level) Next(step int) Level {
	n := int(numLevels)
	if l >= numLevels {
		return MaskOperands
	}
	return Level(((int(l)+step)%n + n) % n)
}

// ParseLevel reads a Level's name ("" is MaskOperands).
func ParseLevel(s string) (Level, error) {
	switch s {
	case "", "operands":
		return MaskOperands, nil
	case "addresses":
		return MaskAddresses, nil
	case "frame":
		return MaskFrame, nil
	}
	return 0, fmt.Errorf("codesig: unknown masking level %q", s)
}

// Range is a half-open VA range.
type Range struct{ Lo, Hi uint64 }

// Normalizer masks instructions of one architecture.
type Normalizer struct {
	Arch  string // "x86", "x86_64", "arm64" (obj.File.Arch)
	Level Level
	// Refs lists the operand bytes the xref scanners found in [lo, hi):
	// relocated pointers and RIP-relative or absolute operands (Xref.At).
	// They are wildcarded at every level. nil: none.
	Refs func(lo, hi uint64) []Range
	// IsAddr reports whether v is a loaded address of the image;
	// MaskAddresses wildcards a 4- or 8-byte immediate or displacement
	// holding one (an x86 image with no .reloc has no relocation to say
	// so). nil: never.
	IsAddr func(v uint64) bool
}

// Stats counts what a normalization did.
type Stats struct {
	Insts    int // instructions masked
	Invalid  int // bytes that did not decode (wildcarded)
	Fallback int // x86 instructions whose layout could not be confirmed: everything after the opcode wildcarded
}

// Add sums s and o.
func (s *Stats) Add(o Stats) {
	s.Insts += o.Insts
	s.Invalid += o.Invalid
	s.Fallback += o.Fallback
}

// RefsFrom adapts an xref index to Normalizer.Refs: each reference's
// operand bytes, 4 long (disp32, imm32, a 32-bit relocation) or 8 for a
// relocation in x86-64 code (a DIR64 movabs immediate).
func RefsFrom(x *xref.Index) func(lo, hi uint64) []Range {
	if x == nil {
		return nil
	}
	wide := x.Arch == "x86_64" || x.Arch == "arm64"
	return func(lo, hi uint64) []Range {
		refs := x.From(lo, hi)
		if len(refs) == 0 {
			return nil
		}
		out := make([]Range, 0, len(refs))
		for _, r := range refs {
			if x.Arch == "arm64" && r.InCode {
				// The ARM64 pass's references name whole instruction words (the
				// ADD/LDR of an ADRP pair, ADR, BL to a stub); the ARM64
				// normalizer masks their address fields bit by bit, and
				// wildcarding the word would drop the opcode too.
				continue
			}
			n := uint64(4)
			if r.Kind == xref.KindReloc && wide {
				n = 8
			}
			out = append(out, Range{r.At, r.At + n})
		}
		return out
	}
}

// Inst masks the one instruction at the start of b, which sits at va. It
// returns the pattern (its length is the instruction's) and what it did.
// Bytes that do not decode become one wildcarded step (1 byte on x86, 4
// on ARM64).
func (n *Normalizer) Inst(b []byte, va uint64) (Pattern, Stats) {
	var p Pattern
	var st Stats
	switch n.Arch {
	case "x86":
		p, st = n.x86(b, va, 32)
	case "x86_64":
		p, st = n.x86(b, va, 64)
	case "arm64":
		p, st = n.arm64(b, -1)
	default:
		p = fixed(b[:min(len(b), 1)])
		p.wild(0, len(p.Bytes))
		st.Invalid = len(p.Bytes)
	}
	n.maskRefs(p, va)
	return p, st
}

// Linear masks b, which sits at va, as instructions back to back.
func (n *Normalizer) Linear(b []byte, va uint64) (Pattern, Stats) {
	return n.LinearInsts(b, va, nil)
}

// LinearInsts is Linear that also appends to starts, when it is not nil,
// the offset in b of every step it took: the instruction boundaries the
// commonality finder cuts its masked n-grams at.
func (n *Normalizer) LinearInsts(b []byte, va uint64, starts *[]int32) (Pattern, Stats) {
	out := Pattern{Bytes: make([]byte, 0, len(b)), Mask: make([]byte, 0, len(b))}
	var st Stats
	adrp := -1 // ARM64: the register the previous instruction loaded a page into
	for i := 0; i < len(b); {
		var p Pattern
		var s Stats
		if n.Arch == "arm64" {
			p, s, adrp = n.arm64Next(b[i:], adrp)
			n.maskRefs(p, va+uint64(i)) //nolint:gosec // i < len(b)
		} else {
			p, s = n.Inst(b[i:], va+uint64(i)) //nolint:gosec // i < len(b)
		}
		if p.Len() == 0 { // never: Inst always takes a step
			break
		}
		if starts != nil {
			*starts = append(*starts, int32(i)) //nolint:gosec // callers pass at most a few MiB
		}
		out.Append(p)
		st.Add(s)
		i += p.Len()
	}
	return out, st
}

// maskRefs wildcards the bytes of p (at va) the xref index names.
func (n *Normalizer) maskRefs(p Pattern, va uint64) {
	if n.Refs == nil || p.Len() == 0 {
		return
	}
	end := va + uint64(p.Len()) //nolint:gosec // short
	for _, r := range n.Refs(va, end) {
		if r.Hi <= va || r.Lo >= end {
			continue
		}
		lo, hi := max(r.Lo, va)-va, min(r.Hi, end)-va
		p.wild(int(lo), int(hi)) //nolint:gosec // < 16
	}
}

// --- x86 ---

// decodeX86 is x86asm.Decode under a guard: x/arch must never take the
// process down on hostile bytes.
func decodeX86(b []byte, mode int) (xi x86asm.Inst, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("codesig: x86 decoder panicked: %v", r)
		}
	}()
	return x86asm.Decode(b, mode)
}

func (n *Normalizer) x86(b []byte, va uint64, mode int) (Pattern, Stats) {
	_ = va
	b = b[:min(len(b), 15)]
	if len(b) == 0 {
		return Pattern{}, Stats{}
	}
	if len(b) >= 4 && b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E && (b[3] == 0xFA || b[3] == 0xFB) {
		return fixed(b[:4]), Stats{Insts: 1} // endbr64 / endbr32, which x86asm does not know
	}
	xi, err := decodeX86(b, mode)
	if err != nil || xi.Len <= 0 || xi.Len > len(b) || xi.Op == 0 {
		p := fixed(b[:1])
		p.wild(0, 1)
		return p, Stats{Invalid: 1}
	}
	b = b[:xi.Len]
	p := fixed(b)
	st := Stats{Insts: 1}
	lay, ok := layoutX86(b, mode)
	if ok {
		ok = lay.agrees(&xi, b)
	}
	if !ok {
		st.Fallback = 1
		p.wild(max(lay.opEnd, 1), len(b))
		return p, st
	}
	if xi.PCRel > 0 { // a relative branch target or a RIP-relative displacement
		p.wild(xi.PCRelOff, xi.PCRelOff+xi.PCRel)
	}
	switch n.Level {
	case MaskOperands:
		p.wild(lay.dispOff, lay.dispOff+lay.dispLen)
		if !lay.immOpcode {
			p.wild(lay.immOff, lay.immOff+lay.immLen)
		}
	case MaskFrame:
		p.wild(lay.dispOff, lay.dispOff+lay.dispLen)
		if lay.modrm < 0 && lay.immLen > 0 && lay.addrTail {
			p.wild(lay.immOff, lay.immOff+lay.immLen) // moffs, far pointers
		}
		// An immediate that is an address of the image (mov edi, offset
		// fmt, between the stores) moves with the layout. One whose bytes
		// all read as text is taken for the string's characters: u"X@" is
		// 0x00400058, an address of many a 32-bit image.
		if imm := b[lay.immOff : lay.immOff+lay.immLen]; n.IsAddr != nil && !lay.immOpcode && lay.immLen >= 4 &&
			!texty(imm) && n.IsAddr(le(imm)) {
			p.wild(lay.immOff, lay.immOff+lay.immLen)
		}
	case MaskAddresses:
		if lay.modrm < 0 && lay.immLen > 0 && lay.addrTail {
			p.wild(lay.immOff, lay.immOff+lay.immLen) // moffs, far pointers
		}
		if lay.dispLen == 4 && absMem(&xi) {
			p.wild(lay.dispOff, lay.dispOff+4)
		}
		if n.IsAddr != nil {
			if lay.dispLen >= 4 && n.IsAddr(le(b[lay.dispOff:lay.dispOff+lay.dispLen])) {
				p.wild(lay.dispOff, lay.dispOff+lay.dispLen)
			}
			if !lay.immOpcode && lay.immLen >= 4 && n.IsAddr(le(b[lay.immOff:lay.immOff+lay.immLen])) {
				p.wild(lay.immOff, lay.immOff+lay.immLen)
			}
		}
	}
	return p, st
}

// texty reports whether every byte of b is printable ASCII or zero: the
// immediate of a store that writes a string's characters, narrow or wide.
func texty(b []byte) bool {
	for _, c := range b {
		if c != 0 && (c < 0x20 || c > 0x7E) {
			return false
		}
	}
	return true
}

// absMem reports whether xi has a memory operand with no base and no
// index: an absolute [disp32].
func absMem(xi *x86asm.Inst) bool {
	for _, a := range xi.Args {
		if a == nil {
			break
		}
		if m, ok := a.(x86asm.Mem); ok && m.Base == 0 && m.Index == 0 {
			return true
		}
	}
	return false
}

// le reads up to 8 little-endian bytes, zero-extended.
func le(b []byte) uint64 {
	var buf [8]byte
	copy(buf[:], b)
	return binary.LittleEndian.Uint64(buf[:])
}

// x86Layout is where the fields of one encoded instruction are.
type x86Layout struct {
	opEnd            int // just past the opcode bytes (prefixes, escapes, opcode)
	modrm            int // index of the ModRM byte, or -1
	dispOff, dispLen int
	// immOff, immLen is everything after the displacement: immediates,
	// a rel8/rel32 branch target, a moffs address or a far pointer.
	immOff, immLen int
	// immOpcode is set when the trailing byte is an opcode (3DNow!).
	immOpcode bool
	// addrTail is set when the trailing bytes are an address (moffs
	// A0–A3, far call/jmp 9A/EA).
	addrTail bool
	addr16   bool // 16-bit addressing (a 67 prefix in 32-bit mode)
}

// layoutX86 finds the fields of the n-byte instruction b (n from
// x86asm): legacy prefixes, REX, VEX/EVEX, the opcode map, ModRM, SIB
// and the displacement; what is left is the immediate. ok is false when
// the bytes run out.
func layoutX86(b []byte, mode int) (x86Layout, bool) {
	l := x86Layout{modrm: -1}
	n := len(b)
	i := 0
	addr := mode
	at := func(k int) (byte, bool) {
		if k < n {
			return b[k], true
		}
		return 0, false
	}
prefixes:
	for i < n {
		switch c := b[i]; {
		case c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65 || c == 0x66:
			i++
		case c == 0x67:
			if mode == 64 {
				addr = 32
			} else {
				addr = 16
			}
			i++
		case mode == 64 && c&0xF0 == 0x40:
			i++
		default:
			break prefixes
		}
	}
	c, ok := at(i)
	if !ok {
		return l, false
	}
	hasModRM := false
	vexLike := func() bool { // C4/C5/62 are VEX/EVEX in 64-bit mode, or when the next byte's mod is 11
		nx, ok := at(i + 1)
		return ok && (mode == 64 || nx>>6 == 3)
	}
	switch {
	case c == 0xC5 && vexLike():
		op, ok := at(i + 2)
		if !ok {
			return l, false
		}
		i += 3
		hasModRM = op != 0x77 // vzeroupper / vzeroall
	case c == 0xC4 && vexLike():
		p1, ok1 := at(i + 1)
		op, ok2 := at(i + 3)
		if !ok1 || !ok2 {
			return l, false
		}
		i += 4
		hasModRM = !(p1&0x1F == 1 && op == 0x77)
	case c == 0x62 && vexLike():
		i += 5 // 62, P0, P1, P2, opcode
		hasModRM = true
	case c == 0x0F:
		c2, ok := at(i + 1)
		if !ok {
			return l, false
		}
		switch c2 {
		case 0x38, 0x3A:
			i += 3
			hasModRM = true
		case 0x0F: // 3DNow!: ModRM, then the opcode as a trailing byte
			i += 2
			hasModRM = true
			l.immOpcode = true
		default:
			i += 2
			hasModRM = twoByteModRM[c2]
		}
	default:
		i++
		hasModRM = oneByteModRM[c]
		l.addrTail = (c >= 0xA0 && c <= 0xA3) || c == 0x9A || c == 0xEA
	}
	l.opEnd = min(i, n)
	if i > n {
		return l, false
	}
	if hasModRM {
		m, ok := at(i)
		if !ok {
			return l, false
		}
		l.modrm = i
		i++
		mod, rm := m>>6, m&7
		if addr == 16 {
			l.addr16 = true
			switch {
			case mod == 0 && rm == 6, mod == 2:
				l.dispLen = 2
			case mod == 1:
				l.dispLen = 1
			}
		} else {
			if mod != 3 && rm == 4 {
				sib, ok := at(i)
				if !ok {
					return l, false
				}
				i++
				if mod == 0 && sib&7 == 5 {
					l.dispLen = 4
				}
			}
			switch {
			case mod == 0 && rm == 5:
				l.dispLen = 4
			case mod == 1:
				l.dispLen = 1
			case mod == 2:
				l.dispLen = 4
			}
		}
		l.dispOff = i
		i += l.dispLen
	}
	if i > n {
		return l, false
	}
	l.immOff, l.immLen = i, n-i
	if l.immOpcode && l.immLen != 1 {
		return l, false
	}
	return l, true
}

// agrees checks the layout against what x86asm decoded, so a gap in the
// opcode tables never masks the wrong bytes: the PC-relative field must
// be the displacement or the tail, a memory operand's displacement must
// be the bytes at the displacement (a moffs address the tail's), and a
// tail must hold an immediate, a branch target or an address.
func (l x86Layout) agrees(xi *x86asm.Inst, b []byte) bool {
	if xi.PCRel > 0 {
		inDisp := xi.PCRelOff == l.dispOff && xi.PCRel == l.dispLen && l.dispLen > 0
		inTail := xi.PCRelOff == l.immOff && xi.PCRel == l.immLen
		if !inDisp && !inTail {
			return false
		}
	}
	var imms []int64
	rel, mem := false, false
	evex := l.opEnd >= 5 && b[l.opEnd-5] == 0x62
	for _, a := range xi.Args {
		if a == nil {
			break
		}
		switch a := a.(type) {
		case x86asm.Imm:
			imms = append(imms, int64(a))
		case x86asm.Rel:
			rel = true
		case x86asm.Mem:
			mem = true
			switch {
			case l.modrm < 0: // moffs: the address is the tail
				if l.immLen == 0 || truncEq(uint64(a.Disp), le(b[l.immOff:]), l.immLen) { //nolint:gosec // two's complement
					break
				}
				return false
			case l.dispLen == 0:
				if a.Disp != 0 {
					return false
				}
			case evex && l.dispLen == 1: // disp8*N: the byte is scaled
			default:
				if !truncEq(uint64(a.Disp), le(b[l.dispOff:l.dispOff+l.dispLen]), l.dispLen) { //nolint:gosec // two's complement
					return false
				}
			}
		}
	}
	if l.immLen > 0 && !l.immOpcode {
		switch {
		case rel || (mem && l.modrm < 0) || l.addrTail:
		case len(imms) == 1:
			if !truncEq(uint64(imms[0]), le(b[l.immOff:]), l.immLen) { //nolint:gosec // two's complement
				return false
			}
		case len(imms) == 0:
			return false // trailing bytes nothing accounts for
		}
	}
	return true
}

// truncEq compares the low n bytes of a and b.
func truncEq(a, b uint64, n int) bool {
	if n >= 8 {
		return a == b
	}
	m := uint64(1)<<(8*uint(n)) - 1 //nolint:gosec // n < 8
	return a&m == b&m
}

// oneByteModRM and twoByteModRM say which opcodes take a ModRM byte.
var oneByteModRM, twoByteModRM [256]bool

func init() {
	set := func(t *[256]bool, lo, hi int) {
		for i := lo; i <= hi; i++ {
			t[i] = true
		}
	}
	for _, base := range []int{0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38} {
		set(&oneByteModRM, base, base+3) // ALU r/m forms
	}
	for _, op := range []int{0x62, 0x63, 0x69, 0x6B, 0xC0, 0xC1, 0xC4, 0xC5, 0xC6, 0xC7, 0xF6, 0xF7, 0xFE, 0xFF} {
		oneByteModRM[op] = true
	}
	set(&oneByteModRM, 0x80, 0x8F)
	set(&oneByteModRM, 0xD0, 0xD3)
	set(&oneByteModRM, 0xD8, 0xDF)

	set(&twoByteModRM, 0x00, 0xFF)
	for _, op := range []int{0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0E, 0x39, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
		0x77, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA} {
		twoByteModRM[op] = false
	}
	for op := 0x30; op <= 0x37; op++ {
		twoByteModRM[op] = false
	}
	for op := 0x80; op <= 0x8F; op++ {
		twoByteModRM[op] = false
	}
	for op := 0xC8; op <= 0xCF; op++ {
		twoByteModRM[op] = false
	}
}

// --- ARM64 ---

// decodeARM64 reports whether w decodes, under a guard.
func decodeARM64(b []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	_, err := arm64asm.Decode(b)
	return err == nil
}

// ARM64 field masks.
const (
	bitsImm26 = 0x03FFFFFF
	bitsImm19 = 0x00FFFFE0 // [23:5]
	bitsImm14 = 0x0007FFE0 // [18:5]
	bitsADR   = 0x60FFFFE0 // immlo [30:29], immhi [23:5]
	bitsImm12 = 0x003FFC00 // [21:10]
	bitsLogic = 0x007FFC00 // N:immr:imms [22:10]
	bitsImm16 = 0x001FFFE0 // [20:5]
	bitsImm9  = 0x001FF000 // [20:12]
	bitsImm7  = 0x003F8000 // [21:15]
)

func (n *Normalizer) arm64(b []byte, adrp int) (Pattern, Stats) {
	p, st, _ := n.arm64Next(b, adrp)
	return p, st
}

// arm64Next masks one ARM64 instruction; adrp is the register an ADRP
// just before it loaded a page address into (-1: none), so the low 12
// bits an ADD or LDR adds to it are masked as an address too. It returns
// the register this instruction leaves holding a page, for the next.
func (n *Normalizer) arm64Next(b []byte, adrp int) (Pattern, Stats, int) {
	if len(b) < 4 {
		p := fixed(b)
		p.wild(0, len(b))
		return p, Stats{Invalid: len(b)}, -1
	}
	b = b[:4]
	p := fixed(b)
	if !decodeARM64(b) {
		p.wild(0, 4)
		return p, Stats{Invalid: 4}, -1
	}
	w := binary.LittleEndian.Uint32(b)
	var m uint32
	next := -1
	rd, rn := int(w&0x1F), int(w>>5&0x1F)
	switch {
	case w&0x7C000000 == 0x14000000: // B, BL
		m = bitsImm26
	case w&0xFF000010 == 0x54000000, w&0x7E000000 == 0x34000000, w&0x3B000000 == 0x18000000: // B.cond, CBZ/CBNZ, LDR literal
		m = bitsImm19
	case w&0x7E000000 == 0x36000000: // TBZ/TBNZ
		m = bitsImm14
	case w&0x1F000000 == 0x10000000: // ADR, ADRP
		m = bitsADR
		if w&0x80000000 != 0 {
			next = rd
		}
	case w&0x1F800000 == 0x11000000: // ADD/SUB immediate
		if n.Level == MaskOperands || rn == adrp {
			m = bitsImm12
		}
	case w&0x3B000000 == 0x39000000: // LDR/STR unsigned offset
		if n.Level != MaskAddresses || rn == adrp {
			m = bitsImm12
		}
	case n.Level == MaskAddresses:
	case w&0x1F800000 == 0x12000000: // logical immediate
		if n.Level == MaskOperands {
			m = bitsLogic
		}
	case w&0x1F800000 == 0x12800000: // MOVN/MOVZ/MOVK
		if n.Level == MaskOperands {
			m = bitsImm16
		}
	case w&0x3B200000 == 0x38000000 && w>>10&3 != 2: // LDR/STR unscaled, pre- and post-index (imm9)
		m = bitsImm9
	case w&0x3A000000 == 0x28000000: // LDP/STP
		m = bitsImm7
	}
	for k := range 4 {
		p.clear(k, byte(m>>(8*k)&0xFF)) //nolint:gosec // masked to a byte
	}
	return p, Stats{Insts: 1}, next
}
