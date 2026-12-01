package codesig

import (
	"encoding/binary"

	"golang.org/x/arch/x86/x86asm"
)

// BuildPattern masks b, the instructions that build a string on the
// stack (they sit at va), for a rule that is to match the next build too.
// It is Linear at MaskFrame, whatever n's
// level: the displacements, the PC-relative offsets and the referenced
// addresses are wildcarded and the immediates, which hold the string's
// characters, are kept. An instruction that takes no part in building
// (the run's stores may have others between them) is wildcarded whole,
// so Hex writes it as a jump.
//
// The registers, the order of the stores and their widths stay this
// build's: a pattern loose in those has no atom left for a string built
// a byte at a time.
func (n *Normalizer) BuildPattern(b []byte, va uint64) (Pattern, Stats) {
	fn := *n
	fn.Level = MaskFrame
	out := Pattern{Bytes: make([]byte, 0, len(b)), Mask: make([]byte, 0, len(b))}
	var st Stats
	adrp := -1
	for i := 0; i < len(b); {
		var p Pattern
		var s Stats
		at := va + uint64(i) //nolint:gosec // i < len(b)
		keep := false
		switch fn.Arch {
		case "arm64":
			p, s, adrp = fn.arm64Next(b[i:], adrp)
			fn.maskRefs(p, at)
			keep = s.Insts == 1 && buildsARM64(binary.LittleEndian.Uint32(b[i:]))
		case "x86":
			p, s = fn.Inst(b[i:], at)
			keep = s.Insts == 1 && buildsX86(b[i:], 32)
		case "x86_64":
			p, s = fn.Inst(b[i:], at)
			keep = s.Insts == 1 && buildsX86(b[i:], 64)
		default:
			p, s = fn.Inst(b[i:], at)
		}
		if p.Len() == 0 { // never: every step takes a byte
			break
		}
		if !keep {
			p.wild(0, p.Len())
		}
		out.Append(p)
		st.Add(s)
		i += p.Len()
	}
	return out, st
}

// buildsX86 reports whether the instruction at the start of b is one a
// stack string is built with: a mov to memory off the stack or frame
// pointer (of an immediate or a register), a mov of an immediate into a
// register, or an SSE move or XOR (the load of a string's bytes from the
// file's data, its key, the store).
func buildsX86(b []byte, mode int) bool {
	xi, err := decodeX86(b[:min(len(b), 15)], mode)
	if err != nil || xi.Len <= 0 {
		return false
	}
	switch xi.Op {
	case x86asm.MOVDQA, x86asm.MOVDQU, x86asm.MOVAPS, x86asm.MOVUPS, x86asm.MOVAPD, x86asm.MOVUPD,
		x86asm.MOVSD_XMM, x86asm.MOVQ, x86asm.PXOR, x86asm.XORPS, x86asm.XORPD:
		return true
	case x86asm.MOV:
	default:
		return false
	}
	switch dst := xi.Args[0].(type) {
	case x86asm.Mem:
		if dst.Index != 0 {
			return false
		}
		switch dst.Base {
		case x86asm.SP, x86asm.ESP, x86asm.RSP, x86asm.BP, x86asm.EBP, x86asm.RBP:
		default:
			return false
		}
		switch xi.Args[1].(type) {
		case x86asm.Imm, x86asm.Reg:
			return true
		}
	case x86asm.Reg:
		_, imm := xi.Args[1].(x86asm.Imm)
		return imm
	}
	return false
}

// buildsARM64 is buildsX86 for the instruction word w: MOVZ, MOVN and
// MOVK, a mov of a logical immediate (ORR off the zero register), and a
// store (STR, STUR, STRB, STRH, STP; not a load, not SIMD) off sp or x29.
func buildsARM64(w uint32) bool {
	rn := int(w >> 5 & 0x1F)
	frame := rn == 31 || rn == 29
	switch {
	case w&0x1F800000 == 0x12800000: // MOVN/MOVZ/MOVK
		return true
	case w&0x7F800000 == 0x32000000: // ORR immediate
		return rn == 31
	case w&0x3F000000 == 0x39000000, w&0x3F200000 == 0x38000000: // STR/LDR, unsigned offset or imm9
		return frame && w>>22&3 == 0
	case w&0x3E000000 == 0x28000000: // STP/LDP
		return frame && w>>22&1 == 0
	}
	return false
}
