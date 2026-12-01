package disasm

import (
	"encoding/binary"

	"golang.org/x/arch/ppc64/ppc64asm"
)

// Power: "ppc" (32-bit, big-endian), "ppc64" (big-endian) and
// "ppc64le" through x/arch's ppc64asm, which decodes the 32-bit
// instructions too. The key for a little-endian ppc64 image is "ppc64le"
// (see Key): obj.File.Arch says "ppc64" for both byte orders.
func init() {
	Register("ppc", func() Decoder { return ppcDec{arch: "ppc", order: binary.BigEndian} })
	Register("ppc64", func() Decoder { return ppcDec{arch: "ppc64", order: binary.BigEndian} })
	Register("ppc64le", func() Decoder { return ppcDec{arch: "ppc64le", order: binary.LittleEndian} })
}

type ppcDec struct {
	arch  string
	order binary.ByteOrder
}

func (d ppcDec) Arch() string { return d.arch }
func (ppcDec) Step() int      { return 4 }

// MaxLen is 8: Power10 prefixed instructions are two words.
func (ppcDec) MaxLen() int { return 8 }

func isPPCReg(s string) bool {
	switch s {
	case "lr", "ctr", "xer":
		return true
	}
	return regLike(s, "r", "f", "v", "vs", "cr", "a")
}

// boAlways is the BO bits that make a conditional branch unconditional
// (1z1zz: ignore CTR and the condition).
func boAlways(a ppc64asm.Arg) bool {
	bo, ok := a.(ppc64asm.Imm)
	return ok && bo&0x14 == 0x14
}

func (d ppcDec) Decode(src []byte, addr uint64) (Inst, error) {
	if len(src) < 4 {
		return invalid(addr, 4), ErrTruncated
	}
	pi, err := ppc64asm.Decode(src, d.order)
	if err != nil || pi.Op == 0 || pi.Len < 4 {
		if err == nil && len(src) < 8 && pi.Len > len(src) {
			return invalid(addr, 4), ErrTruncated
		}
		// A prefix word with its suffix cut off decodes as an error;
		// tell it apart by retrying with room for the suffix.
		if len(src) < 8 {
			pad := append(append([]byte(nil), src...), make([]byte, 8-len(src))...)
			if p2, e2 := ppc64asm.Decode(pad, d.order); e2 == nil && p2.Op != 0 && p2.Len > len(src) {
				return invalid(addr, 4), ErrTruncated
			}
		}
		return invalid(addr, 4), ErrInvalid
	}
	inst := Inst{Addr: addr, Len: pi.Len}
	inst.Mnemonic, inst.Operands = gnuSplit(ppc64asm.GNUSyntax(pi, addr), isPPCReg)

	var target uint64
	has := false
	for _, a := range pi.Args {
		switch a := a.(type) {
		case ppc64asm.PCRel:
			target, has = addr+uint64(int64(a)), true //nolint:gosec // two's complement
		case ppc64asm.Label:
			target, has = uint64(a), true
		}
	}
	switch pi.Op {
	case ppc64asm.B, ppc64asm.BA:
		inst.Flow = Jump
	case ppc64asm.BL, ppc64asm.BLA:
		inst.Flow = Call
	case ppc64asm.BC, ppc64asm.BCA:
		inst.Flow = CondJump
		if boAlways(pi.Args[0]) {
			inst.Flow = Jump
		}
	case ppc64asm.BCL, ppc64asm.BCLA:
		inst.Flow = Call
	case ppc64asm.BCLR:
		// blr returns; a conditional return (beqlr) may fall through,
		// which is how recursive descent must read it.
		if boAlways(pi.Args[0]) {
			inst.Flow = Return
		}
	case ppc64asm.BCCTR:
		if boAlways(pi.Args[0]) {
			inst.Flow = Indirect // bctr: a jump table or a tail call through ctr
		}
	case ppc64asm.BCLRL, ppc64asm.BCCTRL:
		inst.Flow = Call
	case ppc64asm.TW, ppc64asm.TD, ppc64asm.TWI, ppc64asm.TDI:
		if to, ok := pi.Args[0].(ppc64asm.Imm); ok && to == 31 {
			inst.Flow = Stop // trap: tw 31,r0,r0
		}
	}
	if has {
		inst.setTarget(target, -1)
	}
	return inst, nil
}
