package disasm

import (
	"golang.org/x/arch/s390x/s390xasm"
)

// IBM Z: s390x through x/arch's s390xasm, big-endian, 2-, 4- or
// 6-byte instructions (the length is the first byte's top two bits), so
// Step is 2. GNU syntax with the extended mnemonics (j, jne, br) and
// relative targets shown as absolute addresses.
func init() {
	Register("s390x", func() Decoder { return s390xDec{} })
}

type s390xDec struct{}

func (s390xDec) Arch() string { return "s390x" }
func (s390xDec) Step() int    { return 2 }
func (s390xDec) MaxLen() int  { return 6 }

func isZReg(s string) bool { return regLike(s, "%r", "%f", "%v", "%a", "%c") }

// zLen is an instruction's length from its first byte.
func zLen(b byte) int {
	switch b >> 6 {
	case 0:
		return 2
	case 3:
		return 6
	}
	return 4
}

// zRel is the target of a relative-immediate operand at pc (halfwords,
// sign-extended from the field's width).
func zRel(a s390xasm.Arg, pc uint64) (uint64, bool) {
	var off int64
	switch r := a.(type) {
	case s390xasm.RegIm12:
		off = int64(r&0xfff) << 52 >> 52
	case s390xasm.RegIm16:
		off = int64(int16(r)) //nolint:gosec // a signed halfword offset
	case s390xasm.RegIm24:
		off = int64(r&0xffffff) << 40 >> 40
	case s390xasm.RegIm32:
		off = int64(int32(r)) //nolint:gosec // a signed halfword offset
	default:
		return 0, false
	}
	return pc + uint64(2*off), true //nolint:gosec // two's complement
}

func (s390xDec) Decode(src []byte, addr uint64) (Inst, error) {
	if len(src) < 2 {
		return invalid(addr, 2), ErrTruncated
	}
	if n := zLen(src[0]); len(src) < n {
		return invalid(addr, 2), ErrTruncated
	}
	zi, err := s390xasm.Decode(src)
	if err != nil || zi.Op == 0 || zi.Len < 2 {
		return invalid(addr, 2), ErrInvalid
	}
	inst := Inst{Addr: addr, Len: zi.Len}
	inst.Mnemonic, inst.Operands = gnuSplit(s390xasm.GNUSyntax(zi, addr), isZReg)
	var target uint64
	has := false
	for _, a := range zi.Args {
		if a == nil {
			break
		}
		if t, ok := zRel(a, addr); ok {
			target, has = t, true
		}
	}
	mask := func() (s390xasm.Mask, bool) {
		m, ok := zi.Args[0].(s390xasm.Mask)
		return m, ok
	}
	switch zi.Op {
	case s390xasm.BRAS, s390xasm.BRASL:
		inst.Flow = Call
	case s390xasm.BRC, s390xasm.BRCL:
		if m, ok := mask(); ok {
			switch m {
			case 15:
				inst.Flow = Jump // j, jg
			case 0: // a nop
			default:
				inst.Flow = CondJump
			}
		}
	case s390xasm.BRCT, s390xasm.BRCTG, s390xasm.BRCTH, s390xasm.BRXH, s390xasm.BRXLE, s390xasm.BRXHG, s390xasm.BRXLG,
		s390xasm.CRJ, s390xasm.CGRJ, s390xasm.CIJ, s390xasm.CGIJ, s390xasm.CLRJ, s390xasm.CLGRJ, s390xasm.CLIJ, s390xasm.CLGIJ:
		inst.Flow = CondJump
	case s390xasm.BCR:
		m, _ := mask()
		r2, _ := zi.Args[1].(s390xasm.Reg)
		switch {
		case m == 15 && r2 == s390xasm.R14:
			inst.Flow = Return // br %r14
		case m == 15 && r2 != s390xasm.R0:
			inst.Flow = Indirect // br %r1
		}
	case s390xasm.BC:
		if m, ok := mask(); ok && m == 15 {
			inst.Flow = Indirect // b D(X,B)
		}
	case s390xasm.BASR, s390xasm.BALR:
		if r2, ok := zi.Args[1].(s390xasm.Reg); ok && r2 != s390xasm.R0 {
			inst.Flow = Call
		}
	case s390xasm.BAS, s390xasm.BAL:
		inst.Flow = Call
	}
	if has {
		inst.setTarget(target, -1)
	}
	return inst, nil
}
