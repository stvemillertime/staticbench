package disasm

import (
	"golang.org/x/arch/riscv64/riscv64asm"
)

// RISC-V: RV64GC through x/arch's riscv64asm, compressed
// instructions included (2 bytes), so Step is 2. GNU syntax as x/arch
// prints it (xN register names), with branch and jump offsets and AUIPC
// pages shown as absolute addresses.
func init() {
	Register("riscv64", func() Decoder { return riscvDec{} })
}

type riscvDec struct{}

func (riscvDec) Arch() string { return "riscv64" }
func (riscvDec) Step() int    { return 2 }
func (riscvDec) MaxLen() int  { return 4 }

func isRVReg(s string) bool { return regLike(s, "x", "f", "v") }

func simm(a riscv64asm.Arg) (int64, bool) {
	s, ok := a.(riscv64asm.Simm)
	return int64(s.Imm), ok
}

func (riscvDec) Decode(src []byte, addr uint64) (Inst, error) {
	if len(src) < 2 {
		return invalid(addr, 2), ErrTruncated
	}
	if src[0]&3 == 3 && len(src) < 4 { // a 32-bit encoding cut off
		return invalid(addr, 2), ErrTruncated
	}
	ri, err := riscv64asm.Decode(src)
	if err != nil || ri.Op == 0 || ri.Len < 2 {
		return invalid(addr, 2), ErrInvalid
	}
	inst := Inst{Addr: addr, Len: ri.Len}
	inst.Mnemonic, inst.Operands = gnuSplit(riscv64asm.GNUSyntax(ri), isRVReg)
	reg := func(k int) (riscv64asm.Reg, bool) {
		r, ok := ri.Args[k].(riscv64asm.Reg)
		return r, ok
	}
	switch ri.Op {
	case riscv64asm.JAL:
		rd, _ := reg(0)
		inst.Flow = Call
		if rd == riscv64asm.X0 {
			inst.Flow = Jump // j
		}
		if off, ok := simm(ri.Args[1]); ok {
			inst.setTarget(addr+uint64(off), len(inst.Operands)-1) //nolint:gosec // two's complement
		}
	case riscv64asm.JALR:
		rd, _ := reg(0)
		ro, _ := ri.Args[1].(riscv64asm.RegOffset)
		switch {
		case rd != riscv64asm.X0:
			inst.Flow = Call // jalr ra, x11: no target in the encoding
		case ro.OfsReg == riscv64asm.X1 && ro.Ofs.Imm == 0:
			inst.Flow = Return // ret
		default:
			inst.Flow = Indirect // jr
		}
	case riscv64asm.BEQ, riscv64asm.BNE, riscv64asm.BLT, riscv64asm.BGE, riscv64asm.BLTU, riscv64asm.BGEU:
		inst.Flow = CondJump
		if off, ok := simm(ri.Args[2]); ok {
			inst.setTarget(addr+uint64(off), len(inst.Operands)-1) //nolint:gosec // two's complement
		}
	case riscv64asm.EBREAK:
		inst.Flow = Stop
	case riscv64asm.AUIPC:
		// The page the next instruction adds its low 12 bits to (like
		// ARM64's adrp): pc + imm << 12, sign-extended from 32 bits.
		if u, ok := ri.Args[1].(riscv64asm.Uimm); ok {
			page := addr + uint64(int64(int32(u.Imm<<12))) //nolint:gosec // two's complement
			inst.setTarget(page, len(inst.Operands)-1)
		}
	}
	return inst, nil
}
