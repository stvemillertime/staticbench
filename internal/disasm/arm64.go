package disasm

import (
	"fmt"
	"strings"

	"staticbench/third_party/arm64asm"
)

func init() {
	Register("arm64", func() Decoder { return arm64Dec{} })
}

// arm64Dec decodes AArch64 (little-endian instruction words) in GNU
// syntax, with PC-relative operands shown as absolute addresses.
type arm64Dec struct{}

func (arm64Dec) Arch() string { return "arm64" }
func (arm64Dec) Step() int    { return 4 }
func (arm64Dec) MaxLen() int  { return 4 }

func (arm64Dec) Decode(src []byte, addr uint64) (Inst, error) {
	if len(src) < 4 {
		return invalid(addr, 4), ErrTruncated
	}
	ai, err := arm64asm.Decode(src[:4])
	if err != nil || ai.Op == 0 {
		return invalid(addr, 4), ErrInvalid
	}
	inst := Inst{Addr: addr, Len: 4}
	gnu := arm64asm.GNUSyntax(ai)
	mn, _, _ := strings.Cut(gnu, " ")
	inst.Mnemonic = mn

	var target *uint64
	for _, a := range ai.Args {
		if a == nil {
			break
		}
		op := Operand{Text: strings.ToLower(a.String())}
		switch a := a.(type) {
		case arm64asm.Cond:
			continue // folded into the mnemonic: b.ne
		case arm64asm.Reg, arm64asm.RegSP, arm64asm.RegExtshiftAmount,
			arm64asm.RegisterWithArrangement, arm64asm.RegisterWithArrangementAndIndex:
			op.Kind = OpReg
		case arm64asm.Imm, arm64asm.Imm64, arm64asm.ImmShift, arm64asm.Imm_hint, arm64asm.Imm_fp:
			op.Kind = OpImm
		case arm64asm.MemImmediate, arm64asm.MemExtend:
			op.Kind = OpMem
		case arm64asm.PCRel:
			t := addr + uint64(int64(a)) //nolint:gosec // two's complement
			if ai.Op == arm64asm.ADRP {
				t = addr&^0xfff + uint64(int64(a)) //nolint:gosec // page-relative
			}
			op.Kind, op.Ref, op.HasRef = OpAddr, t, true
			op.Text = fmt.Sprintf("%#x", t)
			target = &t
		}
		if ai.Op == arm64asm.RET && len(inst.Operands) == 0 && op.Text == "x30" {
			continue // ret x30 is "ret"
		}
		inst.Operands = append(inst.Operands, op)
	}

	switch ai.Op {
	case arm64asm.B:
		inst.Flow = Jump
		if _, cond := ai.Args[0].(arm64asm.Cond); cond {
			inst.Flow = CondJump
		}
	case arm64asm.CBZ, arm64asm.CBNZ, arm64asm.TBZ, arm64asm.TBNZ:
		inst.Flow = CondJump
	case arm64asm.BL, arm64asm.BLR:
		inst.Flow = Call
	case arm64asm.BR:
		inst.Flow = Indirect
	case arm64asm.RET, arm64asm.ERET:
		inst.Flow = Return
	case arm64asm.BRK, arm64asm.HLT:
		inst.Flow = Stop
	}
	switch inst.Flow {
	case Jump, CondJump, Call:
		if target != nil {
			inst.Target, inst.HasTarget = *target, true
		}
	}
	return inst, nil
}
