package disasm

import (
	"errors"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

func init() {
	Register("x86", func() Decoder { return x86Dec{mode: 32} })
	Register("x86_64", func() Decoder { return x86Dec{mode: 64} })
}

// x86Dec decodes IA-32 (mode 32) or x86-64 (mode 64) in Intel syntax.
type x86Dec struct{ mode int }

func (d x86Dec) Arch() string {
	if d.mode == 64 {
		return "x86_64"
	}
	return "x86"
}

func (x86Dec) Step() int   { return 1 }
func (x86Dec) MaxLen() int { return 15 }

// x86Prefixes are the mnemonic tokens Intel syntax puts before the
// opcode; they stay part of the mnemonic.
var x86Prefixes = map[string]bool{
	"rep": true, "repe": true, "repz": true, "repne": true, "repnz": true, "lock": true,
	"bnd": true, "notrack": true, "xacquire": true, "xrelease": true,
	"data16": true, "data32": true, "addr16": true, "addr32": true,
	"cs": true, "ds": true, "es": true, "ss": true, "fs": true, "gs": true,
}

func (d x86Dec) Decode(src []byte, addr uint64) (Inst, error) {
	src = src[:min(len(src), 15)]
	xi, err := x86asm.Decode(src, d.mode)
	if err != nil || xi.Len <= 0 || xi.Op == 0 {
		return invalid(addr, 1), d.whyBad(src, err)
	}
	inst := Inst{Addr: addr, Len: xi.Len}
	text := x86asm.IntelSyntax(xi, addr, nil)
	inst.Mnemonic, inst.Operands = splitIntel(text)
	d.classify(&xi, &inst)
	return inst, nil
}

// whyBad tells truncated bytes from invalid ones. x86asm reports a cut
// instruction as its first prefix byte (or ErrTruncated), so the bytes are
// decoded again padded to 15: an instruction longer than what was given
// was cut off.
func (d x86Dec) whyBad(src []byte, err error) error {
	if errors.Is(err, x86asm.ErrTruncated) {
		return ErrTruncated
	}
	if len(src) < 15 {
		var pad [15]byte
		copy(pad[:], src)
		if xi, err := x86asm.Decode(pad[:], d.mode); err == nil && xi.Op != 0 && xi.Len > len(src) {
			return ErrTruncated
		}
	}
	return ErrInvalid
}

// splitIntel splits IntelSyntax's text into the mnemonic (with any
// prefixes) and operand texts. Intel operands never contain ", " inside a
// memory reference, so the split is exact.
func splitIntel(text string) (string, []Operand) {
	fields := strings.SplitN(text, " ", 2)
	mn := fields[0]
	rest := ""
	if len(fields) == 2 {
		rest = fields[1]
	}
	for x86Prefixes[mn] && rest != "" {
		f := strings.SplitN(rest, " ", 2)
		mn += " " + f[0]
		rest = ""
		if len(f) == 2 {
			rest = f[1]
		}
	}
	if rest == "" {
		return mn, nil
	}
	parts := strings.Split(rest, ", ")
	ops := make([]Operand, len(parts))
	for i, p := range parts {
		p = strings.TrimPrefix(p, "ptr ") // lea's sizeless "ptr [rip+0x10]"
		ops[i] = Operand{Text: p, Kind: textKind(p)}
	}
	return mn, ops
}

// textKind classifies an Intel operand from its text, for operands the
// structured args do not line up with.
func textKind(s string) OperandKind {
	switch {
	case strings.Contains(s, "["):
		return OpMem
	case s == "":
		return OpOther
	case s[0] >= '0' && s[0] <= '9', s[0] == '-':
		return OpImm
	}
	return OpReg
}

// classify sets the flow, the branch target and the operands' kinds and
// references from the structured args.
func (d x86Dec) classify(xi *x86asm.Inst, inst *Inst) {
	next := inst.Addr + uint64(xi.Len) //nolint:gosec // Len <= 15
	wrap := func(a uint64) uint64 {
		if d.mode == 32 {
			return a & 0xffffffff
		}
		return a
	}
	var args []x86asm.Arg
	for _, a := range xi.Args {
		if a == nil {
			break
		}
		args = append(args, a)
	}
	aligned := len(args) == len(inst.Operands)
	var rel *uint64
	for i, a := range args {
		var op *Operand
		if aligned {
			op = &inst.Operands[i]
		}
		switch a := a.(type) {
		case x86asm.Reg:
			if op != nil {
				op.Kind = OpReg
			}
		case x86asm.Imm:
			if op != nil {
				op.Kind = OpImm
			}
		case x86asm.Rel:
			t := wrap(next + uint64(int64(a))) //nolint:gosec // two's complement
			rel = &t
			if op != nil {
				op.Kind, op.Ref, op.HasRef = OpAddr, t, true
			}
		case x86asm.Mem:
			if op == nil {
				break
			}
			op.Kind = OpMem
			switch {
			case a.Base == x86asm.RIP || a.Base == x86asm.EIP:
				op.Ref, op.HasRef = wrap(next+uint64(a.Disp)), true //nolint:gosec // two's complement
			case a.Base == 0 && a.Index == 0 && a.Segment != x86asm.FS && a.Segment != x86asm.GS:
				op.Ref, op.HasRef = wrap(uint64(a.Disp)), true //nolint:gosec // two's complement
			}
		}
	}
	if rel != nil {
		inst.Target, inst.HasTarget = *rel, true
	}
	switch xi.Op {
	case x86asm.JMP:
		inst.Flow = Jump
		if rel == nil {
			inst.Flow = Indirect
		}
	case x86asm.LJMP:
		inst.Flow = Indirect
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JG, x86asm.JGE,
		x86asm.JL, x86asm.JLE, x86asm.JNE, x86asm.JNO, x86asm.JNP, x86asm.JNS, x86asm.JO,
		x86asm.JP, x86asm.JS, x86asm.JCXZ, x86asm.JECXZ, x86asm.JRCXZ,
		x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE, x86asm.XBEGIN:
		inst.Flow = CondJump
		if rel == nil { // never seen: a Jcc always has a rel8/rel32
			inst.Flow = Indirect
		}
	case x86asm.CALL, x86asm.LCALL:
		inst.Flow = Call
	case x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ, x86asm.SYSRET, x86asm.SYSEXIT:
		inst.Flow = Return
	case x86asm.HLT, x86asm.UD0, x86asm.UD1, x86asm.UD2:
		inst.Flow = Stop
	case x86asm.INT:
		if len(args) == 1 && args[0] == x86asm.Imm(3) {
			inst.Flow = Stop // int3: padding and __debugbreak
		}
	}
	switch inst.Flow {
	case Jump, CondJump, Call:
	default: // only branches have targets
		inst.Target, inst.HasTarget = 0, false
	}
}
