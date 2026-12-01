package disasm

import (
	"fmt"
	"strings"
)

// gnuSplit cuts an x/arch GNU-syntax line ("addis r2,r12,2",
// "lg %r1,8(%r15)") into its mnemonic and operands, classifying each
// operand by its text: isReg says what the architecture's registers look
// like; a number is an immediate; anything with a parenthesis is memory.
// Commas inside parentheses do not split.
func gnuSplit(text string, isReg func(string) bool) (string, []Operand) {
	text = strings.TrimSpace(text)
	mn, rest, _ := strings.Cut(text, " ")
	mn = strings.ToLower(mn)
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return mn, nil
	}
	var ops []Operand
	depth, start := 0, 0
	emit := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		op := Operand{Text: s}
		switch {
		case strings.ContainsAny(s, "()"):
			op.Kind = OpMem
		case isReg(s):
			op.Kind = OpReg
		case isNumber(s):
			op.Kind = OpImm
		}
		ops = append(ops, op)
	}
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth = max(depth-1, 0)
		case ',':
			if depth == 0 {
				emit(rest[start:i])
				start = i + 1
			}
		}
	}
	emit(rest[start:])
	return mn, ops
}

// isNumber reports a decimal or 0x hex literal, optionally negative.
func isNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	hex := false
	if t, ok := strings.CutPrefix(s, "0x"); ok {
		s, hex = t, true
	}
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case hex && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'):
		default:
			return false
		}
	}
	return true
}

// regLike reports a register name: one of the prefixes, then digits
// only ("r3", "x10", "%r14", "cr7").
func regLike(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		d, ok := strings.CutPrefix(s, p)
		if !ok || d == "" {
			continue
		}
		digits := true
		for _, c := range d {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			return true
		}
	}
	return false
}

// setTarget marks the operand that names target as an address (the
// branch target or the PC-relative address), rewriting its text as
// absolute hex when replace is set (RISC-V prints offsets), or
// appending one when no operand names it. It sets the instruction's
// Target for branches.
func (i *Inst) setTarget(target uint64, replace int) {
	text := fmt.Sprintf("%#x", target)
	idx := -1
	switch {
	case replace >= 0 && replace < len(i.Operands):
		idx = replace
		i.Operands[idx].Text = text
	default:
		for k := len(i.Operands) - 1; k >= 0; k-- {
			if i.Operands[k].Text == text {
				idx = k
				break
			}
		}
	}
	if idx < 0 {
		i.Operands = append(i.Operands, Operand{Text: text})
		idx = len(i.Operands) - 1
	}
	o := &i.Operands[idx]
	o.Kind, o.Ref, o.HasRef = OpAddr, target, true
	switch i.Flow {
	case Jump, CondJump, Call:
		i.Target, i.HasTarget = target, true
	}
}
