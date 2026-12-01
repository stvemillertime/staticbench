// Package disasm is staticbench's instruction decoder layer:
// one Decoder interface over the
// pure-Go golang.org/x/arch decoders, a registry keyed by the parse's
// architecture (obj.File.Arch), and linear disassembly of a file range
// through an *addr.Space.
//
// Every decoder the registry hands out runs under a guard: a panic inside
// x/arch on hostile bytes becomes an invalid instruction, never a crash.
// Decoders never read past the slice they are given, and an invalid or
// truncated encoding still reports a length (the architecture's minimum
// step), so a linear sweep always makes progress.
package disasm

import (
	"errors"
	"strings"
)

// Flow is how control leaves an instruction.
type Flow uint8

const (
	// Fallthrough: control goes on to the next instruction (most
	// instructions).
	Fallthrough Flow = iota
	// Jump is an unconditional direct jump; Target is set.
	Jump
	// CondJump is a conditional direct branch: it falls through or goes to
	// Target.
	CondJump
	// Call is a call; it falls through after the callee returns. Target is
	// set for a direct call and unset for an indirect one (call rax,
	// call [rip+X], blr x8).
	Call
	// Return leaves the function (ret, iret, eret).
	Return
	// Indirect is an unconditional jump whose target is not in the
	// encoding (jmp rax, jmp [table+rax*8], br x16): recursive descent
	// stops here unless something else resolves it.
	Indirect
	// Stop ends the flow without a return: a trap or halt (int3, ud2, hlt,
	// brk, udf). It is an addition to the planned five; recursive descent needs it
	// so padding and noreturn traps do not fall through into the next
	// function.
	Stop
	// Invalid marks bytes that do not decode. Len is the architecture's
	// minimum step.
	Invalid
)

var flowNames = [...]string{"fallthrough", "jump", "cond", "call", "return", "indirect", "stop", "invalid"}

func (f Flow) String() string {
	if int(f) < len(flowNames) {
		return flowNames[f]
	}
	return "flow?"
}

// Branches reports whether f transfers control (a jump, branch, call or
// return): the listing colours these.
func (f Flow) Branches() bool { return f >= Jump && f <= Indirect }

// OperandKind classifies an operand for presentation and, later, for the
// instruction normalizer.
type OperandKind uint8

const (
	OpOther OperandKind = iota
	OpReg               // a register
	OpImm               // an immediate
	OpMem               // a memory reference
	OpAddr              // a code or data address (branch target, adr/adrp page)
)

// Operand is one operand as the listing shows it.
type Operand struct {
	Text string
	Kind OperandKind
	// Ref is the absolute address the operand names, when the encoding
	// fixes it: a branch target, an x64 [rip+disp], an x86 [disp32] with
	// no base or index, an ARM64 adr/adrp/ldr-literal address. The xref
	// scanners read it.
	Ref    uint64
	HasRef bool
}

// Inst is one decoded instruction.
type Inst struct {
	Addr     uint64 // VA of the first byte
	Len      int    // encoded length in bytes; >= 1 even when Flow is Invalid
	Mnemonic string // lower case, with prefixes ("rep movsb", "lock xadd", "b.ne")
	Operands []Operand
	Flow     Flow
	// Target is the branch or call target for Jump, CondJump and a direct
	// Call.
	Target    uint64
	HasTarget bool
}

// Text is the instruction as the listing shows it: "mov rax, [rip+0x10]".
func (i Inst) Text() string {
	if len(i.Operands) == 0 {
		return i.Mnemonic
	}
	var b strings.Builder
	b.WriteString(i.Mnemonic)
	b.WriteByte(' ')
	for k, o := range i.Operands {
		if k > 0 {
			b.WriteString(", ")
		}
		b.WriteString(o.Text)
	}
	return b.String()
}

// OperandText is the operands alone, comma separated.
func (i Inst) OperandText() string {
	t := i.Text()
	return strings.TrimPrefix(t[len(i.Mnemonic):], " ")
}

// Decoder decodes one architecture.
type Decoder interface {
	// Arch is the registry key: "x86", "x86_64", "arm64".
	Arch() string
	// Decode decodes the instruction at src[0], which sits at addr. It
	// never reads past src. On bad or truncated bytes it returns an Inst
	// with Flow Invalid and Len Step(), and a non-nil error.
	Decode(src []byte, addr uint64) (Inst, error)
	// Step is the minimum instruction length and the alignment a sweep
	// moves by after invalid bytes: 1 on x86, 4 on ARM64.
	Step() int
	// MaxLen is the longest encoding: 15 on x86, 4 on ARM64.
	MaxLen() int
}

// Decode errors.
var (
	ErrInvalid   = errors.New("disasm: invalid instruction")
	ErrTruncated = errors.New("disasm: truncated instruction")
	ErrPanic     = errors.New("disasm: decoder panicked")
)

// invalid is the Inst a decoder returns for bytes that do not decode.
func invalid(addr uint64, step int) Inst {
	return Inst{Addr: addr, Len: step, Mnemonic: "(bad)", Flow: Invalid}
}
