package disasm

import (
	"fmt"
	"slices"
	"sync"
)

// The registry maps an architecture, named as format.Sniff and
// obj.File.Arch name it (through Key, for the byte order), to a decoder.
// Views and the code model ask the registry; PPC, RISC-V and s390x
// were one Register call each in this package and touched no
// view. MIPS has no x/arch decoder.

var (
	regMu    sync.RWMutex
	registry = map[string]func() Decoder{}
)

// Register adds a decoder constructor for arch. It panics on a duplicate,
// as it runs from init.
func Register(arch string, ctor func() Decoder) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[arch]; dup {
		panic(fmt.Sprintf("disasm: %s registered twice", arch))
	}
	registry[arch] = ctor
}

// Key is the registry key for code of arch in byte order endian ("le",
// "be" or "" when the parse does not say): obj.File.Arch names ppc64 the
// same in either order, and the decoder is not, so a little-endian ppc64
// is "ppc64le". Every other architecture is its own key (AArch64, RISC-V
// and x86 instructions have one order; s390x and 32-bit ppc are
// big-endian).
func Key(arch, endian string) string {
	if arch == "ppc64" && endian == "le" {
		return "ppc64le"
	}
	return arch
}

// For returns the guarded decoder for arch, or false when none is
// registered.
func For(arch string) (Decoder, bool) {
	regMu.RLock()
	ctor, ok := registry[arch]
	regMu.RUnlock()
	if !ok {
		return nil, false
	}
	return Guard(ctor()), true
}

// Arches lists the registered architectures, sorted.
func Arches() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registry))
	for a := range registry {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// Guard wraps d so that a panic while decoding becomes an invalid
// instruction with ErrPanic, and so that whatever d returns is sane: the
// length is at least Step and at most the bytes given (an invalid Inst
// past the end of src is clamped to it), and the address is the one
// asked for.
func Guard(d Decoder) Decoder {
	if g, ok := d.(guarded); ok {
		return g
	}
	return guarded{d}
}

type guarded struct{ d Decoder }

func (g guarded) Arch() string { return g.d.Arch() }
func (g guarded) Step() int    { return max(g.d.Step(), 1) }
func (g guarded) MaxLen() int  { return max(g.d.MaxLen(), g.Step()) }

func (g guarded) Decode(src []byte, addr uint64) (inst Inst, err error) {
	step := g.Step()
	if len(src) == 0 {
		inst := invalid(addr, step)
		inst.Len = 0
		return inst, ErrTruncated
	}
	defer func() {
		if r := recover(); r != nil {
			inst, err = invalid(addr, min(step, len(src))), ErrPanic
		}
	}()
	inst, err = g.d.Decode(src, addr)
	inst.Addr = addr
	if err != nil || inst.Flow == Invalid {
		inst = invalid(addr, step)
		if err == nil {
			err = ErrInvalid
		}
	}
	if inst.Len < 1 || inst.Len > len(src) {
		inst.Len = min(max(inst.Len, 1), len(src))
		if inst.Flow != Invalid {
			inst, err = invalid(addr, min(step, len(src))), ErrTruncated
		}
	}
	return inst, err
}
