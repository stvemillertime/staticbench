package samplediff

import (
	"slices"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code/codesig"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers/obj"
)

// The diff of normalized instructions.
// A byte diff of recompiled code is mostly addresses: every
// relative call after an insertion is a change. The size of a change
// does not say which kind it is: a condition
// flipped from jz to jnz is one byte, and a moved 64-bit address is
// eight. So the two sides of an executable section are read as
// instructions with what moves with the layout wildcarded, and a change
// is an address that moved exactly when the instructions it lies in are
// the same but for those bytes.

// Kind says what a change is, when the section was read as instructions.
type Kind uint8

const (
	// KindUnread: the section was not read as instructions (not
	// executable, an architecture with no normalizer, a .NET assembly,
	// over MaxInsts, or too much of it does not decode). Small goes by
	// size.
	KindUnread Kind = iota
	// KindMoved: the instructions are the same on both sides and only
	// their addresses and relative targets differ.
	KindMoved
	// KindCode: an instruction itself differs, or bytes were added or
	// removed.
	KindCode
)

const (
	// MaxInsts is the largest section side read as instructions.
	MaxInsts = 16 << 20
	// maxUndecoded is the share of a section's bytes, one in this many,
	// that may fail to decode before it is taken for data (a .NET
	// assembly's IL, a packed section) and left unread.
	maxUndecoded = 16
)

// listing is one side of a section as normalized instructions.
type listing struct {
	p      codesig.Pattern
	starts []int32  // each instruction's offset in the section
	key    []uint64 // each instruction's hash under its mask, when asked
}

// read normalizes s's bytes, or reports that they are not to be read as
// instructions.
func (s *sect) read() (*listing, bool) {
	f := s.file
	if f == nil || s.managed || len(s.raw) == 0 || len(s.raw) > MaxInsts {
		return nil, false
	}
	switch f.Arch {
	case "x86", "x86_64", "arm64":
	default:
		return nil, false
	}
	if !slices.ContainsFunc(funcmap.ExecSections(f), func(r obj.Range) bool {
		return r.Offset <= s.rng.Offset && s.rng.Offset < r.End()
	}) {
		return nil, false
	}
	sp := f.Space()
	// Addresses, not every operand: a constant or a stack offset that
	// changed is a change of the code.
	n := codesig.Normalizer{Arch: f.Arch, Level: codesig.MaskAddresses, IsAddr: func(v uint64) bool {
		_, st := sp.Resolve(v)
		return st != addr.Unmapped
	}}
	va, _ := sp.OffsetToVA(s.rng.Offset)
	l := &listing{starts: make([]int32, 0, len(s.raw)/3)}
	var st codesig.Stats
	l.p, st = n.LinearInsts(s.raw, va, &l.starts)
	if st.Invalid*maxUndecoded > len(s.raw) {
		return nil, false
	}
	return l, true
}

// span is the instructions that hold [lo, hi) of the section: the index
// of the first and the offset where the last ends.
func (l *listing) span(lo, hi int) (first, end int) {
	first, ok := slices.BinarySearch(l.starts, int32(lo)) //nolint:gosec // within MaxInsts
	if !ok {
		first--
	}
	k, _ := slices.BinarySearch(l.starts, int32(hi)) //nolint:gosec // within MaxInsts
	end = len(l.p.Bytes)
	if k < len(l.starts) {
		end = int(l.starts[k])
	}
	return first, end
}

// moved reports whether the change of n bytes at a0 of la and b0 of lb
// lies in instructions that are the same on both sides but for their
// wildcarded bytes.
func moved(la, lb *listing, a0, b0, n int) bool {
	if n <= 0 {
		return false
	}
	ia, ea := la.span(a0, a0+n)
	ib, eb := lb.span(b0, b0+n)
	if ia < 0 || ib < 0 {
		return false
	}
	sa, sb := int(la.starts[ia]), int(lb.starts[ib])
	if a0-sa != b0-sb || ea-sa != eb-sb {
		return false // the two sides cut their instructions differently here
	}
	// Pattern bytes are zero under a wildcard, so equal instructions are
	// equal bytes under equal masks.
	if !slices.Equal(la.p.Mask[sa:ea], lb.p.Mask[sb:eb]) || !slices.Equal(la.p.Bytes[sa:ea], lb.p.Bytes[sb:eb]) {
		return false
	}
	for s := sa; s < ea; ia, ib = ia+1, ib+1 {
		if ib >= len(lb.starts) || int(lb.starts[ib])-sb != s-sa {
			return false // one length, cut into other instructions
		}
		e := ea
		if ia+1 < len(la.starts) {
			e = min(e, int(la.starts[ia+1]))
		}
		// An instruction with nothing fixed is bytes that did not
		// decode: data, of which nothing is known.
		if !slices.ContainsFunc(la.p.Mask[s:e], func(m byte) bool { return m != 0 }) {
			return false
		}
		s = e
	}
	return true
}

// classify sets the Kind of every change of a pair of sections, whose
// ops still hold offsets into the two sections. It reports whether the
// pair was read as instructions; when not, every Kind stays KindUnread.
func classify(sec *Section, x, y *sect) bool {
	ops := sec.Ops
	if len(ops) == 0 {
		return false
	}
	if x.file == nil || y.file == nil || x.file.Arch != y.file.Arch {
		return false
	}
	// The two sides are read at once: decoding is what this costs
	// (about 14 MB/s a side).
	var lb *listing
	var okb bool
	var fault error
	done := make(chan struct{})
	go func() {
		defer close(done)
		fault = buffer.Guard(func() { lb, okb = y.read() })
	}()
	la, ok := x.read()
	<-done
	if !ok || !okb || fault != nil {
		return false
	}
	for i := range ops {
		o := &ops[i]
		o.Kind = KindCode
		if o.ALen == o.BLen && moved(la, lb, int(o.AOff), int(o.BOff), int(o.ALen)) {
			o.Kind = KindMoved
		}
	}
	// What a person reads: a coarse change aligned
	// instruction by instruction, each change's instructions as text,
	// and the changes of the code by function.
	sec.Ops = refine(ops, x, y, la, lb)
	annotate(sec, sec.Ops, x, y, la, lb)
	return true
}
