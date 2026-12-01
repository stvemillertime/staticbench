package samplediff

import (
	"bytes"
	"math/bits"
	"slices"
)

// The byte diff of two aligned sections: the ranges
// of one that the other has differently.
//
// Two builds of one program differ in two ways. Most often a section has
// the same length and a few operands, constants or strings changed in
// place, which a comparison position by position finds exactly. When code
// or data was added or removed, everything after it has moved, and a
// positional comparison would call the whole rest changed. So the bytes
// are aligned first: blocks of one side that occur once are looked up at
// every offset of the other with a rolling hash, the matches that keep
// their order are the anchors, each is grown as far as the bytes agree,
// and what is left between two anchors is a change. Time and memory are
// linear in the input; nothing here is quadratic on a hostile section.

const (
	// MaxDiff is the most bytes of one side that are aligned. A longer
	// side is compared position by position when the lengths agree and
	// reported as one change otherwise (Capped).
	MaxDiff = 32 << 20
	// MaxOps is the most changes reported for one pair; the rest are
	// folded into the last (Capped).
	MaxOps = 4096
	// Preview is how many bytes of each side a change keeps to show.
	Preview = 16

	minBlock  = 16
	maxBlocks = 1 << 18
	// join merges two positional changes with fewer than this many equal
	// bytes between them: the two halves of one rewritten operand are one
	// change to read.
	join = 3
)

// Op is one change: ALen bytes at AOff of a stand where b has BLen bytes
// at BOff. Either length may be zero (bytes only one side has).
type Op struct {
	AOff, ALen int64
	BOff, BLen int64
	// A and B are the first Preview bytes of each side, copied.
	A, B []byte
	// Kind is what the change is when its section was read as
	// instructions (Section.Insts), and KindUnread otherwise.
	Kind Kind
	// TextA and TextB are the instructions that hold the change on each
	// side, the first MaxOpInsts of them, and InstsA and InstsB how many
	// there are. Empty where the section was not read
	// as instructions, and on a side that has no bytes.
	TextA, TextB   []string
	InstsA, InstsB int
	// Frame: the change is only stack offsets that shifted, the same
	// instructions but for displacements off the stack pointer: a
	// function whose frame changed size.
	Frame bool
}

// SmallOp is the longest change that reads as an operand that moved
// where the section was not read as instructions.
const SmallOp = 4

// Small reports whether the change is an address that moved and not a
// change of the code: between two builds of one program, the operands
// and relative call targets that shifted when code before them grew.
//
// In a section read as instructions that is a change
// whose instructions are the same on both sides. Elsewhere it is a
// guess by size: at most SmallOp
// bytes replaced with as many, which were 3,167 of the 3,275 changes of
// a real recompiled .text but also takes a one-byte change of an opcode.
func (o *Op) Small() bool {
	switch o.Kind {
	case KindMoved:
		return true
	case KindCode:
		return false
	}
	return o.ALen == o.BLen && o.ALen <= SmallOp
}

// Mix counts ops' small changes and the others.
func Mix(ops []Op) (small, larger int) {
	for i := range ops {
		if ops[i].Small() {
			small++
		}
	}
	return small, len(ops) - small
}

// Bytes is the changes that turn a into b, in order, with offsets into
// the two slices. capped is set when a limit cut the answer short. It
// reads a and b and writes neither; the caller guards the read.
func Bytes(a, b []byte) (ops []Op, capped bool) {
	d := differ{a: a, b: b}
	p := commonPrefix(a, b)
	s := commonSuffix(a[p:], b[p:])
	d.mid(p, len(a)-s, p, len(b)-s)
	if len(d.ops) > MaxOps {
		last := d.ops[len(d.ops)-1]
		d.ops = d.ops[:MaxOps]
		t := &d.ops[MaxOps-1]
		t.ALen, t.BLen = last.AOff+last.ALen-t.AOff, last.BOff+last.BLen-t.BOff
		d.capped = true
	}
	for i := range d.ops {
		o := &d.ops[i]
		o.A = bytes.Clone(a[o.AOff : o.AOff+min(o.ALen, Preview)])
		o.B = bytes.Clone(b[o.BOff : o.BOff+min(o.BLen, Preview)])
	}
	return d.ops, d.capped
}

type differ struct {
	a, b   []byte
	ops    []Op
	capped bool
}

func commonPrefix(a, b []byte) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffix(a, b []byte) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[len(a)-1-i] == b[len(b)-1-i] {
		i++
	}
	return i
}

func (d *differ) emit(a0, a1, b0, b1 int) {
	if a0 == a1 && b0 == b1 {
		return
	}
	d.ops = append(d.ops, Op{AOff: int64(a0), ALen: int64(a1 - a0), BOff: int64(b0), BLen: int64(b1 - b0)})
}

// positional compares a[a0:a1] with b[b0:b1], which have one length,
// byte for byte.
func (d *differ) positional(a0, a1, b0 int) {
	a, b := d.a[a0:a1], d.b[b0:b0+a1-a0]
	start, end := -1, 0 // the change being built: a[start:end]
	for i := 0; i < len(a); i++ {
		if a[i] == b[i] {
			continue
		}
		if start >= 0 && i-end >= join {
			d.emit(a0+start, a0+end, b0+start, b0+end)
			start = -1
		}
		if start < 0 {
			start = i
		}
		end = i + 1
	}
	if start >= 0 {
		d.emit(a0+start, a0+end, b0+start, b0+end)
	}
}

// differing counts the positions where a and b, of one length, differ.
func differing(a, b []byte) int {
	n := 0
	for i := range a {
		if a[i] != b[i] {
			n++
		}
	}
	return n
}

// mid diffs a[a0:a1] against b[b0:b1], which share no prefix or suffix.
func (d *differ) mid(a0, a1, b0, b1 int) {
	la, lb := a1-a0, b1-b0
	switch {
	case la == 0 || lb == 0:
		d.emit(a0, a1, b0, b1)
		return
	case la == lb && (la < 2*minBlock || 2*differing(d.a[a0:a1], d.b[b0:b1]) <= la):
		// Nothing moved: under half the bytes differ where they stand.
		d.positional(a0, a1, b0)
		return
	case la > MaxDiff || lb > MaxDiff:
		d.capped = true
		if la == lb {
			d.positional(a0, a1, b0)
		} else {
			d.emit(a0, a1, b0, b1)
		}
		return
	}
	segs := anchors(d.a[a0:a1], d.b[b0:b1])
	if len(segs) == 0 {
		d.emit(a0, a1, b0, b1) // nothing in common that could be placed
		return
	}
	pa, pb := 0, 0
	gap := func(ea, eb int) {
		if ea-pa == eb-pb {
			d.positional(a0+pa, a0+ea, b0+pb)
			return
		}
		// Bytes were added or removed here: what the two sides still
		// share at its ends is not part of the change.
		x, y := d.a[a0+pa:a0+ea], d.b[b0+pb:b0+eb]
		p := commonPrefix(x, y)
		s := commonSuffix(x[p:], y[p:])
		d.emit(a0+pa+p, a0+ea-s, b0+pb+p, b0+eb-s)
	}
	for _, s := range segs {
		gap(s.a, s.b)
		pa, pb = s.a+s.n, s.b+s.n
	}
	gap(la, lb)
}

// seg is a run of n bytes that a has at a and b at b.
type seg struct{ a, b, n int }

const hashMul = 0x9E3779B97F4A7C15

// anchors aligns a and b: the runs they share, in the order both have
// them, none overlapping another.
func anchors(a, b []byte) []seg {
	block := minBlock
	for len(a)/block > maxBlocks {
		block *= 2
	}
	if len(a) < block || len(b) < block {
		return nil
	}
	// pow is hashMul^(block-1), to take the oldest byte out of the window.
	pow := uint64(1)
	for range block - 1 {
		pow *= hashMul
	}
	hash := func(p []byte) uint64 {
		var h uint64
		for _, c := range p {
			h = h*hashMul + uint64(c) + 1
		}
		return h
	}
	// Every whole block of a by its hash; a block a has twice places
	// nothing (-1).
	nb := len(a) / block
	tab := make(map[uint64]int32, nb)
	const filterBits = 1 << 22
	filter := make([]uint64, filterBits/64)
	for i := range nb {
		h := hash(a[i*block : (i+1)*block])
		if _, dup := tab[h]; dup {
			tab[h] = -1
			continue
		}
		tab[h] = int32(i) //nolint:gosec // at most maxBlocks
		f := h >> (64 - 22)
		filter[f/64] |= 1 << (f % 64)
	}
	// Each block's one place in b; a block b has twice places nothing.
	at := make([]int32, nb)
	seen := make([]uint8, nb)
	h := hash(b[:block])
	for j := 0; ; j++ {
		if f := h >> (64 - 22); filter[f/64]&(1<<(f%64)) != 0 {
			if i, ok := tab[h]; ok && i >= 0 && seen[i] < 2 {
				if seen[i] == 0 {
					at[i] = int32(j) //nolint:gosec // within MaxDiff
				}
				seen[i]++
			}
		}
		if j+block >= len(b) {
			break
		}
		h = (h-(uint64(b[j])+1)*pow)*hashMul + uint64(b[j+block]) + 1
	}
	type pair struct{ a, b int }
	var pairs []pair
	for i := range nb {
		if seen[i] == 1 && bytes.Equal(a[i*block:(i+1)*block], b[at[i]:int(at[i])+block]) {
			pairs = append(pairs, pair{i * block, int(at[i])})
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	// The longest chain of pairs that rise in b as they do in a.
	tails := make([]int, 0, bits.Len(uint(len(pairs)))*8) // pair index ending the best chain of each length
	prev := make([]int, len(pairs))
	for i, p := range pairs {
		k, _ := slices.BinarySearchFunc(tails, p.b, func(t, x int) int { return pairs[t].b - x })
		prev[i] = -1
		if k > 0 {
			prev[i] = tails[k-1]
		}
		if k == len(tails) {
			tails = append(tails, i)
		} else {
			tails[k] = i
		}
	}
	chain := make([]pair, len(tails))
	for i, k := tails[len(tails)-1], len(tails)-1; i >= 0; i, k = prev[i], k-1 {
		chain[k] = pairs[i]
	}
	// Grow each as far as the bytes agree, back to the run before it and
	// forward to the end; a pair inside the run before it adds nothing.
	var out []seg
	ea, eb := 0, 0
	for _, p := range chain {
		if p.a < ea || p.b < eb {
			continue
		}
		s := seg{p.a, p.b, block}
		for s.a > ea && s.b > eb && a[s.a-1] == b[s.b-1] {
			s.a, s.b, s.n = s.a-1, s.b-1, s.n+1
		}
		s.n += commonPrefix(a[s.a+s.n:], b[s.b+s.n:])
		out = append(out, s)
		ea, eb = s.a+s.n, s.b+s.n
	}
	return out
}
