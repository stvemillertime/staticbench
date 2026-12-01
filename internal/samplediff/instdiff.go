package samplediff

import (
	"bytes"
	"slices"
	"sort"
)

// The diff of two runs of instructions. The byte diff
// aligns bytes, and where much changed its changes are coarse: a run of
// hundreds of bytes replaced by another, most of whose instructions are
// the same but for their addresses. Read as instructions under the
// normalizer's mask, the two runs align instruction by instruction, and
// what is left is the instructions one side has and the other does not.

const (
	// maxEdit is the most instructions that may differ between two runs
	// for them to be aligned; beyond it the runs are one change.
	maxEdit = 2048
	// maxRun is the longest run of instructions aligned.
	maxRun = 8192
	// splitRun is the longest run of instructions replaced by as many
	// that is listed one instruction a change.
	splitRun = 8
)

// end is where instruction i of l ends.
func (l *listing) end(i int) int {
	if i+1 < len(l.starts) {
		return int(l.starts[i+1])
	}
	return len(l.p.Bytes)
}

// start is where instruction i starts, the listing's end for i past the
// last.
func (l *listing) start(i int) int {
	if i < len(l.starts) {
		return int(l.starts[i])
	}
	return len(l.p.Bytes)
}

// at is the index of the instruction that holds offset off.
func (l *listing) at(off int) int {
	return max(sort.Search(len(l.starts), func(i int) bool { return int(l.starts[i]) > off })-1, 0)
}

// keys hashes every instruction of l under its mask: two instructions
// have one key when they are the same but for what moves with the
// layout.
func (l *listing) keys() []uint64 {
	if l.key != nil {
		return l.key
	}
	l.key = make([]uint64, len(l.starts))
	for i := range l.starts {
		h := uint64(14695981039346656037)
		for k := int(l.starts[i]); k < l.end(i); k++ {
			h = (h ^ uint64(l.p.Bytes[k])) * 1099511628211
			h = (h ^ uint64(l.p.Mask[k])) * 1099511628211
		}
		l.key[i] = h
	}
	return l.key
}

// lcs pairs the elements of a and b that an edit script of at most
// limit steps keeps, in order (Myers). It reports false when the two
// differ by more.
func lcs(a, b []uint64, limit int) ([][2]int, bool) {
	p := 0
	for p < len(a) && p < len(b) && a[p] == b[p] {
		p++
	}
	s := 0
	for s < len(a)-p && s < len(b)-p && a[len(a)-1-s] == b[len(b)-1-s] {
		s++
	}
	mid, ok := myers(a[p:len(a)-s], b[p:len(b)-s], limit)
	if !ok {
		return nil, false
	}
	out := make([][2]int, 0, p+len(mid)+s)
	for i := range p {
		out = append(out, [2]int{i, i})
	}
	for _, m := range mid {
		out = append(out, [2]int{m[0] + p, m[1] + p})
	}
	for i := s; i > 0; i-- {
		out = append(out, [2]int{len(a) - i, len(b) - i})
	}
	return out, true
}

func myers(a, b []uint64, limit int) ([][2]int, bool) {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return nil, n+m <= limit
	}
	top := min(n+m, limit)
	off := top + 1
	v := make([]int32, 2*top+3)
	var trace [][]int32
	for d := 0; d <= top; d++ {
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = int(v[off+k+1])
			} else {
				x = int(v[off+k-1]) + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = int32(x) //nolint:gosec // x <= maxRun
			if x >= n && y >= m {
				var pairs [][2]int
				for ; d > 0; d-- {
					// trace[d-1] holds diagonals -(d-1) … d-1.
					pv, po := trace[d-1], d-1
					k := x - y
					pk := k - 1
					if k == -d || (k != d && pv[po+k-1] < pv[po+k+1]) {
						pk = k + 1
					}
					px := int(pv[po+pk])
					py := px - pk
					for x > px && y > py {
						x, y = x-1, y-1
						pairs = append(pairs, [2]int{x, y})
					}
					x, y = px, py
				}
				for x > 0 && y > 0 {
					x, y = x-1, y-1
					pairs = append(pairs, [2]int{x, y})
				}
				slices.Reverse(pairs)
				return pairs, true
			}
		}
		trace = append(trace, slices.Clone(v[off-d:off+d+1]))
	}
	return nil, false
}

// instDiff aligns instructions [ia0, ia1) of la with [ib0, ib1) of lb
// and returns what differs, by offset in the two sections: a change of
// the code where one side has instructions the other does not, and a
// moved address where an instruction is the same under its mask and its
// bytes differ. It reports false when the runs are too long or too
// different to align.
func instDiff(x, y *sect, la, lb *listing, ia0, ia1, ib0, ib1 int) ([]Op, bool) {
	if ia1-ia0 > maxRun || ib1-ib0 > maxRun {
		return nil, false
	}
	pairs, ok := lcs(la.keys()[ia0:ia1], lb.keys()[ib0:ib1], maxEdit)
	if !ok {
		return nil, false
	}
	var ops []Op
	put := func(a0, a1, b0, b1 int, kind Kind) {
		if a0 == a1 && b0 == b1 {
			return
		}
		if n := len(ops); n > 0 && kind == KindMoved && ops[n-1].Kind == KindMoved &&
			ops[n-1].AOff+ops[n-1].ALen == int64(a0) && ops[n-1].BOff+ops[n-1].BLen == int64(b0) {
			ops[n-1].ALen += int64(a1 - a0)
			ops[n-1].BLen += int64(b1 - b0)
			return
		}
		ops = append(ops, Op{AOff: int64(a0), ALen: int64(a1 - a0), BOff: int64(b0), BLen: int64(b1 - b0), Kind: kind})
	}
	i, j := 0, 0
	for _, p := range append(pairs, [2]int{ia1 - ia0, ib1 - ib0}) {
		// As many instructions replaced by as many, a few of them: one
		// change each, so that each reads "this → that" on a line.
		if n := p[0] - i; n > 1 && n <= splitRun && n == p[1]-j {
			for k := range n {
				put(la.start(ia0+i+k), la.start(ia0+i+k+1), lb.start(ib0+j+k), lb.start(ib0+j+k+1), KindCode)
			}
		} else {
			put(la.start(ia0+i), la.start(ia0+p[0]), lb.start(ib0+j), lb.start(ib0+p[1]), KindCode)
		}
		if p[0] < ia1-ia0 {
			a0, a1 := la.start(ia0+p[0]), la.end(ia0+p[0])
			b0, b1 := lb.start(ib0+p[1]), lb.end(ib0+p[1])
			if !bytes.Equal(x.raw[a0:a1], y.raw[b0:b1]) {
				put(a0, a1, b0, b1, KindMoved)
			}
		}
		i, j = p[0]+1, p[1]+1
	}
	for k := range ops {
		o := &ops[k]
		// Padding between functions that grew or shrank is layout, not
		// code.
		if o.Kind == KindCode && x.padding(o.AOff, o.ALen) && y.padding(o.BOff, o.BLen) {
			o.Kind = KindMoved
		}
		o.A = bytes.Clone(x.raw[o.AOff : o.AOff+min(o.ALen, Preview)])
		o.B = bytes.Clone(y.raw[o.BOff : o.BOff+min(o.BLen, Preview)])
	}
	return ops, true
}

// refine reads each coarse change of the code as instructions and
// replaces it with what instDiff finds in it: the instructions that
// differ, and the addresses that moved among them. A change is left as
// it is when it lies in one instruction on each side, when the two
// sides cut their instructions differently at its ends, or when it
// cannot be aligned.
func refine(ops []Op, x, y *sect, la, lb *listing) []Op {
	out := make([]Op, 0, len(ops))
	for k := range ops {
		o := ops[k]
		if o.Kind == KindCode && x.padding(o.AOff, o.ALen) && y.padding(o.BOff, o.BLen) {
			o.Kind = KindMoved
		}
		if o.Kind != KindCode || len(la.starts) == 0 || len(lb.starts) == 0 {
			out = append(out, o)
			continue
		}
		a0, a1, b0, b1 := int(o.AOff), int(o.AOff+o.ALen), int(o.BOff), int(o.BOff+o.BLen)
		ia0, ib0 := la.at(a0), lb.at(b0)
		ia1, ib1 := la.at(max(a1-1, a0))+1, lb.at(max(b1-1, b0))+1
		if o.ALen == 0 && la.start(ia0) == a0 {
			ia1 = ia0
		}
		if o.BLen == 0 && lb.start(ib0) == b0 {
			ib1 = ib0
		}
		aLo, aHi, bLo, bHi := la.start(ia0), la.start(ia1), lb.start(ib0), lb.start(ib1)
		if o.ALen == 0 && ia1 == ia0 {
			aHi = aLo
		}
		if o.BLen == 0 && ib1 == ib0 {
			bHi = bLo
		}
		fits := a0-aLo == b0-bLo && aHi-a1 == bHi-b1 && (ia1-ia0 > 1 || ib1-ib0 > 1)
		if n := len(out); fits && n > 0 {
			fits = out[n-1].AOff+out[n-1].ALen <= int64(aLo) && out[n-1].BOff+out[n-1].BLen <= int64(bLo)
		}
		if fits && k+1 < len(ops) {
			fits = ops[k+1].AOff >= int64(aHi) && ops[k+1].BOff >= int64(bHi)
		}
		if !fits {
			out = append(out, o)
			continue
		}
		sub, ok := instDiff(x, y, la, lb, ia0, ia1, ib0, ib1)
		// Nothing told apart: the change keeps its own bytes, which are
		// narrower than whole instructions.
		if !ok || len(sub) == 0 || len(sub) == 1 && sub[0].Kind == KindCode {
			out = append(out, o)
			continue
		}
		out = append(out, sub...)
	}
	return out
}

// padding reports whether the n bytes at off of s are what a linker
// puts between functions (x86: int3 and nop) or fills a section up
// with (zeros), or no bytes at all.
func (s *sect) padding(off, n int64) bool {
	if s.file.Arch == "arm64" {
		return n == 0
	}
	for _, c := range s.raw[off : off+n] {
		if c != 0xcc && c != 0x90 && c != 0 {
			return false
		}
	}
	return true
}
