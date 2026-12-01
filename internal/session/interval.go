package session

import (
	"cmp"
	"slices"
)

// ivItem is one indexed span: [start, end) in the buffer, pointing at an
// entry and, for a child's span, at the top-level child it belongs to.
type ivItem struct {
	start, end int64
	entry      int // index into Store.entries
	child      int // top-level child index, or -1 for the entry's own span
	span       int // index into Store.spanTab
	seq        int // insertion order, the final tie-break
}

func ivLess(a, b ivItem) int {
	if c := cmp.Compare(a.start, b.start); c != 0 {
		return c
	}
	if c := cmp.Compare(a.end, b.end); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

// intervalIndex is a static interval tree: items sorted by start, laid out
// as an implicit balanced binary tree (the root of [lo, hi) is the middle
// element), with maxEnd[i] the largest end in the subtree rooted at i.
// Additions go to a pending list and are merged in, with maxEnd rebuilt,
// on the next query. Batches arrive far less often than views query, so
// this beats a pointer-based tree on both speed and memory.
type intervalIndex struct {
	items   []ivItem
	maxEnd  []int64
	pending []ivItem
	nextSeq int
}

func (ix *intervalIndex) add(it ivItem) {
	it.seq = ix.nextSeq
	ix.nextSeq++
	ix.pending = append(ix.pending, it)
}

func (ix *intervalIndex) reset() { *ix = intervalIndex{} }

func (ix *intervalIndex) len() int { return len(ix.items) + len(ix.pending) }

func (ix *intervalIndex) flush() {
	if len(ix.pending) == 0 {
		return
	}
	slices.SortFunc(ix.pending, ivLess)
	merged := make([]ivItem, 0, len(ix.items)+len(ix.pending))
	a, b := ix.items, ix.pending
	for len(a) > 0 && len(b) > 0 {
		if ivLess(b[0], a[0]) < 0 {
			merged, b = append(merged, b[0]), b[1:]
		} else {
			merged, a = append(merged, a[0]), a[1:]
		}
	}
	merged = append(append(merged, a...), b...)
	ix.items, ix.pending = merged, ix.pending[:0]
	if cap(ix.maxEnd) < len(merged) {
		ix.maxEnd = make([]int64, len(merged))
	}
	ix.maxEnd = ix.maxEnd[:len(merged)]
	ix.build(0, len(merged))
}

func (ix *intervalIndex) build(lo, hi int) int64 {
	if lo >= hi {
		return -1
	}
	mid := int(uint(lo+hi) >> 1)
	m := max(ix.items[mid].end, ix.build(lo, mid), ix.build(mid+1, hi))
	ix.maxEnd[mid] = m
	return m
}

// overlapping appends to out every item with start < end and itemEnd > start,
// in (start, end, insertion) order.
func (ix *intervalIndex) overlapping(start, end int64, out []ivItem) []ivItem {
	ix.flush()
	return ix.query(0, len(ix.items), start, end, out)
}

func (ix *intervalIndex) query(lo, hi int, start, end int64, out []ivItem) []ivItem {
	if lo >= hi {
		return out
	}
	mid := int(uint(lo+hi) >> 1)
	if ix.maxEnd[mid] <= start {
		return out // nothing in this subtree ends after start
	}
	out = ix.query(lo, mid, start, end, out)
	it := ix.items[mid]
	if it.start >= end {
		return out // this and everything to the right starts too late
	}
	if it.end > start {
		out = append(out, it)
	}
	return ix.query(mid+1, hi, start, end, out)
}
