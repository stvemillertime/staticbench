package obj

import (
	"cmp"
	"container/heap"
	"crypto/md5" //nolint:gosec // section hashes
	"encoding/hex"
	"fmt"
	"slices"
)

// The output budget. A malformed table makes a parser
// do work in proportion to the numbers it holds, not to the bytes it
// has: a resource directory read from a table of addresses named 15,554
// resources with 16,000-character strings (33ab87d5…, 353 KB: 1.1 GB of
// output), and garbage import descriptors walked 4,096 DLLs deep
// (e6df8a08…, 390 KB: 557 MB). Each parser now checks its tables as
// YARA-X does, and the budget is the net under all of them: a parse
// makes at most MaxCost(size) of features and regions, and once it has,
// Add and AddRegion keep nothing more and say so (Capped "output", an
// "output-capped" anomaly). The fuzzers and the parse tests check every
// File against MaxCost too (parsetest.Check), Symbols and Parts included.
//
// A sweep of the 588,878 files of the real store (tools/parsestat) put
// the most any file made that was not malformed at about 40 bytes of
// text per byte of file, so the budget is far from what a real file needs.

// Cost is what a parse made: the items (features, regions, symbols,
// parts, sections, libraries, anomalies) and the bytes of their text,
// each counted where it is kept (a name shared by a thousand features
// counts a thousand times, as a copy of the File would make it).
type Cost struct{ Items, Bytes int }

// MaxCost is the most a parse of a size-byte buffer may make: room for a
// small file's tables, then one item per byte and 64 bytes of text per
// byte.
func MaxCost(size int64) Cost {
	n := int(min(max(size, 0), 1<<40))
	return Cost{Items: 1<<14 + n, Bytes: 1<<22 + 64*n}
}

// Over reports whether c is over max in either measure.
func (c Cost) Over(max Cost) bool { return c.Items > max.Items || c.Bytes > max.Bytes }

// NewFile is an empty File whose features and regions are held to
// MaxCost(size). A File made otherwise has no budget.
func NewFile(size int64) *File {
	return &File{EntryOffset: -1, budget: MaxCost(size)}
}

// Spend charges one item of n bytes of text to the output budget and
// reports whether it fits: a parser that keeps something Add and
// AddRegion do not (a table of its own) asks first, and stops its loop
// on false.
func (f *File) Spend(n int) bool { return f.spend(n) }

// Spent reports whether the output budget is used up: nothing more is
// kept, so work that only feeds what is kept (a section's md5) is skipped.
func (f *File) Spent() bool { return f.over }

// AddSymbol keeps sym within the output budget and reports whether it
// was kept.
func (f *File) AddSymbol(sym Symbol) bool {
	if !f.spend(32 + len(sym.Name) + len(sym.Library)) {
		return false
	}
	f.Symbols = append(f.Symbols, sym)
	return true
}

// AddSection keeps s within the output budget and reports whether it was
// kept.
func (f *File) AddSection(s Section) bool {
	if !f.spend(32 + len(s.Name) + len(s.Segment)) {
		return false
	}
	f.Sections = append(f.Sections, s)
	return true
}

// AddLibrary keeps l within the output budget and reports whether it was
// kept.
func (f *File) AddLibrary(l string) bool {
	if !f.spend(len(l)) {
		return false
	}
	f.Libraries = append(f.Libraries, l)
	return true
}

// AddIndirect keeps s within the output budget and reports whether it
// was kept.
func (f *File) AddIndirect(s IndirectSym) bool {
	if !f.spend(32 + len(s.Name) + len(s.Library)) {
		return false
	}
	f.Indirect = append(f.Indirect, s)
	return true
}

// MD5 is the hex md5 of b, the bytes at r, hashed once per range: a
// table of sections that all name one range costs one hash, not one per
// entry. It is "" once the budget is spent, when nothing it feeds would
// be kept.
func (f *File) MD5(b []byte, r Range) string {
	if f.over {
		return ""
	}
	if h, ok := f.hashes[r]; ok {
		return h
	}
	sum := md5.Sum(b) //nolint:gosec // the convention for section hashes
	h := hex.EncodeToString(sum[:])
	if f.hashes == nil {
		f.hashes = map[Range]string{}
	}
	f.hashes[r] = h
	return h
}

// Finish holds the tables a parser builds whole, the Parts tree and the
// managed methods, to what is left of the budget, in order: the first
// parts and methods are kept, the rest dropped, and a "more" row says
// how many. Each parser's Parse calls it last, and a fat File's slices
// are finished too.
func (f *File) Finish() {
	for _, s := range f.Slices {
		s.Finish()
	}
	if f.budget == (Cost{}) {
		return
	}
	f.unhalt()
	f.Parts = f.keepParts(f.Parts)
	if f.Managed != nil {
		for i, m := range f.Managed.Methods {
			if !f.spend(len(m.Name) + len(m.PInvoke)) {
				f.Managed.Methods = f.Managed.Methods[:i]
				break
			}
		}
	}
	f.hashes = nil
	f.indexSections()
}

// secSeg is a run of offsets [lo, hi) whose SectionAt answer is
// Sections[idx].
type secSeg struct {
	lo, hi int64
	idx    int
}

// indexSections builds SectionAt's index: the offsets cut at every
// section's start and end, each run answered by the first section in
// table order that holds it. A min-heap of the sections open at each cut
// makes it O(n log n) however the sections overlap.
func (f *File) indexSections() {
	type ev struct {
		at  int64
		idx int
		end bool
	}
	evs := make([]ev, 0, 2*len(f.Sections))
	for i, s := range f.Sections {
		if s.Size > 0 && s.Offset >= 0 {
			evs = append(evs, ev{s.Offset, i, false}, ev{s.Offset + s.Size, i, true})
		}
	}
	slices.SortFunc(evs, func(a, b ev) int { return cmp.Compare(a.at, b.at) })
	var open idxHeap
	closed := map[int]bool{}
	segs := []secSeg{}
	for k := 0; k < len(evs); {
		at := evs[k].at
		for ; k < len(evs) && evs[k].at == at; k++ {
			if evs[k].end {
				closed[evs[k].idx] = true
			} else {
				heap.Push(&open, evs[k].idx)
			}
		}
		for open.Len() > 0 && closed[open[0]] {
			heap.Pop(&open)
		}
		if open.Len() == 0 || k == len(evs) {
			continue
		}
		next, idx := evs[k].at, open[0]
		if n := len(segs); n > 0 && segs[n-1].hi == at && segs[n-1].idx == idx {
			segs[n-1].hi = next
		} else {
			segs = append(segs, secSeg{at, next, idx})
		}
	}
	f.secIdx, f.secN = segs, len(f.Sections)
}

type idxHeap []int

func (h idxHeap) Len() int           { return len(h) }
func (h idxHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h idxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *idxHeap) Push(x any)        { *h = append(*h, x.(int)) } //nolint:forcetypeassert // ints only
func (h *idxHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// keepParts is the prefix of ps (and of each kept part's children) that
// fits the budget. A cut list ends with a row that counts what was cut.
func (f *File) keepParts(ps []Part) []Part {
	for i := range ps {
		p := &ps[i]
		n := len(p.Label) + len(p.Detail) + len(p.Path) + len(p.Value) + len(p.Recipe)
		for _, c := range p.Cells {
			n += len(c)
		}
		if !f.spend(n) {
			cut := countParts(ps[i:])
			return append(ps[:i:i], Part{Label: fmt.Sprintf("… %d more (output budget)", cut)})
		}
		p.Children = f.keepParts(p.Children)
	}
	return ps
}

func countParts(ps []Part) int {
	n := len(ps)
	for _, p := range ps {
		n += countParts(p.Children)
	}
	return n
}

// reserve is the part of the budget spend leaves for what is not charged:
// the anomalies (at most MaxAnomalies, with their details) and the "more"
// rows Finish adds.
var reserve = Cost{Items: 1024, Bytes: 1 << 19}

// spend charges an item of n bytes of text and reports whether it fits.
func (f *File) spend(n int) bool {
	if f.stop != nil && !f.over && f.Tick() {
		return false
	}
	if f.budget == (Cost{}) || f.over {
		return !f.over
	}
	f.spent.Items++
	f.spent.Bytes += n
	if f.spent.Over(Cost{f.budget.Items - reserve.Items, f.budget.Bytes - reserve.Bytes}) {
		f.over = true
		f.Capped = append(f.Capped, "output")
		f.Anomaly("output-capped", -1, "more than %d items or %d bytes of features and regions", f.budget.Items, f.budget.Bytes)
		return false
	}
	return true
}

// Cost is what f holds, its slices included.
func (f *File) Cost() Cost {
	var c Cost
	add := func(n int) { c.Items++; c.Bytes += n }
	for _, ft := range f.Features {
		n := len(ft.Path) + len(ft.Value) + len(ft.Mirror)
		for _, s := range ft.Spans {
			n += 16 + len(s.Label)
		}
		add(n)
	}
	for _, r := range f.Regions {
		add(16 + len(r.Kind) + len(r.Name))
	}
	for _, s := range f.Symbols {
		add(32 + len(s.Name) + len(s.Library))
	}
	for _, s := range f.Sections {
		add(32 + len(s.Name) + len(s.Segment))
	}
	for _, s := range f.Indirect {
		add(32 + len(s.Name) + len(s.Library))
	}
	for _, l := range f.Libraries {
		add(len(l))
	}
	for _, a := range f.Anomalies {
		add(len(a.Code) + len(a.Detail))
	}
	var parts func([]Part)
	parts = func(ps []Part) {
		for _, p := range ps {
			n := len(p.Label) + len(p.Detail) + len(p.Path) + len(p.Value) + len(p.Recipe)
			for _, s := range p.Cells {
				n += len(s)
			}
			add(n)
			parts(p.Children)
		}
	}
	parts(f.Parts)
	if f.Managed != nil {
		for _, m := range f.Managed.Methods {
			add(len(m.Name) + len(m.PInvoke))
		}
	}
	for _, s := range f.Slices {
		sc := s.Cost()
		c.Items += sc.Items
		c.Bytes += sc.Bytes
	}
	return c
}
