// Package addr is staticbench's one address layer:
// file offset <-> RVA <-> VA for PE, ELF and Mach-O images,
// fat Mach-O binaries (one Space per slice), flat shellcode, and images a
// tool such as FLOSS (vivisect) or capa loaded at another base. YARA-X
// offsets, parse locations, FLOSS and capa addresses and xrefs all resolve
// through a Space, so they land on the same byte.
//
// A Space is immutable once built and safe for concurrent use. Lookups are
// binary searches over disjoint pieces precomputed by New; where mappings
// overlap, the one listed first wins, in both directions.
//
// Nothing here trusts its input: mappings with a negative offset or a
// non-positive size are ignored, address arithmetic wraps the way the
// loaders' does, and no lookup panics.
package addr

import (
	"container/heap"
	"math"
	"slices"
	"sort"
)

// Mapping maps a VA range onto file bytes: [Addr, Addr+Size) is backed by
// [Offset, Offset+Size). MemSize, when larger than Size, is the extent in
// memory; the tail [Addr+Size, Addr+MemSize) is loaded but not in the file
// (bss, zerofill, a PE section's VirtualSize past its raw data).
type Mapping struct {
	Addr    uint64
	Offset  int64
	Size    int64
	MemSize uint64
}

// Status says where a VA lands.
type Status uint8

const (
	Unmapped  Status = iota // no mapping covers it
	InFile                  // backed by file bytes
	NotInFile               // loaded, but not backed by the file (bss); "not in file" in the UI
)

func (s Status) String() string {
	switch s {
	case InFile:
		return "in file"
	case NotInFile:
		return "not in file"
	}
	return "unmapped"
}

// Slice is one slice of a fat binary: the file range it occupies and its
// own Space (whose offsets are already absolute in the fat buffer).
type Slice struct {
	Offset int64
	Size   int64
	Arch   string
	Space  *Space
}

// Space is one address space. The zero value and a nil *Space map nothing.
type Space struct {
	base   uint64 // native image base: PE ImageBase, lowest loaded VA otherwise
	delta  uint64 // Rebase: caller VAs are native VAs + delta (wrapping)
	maps   []Mapping
	byVA   []piece // file-backed VA ranges, disjoint, sorted
	byOff  []piece // file ranges, disjoint, sorted
	mem    []piece // loaded VA ranges with no file bytes, disjoint, sorted
	slices []Slice
}

// piece is an inclusive range [lo, last] won by mapping m.
type piece struct {
	lo, last uint64
	m        int
}

// New builds the Space of one image loaded at base from its mappings, in
// the order the parser found them.
func New(base uint64, maps []Mapping) *Space {
	s := &Space{base: base, maps: slices.Clone(maps)}
	var va, off, mem []piece
	for i, m := range s.maps {
		if m.Offset < 0 {
			continue
		}
		size := uint64(max(m.Size, 0))
		if size > 0 {
			va = span(va, m.Addr, size, i)
			off = append(off, piece{uint64(m.Offset), uint64(m.Offset) + size - 1, i}) // both < 2^63: no wrap
		}
		if m.MemSize > size {
			mem = span(mem, m.Addr+size, m.MemSize-size, i)
		}
	}
	s.byVA, s.byOff, s.mem = flatten(va), flatten(off), flatten(mem)
	return s
}

// span appends the n > 0 addresses from lo, wrapping past 2^64 the way
// unsigned address arithmetic does (as two pieces).
func span(ps []piece, lo, n uint64, m int) []piece {
	if room := math.MaxUint64 - lo; n-1 > room {
		return append(ps, piece{lo, math.MaxUint64, m}, piece{0, n - 2 - room, m})
	}
	return append(ps, piece{lo, lo + n - 1, m})
}

// Flat is the Space of shellcode or a raw blob loaded at base: VA = base +
// offset for every byte of a size-byte buffer
// (base is 0 unless a tool says otherwise).
func Flat(base uint64, size int64) *Space {
	return New(base, []Mapping{{Addr: base, Offset: 0, Size: size}})
}

// Fat is the Space of a fat binary. A VA is looked up in each slice in
// order (the same VA usually exists in every slice; the first wins); an
// offset is looked up in the slice that holds it.
func Fat(sl []Slice) *Space {
	return &Space{slices: slices.Clone(sl)}
}

// Rebase returns a view of s loaded at base instead of its native base, as
// when vivisect (FLOSS) or capa relocate an image. Offsets do not move;
// every VA is shifted by base - Base(). A fat Space has no single base and
// is returned unchanged.
func (s *Space) Rebase(base uint64) *Space {
	if s == nil || s.slices != nil {
		return s
	}
	r := *s
	r.delta = base - s.base
	return &r
}

// Base is the image base VAs are relative to (after Rebase); 0 for a fat
// Space.
func (s *Space) Base() uint64 {
	if s == nil {
		return 0
	}
	return s.base + s.delta
}

// Mappings returns the mappings s was built from (VAs native, not
// rebased). A fat Space has none of its own; see Slices.
func (s *Space) Mappings() []Mapping {
	if s == nil {
		return nil
	}
	return slices.Clone(s.maps)
}

// Slices returns a fat Space's slices, or nil.
func (s *Space) Slices() []Slice {
	if s == nil {
		return nil
	}
	return slices.Clone(s.slices)
}

// SliceAt returns the fat slice whose file range holds off.
func (s *Space) SliceAt(off int64) (Slice, bool) {
	if s == nil {
		return Slice{}, false
	}
	for _, sl := range s.slices {
		if off >= sl.Offset && off-sl.Offset < sl.Size {
			return sl, true
		}
	}
	return Slice{}, false
}

// VAToOffset maps a VA to the file offset that backs it.
func (s *Space) VAToOffset(va uint64) (int64, bool) {
	off, st := s.Resolve(va)
	return off, st == InFile
}

// Resolve maps a VA to its file offset, or says why it has none: it is
// loaded but not in the file (NotInFile), or nothing maps it. The offset is
// -1 unless the status is InFile.
func (s *Space) Resolve(va uint64) (int64, Status) {
	if s == nil {
		return -1, Unmapped
	}
	if s.slices != nil {
		st := Unmapped
		for _, sl := range s.slices {
			off, t := sl.Space.Resolve(va)
			if t == InFile {
				return off, t
			}
			st = max(st, t)
		}
		return -1, st
	}
	va -= s.delta
	if p, ok := find(s.byVA, va); ok {
		m := s.maps[p.m]
		return m.Offset + int64(va-m.Addr), InFile //nolint:gosec // < m.Size
	}
	if _, ok := find(s.mem, va); ok {
		return -1, NotInFile
	}
	return -1, Unmapped
}

// OffsetToVA maps a file offset to the first VA that loads it.
func (s *Space) OffsetToVA(off int64) (uint64, bool) {
	if s == nil || off < 0 {
		return 0, false
	}
	if s.slices != nil {
		if sl, ok := s.SliceAt(off); ok {
			return sl.Space.OffsetToVA(off)
		}
		return 0, false
	}
	p, ok := find(s.byOff, uint64(off))
	if !ok {
		return 0, false
	}
	m := s.maps[p.m]
	return m.Addr + uint64(off-m.Offset) + s.delta, true //nolint:gosec // >= 0
}

// VARange maps the n bytes at va to the file range that backs all of them
// contiguously, as for a function or basic block's bytes.
func (s *Space) VARange(va uint64, n int64) (int64, bool) {
	if s == nil || n <= 0 {
		return -1, false
	}
	if s.slices != nil {
		for _, sl := range s.slices {
			if off, ok := sl.Space.VARange(va, n); ok {
				return off, true
			}
		}
		return -1, false
	}
	va -= s.delta
	p, ok := find(s.byVA, va)
	if !ok || p.last-va < uint64(n-1) {
		return -1, false
	}
	m := s.maps[p.m]
	return m.Offset + int64(va-m.Addr), true //nolint:gosec // < m.Size
}

// RVAToVA is Base() + rva.
func (s *Space) RVAToVA(rva uint64) uint64 { return s.Base() + rva }

// VAToRVA is va - Base().
func (s *Space) VAToRVA(va uint64) uint64 { return va - s.Base() }

// RVAToOffset maps an RVA to its file offset. In a fat Space each slice is
// tried with its own base.
func (s *Space) RVAToOffset(rva uint64) (int64, bool) {
	if s != nil && s.slices != nil {
		for _, sl := range s.slices {
			if off, ok := sl.Space.RVAToOffset(rva); ok {
				return off, true
			}
		}
		return -1, false
	}
	return s.VAToOffset(s.RVAToVA(rva))
}

// OffsetToRVA maps a file offset to the RVA of the first VA that loads it
// (in a fat Space, relative to its slice's base).
func (s *Space) OffsetToRVA(off int64) (uint64, bool) {
	if s != nil && s.slices != nil {
		if sl, ok := s.SliceAt(off); ok {
			return sl.Space.OffsetToRVA(off)
		}
		return 0, false
	}
	va, ok := s.OffsetToVA(off)
	if !ok {
		return 0, false
	}
	return s.VAToRVA(va), true
}

// find returns the piece holding x.
func find(ps []piece, x uint64) (piece, bool) {
	i := sort.Search(len(ps), func(i int) bool { return ps[i].lo > x }) - 1
	if i < 0 || x > ps[i].last {
		return piece{}, false
	}
	return ps[i], true
}

// flatten turns ranges (possibly overlapping) into disjoint pieces sorted
// by lo, each byte going to the lowest-indexed range that covers it. Pieces
// next to each other from the same range are merged.
func flatten(in []piece) []piece {
	if len(in) == 0 {
		return nil
	}
	byLo := slices.Clone(in)
	slices.SortStableFunc(byLo, func(a, b piece) int {
		switch {
		case a.lo < b.lo:
			return -1
		case a.lo > b.lo:
			return 1
		}
		return a.m - b.m
	})
	// Boundaries: every start, and every end+1 that does not wrap.
	pts := make([]uint64, 0, 2*len(in))
	for _, p := range in {
		pts = append(pts, p.lo)
		if p.last != math.MaxUint64 {
			pts = append(pts, p.last+1)
		}
	}
	slices.Sort(pts)
	pts = slices.Compact(pts)

	var out []piece
	h := &active{}
	next := 0
	for i, lo := range pts {
		for next < len(byLo) && byLo[next].lo <= lo {
			heap.Push(h, byLo[next])
			next++
		}
		for h.Len() > 0 && (*h)[0].last < lo {
			heap.Pop(h)
		}
		if h.Len() == 0 {
			continue
		}
		last := uint64(math.MaxUint64)
		if i+1 < len(pts) {
			last = pts[i+1] - 1
		}
		top := (*h)[0]
		last = min(last, top.last)
		if n := len(out); n > 0 && out[n-1].m == top.m && out[n-1].last+1 == lo {
			out[n-1].last = last
			continue
		}
		out = append(out, piece{lo, last, top.m})
	}
	return out
}

// active is a min-heap of ranges by index (the earliest mapping wins).
type active []piece

func (h active) Len() int           { return len(h) }
func (h active) Less(i, j int) bool { return h[i].m < h[j].m }
func (h active) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *active) Push(x any)        { *h = append(*h, x.(piece)) } //nolint:forcetypeassert // heap.Interface
func (h *active) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
