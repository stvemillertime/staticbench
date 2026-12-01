// Package descent is recursive descent of one function at a time
// (and the prologue walk-back fallback).
//
// Descent starts at a function's start, decodes instruction by
// instruction, follows direct jumps and conditional branches, and stops a
// path at a return, an unresolved indirect jump, a trap or halt, bytes
// that do not decode, or the end of the function's range. Direct calls
// are recorded, not followed: each callee is its own function. The output
// is a code.Graph (blocks and edges) and a sparse disasm.Listing of the
// instructions in address order, for the function view.
//
// No decode reads past the function's end. When the function map states
// the function's extent (.pdata, an FDE, a sized symbol, a PLT stub), the
// decoder is only ever handed bytes inside that range or one of its
// chunks, and a branch out of it is an edge out (a tail call), not
// followed. When nothing states it (32-bit PE, a stripped ELF), the start
// is found by walking back from the address asked about to a likely
// prologue, the extent is bounded by the executable section and the next
// known function, and the result is marked heuristic.
//
// Everything is work-capped and runs under buffer.Guard, like the
// parsers: a hostile or truncated file gives a short listing or an error,
// never a panic or a fault.
package descent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"staticbench/internal/deadline"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers/obj"
)

// Work caps.
const (
	// MaxInsts is the most instructions one function decodes (as many as
	// a linear listing shows).
	MaxInsts = disasm.MaxLines
	// MaxHeuristic bounds a heuristic function's extent past its start.
	MaxHeuristic = 1 << 20
	// MaxWalkBack is how far below the address asked about the walk-back
	// looks for a prologue.
	MaxWalkBack = 64 << 10
	// maxCandidates is how many walk-back starts are tried before giving
	// up and starting at the address itself.
	maxCandidates = 12
	// maxTried caps the instructions decoded over every candidate tried.
	maxTried = 4 * MaxInsts
)

// Errors.
var (
	ErrNotCode   = errors.New("descent: not in executable code")
	ErrNotInFile = errors.New("descent: address is not backed by file bytes")
)

// Input is what a descent reads.
type Input struct {
	// Data are the bytes File was parsed from (the mapping). They are
	// only read under buffer.Guard; every byte a result keeps is copied.
	Data []byte
	// File is the native parse holding the code: for a fat Mach-O, the
	// slice (its Space is the slice's).
	File *obj.File
	// Space maps VAs to offsets in Data.
	Space *addr.Space
	// Dec is the guarded decoder for File's architecture.
	Dec disasm.Decoder
	// Model is File's function map; nil when there is none, and then every
	// function is heuristic.
	Model *code.Model

	tk *deadline.Ticker // Containing's and At's ctx
}

// Result is one function after descent.
type Result struct {
	Graph   *code.Graph
	Listing disasm.Listing
	// Note says how a heuristic start was chosen, for the status line:
	// "walked back 0x30 to a prologue", "no prologue reached the hit…".
	Note string
}

// Containing descends the function that holds va: the one the function
// map gives, or the nearest walk-back start whose descent
// reaches va. The listing always holds va: when the map's function does
// not reach it (code behind a jump table), the gap around va is decoded
// and its blocks marked Unreached. When ctx ends first it returns ctx's
// error.
func Containing(ctx context.Context, in Input, va uint64) (*Result, error) {
	in.tk = deadline.New(ctx)
	var r *Result
	err := guard(func() error {
		var err error
		r, err = containing(in, va)
		return err
	})
	return stopped(in, r, err)
}

// stopped is r, err, or ctx's error when the descent's ctx ended.
func stopped(in Input, r *Result, err error) (*Result, error) {
	if in.tk.Now() {
		return nil, in.tk.Err()
	}
	return r, err
}

// At descends the function that starts at va (a fn: goto, a call
// target): the map's function when one starts there, else a heuristic
// function seeded at va, with no walk-back. When ctx ends first it
// returns ctx's error.
func At(ctx context.Context, in Input, va uint64) (*Result, error) {
	in.tk = deadline.New(ctx)
	var r *Result
	err := guard(func() error {
		var err error
		r, err = at(in, va)
		return err
	})
	return stopped(in, r, err)
}

func guard(fn func() error) error {
	var err error
	if gerr := buffer.Guard(func() { err = fn() }); gerr != nil {
		return gerr
	}
	return err
}

func containing(in Input, va uint64) (*Result, error) {
	if err := in.check(va); err != nil {
		return nil, err
	}
	if f, ok := in.Model.FuncAt(va); ok {
		d := in.newDescender(in.mapRanges(f), f)
		d.run(f.Start, chunkStarts(f))
		d.fillGap(va)
		return d.result(""), nil
	}
	return in.walkBack(va)
}

func at(in Input, va uint64) (*Result, error) {
	if err := in.check(va); err != nil {
		return nil, err
	}
	if f, ok := in.Model.FuncAt(va); ok && f.Start == va {
		d := in.newDescender(in.mapRanges(f), f)
		d.run(f.Start, chunkStarts(f))
		return d.result(""), nil
	}
	d := in.heuristic(va)
	d.run(va, nil)
	return d.result(""), nil
}

// check reports why va cannot be descended: no decoder, not in the file,
// not in executable bytes.
func (in Input) check(va uint64) error {
	if in.Dec == nil || in.Space == nil || in.File == nil {
		return fmt.Errorf("%w: no decoder or address space", disasm.ErrNoDecoder)
	}
	off, st := in.Space.Resolve(va)
	if st != addr.InFile || off < 0 || off >= int64(len(in.Data)) {
		return fmt.Errorf("%w: %#x is %s", ErrNotInFile, va, st)
	}
	if _, ok := funcmap.ExecSpan(in.File, off); !ok {
		return fmt.Errorf("%w: %#x (@%#x) is in %s", ErrNotCode, va, off, where(in.File, off))
	}
	return nil
}

func where(f *obj.File, off int64) string {
	if s, ok := f.SectionAt(off); ok && s.Name != "" {
		return s.Name
	}
	return "data"
}

func chunkStarts(f code.Func) []uint64 {
	out := make([]uint64, 0, len(f.Chunks))
	for _, c := range f.Chunks {
		out = append(out, c.Start)
	}
	return out
}

// rng is a VA range the descent may decode, with the file bytes behind
// it: [lo, hi) is backed by Data[off : off+(hi-lo)].
type rng struct {
	lo, hi uint64
	off    int64
}

// mapRanges are f's primary range and chunks, each clamped to the file
// bytes that back it contiguously.
func (in Input) mapRanges(f code.Func) []rng {
	out := make([]rng, 0, 1+len(f.Chunks))
	for _, c := range append([]code.Chunk{{Start: f.Start, End: f.End}}, f.Chunks...) {
		if r, ok := in.backed(c.Start, c.End); ok {
			out = append(out, r)
		}
	}
	return out
}

// backed is [lo, hi) cut to the longest prefix the space backs with
// contiguous file bytes inside Data.
func (in Input) backed(lo, hi uint64) (rng, bool) {
	if hi <= lo {
		return rng{}, false
	}
	off, ok := in.Space.VAToOffset(lo)
	if !ok || off < 0 || off >= int64(len(in.Data)) {
		return rng{}, false
	}
	want := min(int64(min(hi-lo, uint64(len(in.Data)))), int64(len(in.Data))-off) //nolint:gosec // bounded by len(Data)
	if _, ok := in.Space.VARange(lo, want); !ok {
		// The range crosses a mapping's end: keep the longest backed prefix.
		n, step := int64(1), want
		for step > 0 {
			if n+step <= want {
				if _, ok := in.Space.VARange(lo, n+step); ok {
					n += step
					continue
				}
			}
			step /= 2
		}
		want = n
	}
	return rng{lo: lo, hi: lo + uint64(want), off: off}, true //nolint:gosec // want > 0
}

// heuristic is a descender for a function starting at s with no stated
// extent: up to the end of s's executable section, the next function or
// seed the map knows above s, or MaxHeuristic, whichever is first.
func (in Input) heuristic(s uint64) *descender {
	f := code.Func{Start: s, Source: code.SrcHeuristic}
	if sd, ok := in.Model.SeedAt(s); ok {
		f.Name, f.Source = sd.Name, sd.Source|code.SrcHeuristic
	}
	off, _ := in.Space.VAToOffset(s)
	f.Offset = off
	hi := s + MaxHeuristic
	if hi < s {
		hi = ^uint64(0)
	}
	if e, ok := funcmap.ExecSpan(in.File, off); ok {
		hi = min(hi, s+uint64(e.End()-off)) //nolint:gosec // off is inside e
	}
	if nx, ok := in.nextStart(s); ok {
		hi = min(hi, nx)
	}
	var rs []rng
	if r, ok := in.backed(s, hi); ok {
		rs = append(rs, r)
	}
	return in.newDescender(rs, f)
}

// nextStart is the lowest function start or seed the map knows above s.
func (in Input) nextStart(s uint64) (uint64, bool) {
	m := in.Model
	if m == nil {
		return 0, false
	}
	best, ok := uint64(0), false
	if i := sort.Search(len(m.Funcs), func(i int) bool { return m.Funcs[i].Start > s }); i < len(m.Funcs) {
		best, ok = m.Funcs[i].Start, true
	}
	if i := sort.Search(len(m.Seeds), func(i int) bool { return m.Seeds[i].VA > s }); i < len(m.Seeds) && (!ok || m.Seeds[i].VA < best) {
		best, ok = m.Seeds[i].VA, true
	}
	return best, ok
}

// --- the descent itself ---

type inst struct {
	line      disasm.Line
	raw       []byte
	unreached bool
}

type descender struct {
	in     Input
	ranges []rng
	fn     code.Func
	insts  []inst
	at     map[uint64]int // start VA -> index in insts
	lead   map[uint64]bool
	work   []uint64
	g      code.Graph
	budget int // instructions left (MaxInsts)
}

func (in Input) newDescender(rs []rng, f code.Func) *descender {
	if f.Offset == 0 {
		if off, ok := in.Space.VAToOffset(f.Start); ok {
			f.Offset = off
		}
	}
	return &descender{in: in, ranges: rs, fn: f, at: map[uint64]int{}, lead: map[uint64]bool{}, budget: MaxInsts}
}

// rangeOf is the range holding va.
func (d *descender) rangeOf(va uint64) (rng, bool) {
	for _, r := range d.ranges {
		if va >= r.lo && va < r.hi {
			return r, true
		}
	}
	return rng{}, false
}

func (d *descender) push(va uint64) {
	if _, ok := d.rangeOf(va); !ok {
		return
	}
	d.lead[va] = true
	if _, done := d.at[va]; !done {
		d.work = append(d.work, va)
	}
}

// decode decodes the instruction at va, handing the decoder only the
// bytes from va to its range's end.
func (d *descender) decode(va uint64) (inst, bool) {
	r, ok := d.rangeOf(va)
	if !ok {
		return inst{}, false
	}
	off := r.off + int64(va-r.lo)   //nolint:gosec // va-r.lo < r.hi-r.lo, which fits Data
	end := r.off + int64(r.hi-r.lo) //nolint:gosec // as above
	n := min(end-off, int64(d.in.Dec.MaxLen()))
	src := d.in.Data[off : off+n]
	i, err := d.in.Dec.Decode(src, va)
	raw := make([]byte, i.Len)
	copy(raw, src[:i.Len])
	return inst{line: disasm.Line{Off: off, Inst: i, Mapped: true, Err: err}, raw: raw}, true
}

// run descends from start and the extra roots (chunk starts).
func (d *descender) run(start uint64, roots []uint64) {
	d.push(start)
	for i := len(roots) - 1; i >= 0; i-- {
		d.push(roots[i])
	}
	slices.Reverse(d.work) // start first
	for len(d.work) > 0 {
		if d.in.tk.Stop() { // the deadline
			return
		}
		va := d.work[len(d.work)-1]
		d.work = d.work[:len(d.work)-1]
		d.path(va, false)
	}
}

// path decodes straight-line code from va until something ends it.
func (d *descender) path(va uint64, unreached bool) {
	for {
		if d.in.tk.Stop() { // the deadline
			return
		}
		if _, done := d.at[va]; done {
			d.lead[va] = true // something falls or branches into decoded code: a block starts here
			return
		}
		if d.budget <= 0 {
			d.g.Capped = true
			return
		}
		ins, ok := d.decode(va)
		if !ok {
			d.g.AtEnd++ // ran to the end of the function's range
			return
		}
		d.budget--
		ins.unreached = unreached
		d.at[va] = len(d.insts)
		d.insts = append(d.insts, ins)
		i := ins.line.Inst
		next := va + uint64(i.Len) //nolint:gosec // Len >= 1
		switch i.Flow {
		case disasm.Return:
			d.g.Returns++
			return
		case disasm.Indirect:
			d.g.Indirects++
			return
		case disasm.Stop:
			d.g.Traps++
			return
		case disasm.Invalid:
			d.g.Invalids++
			return
		case disasm.Jump:
			if i.HasTarget {
				d.push(i.Target)
			}
			return
		case disasm.CondJump:
			if i.HasTarget {
				d.push(i.Target)
			}
			d.lead[next] = true
		case disasm.Call:
			if i.HasTarget {
				d.g.Calls = append(d.g.Calls, i.Target)
			}
		}
		if next < va { // wrapped past 2^64
			d.g.AtEnd++
			return
		}
		va = next
	}
}

// fillGap decodes the gap around va linearly when descent did not reach
// it, so the hit that opened the function is always in its listing.
func (d *descender) fillGap(va uint64) {
	if _, ok := d.rangeOf(va); !ok {
		return
	}
	lo := d.lowestAbove(va)
	for _, ins := range d.insts {
		s, e := ins.line.Addr, ins.line.Addr+uint64(ins.line.Len) //nolint:gosec // Len >= 1
		if s <= va && va < e {
			return // reached
		}
	}
	r, _ := d.rangeOf(va)
	start := r.lo
	for _, ins := range d.insts {
		if e := ins.line.Addr + uint64(ins.line.Len); e <= va && e > start && ins.line.Addr >= r.lo { //nolint:gosec // Len >= 1
			start = e
		}
	}
	// Decode from start; stop at decoded code or the first terminator past va.
	for p := start; p < r.hi && p < lo; {
		if _, done := d.at[p]; done || d.budget <= 0 {
			return
		}
		ins, ok := d.decode(p)
		if !ok {
			return
		}
		d.budget--
		ins.unreached = true
		d.at[p] = len(d.insts)
		d.insts = append(d.insts, ins)
		f := ins.line.Flow
		next := p + uint64(ins.line.Len) //nolint:gosec // Len >= 1
		if next > va && (f == disasm.Return || f == disasm.Indirect || f == disasm.Stop || f == disasm.Jump || f == disasm.Invalid) {
			return
		}
		if next <= p {
			return
		}
		p = next
	}
}

// lowestAbove is the lowest decoded instruction start above va, or the
// highest address.
func (d *descender) lowestAbove(va uint64) uint64 {
	lo := ^uint64(0)
	for _, ins := range d.insts {
		if a := ins.line.Addr; a > va && a < lo {
			lo = a
		}
	}
	return lo
}

// terminates reports whether f ends a basic block.
func terminates(f disasm.Flow) bool {
	return f == disasm.Jump || f == disasm.CondJump || f == disasm.Return || f == disasm.Indirect ||
		f == disasm.Stop || f == disasm.Invalid
}

// result sorts the instructions into blocks and edges.
func (d *descender) result(note string) *Result {
	slices.SortFunc(d.insts, func(a, b inst) int {
		switch {
		case a.line.Addr < b.line.Addr:
			return -1
		case a.line.Addr > b.line.Addr:
			return 1
		}
		return 0
	})
	g := &d.g
	g.Func = d.fn
	g.Insts = len(d.insts)
	lines := make([]disasm.Line, len(d.insts))
	raw := make([][]byte, len(d.insts))
	var cur *code.Block
	var prev *inst
	hi := d.fn.Start
	for k := range d.insts {
		ins := &d.insts[k]
		lines[k], raw[k] = ins.line, ins.raw
		a := ins.line.Addr
		end := a + uint64(ins.line.Len) //nolint:gosec // Len >= 1
		hi = max(hi, end)
		split := cur == nil || d.lead[a] || terminates(prev.line.Flow) ||
			prev.line.Addr+uint64(prev.line.Len) != a || prev.unreached != ins.unreached //nolint:gosec // Len >= 1
		if prev != nil && a < prev.line.Addr+uint64(prev.line.Len) { //nolint:gosec // Len >= 1
			g.Overlaps++
		}
		if split {
			if cur != nil {
				g.Blocks = append(g.Blocks, *cur)
			}
			cur = &code.Block{Start: a, End: end, Offset: ins.line.Off, Unreached: ins.unreached}
		}
		cur.End = max(cur.End, end)
		cur.Insts++
		prev = ins
	}
	if cur != nil {
		g.Blocks = append(g.Blocks, *cur)
	}
	// Edges, from each block's last instruction.
	starts := make(map[uint64]bool, len(g.Blocks))
	for _, b := range g.Blocks {
		starts[b.Start] = true
	}
	k := 0
	for _, b := range g.Blocks {
		k += b.Insts
		last := d.insts[k-1].line
		to := func(t uint64, kind code.EdgeKind) {
			if !starts[t] {
				if _, in := d.rangeOf(t); in {
					return // in the function but not decoded (a work cap stopped it)
				}
				kind = code.EdgeOut
			}
			g.Edges = append(g.Edges, code.Edge{From: b.Start, To: t, Kind: kind})
		}
		switch last.Flow {
		case disasm.Jump:
			if last.HasTarget {
				to(last.Target, code.EdgeJump)
			}
		case disasm.CondJump:
			if last.HasTarget {
				to(last.Target, code.EdgeTrue)
			}
			if starts[b.End] {
				g.Edges = append(g.Edges, code.Edge{From: b.Start, To: b.End, Kind: code.EdgeFalse})
			}
		case disasm.Fallthrough, disasm.Call:
			if starts[b.End] {
				g.Edges = append(g.Edges, code.Edge{From: b.Start, To: b.End, Kind: code.EdgeFall})
			}
		}
	}
	slices.SortFunc(g.Edges, func(a, b code.Edge) int {
		switch {
		case a.From != b.From:
			return cmpU(a.From, b.From)
		case a.To != b.To:
			return cmpU(a.To, b.To)
		}
		return int(a.Kind) - int(b.Kind)
	})
	g.Edges = slices.Compact(g.Edges)
	slices.Sort(g.Calls)
	g.Calls = slices.Compact(g.Calls)
	if d.fn.Source&code.SrcHeuristic != 0 || d.fn.End <= d.fn.Start {
		g.Func.End = hi
	}
	return &Result{Graph: g, Listing: disasm.Assemble(d.in.Dec.Arch(), lines, raw), Note: note}
}

func cmpU(a, b uint64) int {
	if a < b {
		return -1
	}
	return 1
}
