package samplediff

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"sync"

	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers/obj"
)

// The diff of code as a person reads it.
// It sorts the changes of a code section into
// addresses that moved and changes of the code; the changes of the code
// were still listed as bytes, one loose line each. Here each change
// carries the instructions of both sides as text, and the changes are
// grouped by the function they lie in: a function both builds have and
// whose code changed, a function only one build has, and a count of the
// ones that are the same.
//
// Where functions start is read per section and on demand, like the
// rest of the code analysis: the function map's ranges and seeds (.pdata,
// .eh_frame, a Go pclntab, exports, the entry point) and the targets of
// the direct calls the linear pass decoded. A function that is only ever
// called through a pointer has no start here and reads as the tail of
// the one before it.

const (
	// MaxOpInsts is how many instructions of each side of a change are
	// kept as text.
	MaxOpInsts = 4
	// MaxFuncText is how many instructions of a function only one side
	// has are kept as text.
	MaxFuncText = 12
	// MaxFuncs caps the functions listed for one section.
	MaxFuncs = 2048
)

// Func is one function of a changed code section that is not the same
// in both samples.
type Func struct {
	// Where is Changed (both have it, its code differs), OnlyA or OnlyB.
	Where Where
	// Name is the function's name in A (in B for one only B has), or
	// sub_<va>; NameB its name in B when both have it.
	Name, NameB string
	// A and B are its file ranges; the one of a side that lacks it is
	// empty.
	A, B obj.Range
	// Text is the first instructions of a function only one side has,
	// and Insts how many it has in all.
	Text  []string
	Insts int
	// Hunks are a changed function's changes of the code, read by
	// aligning its instructions in A with its instructions in B, as
	// file offsets. Moved: the two are at places the byte alignment did
	// not pair (the linker put it elsewhere, or it sits in a stretch
	// that was rebuilt), and they were paired by their instructions.
	Moved bool
	Hunks []Op
}

// Fact is one line of the diff's summary: what the two samples are to
// each other.
type Fact struct {
	Label, Text string
}

// fn is a function start within a section.
type fn struct {
	off  int32
	name string
}

// model is the function map of the section's file, nil when there is
// none (a fat slice, a parse the map cannot use).
func (s *sect) model() *code.Model {
	if s.models == nil {
		return nil
	}
	return s.models()
}

// modelOnce builds f's function map at most once, when a section asks.
func modelOnce(ctx context.Context, data []byte, f *obj.File) func() *code.Model {
	return sync.OnceValue(func() *code.Model {
		var m *code.Model
		_ = buffer.Guard(func() {
			if got, err := funcmap.Build(ctx, data, f); err == nil {
				m = got
			}
		})
		return m
	})
}

// starts lists where s's functions start, by offset in the section,
// with the names the function map has. Offset 0 is always one, so every
// byte is in a function.
func (s *sect) starts(l *listing) []fn {
	n := int64(len(s.raw))
	at := map[int32]string{0: ""}
	put := func(off int64, name string) {
		rel := off - s.rng.Offset
		if rel < 0 || rel >= n {
			return
		}
		if old, ok := at[int32(rel)]; !ok || old == "" { //nolint:gosec // within MaxInsts
			at[int32(rel)] = name //nolint:gosec // within MaxInsts
		}
	}
	if m := s.model(); m != nil {
		for i := range m.Funcs {
			put(m.Funcs[i].Offset, m.Funcs[i].Name)
		}
		for i := range m.Seeds {
			if !m.Seeds[i].NotExec {
				put(m.Seeds[i].Offset, m.Seeds[i].Name)
			}
		}
	}
	// The targets of direct calls: a linear xref scan of this section.
	arm := s.file.Arch == "arm64"
	for i, st := range l.starts {
		o := int(st)
		end := len(s.raw)
		if i+1 < len(l.starts) {
			end = int(l.starts[i+1])
		}
		var to int64
		switch {
		case arm && end-o == 4:
			w := uint32(s.raw[o]) | uint32(s.raw[o+1])<<8 | uint32(s.raw[o+2])<<16 | uint32(s.raw[o+3])<<24
			if w&0xfc000000 != 0x94000000 { // bl
				continue
			}
			to = int64(o) + int64(int32(w<<6)>>6)*4 //nolint:gosec // sign-extends imm26
		case !arm && end-o == 5 && s.raw[o] == 0xe8: // call rel32
			rel := int32(uint32(s.raw[o+1]) | uint32(s.raw[o+2])<<8 | uint32(s.raw[o+3])<<16 | uint32(s.raw[o+4])<<24) //nolint:gosec // rel32
			to = int64(o) + 5 + int64(rel)
		default:
			continue
		}
		if to <= 0 || to >= n {
			continue
		}
		// Only where an instruction starts: a call decoded out of data
		// points anywhere.
		if _, ok := slices.BinarySearch(l.starts, int32(to)); ok { //nolint:gosec // within MaxInsts
			put(to+s.rng.Offset, "")
		}
	}
	out := make([]fn, 0, len(at))
	for off, name := range at {
		out = append(out, fn{off, name})
	}
	slices.SortFunc(out, func(x, y fn) int { return cmp.Compare(x.off, y.off) })
	return out
}

// label names the function at off of s.
func (s *sect) label(f fn) string {
	if f.name != "" {
		return f.name
	}
	if va, ok := s.file.Space().OffsetToVA(s.rng.Offset + int64(f.off)); ok {
		return fmt.Sprintf("sub_%x", va)
	}
	return fmt.Sprintf("at %#x", s.rng.Offset+int64(f.off))
}

// decoder is the text decoder for s's architecture.
func (s *sect) decoder() (disasm.Decoder, bool) {
	return disasm.For(disasm.Key(s.file.Arch, s.file.Endian))
}

// text is the instructions of l that hold [lo, hi) of raw, the first
// limit of them as text, and how many there are.
func (l *listing) text(d disasm.Decoder, raw []byte, va uint64, lo, hi, limit int) (out []string, n int) {
	if hi <= lo || d == nil || len(l.starts) == 0 {
		return nil, 0
	}
	first, end := l.span(lo, hi)
	first = max(first, 0)
	for i := first; i < len(l.starts) && int(l.starts[i]) < end; i++ {
		n++
		if len(out) >= limit {
			continue
		}
		o := int(l.starts[i])
		in, err := d.Decode(raw[o:min(o+d.MaxLen(), len(raw))], va+uint64(o)) //nolint:gosec // o < len(raw)
		if err != nil {
			out = append(out, fmt.Sprintf("(byte %02x: not an instruction)", raw[o]))
			continue
		}
		out = append(out, in.Text())
	}
	return out, n
}

// mapOff carries an offset of one side of an aligned pair to the other:
// toB from A's to B's, else from B's to A's. It fails for a byte inside
// a change that does not keep its length, which the other side does not
// have.
func mapOff(ops []Op, at int64, toB bool) (int64, bool) {
	from := func(o *Op) (int64, int64) { return o.AOff, o.ALen }
	to := func(o *Op) (int64, int64) { return o.BOff, o.BLen }
	if !toB {
		from, to = to, from
	}
	i := sort.Search(len(ops), func(i int) bool { o, _ := from(&ops[i]); return o > at }) - 1
	if i < 0 {
		return at, true // the common prefix
	}
	fo, fl := from(&ops[i])
	tofs, tl := to(&ops[i])
	if at < fo+fl {
		if fl != tl {
			return 0, false
		}
		return tofs + (at - fo), true
	}
	return at + (tofs + tl) - (fo + fl), true
}

// annotate gives every change its instructions as text and groups the
// changes of the code by function. ops still hold offsets into the two
// sections; x and y were read as la and lb.
func annotate(sec *Section, ops []Op, x, y *sect, la, lb *listing) {
	da, _ := x.decoder()
	db, _ := y.decoder()
	sa, sb := x.file.Space(), y.file.Space()
	vaA, _ := sa.OffsetToVA(x.rng.Offset)
	vaB, _ := sb.OffsetToVA(y.rng.Offset)
	for i := range ops {
		o := &ops[i]
		o.TextA, o.InstsA = la.text(da, x.raw, vaA, int(o.AOff), int(o.AOff+o.ALen), MaxOpInsts)
		o.TextB, o.InstsB = lb.text(db, y.raw, vaB, int(o.BOff), int(o.BOff+o.BLen), MaxOpInsts)
		o.Frame = o.Kind == KindCode && frameShift(o)
	}

	sec.functions(ops, x, y, la, lb, func(o *Op) {
		o.TextA, o.InstsA = la.text(da, x.raw, vaA, int(o.AOff), int(o.AOff+o.ALen), MaxOpInsts)
		o.TextB, o.InstsB = lb.text(db, y.raw, vaB, int(o.BOff), int(o.BOff+o.BLen), MaxOpInsts)
		o.Frame = o.Kind == KindCode && frameShift(o)
	}, func(a bool, lo, hi int64) ([]string, int) {
		if a {
			return la.text(da, x.raw, vaA, int(lo), int(hi), MaxFuncText)
		}
		return lb.text(db, y.raw, vaB, int(lo), int(hi), MaxFuncText)
	})
}

const (
	// minAlike is the share of a function's instructions another must
	// have, under the mask, to be taken for the same function.
	minAlike = 0.5
	// minBody is the fewest instructions of a function paired by its
	// instructions alone.
	minBody = 4
	// maxPairs bounds the functions compared with each other.
	maxPairs = 250_000
)

// body is one function of one side: its bytes in the section, its
// instructions without the padding after them, and their keys.
type body struct {
	lo, hi int64
	i0, i1 int
	sum    uint64
	sorted []uint64
}

func (s *sect) body(l *listing, lo, hi int64) body {
	b := body{lo: lo, hi: hi, sum: 14695981039346656037}
	if hi <= lo || len(l.starts) == 0 {
		return b
	}
	b.i0, b.i1 = l.at(int(lo)), l.at(int(hi-1))+1
	arm := s.file.Arch == "arm64"
	for b.i1 > b.i0 {
		o, n := l.start(b.i1-1), l.end(b.i1-1)-l.start(b.i1-1)
		pad := !arm && n == 1 && (s.raw[o] == 0xcc || s.raw[o] == 0x90) ||
			arm && n == 4 && s.raw[o] == 0x1f && s.raw[o+1] == 0x20 && s.raw[o+2] == 0x03 && s.raw[o+3] == 0xd5
		// The zeros a section is filled up with decode as instructions.
		if !pad && !slices.ContainsFunc(s.raw[o:o+n], func(c byte) bool { return c != 0 }) {
			pad = true
		}
		if !pad {
			break
		}
		b.i1--
	}
	keys := l.keys()[b.i0:b.i1]
	for _, k := range keys {
		b.sum = (b.sum ^ k) * 1099511628211
	}
	b.sorted = slices.Clone(keys)
	slices.Sort(b.sorted)
	return b
}

// alike is the share of the longer function's instructions the two
// have in common, under the mask.
func alike(a, b *body) float64 {
	if len(a.sorted) == 0 || len(b.sorted) == 0 {
		return 0
	}
	n := 0
	for p, q := 0, 0; p < len(a.sorted) && q < len(b.sorted); {
		switch c := cmp.Compare(a.sorted[p], b.sorted[q]); {
		case c < 0:
			p++
		case c > 0:
			q++
		default:
			n, p, q = n+1, p+1, q+1
		}
	}
	return float64(n) / float64(max(len(a.sorted), len(b.sorted)))
}

// functions pairs the two sides' functions and lists the ones that are
// not the same in both.
//
// A function of A is B's function where the byte alignment puts its
// start, when the two are alike: the alignment keeps the order of what
// it pairs and anchors on any block that occurs once, so between two
// builds it also pairs a function with a neighbour that resembles it.
// The functions it leaves are paired by their instructions: the same
// under the mask (a function the linker put elsewhere), then the most
// alike (one that moved and changed). What is left is only in A or only
// in B. A pair's changes are read by aligning the two functions'
// instructions, wherever they are.
func (sec *Section) functions(ops []Op, x, y *sect, la, lb *listing, text func(*Op), first func(a bool, lo, hi int64) ([]string, int)) {
	fa, fb := x.starts(la), y.starts(lb)
	endOf := func(fs []fn, i, n int) int64 {
		if i+1 < len(fs) {
			return int64(fs[i+1].off)
		}
		return int64(n)
	}
	ba, bb := make([]body, len(fa)), make([]body, len(fb))
	for i := range fa {
		ba[i] = x.body(la, int64(fa[i].off), endOf(fa, i, len(x.raw)))
	}
	atB := make(map[int64]int, len(fb))
	for j := range fb {
		bb[j] = y.body(lb, int64(fb[j].off), endOf(fb, j, len(y.raw)))
		atB[int64(fb[j].off)] = j
	}
	type pair struct {
		ok    bool
		b     body
		name  string
		moved bool
	}
	pairs := make([]pair, len(fa))
	usedB := make([]bool, len(fb))
	// A name both sides have once is the function, wherever it is (a Go
	// pclntab, exports, symbols): two programs that share a runtime
	// share it under its names.
	named := map[string]int{}
	for j := range fb {
		if n := fb[j].name; n != "" {
			if _, dup := named[n]; dup {
				named[n] = -1
			} else {
				named[n] = j
			}
		}
	}
	seen := map[string]int{}
	for i := range fa {
		seen[fa[i].name]++
	}
	for i := range fa {
		n := fa[i].name
		if j, ok := named[n]; ok && j >= 0 && n != "" && seen[n] == 1 {
			blo, mapped := mapOff(ops, ba[i].lo, true)
			usedB[j] = true
			pairs[i] = pair{ok: true, b: bb[j], name: n, moved: !mapped || blo != bb[j].lo}
		}
	}
	// differ: two functions with names, and not the same one.
	differ := func(i, j int) bool { return fa[i].name != "" && fb[j].name != "" && fa[i].name != fb[j].name }
	// Where the bytes put it.
	for i := range fa {
		a := &ba[i]
		blo, ok := mapOff(ops, a.lo, true)
		if !ok || pairs[i].ok {
			continue
		}
		var b body
		name := fn{off: int32(blo)} //nolint:gosec // within MaxInsts
		if j, isStart := atB[blo]; isStart {
			if usedB[j] || differ(i, j) {
				continue
			}
			b, name = bb[j], fb[j]
		} else {
			// B has the bytes and no call to them: the same extent.
			bhi, ok := mapOff(ops, a.hi, true)
			if _, at := slices.BinarySearch(lb.starts, int32(blo)); !ok || !at || bhi <= blo || bhi > int64(len(y.raw)) { //nolint:gosec // within MaxInsts
				continue
			}
			b = y.body(lb, blo, bhi)
		}
		small := a.i1-a.i0 < minBody && b.i1-b.i0 < minBody
		if a.sum != b.sum && !small && alike(a, &b) < minAlike {
			continue
		}
		if j, isStart := atB[blo]; isStart {
			usedB[j] = true
		}
		pairs[i] = pair{ok: true, b: b, name: y.label(name)}
	}
	// A start of B inside what a function of A was paired with is part
	// of that function: B merely calls into what A reached another way.
	var restA, restB []int
	var taken [][2]int64
	for i := range fa {
		if !pairs[i].ok {
			restA = append(restA, i)
		} else {
			taken = append(taken, [2]int64{pairs[i].b.lo, pairs[i].b.hi})
		}
	}
	slices.SortFunc(taken, func(p, q [2]int64) int { return cmp.Compare(p[0], q[0]) })
	for j := range fb {
		if usedB[j] {
			continue
		}
		at := int64(fb[j].off)
		if k := sort.Search(len(taken), func(k int) bool { return taken[k][0] >= at }) - 1; k >= 0 && at < taken[k][1] {
			usedB[j] = true
			continue
		}
		restB = append(restB, j)
	}
	// The same function at another place.
	bySum := map[uint64][]int{}
	for _, j := range restB {
		bySum[bb[j].sum] = append(bySum[bb[j].sum], j)
	}
	take := func(i, j int) {
		usedB[j] = true
		pairs[i] = pair{ok: true, b: bb[j], name: y.label(fb[j]), moved: true}
	}
	for _, i := range restA {
		if js := bySum[ba[i].sum]; len(js) > 0 && ba[i].i1 > ba[i].i0 && !differ(i, js[0]) {
			bySum[ba[i].sum] = js[1:]
			take(i, js[0])
		}
	}
	// A function that moved and changed: the most alike first.
	type match struct {
		i, j int
		v    float64
	}
	var ms []match
	if len(restA)*len(restB) <= maxPairs {
		for _, i := range restA {
			for _, j := range restB {
				if pairs[i].ok || usedB[j] || differ(i, j) || ba[i].i1-ba[i].i0 < minBody || bb[j].i1-bb[j].i0 < minBody {
					continue
				}
				if v := alike(&ba[i], &bb[j]); v >= minAlike {
					ms = append(ms, match{i, j, v})
				}
			}
		}
	}
	slices.SortStableFunc(ms, func(p, q match) int { return cmp.Compare(q.v, p.v) })
	for _, m := range ms {
		if !pairs[m.i].ok && !usedB[m.j] {
			take(m.i, m.j)
		}
	}
	fileRange := func(s *sect, lo, hi int64) obj.Range {
		return obj.Range{Offset: s.rng.Offset + lo, Length: max(hi-lo, 0)}
	}
	for i := range fa {
		a, p := &ba[i], &pairs[i]
		if !p.ok {
			f := Func{Where: OnlyA, Name: x.label(fa[i]), A: fileRange(x, a.lo, a.hi)}
			f.Text, f.Insts = first(true, a.lo, a.hi)
			sec.Funcs = append(sec.Funcs, f)
			continue
		}
		var hunks []Op
		if a.sum != p.b.sum {
			var ok bool
			if hunks, ok = instDiff(x, y, la, lb, a.i0, a.i1, p.b.i0, p.b.i1); !ok {
				// Too far apart to align: one change, the whole of it.
				hunks = []Op{{AOff: a.lo, ALen: int64(la.start(a.i1)) - a.lo, BOff: p.b.lo, BLen: int64(lb.start(p.b.i1)) - p.b.lo, Kind: KindCode}}
			}
			hunks = slices.DeleteFunc(hunks, func(o Op) bool { return o.Kind != KindCode })
		}
		if len(hunks) == 0 {
			sec.FuncsSame++
			if p.moved {
				sec.FuncsMoved++
			}
			continue
		}
		for k := range hunks {
			text(&hunks[k])
			hunks[k].AOff += x.rng.Offset
			hunks[k].BOff += y.rng.Offset
		}
		sec.Funcs = append(sec.Funcs, Func{Where: Changed, Name: x.label(fa[i]), NameB: p.name, A: fileRange(x, a.lo, a.hi),
			B: fileRange(y, p.b.lo, p.b.hi), Moved: p.moved, Hunks: hunks})
	}
	for _, j := range restB {
		if usedB[j] {
			continue
		}
		f := Func{Where: OnlyB, Name: y.label(fb[j]), B: fileRange(y, bb[j].lo, bb[j].hi)}
		f.Text, f.Insts = first(false, bb[j].lo, bb[j].hi)
		sec.Funcs = append(sec.Funcs, f)
	}
	if len(sec.Funcs) > MaxFuncs {
		sec.Funcs, sec.Capped = sec.Funcs[:MaxFuncs], true
	}
}

// FuncOf is the index of the function of s that change op of the
// section lies in, -1 when none listed does (an address that moved in
// a function that is the same, or a section with no functions).
func (s *Section) FuncOf(op int) int {
	o := &s.Ops[op]
	for i := range s.Funcs {
		if f := &s.Funcs[i]; f.A.Length > 0 && f.A.Offset <= o.AOff && o.AOff < f.A.End() {
			return i
		}
	}
	for i := range s.Funcs {
		if f := &s.Funcs[i]; f.Where == OnlyB && f.B.Offset >= o.BOff && f.B.Offset < o.BOff+max(o.BLen, 1) {
			return i
		}
	}
	return -1
}

// FuncMix counts s's functions that changed and the ones only A and
// only B have.
func (s *Section) FuncMix() (changed, onlyA, onlyB int) {
	for i := range s.Funcs {
		switch s.Funcs[i].Where {
		case Changed:
			changed++
		case OnlyA:
			onlyA++
		case OnlyB:
			onlyB++
		}
	}
	return changed, onlyA, onlyB
}

// stackRef matches what a changed frame size rewrites in x86 text: a
// stack-relative memory operand's displacement, and the constant the
// prologue and epilogue move the stack pointer by.
var stackRef = regexp.MustCompile(`\[[er]?[sb]p[+-]0x[0-9a-f]+\]|^(sub|add) [er]sp, 0x[0-9a-f]+$|^ret 0x[0-9a-f]+$`)

// frameShift reports whether a change of the code is only stack offsets
// that shifted: the same instructions on both sides but for
// displacements off the stack or frame pointer. That is what a function
// whose locals grew or shrank is full of, and it says nothing more than
// that.
func frameShift(o *Op) bool {
	if o.InstsA == 0 || o.InstsA != o.InstsB || len(o.TextA) != o.InstsA || len(o.TextB) != o.InstsB {
		return false
	}
	for i := range o.TextA {
		a, b := o.TextA[i], o.TextB[i]
		if a == b {
			continue
		}
		if !stackRef.MatchString(a) || stackRef.ReplaceAllString(a, "S") != stackRef.ReplaceAllString(b, "S") {
			return false
		}
	}
	return true
}

// FrameMix counts the function's changes that are shifted stack
// offsets and the others.
func (f *Func) FrameMix() (frame, other int) {
	for i := range f.Hunks {
		if f.Hunks[i].Frame {
			frame++
		}
	}
	return frame, len(f.Hunks) - frame
}
