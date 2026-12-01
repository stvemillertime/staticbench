package evlist

import (
	"slices"

	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
)

// strCap is the most rows the STRINGS section lists, opened or filtered:
// the Strings view is the table of every string.
const strCap = 1000

// asyncMin is the strings from which a rebuild of the section runs off
// the UI goroutine: below it the rebuild takes well under a frame.
const asyncMin = 20000

// strSec is the STRINGS section's state, kept as strings and their
// verdicts land instead of rebuilt from every string each time:
// which strings its filters
// (views.StringFilters) keep and the typed filter matches, their counts, and
// their order, which is the lens's sort. A new batch is
// filtered, and placed in the order by binary search; a string a verdict
// or a merge touched is filtered again. A change of the lens, the cart items,
// the section's filters or the typed filter reads every string again: for a large buffer in a
// job (Options.Async) over a copy of the strings, the frozen lens and the
// cart items as they were, swapped in when it is done and brought up to date
// with what landed meanwhile. Until then the section shows what it had,
// with "…" in its header (stale).
type strSec struct {
	strState
	want  inputs
	gen   int  // moves with want; a job's result for an older gen is dropped
	stale bool // a job is reading every string for want
}

// inputs are what a full read of the strings depends on.
type inputs struct {
	st      *session.Store
	resets  int
	lens    *profile.Lens
	lensVer int
	fver    uint64
	filter  string
	sf      views.StringFilters
}

// strState is what a read of the strings builds.
type strState struct {
	st     *session.Store
	lens   *profile.Lens
	env    *profile.Env
	filter string
	sf     views.StringFilters
	// taggers are the engines that tagged a string read so far (FLOSS):
	// what views.Chaff judges a string's tags by. A new one judges every
	// string again.
	taggers []string
	// redo: a tagger appeared with too many strings read to judge them
	// again in place; strSec.sync reads them in a job.
	redo    bool
	seen    int // SIDs read
	touched int // the store's Touched log read

	keep, match bitset
	nLens       int // strings the filters keep, before the typed filter
	nKept       int // kept and matched

	// order is every SID read in the lens's order; nil while the lens's
	// sort reads nothing a string has (good, mal…), when the order is
	// arrival order.
	order   []int32
	ordered bool

	// built is the strings a deobfuscation made (stack, tight, decoded:
	// session.Found.Built), and builtOrder them in the order's order. The
	// folded section lists them first: they are the most telling, and
	// they come last (FLOSS runs after strx; a stack string has no
	// offset).
	built      bitset
	builtOrder []int32

	sc, sc2 session.Scratch
}

// bitset is a set of SIDs.
type bitset []uint64

func (b *bitset) set(i int32, on bool) {
	w := int(i) >> 6
	for len(*b) <= w {
		*b = append(*b, 0)
	}
	if on {
		(*b)[w] |= 1 << (i & 63)
	} else {
		(*b)[w] &^= 1 << (i & 63)
	}
}

func (b bitset) has(i int32) bool {
	w := int(i) >> 6
	return w < len(b) && b[w]&(1<<(i&63)) != 0
}

// stringSorted reports whether sort s can order strings: one of its keys
// reads something a string has. good, mal and their shares read
// prevalence, which strings never get.
func stringSorted(s profile.Sort) bool {
	for _, k := range s {
		switch k.Field {
		case "good", "mal", "mal%", "good%":
		default:
			return true
		}
	}
	return false
}

func (v *View) inputs(st *session.Store) inputs {
	in := inputs{st: st, resets: st.Changes().Resets, lens: v.lens(), filter: v.filter, sf: v.strFilters()}
	if in.lens != nil {
		in.lensVer = in.lens.Ver()
		if v.opts.CartVer != nil {
			in.fver = v.opts.CartVer()
		}
	}
	return in
}

// sync brings the section up to date with st and reports whether it
// changed.
func (s *strSec) sync(v *View, st *session.Store) bool {
	in := v.inputs(st)
	if in != s.want {
		s.want = in
		s.gen++
		if v.opts.Async == nil || st.NumStrings() < asyncMin || in.st != s.st {
			// A new store (a tab's first look, or a switch) is read in place:
			// it has not had time to grow large.
			s.strState = newState(st, in.lens, v.env(), in.filter, in.sf)
			s.stale = false
			s.fold()
			return true
		}
		s.start(v, st, in)
		return true
	}
	if s.stale {
		return false // the job's result catches up when it lands
	}
	s.env = v.env()
	changed := s.retouch()
	if s.fold() {
		changed = true
	}
	if s.redo {
		s.redo = false
		s.gen++
		if v.opts.Async == nil {
			s.strState = newState(st, in.lens, v.env(), in.filter, in.sf)
			s.fold()
		} else {
			s.start(v, st, in)
		}
		return true
	}
	return changed
}

// start reads every string in a job.
func (s *strSec) start(v *View, st *session.Store, in inputs) {
	s.stale = true
	gen := s.gen
	snap := st.StringsSnapshot()
	lens := in.lens
	if lens != nil {
		lens = lens.Frozen()
	}
	env := v.env()
	if v.opts.FrozenEnv != nil {
		env = v.opts.FrozenEnv()
	}
	v.opts.Async("evidence strings", func() func() {
		ns := newState(snap, lens, env, in.filter, in.sf)
		ns.fold()
		return func() {
			if s.gen != gen {
				return // the lens moved again: a newer job is coming
			}
			ns.st, ns.lens, ns.env = st, in.lens, v.env()
			ns.sc, ns.sc2 = session.Scratch{}, session.Scratch{}
			s.strState, s.stale = ns, false
			s.retouch() // what landed while the job ran
			s.fold()
			v.dirty = true
		}
	})
}

func newState(st *session.Store, lens *profile.Lens, env *profile.Env, filter string, sf views.StringFilters) strState {
	return strState{
		st: st, lens: lens, env: env, filter: filter, sf: sf, touched: len(st.Touched()),
		ordered: lens != nil && stringSorted(lens.Sort()),
	}
}

// eval reads string i: whether the section's filters keep it and the
// typed filter matches. The lens is not asked: it only orders them.
func (s *strState) eval(i int32) (keep, match bool) {
	e := s.st.StringInto(i, &s.sc)
	return s.sf.Keep(e, s.taggers), matchFilter(e, s.filter)
}

// learn adds string i's taggers and reports whether one was new.
func (s *strState) learn(i int32) bool {
	t := views.LearnTaggers(s.taggers, s.st.StringInto(i, &s.sc))
	grew := len(t) != len(s.taggers)
	s.taggers = t
	return grew
}

// again judges strings [0, n) again: a new tagger changes what is noise.
// A large buffer's are left to a job (redo).
func (s *strState) again(n int) {
	if n >= asyncMin {
		s.redo = true
		return
	}
	for i := range int32(n) { //nolint:gosec // SIDs are int32
		k, m := s.eval(i)
		if k != s.keep.has(i) || m != s.match.has(i) {
			s.count(i, -1)
			s.put(i, k, m)
		}
	}
}

func (s *strState) count(i int32, sign int) {
	k, m := s.keep.has(i), s.match.has(i)
	if k {
		s.nLens += sign
	}
	if k && m {
		s.nKept += sign
	}
}

func (s *strState) put(i int32, keep, match bool) {
	s.keep.set(i, keep)
	s.match.set(i, match)
	s.count(i, 1)
}

// noteBuilt adds string i to built if a deobfuscation made it, and takes
// it out when a later merge says it was not: the detector's child that
// calls FLOSS's stack string a copy of the file's data (evidence.Copied).
func (s *strState) noteBuilt(i int32) {
	is := s.st.StringInto(i, &s.sc).Found().Built()
	if s.built.has(i) && !is {
		s.builtOrder = slices.DeleteFunc(s.builtOrder, func(j int32) bool { return j == i })
		s.built.set(i, false)
		return
	}
	if s.built.has(i) || !is {
		return
	}
	s.built.set(i, true)
	var p int
	if s.ordered {
		p, _ = slices.BinarySearchFunc(s.builtOrder, i, s.less)
	} else {
		p, _ = slices.BinarySearch(s.builtOrder, i) // arrival order
	}
	s.builtOrder = slices.Insert(s.builtOrder, p, i)
}

// less orders two strings by the lens's sort, then arrival.
func (s *strState) less(a, b int32) int {
	x, y := s.st.StringInto(a, &s.sc), s.st.StringInto(b, &s.sc2)
	if c := s.lens.Sort().Compare(x, y, s.env); c != 0 {
		return c
	}
	return int(a - b)
}

// fold reads the strings that arrived since the last call.
func (s *strState) fold() bool {
	n := s.st.NumStrings()
	if s.seen >= n {
		return false
	}
	from := s.seen
	grew := false
	for i := from; i < n; i++ {
		if s.learn(int32(i)) { //nolint:gosec // SIDs are int32
			grew = true
		}
	}
	if grew {
		s.again(from)
	}
	for i := from; i < n; i++ {
		k, m := s.eval(int32(i)) //nolint:gosec // SIDs are int32
		s.put(int32(i), k, m)    //nolint:gosec // SIDs are int32
	}
	s.seen = n
	for i := from; i < n; i++ {
		s.noteBuilt(int32(i)) //nolint:gosec // SIDs are int32
	}
	if s.ordered {
		add := make([]int32, 0, n-from)
		for i := from; i < n; i++ {
			add = append(add, int32(i)) //nolint:gosec // SIDs are int32
		}
		s.insert(add)
	}
	return true
}

// insert places adds in the order: sorted, then each by binary search
// and one copy of the run before it.
func (s *strState) insert(adds []int32) {
	slices.SortFunc(adds, s.less)
	if len(s.order) == 0 || s.less(s.order[len(s.order)-1], adds[0]) < 0 {
		s.order = append(s.order, adds...) // strings arrive in offset order: the usual case
		return
	}
	merged := make([]int32, 0, len(s.order)+len(adds))
	a := s.order
	for _, x := range adds {
		p, _ := slices.BinarySearchFunc(a, x, s.less)
		merged = append(append(merged, a[:p]...), x)
		a = a[p:]
	}
	merged = append(merged, a...)
	s.order = merged
}

// retouch reads again the strings a verdict or a merge touched.
func (s *strState) retouch() bool {
	log := s.st.Touched()
	if s.touched >= len(log) {
		return false
	}
	var moved map[int32]bool
	changed := false
	grew := false
	for _, i := range log[s.touched:] {
		if int(i) < s.seen && s.learn(i) {
			grew = true
		}
	}
	if grew {
		s.again(s.seen)
		changed = true
	}
	for _, i := range log[s.touched:] {
		if int(i) >= s.seen {
			continue
		}
		k, m := s.eval(i)
		if k != s.keep.has(i) || m != s.match.has(i) {
			s.count(i, -1)
			s.put(i, k, m)
			changed = true
		}
		if s.st.StringMerged(i) {
			s.noteBuilt(i) // a merge can add a stack or decoded child
		}
		if s.ordered && s.st.StringMerged(i) {
			// A merge can move a string (its spans, its matches).
			if moved == nil {
				moved = map[int32]bool{}
			}
			moved[i] = true
		}
	}
	s.touched = len(log)
	if len(moved) > 0 {
		s.order = slices.DeleteFunc(s.order, func(i int32) bool { return moved[i] })
		adds := make([]int32, 0, len(moved))
		for i := range moved {
			adds = append(adds, i)
		}
		s.insert(adds)
		for _, i := range adds {
			if s.built.has(i) { // it may have moved in the order
				s.builtOrder = slices.DeleteFunc(s.builtOrder, func(j int32) bool { return j == i })
				s.built.set(i, false)
			}
			s.noteBuilt(i)
		}
		changed = true
	}
	return changed
}

// first lists up to n strings in order that the typed filter matches and
// the section's filters keep; with builtFirst (the folded section), the
// built ones first, then the rest.
func (s *strState) first(n int, builtFirst bool) []*session.Entry {
	if n <= 0 || s.st == nil {
		return nil
	}
	out := make([]*session.Entry, 0, min(n, 64))
	skipBuilt := builtFirst && len(s.builtOrder) > 0
	if skipBuilt {
		for _, i := range s.builtOrder {
			if s.match.has(i) && s.keep.has(i) {
				out = append(out, s.st.String(i))
				if len(out) == n {
					return out
				}
			}
		}
	}
	visit := func(i int32) bool {
		if s.match.has(i) && s.keep.has(i) && !(skipBuilt && s.built.has(i)) {
			out = append(out, s.st.String(i))
		}
		return len(out) < n
	}
	if s.order != nil {
		for _, i := range s.order {
			if !visit(i) {
				break
			}
		}
		return out
	}
	for i := range s.seen {
		if !visit(int32(i)) { //nolint:gosec // SIDs are int32
			break
		}
	}
	return out
}
