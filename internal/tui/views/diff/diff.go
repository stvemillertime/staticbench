// Package diff is the Diff view: two
// samples side by side as one list. Every row carries a mark for where
// it is: A (only the first sample), B (only the second), = (both) or ~
// (both, changed). The sections come first, aligned, each changed pair
// unfolding into its changed byte ranges; then the feature values that
// changed ("imphash a → b"); then the rule matches, capa matches,
// imports, exports, resources, other features and strings as sets, with
// each key's corpus prevalence. The chips under the title show one side
// at a time, and [both → finder] hands the two samples to the
// commonality finder.
//
// The diff runs off the UI goroutine and the shell hands the view its
// result; the view only draws, and draws only the visible rows.
package diff

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/samplediff"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// State is what the shell hands the view.
type State struct {
	// Res is the diff (nil before the first run lands); Rev changes when
	// it or the prevalence does.
	Res *samplediff.Result
	Rev int
	// A and B name the two samples ("3f9a…c21e (this)", "9c1e…77ab
	// qakbot").
	A, B string
	// Open is set when A is the sample this tab has open: its rows have
	// bytes to jump to and keys to put in the cart.
	Open bool
	// Prev is the corpus prevalence of the rows' keys; a key it lacks is
	// not in the index. PrevDone is false until the lookup has landed.
	Prev     map[string]evidence.Prevalence
	PrevDone bool
	Running  bool
	Err      error
	// Empty is shown when there is nothing to list.
	Empty string
	// StringKey is the open sample's evidence key for a string row, ""
	// when its Strings list has none (the shell knows; the view asks only
	// for the row under the cursor).
	StringKey func(r *samplediff.Row) string
}

// Side is which rows are shown.
type Side int

const (
	SideAll Side = iota
	SideA
	SideB
	SideBoth
	SideChanged
	numSides
)

func (s Side) String() string {
	return [...]string{"all", "A only", "B only", "both", "changed"}[s]
}

// shows reports whether a row that is w is listed on side s.
func (s Side) shows(w samplediff.Where) bool {
	switch s {
	case SideA:
		return w == samplediff.OnlyA
	case SideB:
		return w == samplediff.OnlyB
	case SideBoth:
		return w == samplediff.Both
	case SideChanged:
		return w == samplediff.Changed
	}
	return true
}

const (
	headerRows = 2
	lead       = 3  // the cursor mark, the where mark and a space
	wBadge     = 13 // "3.1k m 2f? 0g" and a space
	wName      = 16
	// opsShown is how many of a section's changes are listed under it
	// (of a split section: of each kind).
	opsShown = 256
	// SplitOver is how many changes a section may have before its list
	// is split: the small ones, addresses that moved,
	// fold into one line, and the larger ones, where the code changed,
	// are what is listed. Which is which is read from the instructions
	// of a code section (samplediff.Section.Insts) and
	// guessed by size elsewhere.
	SplitOver = 200
	// secGroup is the fold group of the sections; a row group g is g+1,
	// and the summary's is sumGroup.
	secGroup = 0
	sumGroup = int(samplediff.NumGroups) + 1
	wFact    = 13
)

type lineKind uint8

const (
	lHeader  lineKind = iota // a group's title: folds
	lSection                 // an aligned pair, or a lone section
	lOp                      // one changed range of a section
	lMore                    // "… n more changes"
	lSmall                   // a split section's small changes: folds
	lRow                     // a set or value row
	lFunc                    // a function of a section: folds
	lText                    // an instruction of a function only one side has
	lFact                    // a line of the summary
	lHunk                    // one change of a function that moved
	lFrame                   // a function's shifted stack offsets: folds
)

type line struct {
	kind  lineKind
	group int
	i     int // section index, or row index
	op    int
	n     int // header: the rows under it; lMore: the changes left out
	// fn is the function of the section the line is under, plus one (0:
	// none); on an lText line op is the instruction's index.
	fn int
}

// View is the Diff view.
type View struct {
	state func() State
	nav   views.ListNav

	res   *samplediff.Result
	side  Side
	fold  map[int]bool    // groups folded
	open  map[int]bool    // sections unfolded
	small map[int]bool    // split sections whose small changes are listed
	funcs map[[2]int]bool // functions unfolded, by section and function
	frame map[[2]int]bool // functions whose shifted stack offsets are listed
	lines []line
	dirty bool

	// search is the typed search (views.Searcher) and find its words. It
	// lists the summary's lines, the sections and the rows that hold each
	// of them (a section by its names and its functions' names), with a
	// group's fold open while it is set; what is under a section is the
	// section's own fold. shown of all of them are listed.
	search     string
	find       []string
	shown, all int

	note    bool
	chipX   [numSides][2]int
	finderX [2]int
	chips   bool
}

// New makes the view over the shell's diff state.
func New(state func() State) *View {
	v := &View{state: state, fold: map[int]bool{}, open: map[int]bool{}, small: map[int]bool{}, funcs: map[[2]int]bool{}, frame: map[[2]int]bool{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Diff" }

func (v *View) hdr() int {
	if v.note {
		return headerRows + 1
	}
	return headerRows
}

func (v *View) sync() State {
	s := v.state()
	v.note = s.Res != nil && len(s.Res.Notes) > 0
	if s.Res != v.res {
		// Another pair: every fold starts over, the cursor at the top. A
		// newer answer for the same pair (the index moved on, an engine
		// landed) keeps both.
		if v.res == nil || s.Res == nil || v.res.A != s.Res.A || v.res.B != s.Res.B {
			clear(v.open)
			clear(v.small)
			clear(v.funcs)
			clear(v.frame)
			clear(v.fold)
			v.nav.Cur, v.nav.Top = 0, 0
		}
		v.res, v.dirty = s.Res, true
	}
	if v.dirty {
		v.build()
	}
	return s
}

// build lists the lines for the result, the side and the folds.
func (v *View) build() {
	v.dirty = false
	v.lines = v.lines[:0]
	r := v.res
	if r == nil {
		v.nav.N = 0
		v.nav.Clamp()
		return
	}
	// The summary is of the pair, so it is shown with every side's
	// lines and not with one side's.
	searched := len(v.find) > 0
	folded := func(g int) bool { return v.fold[g] && !searched }
	v.shown, v.all = 0, 0
	n := 0
	if v.side == SideAll {
		v.all += len(r.Summary)
		for i := range r.Summary {
			if v.foundFact(&r.Summary[i]) {
				n++
			}
		}
	}
	if n > 0 {
		v.shown += n
		v.lines = append(v.lines, line{kind: lHeader, group: sumGroup, n: n})
		for i := range r.Summary {
			if !folded(sumGroup) && v.foundFact(&r.Summary[i]) {
				v.lines = append(v.lines, line{kind: lFact, group: sumGroup, i: i})
			}
		}
	}
	n = 0
	for i := range r.Sections {
		if v.side.shows(r.Sections[i].Where) {
			v.all++
			if v.foundSection(&r.Sections[i]) {
				n++
			}
		}
	}
	v.shown += n
	if n > 0 {
		v.lines = append(v.lines, line{kind: lHeader, group: secGroup, n: n})
		for i := range r.Sections {
			s := &r.Sections[i]
			if folded(secGroup) || !v.side.shows(s.Where) || !v.foundSection(s) {
				continue
			}
			v.lines = append(v.lines, line{kind: lSection, group: secGroup, i: i})
			if !v.open[i] {
				continue
			}
			if !Split(s) {
				v.ops(i, func(*samplediff.Op) bool { return true })
				continue
			}
			nsmall, _ := samplediff.Mix(s.Ops)
			v.lines = append(v.lines, line{kind: lSmall, group: secGroup, i: i, n: nsmall})
			if v.small[i] {
				v.ops(i, (*samplediff.Op).Small)
			}
			if ByFunc(s) {
				v.functions(i)
				continue
			}
			v.ops(i, func(o *samplediff.Op) bool { return !o.Small() })
		}
	}
	for at := 0; at < len(r.Rows); {
		g := r.Rows[at].Group
		end := at
		for end < len(r.Rows) && r.Rows[end].Group == g {
			end++
		}
		n := 0
		for i := at; i < end; i++ {
			if v.side.shows(r.Rows[i].Where) {
				v.all++
				if v.foundRow(&r.Rows[i]) {
					n++
				}
			}
		}
		v.shown += n
		if n > 0 {
			v.lines = append(v.lines, line{kind: lHeader, group: int(g) + 1, n: n})
			for i := at; i < end && !folded(int(g)+1); i++ {
				if v.side.shows(r.Rows[i].Where) && v.foundRow(&r.Rows[i]) {
					v.lines = append(v.lines, line{kind: lRow, group: int(g) + 1, i: i})
				}
			}
		}
		at = end
	}
	v.nav.N = len(v.lines)
	v.nav.EnsureVisible()
}

func (v *View) foundFact(f *samplediff.Fact) bool {
	return len(v.find) == 0 || views.MatchWords(v.find, f.Label, f.Text)
}

func (v *View) foundRow(r *samplediff.Row) bool {
	return len(v.find) == 0 || views.MatchWords(v.find, r.Text, r.ValA, r.ValB, r.Enc, r.Key)
}

// foundSection: the section's names, or a name of a function of it that
// is not the same in both, hold the search.
func (v *View) foundSection(s *samplediff.Section) bool {
	if len(v.find) == 0 || views.MatchWords(v.find, s.Name, s.NameB) {
		return true
	}
	for i := range s.Funcs {
		if views.MatchWords(v.find, s.Funcs[i].Name, s.Funcs[i].NameB) {
			return true
		}
	}
	return false
}

// SetFilter implements views.Filterer: the search.
func (v *View) SetFilter(text string, _ bool) {
	if text == v.search {
		return
	}
	v.search, v.find, v.dirty = text, views.SearchWords(text), true
	v.nav.Cur, v.nav.Top = 0, 0
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	v.sync()
	return views.SearchCount{Shown: v.shown, Total: v.all}
}

// Split reports whether a section's changes are listed in two kinds:
// some of them are small, and it has more than SplitOver or its code
// changes are listed by function, where the addresses
// that moved belong to no function's story.
func Split(s *samplediff.Section) bool {
	if len(s.Ops) <= SplitOver && !ByFunc(s) {
		return false
	}
	small, _ := samplediff.Mix(s.Ops)
	return small > 0
}

// FuncsOver is how many changes of the code a section read as
// instructions may have before they are listed by function: a handful
// reads well enough as a list.
const FuncsOver = 12

// ByFunc reports whether s's changes of the code are listed under the
// functions they lie in.
func ByFunc(s *samplediff.Section) bool {
	if len(s.Funcs) == 0 {
		return false
	}
	_, code := samplediff.Mix(s.Ops)
	return code > FuncsOver
}

// functions lists section i's functions that are not the same in both,
// and under an unfolded one its changes, or the first instructions of
// one only one side has.
func (v *View) functions(i int) {
	s := &v.res.Sections[i]
	for k := range s.Funcs {
		f := &s.Funcs[k]
		v.lines = append(v.lines, line{kind: lFunc, group: secGroup, i: i, fn: k + 1})
		if !v.funcs[[2]int{i, k}] {
			continue
		}
		if f.Where != samplediff.Changed {
			for t := range f.Text {
				v.lines = append(v.lines, line{kind: lText, group: secGroup, i: i, fn: k + 1, op: t})
			}
			if more := f.Insts - len(f.Text); more > 0 {
				v.lines = append(v.lines, line{kind: lMore, group: secGroup, i: i, fn: k + 1, n: more})
			}
			continue
		}
		// The changes of the code first; the stack offsets that only
		// shifted with the frame's size fold into one line after them.
		list := func(frame bool) {
			shown, more := 0, 0
			for n := range f.Hunks {
				switch {
				case f.Hunks[n].Frame != frame:
				case shown < opsShown:
					v.lines = append(v.lines, line{kind: lHunk, group: secGroup, i: i, fn: k + 1, op: n})
					shown++
				default:
					more++
				}
			}
			if more > 0 {
				v.lines = append(v.lines, line{kind: lMore, group: secGroup, i: i, fn: k + 1, n: more})
			}
		}
		list(false)
		if frame, _ := f.FrameMix(); frame > 0 {
			v.lines = append(v.lines, line{kind: lFrame, group: secGroup, i: i, fn: k + 1, n: frame})
			if v.frame[[2]int{i, k}] {
				list(true)
			}
		}
	}
}

// FrameOpen reports whether the shifted stack offsets of function k of
// section i are listed (the shell: ] d steps over them while they are
// folded).
func (v *View) FrameOpen(i, k int) bool { return v.frame[[2]int{i, k}] }

// FuncOpen reports whether function k of section i is unfolded.
func (v *View) FuncOpen(i, k int) bool { return v.funcs[[2]int{i, k}] }

// ops lists section i's changes that keep says to, the first opsShown
// and then how many more there are.
func (v *View) ops(i int, keep func(*samplediff.Op) bool) {
	s := &v.res.Sections[i]
	shown, more := 0, 0
	for k := range s.Ops {
		switch {
		case !keep(&s.Ops[k]):
		case shown < opsShown:
			v.lines = append(v.lines, line{kind: lOp, group: secGroup, i: i, op: k})
			shown++
		default:
			more++
		}
	}
	if more > 0 {
		v.lines = append(v.lines, line{kind: lMore, group: secGroup, i: i, n: more})
	}
}

// SmallOpen reports whether section i's small changes are listed (the
// shell: ] d steps over them while they are folded).
func (v *View) SmallOpen(i int) bool { return v.small[i] }

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if _, ok := v.SideAt(p); ok {
		return views.ZoneSplit
	}
	if v.FinderAt(p) {
		return views.ZoneDiffCommon
	}
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if !ok || p.X < 0 {
		return views.ZoneNone
	}
	switch l := v.lines[r]; {
	case l.kind == lHeader:
		return views.ZoneFold
	case l.kind == lSection && p.X >= lead && p.X < lead+2 && len(v.res.Sections[l.i].Ops) > 0:
		return views.ZoneFold
	case l.kind == lFunc && p.X >= lead+2 && p.X < lead+6:
		return views.ZoneFold
	case l.kind == lFrame && p.X >= lead+6 && p.X < lead+10:
		return views.ZoneFold
	case l.kind == lRow && p.X >= lead && p.X < lead+wBadge-1 && v.res.Rows[l.i].Key != "":
		return views.ZoneBadge
	}
	return views.ZoneData
}

// SideAt is the side chip at p.
func (v *View) SideAt(p views.Point) (Side, bool) {
	if !v.chips || p.Y != 1 {
		return 0, false
	}
	for i, x := range v.chipX {
		if p.X >= x[0] && p.X < x[1] {
			return Side(i), true
		}
	}
	return 0, false
}

// FinderAt reports whether p is on the [both → finder] chip.
func (v *View) FinderAt(p views.Point) bool {
	return v.chips && p.Y == 1 && p.X >= v.finderX[0] && p.X < v.finderX[1]
}

// Side is the side shown.
func (v *View) Side() Side { return v.side }

// SetSide shows side s.
func (v *View) SetSide(s Side) {
	if s < 0 || s >= numSides || s == v.side {
		return
	}
	v.side, v.dirty = s, true
	v.nav.Cur, v.nav.Top = 0, 0
}

// CycleSide steps to the next side (dir < 0: the previous).
func (v *View) CycleSide(dir int) {
	n := int(numSides)
	v.SetSide(Side(((int(v.side)+dir)%n + n) % n))
}

// Lines is the number of lines listed.
func (v *View) Lines() int { v.sync(); return len(v.lines) }

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// Fold implements views.Folder: a group's title folds the group, a
// changed section unfolds into its changed ranges.
func (v *View) Fold(p *views.Point) bool {
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	v.sync()
	if v.nav.Cur >= len(v.lines) {
		return false
	}
	switch l := v.lines[v.nav.Cur]; l.kind {
	case lHeader:
		v.fold[l.group] = !v.fold[l.group]
	case lSection:
		if len(v.res.Sections[l.i].Ops) == 0 {
			return false
		}
		v.open[l.i] = !v.open[l.i]
	case lSmall:
		v.small[l.i] = !v.small[l.i]
	case lFunc:
		k := [2]int{l.i, l.fn - 1}
		v.funcs[k] = !v.funcs[k]
	case lFrame:
		k := [2]int{l.i, l.fn - 1}
		v.frame[k] = !v.frame[k]
	case lText, lHunk, lOp, lMore:
		if l.fn > 0 {
			// Fold the function the line is under, and stand on it.
			v.funcs[[2]int{l.i, l.fn - 1}] = false
			for k := v.nav.Cur; k >= 0; k-- {
				if v.lines[k].kind == lFunc && v.lines[k].i == l.i && v.lines[k].fn == l.fn {
					v.nav.Cur = k
					break
				}
			}
			break
		}
		// Fold what the range belongs to, and stand on it: a split
		// section's small changes, or else the section.
		to := lSection
		if k := v.nav.Cur - 1; l.kind == lOp && v.small[l.i] && v.res.Sections[l.i].Ops[l.op].Small() ||
			l.kind == lMore && k >= 0 && v.lines[k].kind == lOp && v.small[l.i] && v.res.Sections[l.i].Ops[v.lines[k].op].Small() {
			to = lSmall
			v.small[l.i] = false
		} else {
			v.open[l.i] = false
		}
		for k := v.nav.Cur; k >= 0; k-- {
			if v.lines[k].kind == to && v.lines[k].i == l.i {
				v.nav.Cur = k
				break
			}
		}
	default:
		return false
	}
	v.dirty = true
	v.sync()
	return true
}

// Unfold opens section i's changed ranges and puts the cursor on its
// k-th (the shell: a step through the changes follows in the list).
func (v *View) Unfold(i, k int) {
	v.sync()
	if v.res == nil || i < 0 || i >= len(v.res.Sections) {
		return
	}
	if !v.open[i] || v.fold[secGroup] || !v.side.shows(v.res.Sections[i].Where) {
		v.open[i], v.fold[secGroup] = true, false
		if !v.side.shows(v.res.Sections[i].Where) {
			v.side = SideAll
		}
		v.dirty = true
		v.sync()
	}
	// A change of the code of a section listed by function: its function
	// unfolds, and the cursor goes to the function's change that covers
	// it (a stack offset that shifted: under that fold).
	fn, hunk := -1, -1
	if s := &v.res.Sections[i]; ByFunc(s) && k >= 0 && k < len(s.Ops) && !s.Ops[k].Small() {
		if fn = s.FuncOf(k); fn >= 0 {
			o, f := &s.Ops[k], &s.Funcs[fn]
			for n := range f.Hunks {
				if h := &f.Hunks[n]; h.AOff < o.AOff+max(o.ALen, 1) && o.AOff < h.AOff+max(h.ALen, 1) {
					hunk = n
					break
				}
			}
			key := [2]int{i, fn}
			if !v.funcs[key] || hunk >= 0 && f.Hunks[hunk].Frame && !v.frame[key] {
				v.funcs[key] = true
				if hunk >= 0 && f.Hunks[hunk].Frame {
					v.frame[key] = true
				}
				v.dirty = true
				v.sync()
			}
		}
	}
	// The change's own line; or, when it is not listed (past the first
	// opsShown, or one of a split section's folded small changes), the
	// line it is folded into.
	at, sec, small, fnAt := -1, -1, -1, -1
	for n, l := range v.lines {
		if l.group != secGroup || l.i != i {
			continue
		}
		switch l.kind {
		case lSection:
			sec = n
		case lSmall:
			small = n
		case lFunc:
			if l.fn-1 == fn {
				fnAt = n
			}
		case lHunk:
			if l.fn-1 == fn && l.op == hunk && at < 0 {
				at = n
			}
		case lOp:
			if l.op == k && at < 0 {
				at = n
			}
		}
	}
	if at < 0 {
		at = sec
		if fnAt >= 0 {
			at = fnAt
		}
		if small >= 0 && k >= 0 && k < len(v.res.Sections[i].Ops) && v.res.Sections[i].Ops[k].Small() {
			at = small
		}
	}
	if at >= 0 {
		v.nav.Cur = at
		v.nav.EnsureVisible()
	}
}

// Cursor is what the cursor is on: a section (with op >= 0 on one of its
// changed ranges), a row, or neither (a title).
type Cursor struct {
	Section *samplediff.Section
	Index   int // the section's index
	Op      int // -1 on the section's own line
	Row     *samplediff.Row
	// Fn is the function, on a function's line or an instruction of one
	// only one side has; Hunk the change of a function that moved.
	Fn   *samplediff.Func
	Hunk *samplediff.Op
}

// At is what the cursor is on.
func (v *View) At() (Cursor, bool) {
	v.sync()
	if v.nav.Cur >= len(v.lines) {
		return Cursor{}, false
	}
	switch l := v.lines[v.nav.Cur]; l.kind {
	case lSection, lSmall:
		return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: -1}, true
	case lMore:
		if l.fn > 0 {
			return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: -1, Fn: &v.res.Sections[l.i].Funcs[l.fn-1]}, true
		}
		return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: -1}, true
	case lHunk:
		f := &v.res.Sections[l.i].Funcs[l.fn-1]
		return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: -1, Fn: f, Hunk: &f.Hunks[l.op]}, true
	case lFunc, lText, lFrame:
		return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: -1, Fn: &v.res.Sections[l.i].Funcs[l.fn-1]}, true
	case lOp:
		return Cursor{Section: &v.res.Sections[l.i], Index: l.i, Op: l.op}, true
	case lRow:
		return Cursor{Row: &v.res.Rows[l.i], Op: -1}, true
	}
	return Cursor{}, false
}

// AtPoint is At for the line at p; it moves the cursor there.
func (v *View) AtPoint(p views.Point) (Cursor, bool) {
	if !v.MoveTo(p) {
		return Cursor{}, false
	}
	return v.At()
}

// Key is the evidence key of the line under the cursor, whichever
// sample has it: what a pivot takes.
func (v *View) Key() (string, bool) {
	c, ok := v.At()
	switch {
	case !ok:
		return "", false
	case c.Row != nil && c.Row.Key != "":
		return c.Row.Key, true
	case c.Section != nil && c.Op < 0 && c.Fn == nil:
		if k := c.Section.KeyA; k != "" {
			return k, true
		}
		return c.Section.KeyB, c.Section.KeyB != ""
	}
	return "", false
}

// InspectKey implements views.Inspectable: the key under the cursor when
// the open sample has it, so the Inspector shows it and f and c take it.
func (v *View) InspectKey() (string, bool) {
	s := v.sync()
	c, ok := v.At()
	if !ok || !s.Open {
		return "", false
	}
	switch {
	case c.Row != nil && c.Row.Where == samplediff.OnlyB:
		return "", false
	case c.Row != nil && c.Row.Key != "":
		return c.Row.Key, true
	case c.Row != nil && c.Row.Group == samplediff.GroupString && s.StringKey != nil:
		k := s.StringKey(c.Row)
		return k, k != ""
	case c.Section != nil && c.Op < 0 && c.Fn == nil && c.Section.KeyA != "":
		return c.Section.KeyA, true
	}
	return "", false
}

// CursorSpan implements views.Locator: where the line is in the open
// sample.
func (v *View) CursorSpan() (off, length int64, ok bool) {
	s := v.sync()
	c, hit := v.At()
	if !hit || !s.Open {
		return 0, 0, false
	}
	switch {
	case c.Row != nil:
		return c.Row.AOff, c.Row.ALen, c.Row.AOff >= 0 && c.Row.ALen > 0
	case c.Op >= 0:
		o := c.Section.Ops[c.Op]
		return o.AOff, max(o.ALen, 1), true
	case c.Hunk != nil:
		return c.Hunk.AOff, max(c.Hunk.ALen, 1), true
	case c.Fn != nil:
		return c.Fn.A.Offset, c.Fn.A.Length, c.Fn.A.Length > 0
	case c.Section.A.Length > 0:
		return c.Section.A.Offset, c.Section.A.Length, true
	}
	return 0, 0, false
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	if !v.MoveTo(p) {
		return 0, 0, false
	}
	return v.CursorSpan()
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	v.sync()
	if v.res == nil {
		return views.ObjNone
	}
	return views.ObjDiff
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	c, ok := v.At()
	switch {
	case v.res == nil:
		return "no diff"
	case !ok:
		return fmt.Sprintf("line %d/%d · %s", v.nav.Cur+1, len(v.lines), v.side)
	case c.Row != nil:
		return fmt.Sprintf("line %d/%d · %s: %s", v.nav.Cur+1, len(v.lines), c.Row.Group, c.Row.Where)
	case c.Op >= 0:
		return fmt.Sprintf("line %d/%d · %s change %d/%d", v.nav.Cur+1, len(v.lines), c.Section.Name, c.Op+1, len(c.Section.Ops))
	case c.Fn != nil:
		return fmt.Sprintf("line %d/%d · %s function %s: %s", v.nav.Cur+1, len(v.lines), c.Section.Name, c.Fn.Name, c.Fn.Where)
	}
	return fmt.Sprintf("line %d/%d · section %s: %s", v.nav.Cur+1, len(v.lines), c.Section.Name, c.Section.Where)
}

// --- rendering ---

// mark is the where column: its glyph and role.
func mark(w samplediff.Where) (string, theme.Role) {
	switch w {
	case samplediff.OnlyA:
		return "A", theme.SynKeyword
	case samplediff.OnlyB:
		return "B", theme.SynLiteral
	case samplediff.Changed:
		return "~", theme.LintWarning
	}
	return "=", theme.Dim
}

// Short cuts a long value (a hash, a digest) to its start.
func Short(s string) string {
	const keep = 16
	if len(s) <= keep+4 {
		return s
	}
	return s[:keep] + "…"
}

// RowText is a row's text cell.
func RowText(r *samplediff.Row) string {
	switch {
	case r.Where == samplediff.Changed:
		return r.Text + "  " + Short(r.ValA) + " → " + Short(r.ValB)
	case r.Group == samplediff.GroupString:
		s := fmt.Sprintf("%q", r.Text)
		if r.Enc != "" {
			s += "  (" + r.Enc + ")"
		}
		return s
	}
	return r.Text
}

func rng(side string, off, n int64) string {
	return fmt.Sprintf("%s %#x+%#x", side, off, n)
}

// SectionText is a section line's cells after its name: what happened
// to it, then where it is in each sample.
func SectionText(s *samplediff.Section) string {
	var parts []string
	switch s.Where {
	case samplediff.Both:
		parts = append(parts, "identical")
	case samplediff.Changed:
		what := fmt.Sprintf("%s changes", views.Commas(len(s.Ops)))
		if len(s.Ops) == 1 {
			what = "1 change"
		}
		if Split(s) {
			_, larger := samplediff.Mix(s.Ops)
			if s.Insts {
				what += fmt.Sprintf(" (%s where the code changed)", views.Commas(larger))
			} else {
				what += fmt.Sprintf(" (%s larger than %d bytes or resized)", views.Commas(larger), samplediff.SmallOp)
			}
		}
		if s.BytesA == s.BytesB {
			what += fmt.Sprintf(" · %s bytes", views.Commas(int(s.BytesA)))
		} else {
			what += fmt.Sprintf(" · %s bytes of A, %s of B", views.Commas(int(s.BytesA)), views.Commas(int(s.BytesB)))
		}
		if s.Capped {
			what += " (cut short)"
		}
		parts = append(parts, what)
		if s.Dist >= 0 {
			parts = append(parts, fmt.Sprintf("tlsh %d", s.Dist))
		}
	}
	if s.By != "" && s.By != "name" {
		parts = append(parts, "paired by "+s.By)
	}
	if s.A.Length > 0 {
		parts = append(parts, rng("A", s.A.Offset, s.A.Length))
	}
	if s.B.Length > 0 {
		parts = append(parts, rng("B", s.B.Offset, s.B.Length))
	}
	return strings.Join(parts, "  ")
}

func hexBytes(b []byte, n int64) string {
	if n == 0 {
		return "—"
	}
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", c)
	}
	if int64(len(b)) < n {
		sb.WriteString(" …")
	}
	return sb.String()
}

// OpText is one changed range: where it is in A, its bytes there, the
// bytes B has instead and where.
func OpText(o *samplediff.Op) string {
	if o.InstsA+o.InstsB > 0 {
		return fmt.Sprintf("%#x+%d  %s → %s  (B %#x+%d)", o.AOff, o.ALen, instText(o.TextA, o.InstsA), instText(o.TextB, o.InstsB), o.BOff, o.BLen)
	}
	return fmt.Sprintf("%#x+%d  %s → %s  (B %#x+%d)", o.AOff, o.ALen, hexBytes(o.A, o.ALen), hexBytes(o.B, o.BLen), o.BOff, o.BLen)
}

func pad(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

var groupTitle = [...]string{"SECTIONS", "VALUES", "RULES", "CAPA", "IMPORTS", "EXPORTS", "RESOURCES", "FEATURES", "STRINGS", "SUMMARY"}

// badge is a key's prevalence cell.
func badge(s *State, key string) (string, theme.Role) {
	switch {
	case key == "":
		return "", theme.Dim
	case !s.PrevDone:
		return "…", theme.Dim
	}
	p, ok := s.Prev[key]
	if !ok {
		return "—", theme.Dim // the index does not hold it
	}
	text, role, stale := views.Badge(&p)
	if stale {
		text = "~" + text
	}
	return text, role
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	s := v.sync()
	v.nav.Vis = max(c.H-v.hdr(), 1)
	v.nav.EnsureVisible()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))

	head := "diff"
	switch {
	case s.Err != nil:
		head += "  failed: " + s.Err.Error()
	case s.A != "":
		head += "  A " + s.A + "  ↔  B " + s.B
		if s.Res != nil && s.Res.TLSH >= 0 {
			head += fmt.Sprintf("  · tlsh %d", s.Res.TLSH)
		}
		if s.Running {
			head += "  · reading…"
		}
	}
	b.WriteString(tk.Render(theme.Title, ansi.Truncate(head, c.W, "…")))

	// The chips: one side at a time, then both → finder.
	b.WriteByte('\n')
	v.chips = s.Res != nil
	if v.chips {
		counts := [numSides]int{}
		for w, n := range s.Res.Count {
			counts[SideAll] += n
			counts[[...]Side{SideA, SideB, SideBoth, SideChanged}[w]] = n
		}
		// A chip is a block, "[all 236]"; where the blocks' ends would
		// push a chip off the row, the chips are drawn without them.
		format, need := "[%s %d]", 1
		for i := range numSides {
			need += len(fmt.Sprintf(format, i, counts[i])) + 2
		}
		gap := "  "
		if need-2 > c.W {
			format, need = "%s %d", 1
			for i := range numSides {
				need += len(fmt.Sprintf(format, i, counts[i])) + 2
			}
			if need-2 > c.W && need-2-(int(numSides)-1) <= c.W {
				gap = " " // a cell apart, when that keeps the last side on the row
			}
		}
		x := 1
		b.WriteByte(' ')
		for i := range numSides {
			chip := fmt.Sprintf(format, i, counts[i])
			role := views.ChipRole(i == v.side)
			if x+len(chip) > c.W {
				v.chipX[i] = [2]int{}
				continue
			}
			v.chipX[i] = [2]int{x, x + len(chip)}
			b.WriteString(tk.Render(role, chip))
			b.WriteString(tk.Render(theme.Dim, gap))
			x += len(chip) + len(gap)
		}
		const chip = "[both → finder]"
		v.finderX = [2]int{}
		if w := ansi.StringWidth(chip); x+w <= c.W {
			v.finderX = [2]int{x, x + w}
			b.WriteString(tk.Render(theme.Button, chip))
		}
	}
	if v.note {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" "+strings.Join(s.Res.Notes, " · "), c.W, "…")))
	}
	if len(v.lines) == 0 {
		msg := s.Empty
		if v.search != "" && v.all > 0 {
			msg = views.NothingFound
		}
		if msg == "" {
			msg = "nothing on this side"
		}
		b.WriteString("\n" + views.EmptyState(tk, msg, c.W, 0))
		return b.String()
	}
	for i := v.nav.Top; i < len(v.lines) && i < v.nav.Top+v.nav.Vis; i++ {
		b.WriteByte('\n')
		v.line(&b, c, &s, i)
	}
	return b.String()
}

// cell is one styled run of a line.
// instText is one side of a change as instructions: the ones kept,
// and how many more there are.
func instText(text []string, n int) string {
	if n == 0 {
		return "(nothing)"
	}
	s := strings.Join(text, "; ")
	if more := n - len(text); more > 0 {
		s += fmt.Sprintf("; … %d more", more)
	}
	return s
}

// FuncText is a function line's text after its mark.
func FuncText(f *samplediff.Func) string {
	switch f.Where {
	case samplediff.OnlyA:
		return fmt.Sprintf("%s  only A has it: %s, %s bytes at A %#x", f.Name, instructions(f.Insts), views.Commas(int(f.A.Length)), f.A.Offset)
	case samplediff.OnlyB:
		return fmt.Sprintf("%s  only B has it: %s, %s bytes at B %#x", f.Name, instructions(f.Insts), views.Commas(int(f.B.Length)), f.B.Offset)
	}
	frame, n := f.FrameMix()
	what := fmt.Sprintf("%d changes", n)
	switch n {
	case 0:
		what = "only its frame changed size"
	case 1:
		what = "1 change"
	}
	if n > 0 && frame > 0 {
		what += " and a frame that changed size"
	}
	name := f.Name
	if f.NameB != "" && f.NameB != f.Name {
		name += " → " + f.NameB
	}
	t := fmt.Sprintf("%s  %s in %s bytes at A %#x", name, what, views.Commas(int(f.A.Length)), f.A.Offset)
	if f.Moved {
		t += fmt.Sprintf(", in B at %#x", f.B.Offset)
	}
	return t
}

func instructions(n int) string {
	if n == 1 {
		return "1 instruction"
	}
	return views.Commas(n) + " instructions"
}

type cell struct {
	role theme.Role
	text string
}

// CursorText is the line under the cursor as it is drawn, unstyled.
func (v *View) CursorText() string {
	s := v.sync()
	if v.nav.Cur >= len(v.lines) {
		return ""
	}
	var sb strings.Builder
	for _, x := range v.cells(&s, v.nav.Cur) {
		sb.WriteString(x.text)
	}
	return sb.String()
}

// cells are line i's styled runs.
func (v *View) cells(s *State, i int) []cell {
	l := v.lines[i]
	at := " "
	if i == v.nav.Cur {
		at = "▸"
	}
	var cells []cell
	arrow := func(open bool) string {
		if open {
			return "▾ "
		}
		return "▸ "
	}
	switch l.kind {
	case lHeader:
		title := fmt.Sprintf("%s  %d", groupTitle[l.group], l.n)
		if v.side != SideAll {
			title += " " + v.side.String()
		}
		if l.group == sumGroup {
			title = groupTitle[l.group]
		}
		cells = []cell{{theme.Title, at}, {theme.Link, arrow(!v.fold[l.group]) + title}} // a heading that folds
	case lFact:
		f := &v.res.Summary[l.i]
		cells = []cell{{theme.Text, at}, {theme.Dim, "  " + pad(f.Label, wFact) + " "}, {theme.Text, f.Text}}
	case lFunc:
		f := &v.res.Sections[l.i].Funcs[l.fn-1]
		m, mrole := mark(f.Where)
		cells = []cell{{theme.Text, at}, {theme.Link, "    " + arrow(v.funcs[[2]int{l.i, l.fn - 1}])}, {mrole, m + " "}, {theme.Text, FuncText(f)}}
	case lFrame:
		what := fmt.Sprintf("%s stack offsets that shifted: the function's frame changed size", views.Commas(l.n))
		if l.n == 1 {
			what = "1 stack offset that shifted: the function's frame changed size"
		}
		cells = []cell{{theme.Text, at}, {theme.Link, "        " + arrow(v.frame[[2]int{l.i, l.fn - 1}])}, {theme.Dim, what}}
	case lHunk:
		cells = []cell{{theme.Text, at}, {theme.Dim, "          "}, {theme.Text, OpText(&v.res.Sections[l.i].Funcs[l.fn-1].Hunks[l.op])}}
	case lText:
		f := &v.res.Sections[l.i].Funcs[l.fn-1]
		cells = []cell{{theme.Text, at}, {theme.Dim, "          "}, {theme.Text, f.Text[l.op]}}
	case lSection:
		sec := &v.res.Sections[l.i]
		m, mrole := mark(sec.Where)
		fold := "  "
		if len(sec.Ops) > 0 {
			fold = arrow(v.open[l.i])
		}
		name := sec.Name
		if sec.NameB != "" {
			name += " → " + sec.NameB
		}
		// A pair that changed has two hashes, neither of them the pair's.
		key := ""
		if sec.Where != samplediff.Changed {
			key = cmp.Or(sec.KeyA, sec.KeyB)
		}
		bt, brole := badge(s, key)
		cells = []cell{{theme.Text, at}, {mrole, m + " "}, {theme.Link, fold}, {theme.Text, pad(termsafe.Line(name), wName) + " "},
			{theme.Text, SectionText(sec)}}
		if bt != "" {
			cells = append(cells, cell{brole, "  " + bt})
		}
	case lOp:
		o := &v.res.Sections[l.i].Ops[l.op]
		in := "      "
		if l.fn > 0 {
			in = "          "
		}
		cells = []cell{{theme.Text, at}, {theme.Dim, in}, {theme.Text, OpText(o)}}
	case lMore:
		if l.fn > 0 {
			what := "changes (] d steps through them in Hex)"
			if v.res.Sections[l.i].Funcs[l.fn-1].Where != samplediff.Changed {
				what = "instructions"
			}
			cells = []cell{{theme.Text, at}, {theme.Dim, fmt.Sprintf("          … %s more %s", views.Commas(l.n), what)}}
			break
		}
		cells = []cell{{theme.Text, at}, {theme.Dim, fmt.Sprintf("      … %d more changes (] d steps through them in Hex)", l.n)}}
	case lSmall:
		// By size where the section was not read as instructions,
		// by its instructions where it was.
		what := fmt.Sprintf("%s changes of at most %d bytes, the same length in both: addresses and relative calls that moved", views.Commas(l.n), samplediff.SmallOp)
		if v.res.Sections[l.i].Insts {
			what = fmt.Sprintf("%s addresses and relative targets that moved: the instructions are the same in both", views.Commas(l.n))
		}
		cells = []cell{{theme.Text, at}, {theme.Dim, "    " + arrow(v.small[l.i])}, {theme.Dim, what}}
	case lRow:
		r := &v.res.Rows[l.i]
		m, mrole := mark(r.Where)
		bt, brole := badge(s, r.Key)
		cells = []cell{{theme.Text, at}, {mrole, m + " "}, {brole, pad(bt, wBadge-1) + " "}, {theme.Text, RowText(r)}}
		if r.Where == samplediff.Changed && r.KeyB != "" {
			if t, role := badge(s, r.KeyB); t != "" {
				cells = append(cells, cell{theme.Dim, "  B "}, cell{role, t})
			}
		}
	}
	return cells
}

func (v *View) line(b *strings.Builder, c views.Context, s *State, i int) {
	cells := v.cells(s, i)
	if i == v.nav.Cur {
		var sb strings.Builder
		for _, x := range cells {
			sb.WriteString(c.Tokens.Esc(x.text)) // the samples' names and values: their hidden characters shown
		}
		t := ansi.Truncate(sb.String(), c.W, "…")
		role := theme.Selection
		if c.Focused {
			role = theme.Cursor
		}
		b.WriteString(c.Tokens.RenderEsc(role, t+strings.Repeat(" ", max(c.W-ansi.StringWidth(t), 0))))
		return
	}
	used := 0
	for _, x := range cells {
		t := ansi.Truncate(c.Tokens.Esc(x.text), max(c.W-used, 0), "…")
		used += ansi.StringWidth(t)
		b.WriteString(c.Tokens.RenderEsc(x.role, t))
	}
}
