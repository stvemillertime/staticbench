// Package pivot is the pivot list:
// every corpus sample sharing an evidence key, with its polarity, build
// time, size and TLSH distance to the open sample. It is the second part
// of the Inspector pane (views/sidepane): in a panel too narrow for the
// build time beside the hash, a sample has two rows and the key a line of
// its own. Rows sort by any column, newest build first to start with (s
// cycles, a click on a column header picks it, a second click flips it). Enter opens the row's sample in place, O (or a middle
// click) in a new sample tab; the shell does the opening.
//
// The rows come from one index query made off the UI goroutine; the view
// only sorts and draws, and draws only the visible rows.
package pivot

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/glaslos/tlsh"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/index/pivotrow"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Result is what the shell hands the view for one pivot.
type Result struct {
	Key string
	// Prevalence is the key's badge counts, when the open sample has them.
	Prevalence *evidence.Prevalence
	// Loading is set while the query runs; Err when it failed.
	Loading bool
	Err     error
	Res     pivotrow.Result
	// A pivot that is not a key's postings (the code-reuse
	// pivot) names itself: Title replaces "pivot from: <key>",
	// Summary the counts, and Note is a line under the title (the label
	// suggestion).
	Title, Summary, Note string
	// Shared, when not nil, adds the "shared" column: for each row's
	// sample, how many of the open sample's indexed evidence keys it
	// carries. A sample that is
	// absent shares none; SharedPending marks the counts as still on
	// their way ("…").
	Shared        map[evidence.BufferID]int
	SharedPending bool
	// Empty replaces the line shown when there are no rows, and with no
	// Key it is the whole view: why there is nothing to list.
	Empty string
	// Pinned: the list stays on Key whatever is selected (p, a composed,
	// time or code pivot). When false it follows the selected evidence.
	// The head's chip says which and a click on it changes it.
	Pinned bool
	// Rev changes when the rows were replaced by others of the same
	// number (a new neighbour query): the view rebuilds its list.
	Rev int
	// Picked, when not nil, adds the checkbox column: the samples picked
	// for the commonality finder. The shell owns the
	// set; the view draws it, and a click on a box is views.ZoneFold.
	Picked map[evidence.BufferID]bool
}

// Split is which polarity the list shows
// (results split into malware and goodware).
type Split uint8

const (
	SplitAll Split = iota
	SplitMal
	SplitGood
	numSplits
)

var splitNames = [...]string{"all", "mal", "good"}

func (s Split) String() string { return splitNames[s%numSplits] }

// keeps reports whether the split lists r. A sample in both a malware
// and a goodware corpus is on both sides.
func (s Split) keeps(r *pivotrow.Row) bool {
	switch s {
	case SplitMal:
		return r.Mal
	case SplitGood:
		return r.Good
	}
	return true
}

// Self is the open sample: its row reads "(this)", and the TLSH column
// is the distance to its digest ("" until the digests job lands).
type Self struct {
	ID   evidence.BufferID
	TLSH string
}

// Column is a sortable column.
type Column int

const (
	ColIngest Column = iota // posting (ingest) order: the query's order
	ColSHA
	ColPol
	ColSeen
	ColSize
	ColTLSH
	ColShared
	// A time pivot's columns: the field whose time
	// matched, and how far it is from the pivoted time.
	ColField
	ColDelta
	numCols
)

type colSpec struct {
	col   Column
	title string
	width int
	prio  int // lower is kept first when the panel is narrow
}

// columns in display order.
var columns = []colSpec{
	{ColSHA, "sha256", 9, 0},
	{ColPol, "pol", 4, 2}, // a goodware row is a warning: it stays in a narrow pane
	{ColSeen, "built", builtW, 1},
	{ColSize, "size", 7, 4},
	{ColTLSH, "tlsh", 5, 6}, // room for the sort mark; the first to give way
	{ColShared, "shared", 6, 3},
}

// builtW is the built column: a time in full ("2024-02-15 15:52:25
// UTC"). It is never cut to the day: the other columns give way.
const builtW = 23

// timeColumns are a time pivot's two columns, drawn after pol. A field
// too long for its column keeps its end ("…chain.not_before").
var timeColumns = []colSpec{
	{ColField, "field", 21, 2},
	{ColDelta, "Δ", 12, 1},
}

// fieldW is the field column's width as last fitted.
func (v *View) fieldW() int {
	for _, c := range v.shown {
		if c.col == ColField {
			return c.width
		}
	}
	return timeColumns[0].width
}

// minFieldW is the narrowest the field column gets before it is dropped.
const minFieldW = 12

// timeBuiltPrio is the built column's priority in a time pivot: the
// field and the distance come first.
const timeBuiltPrio = 3

// sortCycle is the order s steps through.
var sortCycle = []Column{ColIngest, ColTLSH, ColSeen, ColSize, ColSHA, ColPol}

// headerRows are the lines above the list: the pin chip with the counts
// (and the split chips), the key, and the column titles.
const headerRows = 3

// hdr is the header's height: one more with a note line.
func (v *View) hdr() int {
	if v.noteRow {
		return headerRows + 1
	}
	return headerRows
}

// per is the screen rows a sample takes: two in a narrow panel, where
// its time is on the row under its hash.
func (v *View) per() int {
	if v.two {
		return 2
	}
	return 1
}

// rowAt is the sample a screen row of the view is on.
func (v *View) rowAt(y int) (int, bool) {
	h := v.hdr()
	if y < h {
		return 0, false
	}
	return v.nav.RowAt(h+(y-h)/v.per(), h)
}

// Pin chips: what the head's chip says while the list follows the
// selection, and while it is pinned.
const (
	ChipFollow = "[pin]"
	ChipPinned = "[pinned]"
)

// PinAt reports whether a point is on the head's pin chip.
func (v *View) PinAt(p views.Point) bool {
	return v.pinX[1] > v.pinX[0] && p.Y == 0 && p.X >= v.pinX[0] && p.X < v.pinX[1]
}

// Need is how many rows the view has to show at w cells wide: one when
// there is nothing to list (the Inspector pane shares its height by it).
func (v *View) Need(w int) int {
	r := v.sync()
	if r.Key == "" {
		return 1
	}
	v.fit(w)
	return v.hdr() + max(len(v.rows), 1)*v.per()
}

type row struct {
	r    *pivotrow.Row
	dist int // TLSH distance to the open sample; -1 unknown
	this bool
}

// View is the pivot list.
type View struct {
	result  func() Result
	self    func() Self
	noteRow bool // the last result had a Note line

	rows []row
	nav  views.ListNav

	sortCol  Column
	desc     bool
	builtFor *pivotrow.Row // first row of the result the rows were built from
	builtN   int
	builtKey string
	selfTLSH string
	builtRev int
	shared   map[evidence.BufferID]int // the last result's
	pending  bool
	timed    bool      // a time pivot: the field and Δ columns are drawn
	shown    []colSpec // columns drawn in the last frame, with their x
	xs       []int
	w        int

	split      Split
	builtSplit Split
	picked     map[evidence.BufferID]bool
	// pick puts a sample in the shell's picked set or takes it out
	// (SetPick); rr is a drag or shift-click picking a run of rows.
	pick   func(id evidence.BufferID, on bool)
	rr     views.RowRange[evidence.BufferID]
	counts [numSplits]int // rows on each side of the last result
	chipX  [numSplits][2]int
	chips  bool // the split chips were drawn in the last frame
	// two: the panel is too narrow for the time beside the hash, so a
	// sample has two rows (fit).
	two  bool
	pinX [2]int // the pin chip's cells in the last frame
	bare bool   // the split chips were drawn without their blocks' ends
}

// lead is the cells before the first column: the cursor mark, and the
// checkbox with its space when rows can be picked.
func (v *View) lead() int {
	if v.picked != nil {
		return 5 // the cursor mark, "[x]" and a space
	}
	return 1
}

// Split is the side of the list shown.
func (v *View) Split() Split { return v.split }

// SetSplit shows one side, keeping the cursor on its sample when that is
// still listed.
func (v *View) SetSplit(s Split) {
	s %= numSplits
	if s == v.split {
		return
	}
	v.split = s
	v.resort()
}

// CycleSplit steps all → malware → goodware.
func (v *View) CycleSplit(step int) Split {
	n := int(numSplits)
	v.SetSplit(Split(((int(v.split)+step)%n + n) % n))
	return v.split
}

// SplitAt is the split chip at p in the header, if one is drawn there.
func (v *View) SplitAt(p views.Point) (Split, bool) {
	if !v.chips || p.Y != 0 {
		return 0, false
	}
	for i, x := range v.chipX {
		if p.X >= x[0] && p.X < x[1] {
			return Split(i), true //nolint:gosec // i < numSplits
		}
	}
	return 0, false
}

// SplitCounts is how many rows of the result each side has.
func (v *View) SplitCounts() (all, mal, good int) {
	v.sync()
	return v.counts[SplitAll], v.counts[SplitMal], v.counts[SplitGood]
}

// Samples lists the samples of the rows shown, in display order.
func (v *View) Samples() []evidence.BufferID {
	v.sync()
	out := make([]evidence.BufferID, len(v.rows))
	for i, r := range v.rows {
		out[i] = r.r.SHA256
	}
	return out
}

// New makes the view over the shell's current pivot and open sample.
func New(result func() Result, self func() Self) *View {
	// Newest build first: the samples of the campaign going on now.
	v := &View{result: result, self: self, sortCol: ColSeen, desc: true}
	v.nav.Vis = 16
	return v
}

// CommonPivot is the pivot list of a common key.
const CommonPivot = "too common to list: more than 10,000 files have this, so the index keeps only its counts (at least those above)"

// NoTimePivot is a time pivot no sample answers.
const NoTimePivot = "no corpus sample has a time there (the fields past the PE header are filled when the corpora are analyzed again)"

// CommonTimePivot is the exact pivot of a second too many samples have.
const CommonTimePivot = "too common: %s samples have this exact second, so it is a compiler's or a packer's constant, not a build time"

// SkippedNote is the line under a time pivot's title when seconds in its
// window were left out ("" for none).
func SkippedNote(n int) string {
	switch {
	case n <= 0:
		return ""
	case n == 1:
		return "left out: 1 second that more than 1,000 samples have (a constant, not a build time)"
	}
	return fmt.Sprintf("left out: %s seconds that more than 1,000 samples each have (constants, not build times)", views.Commas(n))
}

// TimeHead is a time pivot's key as the pivot line says it: the time in
// full, its unix seconds, and the window ("±24h"). ok is false for any
// other key.
func TimeHead(key string) (string, bool) {
	at, window, ok := pivotrow.ParseTimeTerm(key)
	if !ok {
		return "", false
	}
	s := fmt.Sprintf("%s (%d)", evidence.Stamp(at), at)
	if window > 0 {
		return s + " " + pivotrow.WindowText(window), true
	}
	return s + " exactly", true
}

// timeHeadNarrow is a time pivot's key on a key line too narrow for it:
// the window first, so it is what a cut line keeps ("±24h 2024-02-15
// 15:52:25 UTC"). The unix seconds are in the Inspector above it.
func timeHeadNarrow(key string) (string, bool) {
	at, window, ok := pivotrow.ParseTimeTerm(key)
	if !ok {
		return "", false
	}
	if window > 0 {
		return pivotrow.WindowText(window) + " " + evidence.Stamp(at), true
	}
	return "= " + evidence.Stamp(at), true
}

// EmptyPivot is the view with no key and no reason given.
const EmptyPivot = "pivot: select evidence to list who else has it"

// Name implements views.View.
func (v *View) Name() string { return "Pivot" }

// Short implements views.Shorter: "Piv" in a narrow strip.
func (v *View) Short() string { return "Piv" }

func (v *View) sync() Result {
	r := v.result()
	s := v.self()
	v.noteRow = r.Note != ""
	var first *pivotrow.Row
	if len(r.Res.Rows) > 0 {
		first = &r.Res.Rows[0]
	}
	resort := v.sortCol == ColShared && (len(r.Shared) != len(v.shared) || r.SharedPending != v.pending)
	v.shared, v.pending, v.picked = r.Shared, r.SharedPending, r.Picked
	v.timed = r.Res.Time
	if r.Key == v.builtKey && first == v.builtFor && len(r.Res.Rows) == v.builtN && s.TLSH == v.selfTLSH && r.Rev == v.builtRev && v.rows != nil && !resort && v.split == v.builtSplit {
		return r
	}
	if r.Key != v.builtKey {
		v.nav.Cur, v.nav.Top = 0, 0
	}
	v.builtKey, v.builtFor, v.builtN, v.selfTLSH, v.builtRev, v.builtSplit = r.Key, first, len(r.Res.Rows), s.TLSH, r.Rev, v.split
	var self *tlsh.TLSH
	if t, ok := buffer.ParseTLSH(s.TLSH); ok {
		self = t
	}
	v.rows = make([]row, 0, len(r.Res.Rows))
	v.counts = [numSplits]int{SplitAll: len(r.Res.Rows)}
	for i := range r.Res.Rows {
		pr := &r.Res.Rows[i]
		if pr.Mal {
			v.counts[SplitMal]++
		}
		if pr.Good {
			v.counts[SplitGood]++
		}
		if !v.split.keeps(pr) {
			continue
		}
		rw := row{r: pr, dist: -1, this: pr.SHA256 == s.ID}
		if self != nil && !rw.this {
			if t, ok := buffer.ParseTLSH(pr.TLSH); ok {
				rw.dist = self.Diff(t)
			}
		}
		if rw.this {
			rw.dist = 0
		}
		v.rows = append(v.rows, rw)
	}
	v.sortRows()
	v.nav.N = len(v.rows)
	v.nav.Clamp()
	return r
}

// sortRows orders the rows by the sort column; unknown values (no TLSH,
// no first-seen) sort last either way, and ties keep ingest order.
func (v *View) sortRows() {
	key := func(r row) (int64, string, bool) {
		switch v.sortCol {
		case ColTLSH:
			return int64(r.dist), "", r.dist >= 0
		case ColSeen:
			return r.r.Built, "", r.r.Built > 0
		case ColSize:
			return r.r.Size, "", true
		case ColSHA:
			return 0, r.r.SHA256.String(), true
		case ColPol:
			return 0, r.r.Polarity(), true
		case ColField:
			return 0, r.r.Field, r.r.Field != ""
		case ColDelta:
			return r.r.Delta, "", r.r.Field != ""
		case ColShared:
			// Most shared first when ascending: it is the column's
			// useful end.
			return -int64(v.shared[r.r.SHA256]), "", v.shared != nil
		}
		return 0, "", true
	}
	if v.sortCol == ColIngest {
		if v.desc {
			slices.Reverse(v.rows)
		}
		return
	}
	slices.SortStableFunc(v.rows, func(a, b row) int {
		ai, as, aok := key(a)
		bi, bs, bok := key(b)
		if aok != bok {
			if aok {
				return -1
			}
			return 1
		}
		c := cmp.Or(cmp.Compare(ai, bi), cmp.Compare(as, bs))
		if v.desc {
			c = -c
		}
		return c
	})
}

// resort keeps the cursor on the same sample across a sort change.
func (v *View) resort() {
	var at *pivotrow.Row
	if v.nav.Cur < len(v.rows) {
		at = v.rows[v.nav.Cur].r
	}
	// Rebuild from the result's order, then sort.
	v.rows = nil
	v.sync()
	for i, r := range v.rows {
		if r.r == at {
			v.nav.Cur = i
		}
	}
	v.nav.EnsureVisible()
}

// Sort reports the sort column and direction.
func (v *View) Sort() (Column, bool) { return v.sortCol, v.desc }

// CycleSort implements views.Sorter: the next column in sortCycle,
// ascending.
func (v *View) CycleSort() {
	cycle := sortCycle
	i := slices.Index(cycle, v.sortCol)
	v.sortCol, v.desc = cycle[(i+1)%len(cycle)], false
	v.resort()
}

// SortAt implements views.SortClicker: a click on a column title sorts
// by it, a second click on the same one flips the direction.
func (v *View) SortAt(p views.Point) bool {
	v.sync()
	if p.Y != v.hdr()-1 {
		return false
	}
	if p.X < v.lead() {
		return false
	}
	if p.Y == 0 { // an empty view's one line is not the column titles
		return false
	}
	for i, c := range v.shown {
		if p.X >= v.xs[i] && p.X < v.xs[i]+c.width+1 {
			if v.sortCol == c.col {
				v.desc = !v.desc
			} else {
				v.sortCol, v.desc = c.col, false
			}
			v.resort()
			return true
		}
	}
	return false
}

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy); v.rr.Reset() }

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
		v.rr.Reset()
	}
	return ok
}

// --- a run of picked rows (views.Selecter, views.RowRange) ---

// SetPick installs the shell's setter of the picked set: with it, a drag
// over the rows (or a shift-click, or shift+up/down) picks a run of them,
// as a drag marks rows in Strings.
func (v *View) SetPick(f func(id evidence.BufferID, on bool)) { v.pick = f }

// ToggleSelect implements views.Selecter (v): the cursor's row is picked
// or unpicked, as Space does.
func (v *View) ToggleSelect() {
	if id, ok := v.CursorSample(); ok && v.pick != nil {
		v.pick(id, !v.picked[id])
	}
}

// Extend implements views.Selecter (shift+up, shift+down).
func (v *View) Extend(_, dy int) { v.sync(); v.rr.Extend(v, dy) }

// ExtendTo implements views.Selecter (shift-click, drag): every row from
// the cursor's to the one at p is picked.
func (v *View) ExtendTo(p views.Point) bool { v.sync(); return v.rr.To(v, p) }

// Selecting implements views.Selecter: picks are kept until cleared.
func (v *View) Selecting() bool { return false }

// RangeRow, RangeCursor, RangeMove, RangeKey, RangeMarked and RangeMark
// implement views.RangeRows. With no picked set (no checkbox column)
// there are no rows to pick.
func (v *View) RangeRow(p views.Point) (int, bool) {
	r, ok := v.rowAt(p.Y)
	return r, ok && r < len(v.rows) && v.picked != nil && v.pick != nil
}
func (v *View) RangeCursor() int { return v.nav.Cur }
func (v *View) RangeMove(dy int) { v.nav.MoveRows(dy) }
func (v *View) RangeKey(i int) (evidence.BufferID, bool) {
	if i < 0 || i >= len(v.rows) || v.rows[i].r == nil {
		return evidence.BufferID{}, false
	}
	return v.rows[i].r.SHA256, true
}
func (v *View) RangeMarked(id evidence.BufferID) bool { return v.picked[id] }
func (v *View) RangeMark(id evidence.BufferID, on bool) {
	if v.pick == nil || v.picked == nil {
		return
	}
	v.pick(id, on)
	// The view's copy follows, for the rest of this run (the next sync
	// reads the shell's set again): building that set once per row would
	// make a long drag quadratic.
	if on {
		v.picked[id] = true
	} else {
		delete(v.picked, id)
	}
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if v.PinAt(p) {
		return views.ZonePin
	}
	if _, ok := v.SplitAt(p); ok {
		return views.ZoneSplit
	}
	if p.Y == v.hdr()-1 && p.Y > 0 {
		return views.ZoneSort
	}
	if _, ok := v.rowAt(p.Y); ok && p.X >= 0 {
		if v.picked != nil && p.X >= 1 && p.X < v.lead() {
			return views.ZoneFold // the checkbox: a click picks the row
		}
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// CursorSample implements views.SamplePicker.
func (v *View) CursorSample() (evidence.BufferID, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) {
		return v.rows[v.nav.Cur].r.SHA256, true
	}
	return evidence.BufferID{}, false
}

// CursorRow is the corpus row under the cursor (the Inspector's "sample"
// section reads it).
func (v *View) CursorRow() (pivotrow.Row, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].r != nil {
		return *v.rows[v.nav.Cur].r, true
	}
	return pivotrow.Row{}, false
}

// SampleAt implements views.SamplePicker; it moves the cursor there.
func (v *View) SampleAt(p views.Point) (evidence.BufferID, bool) {
	if !v.MoveTo(p) {
		return evidence.BufferID{}, false
	}
	return v.CursorSample()
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return views.ObjSample
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.CursorSample(); ok {
		return views.ObjSample
	}
	return views.ObjNone
}

// Where implements views.Describer: the row and where the sample came
// from.
func (v *View) Where() string {
	v.sync()
	if v.nav.Cur >= len(v.rows) {
		return "no samples"
	}
	r := v.rows[v.nav.Cur].r
	s := fmt.Sprintf("row %s/%s", views.Commas(v.nav.Cur+1), views.Commas(len(v.rows)))
	if len(r.Corpora) > 0 {
		s += " · " + r.Corpora[0]
		if r.Source != "" {
			s += "/" + r.Source
		}
	}
	return s
}

// CursorIndex is the cursor's row on screen (0 = the first sample row
// drawn).
func (v *View) CursorIndex() int { v.sync(); return (v.nav.Cur - v.nav.Top) * v.per() }

// Rows is the number of sample rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// --- rendering ---

// ShortHash is a sample hash as the mockups abbreviate it ("3f9a…c21e").
func ShortHash(id evidence.BufferID) string {
	h := id.String()
	return h[:4] + "…" + h[len(h)-4:]
}

func (v *View) cell(r row, c Column) (string, theme.Role) {
	switch c {
	case ColSHA:
		return ShortHash(r.r.SHA256), theme.Text
	case ColPol:
		switch r.r.Polarity() {
		case "good", "both":
			return r.r.Polarity(), theme.Common
		case "mal":
			return "mal", theme.Rare
		}
		return r.r.Polarity(), theme.Dim
	case ColSeen:
		if r.this {
			return "(this)", theme.Dim
		}
		if r.r.Built <= 0 {
			return "—", theme.Text
		}
		return pivotrow.BuiltText(r.r.Built), theme.Text
	case ColField:
		if r.r.Field == "" {
			return "—", theme.Dim
		}
		if f, w := r.r.Field, v.fieldW(); ansi.StringWidth(f) > w {
			return ansi.TruncateLeft(f, ansi.StringWidth(f)-w+1, "…"), theme.Text
		}
		return r.r.Field, theme.Text
	case ColDelta:
		if r.r.Field == "" {
			return "—", theme.Dim
		}
		return pivotrow.DeltaText(r.r.Delta), theme.Text
	case ColSize:
		return humanSize(r.r.Size), theme.Text
	case ColTLSH:
		if r.this || r.dist < 0 {
			return "—", theme.Dim
		}
		return fmt.Sprint(r.dist), DistRole(r.dist)
	case ColShared:
		switch n, ok := v.shared[r.r.SHA256]; {
		case r.this:
			return "—", theme.Dim
		case v.pending && !ok:
			return "…", theme.Dim
		case n == 0:
			return "0", theme.Dim
		default:
			return views.Commas(n), theme.Text
		}
	}
	return "", theme.Text
}

// Near and Related are the TLSH distance thresholds: at most Near is a
// near-duplicate, at most Related is related.
const (
	Near    = 30
	Related = 70
)

// DistRole is the colour of a TLSH distance: the prevalence roles, so a
// near-duplicate stands out as a rare key does and a far sample is
// dimmed.
func DistRole(d int) theme.Role {
	switch {
	case d <= Near:
		return theme.Rare
	case d <= Related:
		return theme.Uncommon
	}
	return theme.Dim
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

// fit picks the columns that fit in w cells (by priority) and their x.
func (v *View) fit(w int) {
	columns := slices.Clone(columns)
	if v.shared == nil && !v.pending {
		columns = columns[:len(columns)-1] // no "shared" column
	}
	if v.timed { // field and Δ after pol
		columns = slices.Insert(columns, 2, timeColumns...)
		for i := range columns {
			if columns[i].col == ColSeen {
				columns[i].prio = timeBuiltPrio
			}
		}
	}
	keep := make([]bool, len(columns))
	used := v.lead()
	order := make([]int, len(columns))
	for i := range order {
		order[i] = i
	}
	prio := func(i int) int { return columns[i].prio }
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(prio(a), prio(b)) })
	for _, i := range order {
		if columns[i].col == ColField && used+columns[i].width+1 > w && used+minFieldW+1 <= w {
			columns[i].width = w - used - 1 // the field's end still tells the fields apart
		}
		if used+columns[i].width+1 <= w || i == 0 {
			keep[i] = true
			used += columns[i].width + 1
		}
	}
	// The time a narrow panel has no column for goes on a row of its
	// own under the hash (never cut to the day): a time pivot's distance
	// and field, any other pivot's build time.
	v.two = false
	for i, c := range columns {
		if !keep[i] && (c.col == ColDelta || c.col == ColSeen && !v.timed) {
			v.two = true
		}
	}
	v.shown, v.xs = v.shown[:0], v.xs[:0]
	x := v.lead()
	for i, c := range columns {
		if keep[i] {
			v.shown = append(v.shown, c)
			v.xs = append(v.xs, x)
			x += c.width + 1
		}
	}
}

// summary is the pivot line's counts: "5 mal / 0 good".
func summary(r Result) string {
	if p := r.Prevalence; p != nil {
		if p.Common {
			return fmt.Sprintf("%s+ mal / %s+ good", views.Commas(p.MalFiles), views.Commas(p.GoodFiles))
		}
		return fmt.Sprintf("%s mal / %s good", views.Commas(p.MalFiles), views.Commas(p.GoodFiles))
	}
	mal, good := 0, 0
	for i := range r.Res.Rows {
		if r.Res.Rows[i].Mal {
			mal++
		}
		if r.Res.Rows[i].Good {
			good++
		}
	}
	return fmt.Sprintf("%d mal / %d good", mal, good)
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	r := v.sync()
	v.w = c.W
	v.fit(c.W)
	v.nav.Vis = max((c.H-v.hdr())/v.per(), 1)
	v.nav.EnsureVisible()
	tk := c.Tokens
	v.pinX, v.chips = [2]int{}, false
	if r.Key == "" {
		// Nothing to list: why, or what to press, wrapped to the panel.
		msg := EmptyPivot
		if r.Empty != "" {
			msg = r.Empty
		}
		if c.H == 1 {
			return tk.Render(theme.Dim, ansi.Truncate(msg, c.W, "…"))
		}
		return views.EmptyState(tk, msg, c.W, c.H)
	}
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))

	// The key has a line of its own, under the counts: with its words
	// where they fit, and a time pivot's window first where they do not.
	key := tk.Esc(r.Key) // a key holds the sample's value (C1 and bidi are not %-escaped)
	keyLine := " pivot from: " + key
	if t, ok := TimeHead(r.Key); ok {
		keyLine = " pivot from: " + t
		key, _ = timeHeadNarrow(r.Key)
	}
	if r.Title != "" {
		keyLine, key = " "+r.Title, r.Title
	}
	if ansi.StringWidth(keyLine) > c.W {
		keyLine = " " + key
	}
	right := ""
	switch {
	case r.Loading && r.Summary == "":
		right = "loading…"
	case r.Err != nil:
		right = "failed: " + r.Err.Error()
	case r.Summary != "":
		right = r.Summary
	default:
		right = summary(r)
		if r.Res.Truncated() {
			right += fmt.Sprintf(" · first %s of %s", views.Commas(len(r.Res.Rows)), views.Commas(r.Res.Total))
		}
	}
	// The pin chip starts the head: the list follows the selection, or
	// stays on this key. The counts follow it.
	chip, chipRole := ChipFollow, theme.Chip
	if r.Pinned {
		chip, chipRole = ChipPinned, theme.ChipOn
	}
	cw := ansi.StringWidth(chip)
	v.pinX = [2]int{0, cw}
	b.WriteString(tk.Render(chipRole, chip))
	b.WriteString(tk.Render(theme.Dim, " "))
	room := max(c.W-cw-1, 0)
	// The split chips sit at the right end of the line, with the number
	// picked before them; a panel too narrow for them and the counts
	// drops them.
	picks := ""
	if n := v.pickedShown(); n > 0 {
		picks = fmt.Sprintf("%d ticked  ", n)
	}
	// A split chip is a block, "[all 6]"; where the blocks' ends would
	// leave the chips no room, they are drawn without them.
	v.bare = false
	fits := func() (int, bool) {
		at := c.W - v.chipsWidth() - 1
		return at, at-ansi.StringWidth(picks)-2 >= cw+1+min(ansi.StringWidth(right), minHead)
	}
	if _, ok := fits(); !ok {
		v.bare = true
	}
	if _, ok := fits(); !ok {
		// The chips are what a click splits by: the count of ticked rows
		// goes before they do ("[pinned]" is two cells wider than "[pin]",
		// and took the chips with it in a 53-column Inspector).
		picks = ""
	}
	if r.Err == nil && (v.counts[SplitAll] > 0 || v.split != SplitAll) {
		if at, ok := fits(); ok {
			v.chips = true
			x := at
			for i := range numSplits {
				lbl := v.chipLabel(i)
				v.chipX[i] = [2]int{x, x + ansi.StringWidth(lbl)}
				x += ansi.StringWidth(lbl) + 1
			}
		}
	}
	if v.chips {
		w := room - v.chipsWidth() - 1 - ansi.StringWidth(picks) - 2
		l := ansi.Truncate(right, w, "…")
		b.WriteString(tk.RenderEsc(theme.Title, l+strings.Repeat(" ", max(w-ansi.StringWidth(l), 0)+2)))
		b.WriteString(tk.Render(theme.Dim, picks))
		for i := range numSplits {
			b.WriteString(tk.Render(views.ChipRole(i == v.split), v.chipLabel(i)))
			b.WriteString(tk.Render(theme.Dim, " "))
		}
	} else {
		b.WriteString(tk.RenderEsc(theme.Title, ansi.Truncate(right, room, "…")))
	}
	b.WriteString("\n" + tk.RenderEsc(theme.Title, ansi.Truncate(keyLine, c.W, "…")))
	if v.noteRow {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" "+r.Note, c.W, "…")))
	}

	// Column titles; the sort column carries ▴ or ▾.
	var hb strings.Builder
	hb.WriteString(strings.Repeat(" ", v.lead()))
	for i, col := range v.shown {
		t := col.title
		if col.col == v.sortCol {
			if v.desc {
				t += "▾"
			} else {
				t += "▴"
			}
		}
		if i < len(v.shown)-1 {
			t = ansi.Truncate(t, col.width, "") + strings.Repeat(" ", max(col.width-ansi.StringWidth(t), 0)+1)
		}
		hb.WriteString(t)
	}
	b.WriteString("\n" + views.SortHeads(tk, ansi.Truncate(hb.String(), c.W, ""), func(string) bool { return true }))

	if len(v.rows) == 0 && !r.Loading && r.Err == nil {
		msg := " no corpus sample carries this key"
		if r.Title != "" {
			msg = " no corpus sample matched"
		}
		if r.Res.Common {
			msg = " " + CommonPivot
		}
		if r.Res.Time {
			msg = " " + NoTimePivot
			if r.Res.Common {
				msg = " " + fmt.Sprintf(CommonTimePivot, views.Commas(r.Res.Total))
			}
		}
		if r.Empty != "" {
			msg = " " + r.Empty
		}
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(msg, c.W, "…")))
		return b.String()
	}
	for i := v.nav.Top; i < len(v.rows) && i < v.nav.Top+v.nav.Vis; i++ {
		b.WriteByte('\n')
		rw := v.rows[i]
		cur := i == v.nav.Cur
		lead := " "
		if cur {
			lead = "▸"
		}
		// The checkbox is ASCII and a ticked one has its own colour
		// (☑ and ☐ could not be told apart).
		box, boxRole := "", theme.Dim
		if v.picked != nil {
			box = views.BoxOff + " "
			if v.picked[rw.r.SHA256] {
				box, boxRole = views.BoxOn+" ", theme.TestPass
			}
		}
		lead += box
		under, underRole := v.under(rw)
		if cur {
			var lb strings.Builder
			lb.WriteString(lead)
			for j, col := range v.shown {
				s, _ := v.cell(rw, col.col)
				lb.WriteString(pad(s, col.width, j < len(v.shown)-1))
			}
			role := theme.Selection
			if c.Focused {
				role = theme.Cursor
			}
			for n, l := range []string{lb.String(), under} {
				if n == 1 && !v.two {
					break
				}
				if n == 1 {
					b.WriteByte('\n')
				}
				l = ansi.Truncate(l, c.W, "")
				b.WriteString(tk.Render(role, l+strings.Repeat(" ", max(c.W-ansi.StringWidth(l), 0))))
			}
			continue
		}
		used := v.lead()
		b.WriteString(tk.Render(theme.Text, lead[:len(lead)-len(box)]))
		b.WriteString(tk.Render(boxRole, box))
		for j, col := range v.shown {
			s, role := v.cell(rw, col.col)
			cs := pad(s, col.width, j < len(v.shown)-1)
			cs = ansi.Truncate(cs, max(c.W-used, 0), "")
			used += ansi.StringWidth(cs)
			b.WriteString(tk.Render(role, cs))
		}
		if v.two {
			b.WriteString("\n" + tk.Render(underRole, ansi.Truncate(under, c.W, "…")))
		}
	}
	return b.String()
}

// under is a sample's second row in a narrow panel: the time its first
// row has no column for. A time pivot's is how far its time is and the
// field it is in; any other pivot's is the build time in full.
func (v *View) under(rw row) (string, theme.Role) {
	if !v.two {
		return "", theme.Text
	}
	if v.timed {
		d, role := v.cell(rw, ColDelta)
		f, _ := v.cell(rw, ColField)
		return " " + d + " " + f, role
	}
	s, role := v.cell(rw, ColSeen)
	return " " + s, role
}

// pad fits s in w cells, with one separating space unless it is the last
// column.
func pad(s string, w int, sep bool) string {
	s = ansi.Truncate(s, w, "…")
	if !sep {
		return s
	}
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)+1)
}

// minHead is the fewest cells the counts keep when the split chips are
// drawn beside them (shorter counts keep their own length).
const minHead = 24

// chipLabel is one split chip: its name and how many rows it has.
func (v *View) chipLabel(s Split) string {
	if v.bare {
		return fmt.Sprintf("%s %d", s, v.counts[s])
	}
	return fmt.Sprintf("[%s %d]", s, v.counts[s])
}

func (v *View) chipsWidth() int {
	w := 0
	for i := range numSplits {
		w += ansi.StringWidth(v.chipLabel(i)) + 1
	}
	return w
}

// pickedShown counts the picked samples among the result's rows.
func (v *View) pickedShown() int {
	n := 0
	for _, r := range v.rows {
		if v.picked[r.r.SHA256] {
			n++
		}
	}
	return n
}
