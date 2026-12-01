// Package strs is the strings view:
// a virtualized table of the open sample's string Evidence with
// column headings that sort it, a minimum-length chip, a kind chip and the
// strings' filter chip. Enter (jump-to) shows the string's bytes in the hex
// view.
//
// Rows are the session store's string entries (one per unique string per
// encoding, from the strings engine slot: strx static strings, FLOSS
// stack, tight and decoded strings). Entries are only appended between
// store resets, so the view keeps its own filtered, sorted index and folds
// new entries in lazily: a batch costs the UI goroutine an append (and,
// for the rare string that arrives out of offset order, one binary-search
// insert).
package strs

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// firstOffset is the offset of e's first occurrence in the file, or -1
// for a string with no bytes in the file (decoded at runtime).
func firstOffset(e *session.Entry) int64 {
	if sp, _, ok := e.BuildSpan(); ok {
		return sp.Offset
	}
	return -1
}

// kindFilter is the kind chip: every string, one encoding (however the
// string was found), or one way of building it (whether or not it is in
// the file as is too).
type kindFilter int

const (
	kindAll kindFilter = iota
	kindFilterASCII
	kindFilterWide
	kindFilterUTF8
	kindFilterDotnet
	kindFilterXor
	kindFilterStack
	numKinds
)

var kindNames = [numKinds]string{"all", "ascii", "wide", "utf8", views.KindDotnet, views.KindXor, views.KindStack}

func (k kindFilter) String() string { return kindNames[k] }

// match reports whether e passes the chip (session.Entry.IsKind: the
// ledger counts by the same test).
func (k kindFilter) match(e *session.Entry) bool {
	return k == kindAll || e.IsKind(kindNames[k])
}

// minLens is the minimum-length ladder; extraction already drops strings
// shorter than the first rung.
var minLens = [...]int{5, 6, 8, 10, 12, 16, 24, 32}

// View is a strings table over the session store's string entries.
type View struct {
	store func() *session.Store
	chaff bool // a chaff build is loaded, so verdicts will come
	od    int  // offset hex digits

	built   *session.Store
	changes session.Changes
	seen    int     // store strings folded in
	n       int     // the store's strings, as last seen
	touched int     // the store's Touched log read so far
	rows    []int32 // the strings (SIDs) passing the filter, in sort order
	in      bitset  // the SIDs in rows
	sc, sc2 session.Scratch

	// search is the typed search and find its words: a string is listed
	// when it, or a word FLOSS has for it, holds each of them.
	search string
	find   []string

	async views.Async
	gen   int  // moves with every rebuild; a job's result for an older one is dropped
	stale bool // a rebuild's job is running

	sortCol Column // the heading the rows are sorted by (sort.go)
	desc    bool   // and its order reversed
	kind    kindFilter
	minIdx  int
	fl      flossChips // FLOSS's chips (floss.go)
	words   vocab      // FLOSS's words the strings hold, for its chips

	nav   views.ListNav
	drawn int

	// marks are the marked rows, by evidence key: what f,
	// c, y and K act on together. rr is the shift-click or drag in
	// progress (views.RowRange, the same in every list with marks).
	marks map[string]struct{}
	rr    views.RowRange[string]
	bar   []chip // the buttons drawn over the list while rows are marked

	chips    []chip // the option rows' chips, for Hit
	chipRows int    // the rows the options took in the last frame
	heads    []head // the column headings, for Hit and SortAt
	lay      layout // the columns of the last frame
	narrow   bool   // last frame was under wideCols: the gutter is the cart's cell alone
	slim     bool   // and under slimCols: the offset and the string alone
	tagged   bool   // last frame was over tagCols, with FLOSS's words: the tags column
	from     bool   // the kind chip is stack: the from column, in place of tags (narrow: of kind, len and gw)

	// The strings' filter (views.StringFilters):
	// what goodware has, the one value the Evidence panel's STRINGS
	// section reads too. sf is it as the rows were last filtered by.
	filters func() views.StringFilters
	sf      views.StringFilters
	kept    func(key string) bool // a kept agent answer is about the string (the ✦)
	carted  func(key string) bool // the string is in the cart (the ●, as the Evidence panel's)
	deob    func() string         // the deobfuscator chip's text, "" for none (SetDeob)

	// wrap is the [wrap lines] switch: a string too long for
	// its row goes on over the next ones, so a row is as many screen
	// lines as its first wrapChars characters need, and one more that
	// says so when it has more. The cursor stays in rows. The viewport
	// starts topLine lines into row nav.Top (a row can
	// be taller than the list, and is then read a line at a time). rowY
	// is the list line each row of the last frame started on (under 0:
	// over the list), and after them the line past the last, with rowTop
	// the first of those rows. Empty: a row is a line.
	wrap   func() bool
	rowY   []int
	rowTop int
	// wrapFirst and wrapRest are the cells a wrapped string had on its
	// first line and on each of the next in the last frame, wrapH the
	// list's lines and wrapTk the frame's tokens; wrapRest 0: a row is a
	// line.
	wrapFirst, wrapRest, wrapH int
	wrapTk                     *theme.Tokens
	// noteIn and noteW are where the line under a cut string starts and
	// its cells: wrapIndent in and the rest of the row, whatever the
	// string column is, so it has room for its words.
	noteIn, noteW int
	topLine       int
	lineTop       int // the nav.Top that topLine is of
	// free: the wheel or a page key put the viewport where it is, so the
	// cursor is kept on the screen and the viewport is not moved for it.
	// lastCur is the cursor's row of the last frame: a cursor that moved
	// since has the viewport again. land is the way the cursor came onto
	// its row (1 from the row over it, -1 from the one under it): a row
	// taller than the list shows its start or its end.
	free    bool
	lastCur int
	land    int
	cut     map[int]wrapped // the rows cut since the last frame or key
}

// wrapped is a wrapped row's lines: the string's, and note, the line
// under them that says the string was cut ("" when it was not).
type wrapped struct {
	lines []string
	note  string
}

func (w wrapped) h() int {
	if w.note != "" {
		return len(w.lines) + 1
	}
	return len(w.lines)
}

// wrapChars is the most characters of a string that [wrap lines] shows
// (the analyst's number). A longer one is cut there
// and the line under it says so (CutMark). It was 12 lines, which at
// the width the Inspector leaves was a few hundred characters.
const wrapChars = 2000

// CutMark starts the line under a wrapped string that was cut at
// wrapChars characters.
const CutMark = "┄┄"

// wrapMin is the width of a wrapped string's next lines under which rows
// are not wrapped: a string a few cells a line is not read, and takes
// the page.
const wrapMin = 16

// wrapCol is the width of the string column from which a wrapped
// string's next lines stay under it. In a narrower one (the Inspector
// open beside a small center) they start wrapIndent cells in and have
// the rest of the row: under the column they would be a dozen cells.
const (
	wrapCol    = 40
	wrapIndent = 4
)

// SetWrap gives the view the [wrap lines] switch's value: the App's, one for
// every tab. nil, or never called: off.
func (v *View) SetWrap(on func() bool) { v.wrap = on }

func (v *View) wrapOn() bool { return v.wrap != nil && v.wrap() }

// wrapping reports whether the last frame's rows were wrapped, so the
// keys and the wheel go by its lines.
func (v *View) wrapping() bool {
	return v.wrapRest > 0 && v.wrapH > 0 && v.wrapTk != nil && v.wrapOn()
}

// rowAt is the list row drawn at content line y: a wrapped row is every
// line it took.
func (v *View) rowAt(y int) (int, bool) {
	if len(v.rowY) == 0 {
		return v.nav.RowAt(y, v.hdr())
	}
	y -= v.hdr()
	if y < 0 || y >= v.rowY[len(v.rowY)-1] {
		return 0, false
	}
	i, _ := slices.BinarySearch(v.rowY, y+1)
	r := v.rowTop + i - 1
	if r < 0 || r >= v.nav.N {
		return 0, false
	}
	return r, true
}

// firstChars is s's first n characters, and how many it has when that
// is more than n (else 0). It reads no further than it must to cut.
func firstChars(s string, n int) (string, int) {
	if len(s) <= n {
		return s, 0
	}
	i, c := 0, 0
	for i < len(s) && c < n {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		c++
	}
	if i >= len(s) {
		return s, 0
	}
	return s[:i], c + utf8.RuneCountInString(s[i:])
}

// cutNote is the line under a string of total characters that was cut
// at wrapChars, in w cells: the longest wording that fits.
func cutNote(total, w int) string {
	n := fmt.Sprintf("%s cut at %s of %s characters", CutMark, commas(wrapChars), commas(total))
	for _, s := range []string{n + " · more in the Inspector", n} {
		if ansi.StringWidth(s) <= w {
			return s
		}
	}
	return truncate(fmt.Sprintf("%s cut at %s of %s", CutMark, commas(wrapChars), commas(total)), w)
}

// wrapLines is a string's screen lines, first cells wide on the first
// and rest on the others: its escaped text cut where a line is full, all
// of it. A line is cut by what it drew, not by its width: a two-cell
// character that would straddle the end starts the next line. ansi.Cut
// keeps a hidden character's role on both sides of a cut inside its
// escape (checked against x/ansi v0.11.9, TestWrapKeepsHiddenEscapes).
func wrapLines(text string, first, rest int) []string {
	tw := ansi.StringWidth(text)
	if tw <= first || rest <= 0 {
		return []string{text}
	}
	out := make([]string, 0, 1+(tw-first+rest-1)/rest)
	for pos, w := 0, first; pos < tw; w = rest {
		p := ansi.Cut(text, pos, pos+w)
		n := ansi.StringWidth(p)
		if n == 0 && len(out) > 0 {
			break // a character wider than a line: nothing more can be drawn
		}
		out = append(out, p)
		pos += n
	}
	return out
}

// lines is row r's wrapped lines at the last frame's widths, cut once a
// frame or key.
func (v *View) lines(r int) wrapped {
	if p, ok := v.cut[r]; ok {
		return p
	}
	var p wrapped
	if r >= 0 && r < len(v.rows) {
		val := v.ent(v.rows[r]).Value
		s, total := firstChars(val, wrapChars)
		p.lines = wrapLines(quoteEsc(v.wrapTk, s), v.wrapFirst, v.wrapRest)
		if total > 0 {
			p.note = cutNote(total, v.noteW)
		}
	} else {
		p.lines = []string{""}
	}
	if v.cut == nil {
		v.cut = map[int]wrapped{}
	}
	v.cut[r] = p
	return p
}

func (v *View) rowH(r int) int { return v.lines(r).h() }

// curY is the list line the cursor's row starts on (under 0: over the
// list), and whether any line of it is on the screen.
func (v *View) curY() (int, bool) {
	n := &v.nav
	if n.Cur < n.Top {
		return -1, false
	}
	y := -v.topLine
	for r := n.Top; r < n.Cur; r++ {
		y += v.rowH(r)
	}
	return y, y < v.wrapH
}

// settle is EnsureVisible for wrapped rows: the cursor's row is whole on
// the screen. One taller than the list shows its start when the cursor
// came down onto it, its end when it came up, and is left where it is
// when some of it is on the screen already. Lines are not left empty
// under the last row while there are lines over the first.
func (v *View) settle() {
	n, listH := &v.nav, v.wrapH
	n.Cur = min(max(n.Cur, 0), max(n.N-1, 0))
	if n.N == 0 {
		n.Top, v.topLine, v.lineTop, v.land = 0, 0, 0, 0
		return
	}
	if n.Top != v.lineTop || n.Top >= n.N {
		v.topLine = 0
	}
	n.Top = min(max(n.Top, 0), n.N-1)
	if lo := n.Cur - listH + 1; n.Top < lo { // a row is a line at least
		n.Top, v.topLine = lo, 0
	}
	v.topLine = min(v.topLine, v.rowH(n.Top)-1)
	hc := v.rowH(n.Cur)
	y, on := v.curY()
	switch {
	case hc > listH && v.land < 0:
		n.Top, v.topLine = n.Cur, hc-listH
	case hc > listH && (v.land > 0 || !on):
		n.Top, v.topLine = n.Cur, 0
	case hc > listH:
	case n.Cur < n.Top || y < 0:
		n.Top, v.topLine = n.Cur, 0
	default:
		for end := y + hc; end > listH && n.Top < n.Cur; n.Top++ {
			end -= v.rowH(n.Top) - v.topLine
			v.topLine = 0
		}
	}
	v.land = 0
	v.fill()
	v.lineTop = n.Top
}

// fill takes the viewport back while lines are empty under the last row.
func (v *View) fill() {
	n := &v.nav
	left := v.wrapH + v.topLine // the lines not drawn on
	for r := n.Top; r < n.N && left > 0; r++ {
		left -= v.rowH(r)
	}
	if left <= 0 {
		return
	}
	d := min(left, v.topLine)
	v.topLine, left = v.topLine-d, left-d
	for n.Top > 0 && left > 0 {
		n.Top--
		h := v.rowH(n.Top)
		v.topLine = max(h-left, 0)
		left -= h
	}
}

// scrollLines moves the viewport by d screen lines, no further than the
// list's ends, and says how many it moved.
func (v *View) scrollLines(d int) int {
	n, moved := &v.nav, 0
	if n.N == 0 {
		return 0
	}
	if n.Top != v.lineTop || n.Top >= n.N {
		v.topLine = 0
	}
	n.Top = min(max(n.Top, 0), n.N-1)
	for ; d > 0; d-- {
		left := v.wrapH + v.topLine // is there a line under the screen?
		for r := n.Top; r < n.N && left >= 0; r++ {
			left -= v.rowH(r)
		}
		if left >= 0 {
			break
		}
		if v.topLine+1 < v.rowH(n.Top) {
			v.topLine++
		} else {
			n.Top, v.topLine = n.Top+1, 0
		}
		moved++
	}
	for ; d < 0; d++ {
		switch {
		case v.topLine > 0:
			v.topLine--
		case n.Top > 0:
			n.Top--
			v.topLine = v.rowH(n.Top) - 1
		default:
			v.lineTop = n.Top
			return moved
		}
		moved--
	}
	v.lineTop = n.Top
	return moved
}

// drag keeps the cursor on a row that has a line on the screen, after
// the wheel or a page key moved the viewport.
func (v *View) drag() {
	n := &v.nav
	if n.N == 0 {
		return
	}
	if n.Top != v.lineTop || n.Top >= n.N {
		v.topLine = 0
	}
	n.Top = min(max(n.Top, 0), n.N-1)
	v.topLine = min(v.topLine, v.rowH(n.Top)-1)
	v.fill()
	v.lineTop = n.Top
	last, y := n.Top, -v.topLine
	for r := n.Top; r < n.N && y < v.wrapH; r++ {
		last = r
		y += v.rowH(r)
	}
	n.Cur = min(max(n.Cur, n.Top), last)
}

// moveWrapped is Move for wrapped rows: on a row taller than the list
// the keys read it a line at a time, and leave it at its end.
func (v *View) moveWrapped(dy int) {
	n := &v.nav
	v.free = false
	for ; dy != 0 && n.N > 0; dy -= sign(dy) {
		v.settle()
		if hc := v.rowH(n.Cur); hc > v.wrapH {
			if y, on := v.curY(); on && (dy > 0 && y+hc > v.wrapH || dy < 0 && y < 0) {
				v.scrollLines(sign(dy))
				continue
			}
		}
		if c := n.Cur + sign(dy); c >= 0 && c < n.N {
			n.Cur, v.land = c, sign(dy)
		}
	}
	v.settle()
	v.lastCur = n.Cur
}

func sign(d int) int {
	switch {
	case d > 0:
		return 1
	case d < 0:
		return -1
	}
	return 0
}

// SetDeob gives the view its deobfuscator chip: label is "" when there
// is nothing to offer, else the chip's text ("FLOSS changed · rerun"), drawn as a
// button whose click runs it (ZoneDeob). The App words it; the view
// knows no engine.
func (v *View) SetDeob(label func() string) { v.deob = label }

// SetKept marks the strings with a kept agent answer: ✦ in
// the gutter's second cell of a row that is not marked.
func (v *View) SetKept(kept func(key string) bool) { v.kept = kept }

// SetCarted marks the strings in the cart: ● in the gutter's first cell,
// in the Flag role, the Evidence panel's marker for the same thing.
func (v *View) SetCarted(carted func(key string) bool) { v.carted = carted }

// SetFilters gives the view the strings' filter: the value the Evidence
// panel's STRINGS section reads too, so both list the same strings. nil,
// or never called: every string.
func (v *View) SetFilters(f func() views.StringFilters) { v.filters = f }

func (v *View) curFilters() views.StringFilters {
	if v.filters == nil {
		return views.StringFilters{}
	}
	return v.filters()
}

// LensName implements views.Profiled: ] P and [ P step the strings'
// filter, as they do with the cursor in the Evidence panel's STRINGS
// section.
func (v *View) LensName() string { return views.StringsLens }

// TipAt implements views.Tipper: the filter chip says what its choices
// are, in the words the Evidence panel's STRINGS chip is explained in.
func (v *View) TipAt(p views.Point) (title, text string, ok bool) {
	if v.Hit(p) == views.ZoneEvProfile {
		return FilterChip + v.curFilters().Hide.Label(), views.StringsFilterTip, true
	}
	return "", "", false
}

// ProfileAt implements views.ProfileChips: the filter chip at p.
func (v *View) ProfileAt(p views.Point) (string, bool) {
	if v.Hit(p) == views.ZoneEvProfile {
		return views.StringsLens, true
	}
	return "", false
}

// wideCols is the content width from which the gutter has its second
// cell (the mark, the ✦); under it the gutter is the cart's cell alone.
const wideCols = 64

// slimCols is the content width under which the table drops kind, len
// and gw too, before it cuts the strings: the string is the
// one column that matters.
const slimCols = 36

type chip struct {
	x0, x1 int
	zone   views.Zone
	y      int // the option row it is on
}

// New makes the strings table over the store store returns (nil while a
// provisional sample is hashed). size is the buffer size (for the offset
// column width); chaff says whether a chaff build is loaded.
func New(store func() *session.Store, size int64, chaff bool) *View {
	v := &View{store: store, chaff: chaff, od: offsetDigits(size)}
	v.nav.Vis = 16
	return v
}

func offsetDigits(size int64) int {
	d, n := 1, max(size-1, 0)
	for n >= 16 {
		n >>= 4
		d++
	}
	return max(d, 6)
}

// Name implements views.View.
func (v *View) Name() string { return "Strings" }

// Short implements views.Shorter.
func (v *View) Short() string { return "Str" }

// Rows is the number of strings passing the filter.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// CursorRow is the cursor's row.
func (v *View) CursorRow() int { return v.nav.Cur }

// Drawn is the number of string rows drawn in the last frame.
func (v *View) Drawn() int { return v.drawn }

// --- the filtered index ---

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

// ent is string i as an Entry of its own, to draw or hand out.
func (v *View) ent(i int32) *session.Entry { return v.built.String(i) }

// filt is the table's filter and sort as they are now, over st.
type filt struct {
	st      *session.Store
	col     Column
	desc    bool
	kind    kindFilter
	minIdx  int
	sf      views.StringFilters
	fl      flossChips
	find    []string // the search's words (views.SearchWords)
	sc, sc2 *session.Scratch
}

func (v *View) filt() filt {
	return filt{st: v.built, col: v.sortCol, desc: v.desc, kind: v.kind, minIdx: v.minIdx, sf: v.curFilters(), fl: v.flChips(), find: v.find, sc: &v.sc, sc2: &v.sc2}
}

func (f *filt) keep(i int) bool {
	return f.keepEntry(f.st.StringInto(int32(i), f.sc)) //nolint:gosec // see fold
}

func (f *filt) keepEntry(e *session.Entry) bool {
	if !f.kind.match(e) || !f.fl.match(e) || !found(e, f.find) {
		return false
	}
	// What goodware has: the filter the Evidence panel's STRINGS section
	// reads too. What is common takes FLOSS's noise with it (#common,
	// #duplicate, #reloc); a string a deobfuscation built is never
	// common (Entry.Noise).
	if !f.sf.Keep(e, f.fl.taggers) {
		return false
	}
	// The first rung is the extractors' own minimum: it hides nothing
	// they find, and keeps a .NET user string however short it is.
	if f.minIdx > 0 && utf8.RuneCountInString(e.Value) < minLens[f.minIdx] {
		return false
	}
	return true
}

// found reports whether the string, or one of FLOSS's words for it,
// holds each word of the search, in any case.
func found(e *session.Entry, words []string) bool {
	if len(words) == 0 {
		return true
	}
	if views.MatchWords(words, e.Value) {
		return true
	}
	return views.MatchWords(words, append(e.Tags(), e.Value)...)
}

// SetFilter implements views.Filterer: the search.
// The table lists only the strings that hold every word of it, after the
// chips. The page's search row draws it, so editing is not the view's.
func (v *View) SetFilter(text string, _ bool) {
	if text == v.search {
		return
	}
	v.sync()
	v.search, v.find = text, views.SearchWords(text)
	v.rebuild()
	v.nav.Top, v.topLine = 0, 0
	v.nav.EnsureVisible()
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	v.sync()
	return views.SearchCount{Shown: len(v.rows), Total: v.n, Busy: v.stale}
}

// rowsOf is every string of st below n that f keeps, in f's order, and
// the set of them.
func (f *filt) rowsOf(n int) ([]int32, bitset) {
	var rows []int32
	var in bitset
	// A column sorted by its words (kind, tags, from): each row's words
	// are made once, not at every compare.
	var keys []string
	if f.col.worded() {
		keys = make([]string, n)
	}
	for i := range n {
		e := f.st.StringInto(int32(i), f.sc) //nolint:gosec // see fold
		if !f.keepEntry(e) {
			continue
		}
		rows = append(rows, int32(i)) //nolint:gosec // see fold
		in.set(int32(i), true)        //nolint:gosec // see fold
		if keys != nil {
			keys[i] = f.col.words(e)
		}
	}
	if keys != nil {
		slices.SortFunc(rows, func(a, b int32) int {
			return cmp.Or(noneLast(keys[a], keys[b], keys[a] == "", keys[b] == "", f.desc), f.tie(a, b))
		})
		return rows, in
	}
	slices.SortFunc(rows, f.less)
	return rows, in
}

// insert merges adds into the sorted rows: each add's place by binary
// search, then one copy of the run before it (len(adds)·log n compares,
// not n).
func (f *filt) insert(rows, adds []int32) []int32 {
	slices.SortFunc(adds, f.less)
	adds = slices.Compact(adds)
	if len(rows) == 0 || f.less(rows[len(rows)-1], adds[0]) < 0 {
		return append(rows, adds...) // strings arrive in offset order: the usual case
	}
	merged := make([]int32, 0, len(rows)+len(adds))
	a := rows
	for _, x := range adds {
		p, _ := slices.BinarySearchFunc(a, x, f.less)
		merged = append(append(merged, a[:p]...), x)
		a = a[p:]
	}
	return append(merged, a...)
}

// offsetKey sorts strings with no bytes in the file after the rest.
func offsetKey(e *session.Entry) int64 {
	if o := firstOffset(e); o >= 0 {
		return o
	}
	return 1 << 62
}

func (v *View) less(a, b int32) int { f := v.filt(); return f.less(a, b) }

// sync folds in entries that arrived since the last call, and refilters
// when verdicts or merges could change what the filter keeps.
func (v *View) sync() {
	st := v.store()
	if st == nil {
		v.built, v.n, v.rows, v.seen, v.in = nil, 0, v.rows[:0], 0, nil
		v.nav.N = 0
		return
	}
	ch := st.Changes()
	if st != v.built || ch.Resets != v.changes.Resets {
		v.built, v.changes = st, ch
		v.seen, v.touched, v.in = 0, len(st.Touched()), nil
		v.words = vocab{}
		v.stale = false
		v.gen++
		v.rows = v.rows[:0]
		v.nav.Cur, v.nav.Top, v.topLine = 0, 0, 0
	}
	// Verdicts and merges change only the strings they touch: those are
	// refiltered (retouch), not the whole table.
	refilter := false
	if sf := v.curFilters(); sf != v.sf {
		v.sf = sf
		refilter = true
	}
	v.changes = ch
	v.n = st.NumStrings()
	if refilter {
		v.touched = len(st.Touched())
		v.rebuild()
		return
	}
	if v.stale {
		return // the rebuild's job catches up when it lands
	}
	v.retouch()
	v.fold()
}

// retouch refilters the strings touched since the last look: a verdict
// or a merge can change whether one passes. Sorted by offset, len or
// string it does not change where one sorts; sorted by a column they
// write (kind, gw, tags, from) a touched row is taken out and put back
// in its new place.
func (v *View) retouch() {
	log := v.built.Touched()
	if v.touched >= len(log) {
		return
	}
	var adds []int32
	var moved bitset // rows kept, whose place in the sort may have changed
	removed := false
	taggers := len(v.words.taggers)
	for _, i := range log[v.touched:] {
		if int(i) < v.seen {
			v.note(i, v.built.StringInto(i, &v.sc)) // a merge brings FLOSS's words
		}
	}
	if v.retag(taggers) {
		v.touched = len(log)
		v.rebuild()
		return
	}
	f := v.filt() // after the words: what is noise is judged by the taggers
	for _, i := range log[v.touched:] {
		if int(i) >= v.seen {
			continue // not folded in yet: fold reads it as it is
		}
		k, was := f.keep(int(i)), v.in.has(i)
		switch {
		case k && !was:
			adds = append(adds, i)
			v.in.set(i, true)
		case !k && was:
			v.in.set(i, false)
			removed = true
		case k && f.col.written():
			moved.set(i, true)
			adds = append(adds, i)
			removed = true
		}
	}
	v.touched = len(log)
	if !removed && len(adds) == 0 {
		return
	}
	var curIdx int32 = -1
	if v.nav.Cur < len(v.rows) {
		curIdx = v.rows[v.nav.Cur]
	}
	if removed {
		v.rows = slices.DeleteFunc(v.rows, func(i int32) bool { return !v.in.has(i) || moved.has(i) })
	}
	if len(adds) > 0 {
		f := v.filt()
		v.rows = f.insert(v.rows, adds)
	}
	v.nav.N = len(v.rows)
	if curIdx >= 0 {
		pos, _ := slices.BinarySearchFunc(v.rows, curIdx, v.less)
		v.nav.Cur = min(pos, max(len(v.rows)-1, 0))
	}
	v.nav.EnsureVisible()
}

func (v *View) fold() {
	if v.seen >= v.n {
		v.nav.N = len(v.rows)
		return
	}
	from, taggers := v.seen, len(v.words.taggers)
	for i := v.seen; i < v.n; i++ {
		v.note(int32(i), v.built.StringInto(int32(i), &v.sc)) //nolint:gosec // see below
	}
	f := v.filt() // after the words: what is noise is judged by the taggers
	var adds []int32
	for i := v.seen; i < v.n; i++ {
		if f.keep(i) {
			idx := int32(i) //nolint:gosec // strings are 5+ bytes, so a file has under 2^31 of them
			adds = append(adds, idx)
			v.in.set(idx, true)
		}
	}
	v.seen = v.n
	if len(adds) > 0 {
		var curIdx int32 = -1
		if v.nav.Cur < len(v.rows) {
			curIdx = v.rows[v.nav.Cur]
		}
		v.rows = f.insert(v.rows, adds)
		if curIdx >= 0 && v.rows[v.nav.Cur] != curIdx {
			pos, _ := slices.BinarySearchFunc(v.rows, curIdx, f.less)
			v.nav.Cur = pos // keep the cursor on its string
		}
	}
	v.nav.N = len(v.rows)
	if from > 0 && v.retag(taggers) {
		v.rebuild() // the strings read before were judged without the new tagger
	}
}

// retag reports whether a tagger was learned since there were n of them
// and the strings' filter reads tags (views.Chaff: FLOSS's noise), so
// the strings filtered before must be read again.
func (v *View) retag(n int) bool {
	return len(v.words.taggers) != n && v.curFilters().Hide != views.ShowAll
}

// rebuild recomputes the index after a filter or sort change, keeping the
// cursor on the same string when it survives the filter, else on the next
// one that does.
func (v *View) rebuild() {
	var curIdx int32 = -1
	if v.nav.Cur < len(v.rows) {
		curIdx = v.rows[v.nav.Cur]
	}
	v.gen++
	if v.async != nil && v.seen >= asyncMin {
		v.rebuildAsync(curIdx)
		return
	}
	v.stale = false
	f := v.filt()
	v.rows, v.in = f.rowsOf(v.seen)
	v.place(curIdx)
	v.fold()
	v.nav.N = len(v.rows)
	v.nav.EnsureVisible()
}

// asyncMin is the strings from which a rebuild runs off the UI goroutine:
// below it the rebuild takes well under a frame.
const asyncMin = 20000

// rebuildAsync reads every string in a job, over a copy of the strings
// and the filters as they are now, and swaps the rows in when it
// is done. Until then the table shows what it had, "…" in
// its status, and takes nothing new: the result is brought up to date
// with what landed meanwhile.
func (v *View) rebuildAsync(curIdx int32) {
	gen, st, n := v.gen, v.built, v.seen
	v.stale = true
	snap := st.StringsSnapshot()
	f := v.filt()
	f.st, f.sc, f.sc2 = snap, &session.Scratch{}, &session.Scratch{}
	touched := len(snap.Touched())
	v.async("strings table", func() func() {
		rows, in := f.rowsOf(n)
		return func() {
			if v.gen != gen || v.built != st {
				return // superseded
			}
			if v.nav.Cur < len(v.rows) {
				curIdx = v.rows[v.nav.Cur]
			}
			v.rows, v.in, v.stale, v.touched = rows, in, false, touched
			v.place(curIdx)
			v.retouch()
			v.fold()
			v.nav.N = len(v.rows)
			v.nav.EnsureVisible()
		}
	})
}

// SetAsync runs the table's rebuilds of a large buffer off the UI
// goroutine (views.Async).
func (v *View) SetAsync(async views.Async) { v.async = async }

// place puts the cursor on string curIdx when it is listed, else on the
// next one that is.
func (v *View) place(curIdx int32) {
	v.nav.Cur = 0
	if curIdx >= 0 {
		pos, found := slices.BinarySearchFunc(v.rows, curIdx, v.less)
		if found || pos < len(v.rows) {
			v.nav.Cur = pos
		} else {
			v.nav.Cur = max(len(v.rows)-1, 0)
		}
	}
}

// --- chips (views.Lister) ---

// StepKind moves the kind chip. On stack the table shows where each
// string was built (the from column) and sorts by it, so the finds of
// one function sit together; off it, a sort by from goes back to offset.
func (v *View) StepKind(n int) {
	v.sync()
	v.kind = kindFilter(wrap(int(v.kind)+n, int(numKinds)))
	switch {
	case v.kind == kindFilterStack:
		v.sortCol, v.desc = ColFrom, false
	case v.sortCol == ColFrom:
		v.sortCol, v.desc = ColOffset, false
	}
	v.rebuild()
}

// ShowOnly sets the chips so that the table lists the strings of one
// kind (a session.StrKinds name; "" or "all": every kind) from one source
// choice (Entry.FromSource; "": every source) and nothing else of the
// view's own stands in the way: the minimum length is back on its first
// rung, the tags, section and structure chips on all, and the search is
// empty. It is what a count on the Status page jumps with,
// so the rows listed are the number that was
// counted, once the caller has the goodware filter on all too. It is
// false for a kind the chip does not have.
func (v *View) ShowOnly(kind, source string) bool {
	v.sync()
	k := kindAll
	if kind != "" {
		i := slices.Index(kindNames[:], kind)
		if i < 0 {
			return false
		}
		k = kindFilter(i)
	}
	// A source choice the chip does not offer lists what all lists (one
	// source found every string; "1 source" when none was found twice):
	// the chip stays on all, so no filter is set that it cannot show. Two
	// sources' shared strings (session.SourceBoth, the Status page's pair
	// counts) are a choice the chip shows and does not step to: there are
	// as many as pairs of sources.
	if len(v.words.sources) < 2 || !slices.Contains(v.words.sourceChoices(), source) && !slices.Contains(v.words.pairs, source) {
		source = ""
	}
	v.kind, v.minIdx, v.fl = k, 0, flossChips{source: source}
	v.search, v.find = "", nil
	switch {
	case v.kind == kindFilterStack:
		v.sortCol, v.desc = ColFrom, false
	case v.sortCol == ColFrom:
		v.sortCol, v.desc = ColOffset, false
	}
	v.rebuild()
	v.nav.Cur, v.nav.Top, v.topLine = 0, 0, 0
	return true
}

// Filtered reports whether something narrows the table: the search, a
// chip of the view's off its default, or the goodware filter (the one
// value the Evidence panel's STRINGS section reads too).
func (v *View) Filtered() bool {
	return v.search != "" || v.minIdx != 0 || v.kind != kindAll || v.fl.any() || v.curFilters().Hide != views.ShowAll
}

// ClearFilters empties the search and puts the view's own chips back on
// their defaults: every kind, the first minimum length, and all for the
// source, tags, section and structure. The goodware filter is the
// caller's to put back. The cursor stays on its string, and the sort as
// it is, but for a sort by from, which goes with the stack list. It is
// false, and nothing is read again, when none of them was set.
func (v *View) ClearFilters() bool {
	if v.search == "" && v.minIdx == 0 && v.kind == kindAll && !v.fl.any() {
		return false
	}
	v.sync()
	v.kind, v.minIdx, v.fl = kindAll, 0, flossChips{}
	v.search, v.find = "", nil
	if v.sortCol == ColFrom {
		v.sortCol, v.desc = ColOffset, false
	}
	v.rebuild()
	return true
}

// SourceChoices are the source chip's values as it steps them, "" for
// all; nil while the chip is not drawn (one source found every string).
func (v *View) SourceChoices() []string {
	v.sync()
	if len(v.words.sources) < 2 {
		return nil
	}
	return v.words.sourceChoices()
}

// Chips are the kind and source chips as they are set ("all" for either
// at its default).
func (v *View) Chips() (kind, source string) { return v.kind.String(), orAll(v.fl.source) }

func (v *View) StepMinLen(n int) {
	v.sync()
	v.minIdx = wrap(v.minIdx+n, len(minLens))
	v.rebuild()
}

func wrap(i, n int) int { return (i%n + n) % n }

// --- navigation (views.Navigator) ---

// hdr is the rows over the list: the option rows (as many as the chips
// needed in the last frame) and the column headings.
func (v *View) hdr() int { return max(v.chipRows, 1) + 1 }

// Scroll is the wheel. Wrapped, it goes by screen lines, so a string
// taller than the list is read through; the cursor comes along only
// when its row leaves the screen.
func (v *View) Scroll(rows int) {
	v.sync()
	if !v.wrapping() {
		v.nav.ScrollRows(rows)
		return
	}
	clear(v.cut)
	v.scrollLines(rows)
	v.free = true
	v.drag()
	v.lastCur = v.nav.Cur
}

// Page is the half-page keys. Wrapped, it is half the list's lines, and
// at the list's end the cursor goes to the last row (the first, going
// up).
func (v *View) Page(halves int) {
	v.sync()
	if !v.wrapping() {
		v.nav.PageHalves(halves)
		return
	}
	clear(v.cut)
	if v.scrollLines(halves*max(v.wrapH/2, 1)) == 0 {
		v.nav.Cur, v.free = 0, false
		if halves > 0 {
			v.nav.Cur, v.land = len(v.rows)-1, -1
		}
		return
	}
	v.free = true
	v.drag()
	v.lastCur = v.nav.Cur
}

func (v *View) Top() { v.sync(); v.nav.Cur, v.nav.Top, v.topLine, v.free = 0, 0, 0, false }

// Bottom puts the cursor on the last row: its end, when it is taller
// than the list.
func (v *View) Bottom() {
	v.sync()
	v.nav.Cur, v.land, v.free = len(v.rows)-1, -1, false
	if !v.wrapping() {
		v.nav.EnsureVisible()
	}
}

func (v *View) Move(_, dy int) { v.sync(); v.step(dy, true); v.rr.Reset() }

// step moves the cursor dy rows. Wrapped, with read set, a row taller
// than the list is first read to its end a line at a time (the arrow
// keys); without it the cursor goes to the next row (a mark, a drag).
func (v *View) step(dy int, read bool) {
	switch {
	case !v.wrapping():
		v.nav.MoveRows(dy)
	case read:
		clear(v.cut)
		v.moveWrapped(dy)
	default:
		// The last row, marked, stays where it is read: only a row the
		// cursor came onto is shown from its start or its end.
		if c := min(max(v.nav.Cur+dy, 0), max(len(v.rows)-1, 0)); c != v.nav.Cur {
			v.nav.Cur, v.land, v.free = c, sign(dy), false
		}
	}
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if p.Y < v.hdr()-1 {
		for _, c := range v.chips {
			if p.Y == c.y && p.X >= c.x0 && p.X < c.x1 {
				return c.zone
			}
		}
		return views.ZoneNone
	}
	if p.Y == v.hdr()-1 {
		for _, c := range v.bar {
			if p.X >= c.x0 && p.X < c.x1 {
				return c.zone
			}
		}
		if _, ok := v.headAt(p); ok {
			return views.ZoneSort // a heading: a click sorts by it
		}
		return views.ZoneNone
	}
	if _, ok := v.rowAt(p.Y); !ok || p.X < 0 {
		return views.ZoneNone
	}
	if !v.narrow && p.X < v.offsetCol() {
		return views.ZoneMark
	}
	if x0 := v.offsetCol(); p.X >= x0 && p.X < x0+2+v.od {
		return views.ZoneAddress
	}
	return views.ZoneData
}

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if ok {
		v.nav.Cur = r
		if !v.wrapping() { // wrapped, the frame places it: a tall row stays where it was clicked
			v.nav.EnsureVisible()
		}
		v.rr.Reset()
	}
	return ok
}

// --- marks (views.KeyMarker, views.Selecter) ---

func (v *View) setMark(key string, on bool) {
	if on {
		if v.marks == nil {
			v.marks = map[string]struct{}{}
		}
		v.marks[key] = struct{}{}
	} else {
		delete(v.marks, key)
	}
}

func (v *View) marked(e *session.Entry) bool { return v.markedKey(e.Key) }

func (v *View) markedKey(k string) bool {
	_, ok := v.marks[k]
	return ok
}

// ToggleMark implements views.Marker: the row at p, or the cursor's, and
// then the cursor goes to the next row, so Space held marks a run.
func (v *View) ToggleMark(p *views.Point) bool {
	v.sync()
	r := v.nav.Cur
	if p != nil {
		var ok bool
		if r, ok = v.rowAt(p.Y); !ok {
			return false
		}
	}
	if r < 0 || r >= len(v.rows) {
		return false
	}
	e := v.ent(v.rows[r])
	v.setMark(e.Key, !v.marked(e))
	v.rr.Reset()
	if p == nil {
		v.step(1, false)
	}
	return true
}

// MarkAll implements views.Marker: every row listed, or none when they
// all are.
func (v *View) MarkAll() int {
	v.sync()
	all := len(v.rows) > 0
	for _, i := range v.rows {
		all = all && v.marked(v.built.StringInto(i, &v.sc))
	}
	for _, i := range v.rows {
		v.setMark(v.built.StringKey(i), !all)
	}
	v.rr.Reset()
	return len(v.marks)
}

// ClearMarks implements views.KeyMarker.
func (v *View) ClearMarks() { v.marks = nil; v.rr.Reset() }

// Marks is how many rows are marked.
func (v *View) Marks() int { return len(v.marks) }

// markedEntries are the marked strings: the rows listed, in their order,
// then the marked ones a filter hides.
func (v *View) markedEntries() []*session.Entry {
	v.sync()
	if len(v.marks) == 0 {
		return nil
	}
	out := make([]*session.Entry, 0, len(v.marks))
	seen := make(map[string]struct{}, len(v.marks))
	for _, i := range v.rows {
		if v.marked(v.built.StringInto(i, &v.sc)) {
			e := v.ent(i)
			out = append(out, e)
			seen[e.Key] = struct{}{}
		}
	}
	if len(out) < len(v.marks) {
		for k := range v.marks {
			if _, dup := seen[k]; dup {
				continue
			}
			if e, ok := v.built.Key(k); ok {
				out = append(out, e)
			}
		}
		slices.SortFunc(out[len(seen):], func(a, b *session.Entry) int { return cmp.Compare(firstOffset(a), firstOffset(b)) })
	}
	return out
}

// MarkedKeys implements views.KeyMarker.
func (v *View) MarkedKeys() []string {
	es := v.markedEntries()
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Key
	}
	return out
}

// MarkedText implements views.KeyMarker: the strings themselves.
func (v *View) MarkedText() []string {
	es := v.markedEntries()
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Value
	}
	return out
}

// MarkedAt implements views.KeyMarker.
func (v *View) MarkedAt(p views.Point) bool {
	if len(v.marks) == 0 {
		return false
	}
	if p.Y < v.hdr() {
		return true
	}
	r, ok := v.rowAt(p.Y)
	return ok && r < len(v.rows) && v.marked(v.built.StringInto(v.rows[r], &v.sc))
}

// ToggleSelect implements views.Selecter (v): the marks are dropped, or
// with none the cursor's row is marked.
func (v *View) ToggleSelect() {
	if len(v.marks) > 0 {
		v.ClearMarks()
		return
	}
	v.sync()
	if e := v.cursorEntry(); e != nil {
		v.setMark(e.Key, true)
	}
}

// Extend implements views.Selecter (shift+up, shift+down): the cursor's
// row is marked, the cursor moves, and the row it lands on is marked.
func (v *View) Extend(_, dy int) {
	v.sync()
	v.rr.Extend(v, dy)
}

// ExtendTo implements views.Selecter (shift-click, drag): every row from
// the cursor's to the one at p is marked (views.RowRange). The cursor
// stays, so a drag that comes back unmarks what it had reached.
func (v *View) ExtendTo(p views.Point) bool {
	v.sync()
	return v.rr.To(v, p)
}

// RangeRow, RangeCursor, RangeMove, RangeKey, RangeMarked and RangeMark
// implement views.RangeRows.
func (v *View) RangeRow(p views.Point) (int, bool) {
	r, ok := v.rowAt(p.Y)
	return r, ok && r < len(v.rows)
}
func (v *View) RangeCursor() int { return v.nav.Cur }
func (v *View) RangeMove(dy int) { v.step(dy, false) }
func (v *View) RangeKey(i int) (string, bool) {
	if i < 0 || i >= len(v.rows) {
		return "", false
	}
	return v.built.StringKey(v.rows[i]), true
}
func (v *View) RangeMarked(k string) bool   { return v.markedKey(k) }
func (v *View) RangeMark(k string, on bool) { v.setMark(k, on) }

// Selecting implements views.Selecter. It is always false: marks are
// kept until they are cleared, and a plain click does not drop them.
func (v *View) Selecting() bool { return false }

// cursorEntry is the string under the cursor.
func (v *View) cursorEntry() *session.Entry {
	v.sync()
	if v.nav.Cur < len(v.rows) {
		return v.ent(v.rows[v.nav.Cur])
	}
	return nil
}

// --- evidence (views.EvidenceCursor, views.Inspectable) ---

// CursorKey is the string evidence under the cursor.
func (v *View) CursorKey() (string, bool) {
	if e := v.cursorEntry(); e != nil {
		return e.Key, true
	}
	return "", false
}

// InspectKey implements views.Inspectable.
func (v *View) InspectKey() (string, bool) { return v.CursorKey() }

// SelectKey puts the cursor on string key (the jump prompt's Enter). It
// is false when the table does not list it: its chips or profile hide
// it, or it has not been folded in.
func (v *View) SelectKey(key string) bool {
	v.sync()
	if v.built == nil {
		return false
	}
	sid, ok := v.built.StringIndex(key)
	if !ok || int(sid) >= v.seen || !v.in.has(sid) {
		return false
	}
	pos, found := slices.BinarySearchFunc(v.rows, sid, v.less)
	if !found {
		return false
	}
	v.nav.Cur = pos
	v.rr.Reset()
	v.nav.EnsureVisible()
	return true
}

// --- locating (views.Locator) ---

func span(e *session.Entry) (off, length int64, ok bool) {
	if e == nil {
		return 0, 0, false
	}
	sp, _, ok := e.BuildSpan()
	return sp.Offset, sp.Length, ok
}

func (v *View) CursorSpan() (off, length int64, ok bool) { return span(v.cursorEntry()) }

func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if !ok {
		return 0, 0, false
	}
	return span(v.ent(v.rows[r]))
}

// SpanNote implements views.SpanNoter: a built string whose building
// instructions are not known jumps to the one byte FLOSS named.
func (v *View) SpanNote(p *views.Point) string {
	e := v.cursorEntry()
	if p != nil {
		r, ok := v.rowAt(p.Y)
		if !ok {
			return ""
		}
		e = v.ent(v.rows[r])
	}
	if e == nil {
		return ""
	}
	if _, known, ok := e.BuildSpan(); ok && !known {
		return views.BuildUnknown
	}
	return ""
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return views.ObjString
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if v.cursorEntry() != nil {
		return views.ObjString
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	e := v.cursorEntry()
	if e == nil {
		if v.store() == nil {
			return "hashing…"
		}
		return "no strings"
	}
	off := "not in file"
	if o := firstOffset(e); o >= 0 {
		off = fmt.Sprintf("%#x", o)
	}
	w := fmt.Sprintf("str %s/%s %s", commas(v.nav.Cur+1), commas(len(v.rows)), off)
	if n := len(e.Spans); n > 1 {
		w += fmt.Sprintf(" ×%d", n)
	}
	if e.Chaff != nil {
		w += " · " + e.Chaff.String()
	}
	return w
}

// done reports whether the strings slot has finished.
func (v *View) done() bool {
	st := v.store()
	if st == nil {
		return false
	}
	es, ok := st.Status("strings")
	return ok && es.Done
}

// --- rendering ---

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	v.drawn = 0
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	v.narrow = c.W < wideCols
	v.slim = c.W < slimCols
	v.from = v.kind == kindFilterStack && !v.slim
	v.tagged = !v.from && c.W >= tagCols && v.words.words()
	v.lay = v.layout()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	v.chipLine(&b, tk, c.W)
	// wrapW is the width of a wrapped string's lines after its first, 0
	// when a row is a line; wrapIn is where they start.
	listH, wrapW, wrapIn := max(c.H-v.hdr(), 1), 0, v.lay.strX
	if c.W-wrapIn < wrapCol {
		wrapIn = min(wrapIndent, v.lay.strX)
	}
	if v.wrapOn() && c.W-wrapIn >= wrapMin {
		wrapW = c.W - wrapIn
	}
	v.wrapFirst, v.wrapRest, v.wrapH, v.wrapTk = 0, wrapW, listH, tk
	if wrapW > 0 {
		v.wrapFirst = max(c.W-v.lay.strX, 0)
		v.noteIn = min(wrapIndent, v.lay.strX)
		v.noteW = c.W - v.noteIn
	}
	clear(v.cut)
	v.rowY = v.rowY[:0]
	if wrapW == 0 {
		v.topLine, v.free, v.land = 0, false, 0
		v.nav.Vis = listH
		v.nav.EnsureVisible()
	}
	b.WriteByte('\n')
	if len(v.marks) > 0 {
		v.markBar(&b, tk, c.W)
		v.heads = v.heads[:0]
	} else {
		v.bar = v.bar[:0]
		b.WriteString(views.SortHeads(tk, truncate(v.headings(), c.W), func(string) bool { return true }))
	}
	if len(v.rows) == 0 {
		msg := "no strings"
		switch {
		case v.store() == nil:
			msg = "hashing…"
		case !v.done():
			msg = "scanning…"
		case v.search != "" && !v.stale:
			msg = views.NothingFound
		}
		b.WriteByte('\n')
		b.WriteString(tk.Render(theme.Dim, msg))
		return b.String()
	}
	// Wrapped, a row's lines are cut once a frame (lines): settle measures
	// the rows down to the cursor's, and the loop draws them. The wheel's
	// viewport is kept until the cursor moves.
	indent := ""
	y, full := 0, 0
	if wrapW > 0 {
		indent = strings.Repeat(" ", wrapIn)
		if v.free && v.nav.Cur == v.lastCur {
			v.land = 0
			v.drag()
		} else {
			v.free = false
			v.settle()
		}
		v.lastCur = v.nav.Cur
		v.rowTop = v.nav.Top
		y = -v.topLine // the top row's lines over the list are not drawn
	}
	for r := v.nav.Top; r < len(v.rows) && y < listH; r++ {
		e := v.ent(v.rows[r])
		off := "—"
		if o := firstOffset(e); o >= 0 {
			off = fmt.Sprintf("0x%0*x", v.od, o)
		}
		kind := views.RowKind(e)
		tags, styled := "", ""
		switch {
		case v.from:
			tags = fromCell(e)
		case v.tagged:
			tags, styled = tagCell(tk, e)
		}
		head := v.lay.row(off, kind, strconv.Itoa(utf8.RuneCountInString(e.Value)), v.gwCell(e), tags)
		mark := v.marked(e)
		// The gutter: the cart's ● in its first cell and, from wideCols,
		// the mark or the ✦ in its second.
		carted := v.carted != nil && v.carted(e.Key)
		if !v.narrow {
			switch {
			case mark:
				head = head[:1] + MarkGlyph + head[2:]
			case v.kept != nil && v.kept(e.Key):
				head = head[:1] + KeptGlyph + head[2:]
			}
		}
		var text, note string
		var more []string // a wrapped row's lines after its first
		if wrapW > 0 {
			p := v.lines(r)
			text, more, note = p.lines[0], p.lines[1:], p.note
			v.rowY = append(v.rowY, y)
		} else {
			text = quoteEsc(tk, e.Value)
		}
		start := y
		// whole draws the row in one role. The cart's ● is in the row's
		// role on the cursor's row and a marked one, and in Flag on a
		// dimmed one, as the Evidence panel draws it.
		whole := func(role theme.Role, fill bool) {
			line, w := head+text, c.W
			if carted && fill {
				line = CartGlyph + line[1:]
			} else if carted && w > 0 {
				b.WriteString(tk.Render(theme.Flag, CartGlyph))
				line, w = line[1:], w-1
			}
			line = truncate(line, w)
			if fill {
				line += strings.Repeat(" ", max(w-ansi.StringWidth(line), 0))
			}
			b.WriteString(tk.RenderEsc(role, line))
		}
		// flat: the row is drawn in one role (the cursor's, a marked one's,
		// a dimmed one's); else each cell has its own.
		role, fill, flat := theme.Dim, false, true
		switch {
		case r == v.nav.Cur:
			role, fill = theme.Selection, true
			if c.Focused {
				role = theme.Cursor
			}
		case mark:
			role, fill = theme.Selection, true
		case e.Noise(), v.muted(e): // chaff is dimmed, never removed unless hidden; FLOSS mutes #common; a built string is neither
		default:
			flat = false
		}
		if y >= 0 {
			b.WriteByte('\n')
			if flat {
				whole(role, fill)
			} else {
				v.cells(&b, tk, c.W, head, kind, styled, text, carted)
			}
		}
		y++
		for _, p := range more {
			if y >= listH {
				break
			}
			if y < 0 {
				y++
				continue
			}
			b.WriteByte('\n')
			kr := views.StrKindRole(kind)
			switch {
			case flat:
				line := indent + p
				if fill {
					line += strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))
				}
				b.WriteString(tk.RenderEsc(role, line))
			case kr == theme.Text:
				b.WriteString(indent + p)
			default:
				b.WriteString(indent)
				b.WriteString(tk.RenderEsc(kr, p))
			}
			y++
		}
		if note != "" && y < listH {
			// The string was cut at wrapChars: the line under it says so,
			// in the warning colour where the row has no role of its own.
			if y >= 0 {
				b.WriteByte('\n')
				in := strings.Repeat(" ", v.noteIn)
				if flat && fill {
					b.WriteString(tk.RenderEsc(role, in+note+strings.Repeat(" ", max(v.noteW-ansi.StringWidth(note), 0))))
				} else {
					b.WriteString(in)
					b.WriteString(tk.Render(theme.LintWarning, note))
				}
			}
			y++
			more = append(more, note)
		}
		if wrapW > 0 && start >= 0 && y-start == 1+len(more) { // every line of it is on the screen
			full++
		}
		v.drawn++
	}
	if wrapW > 0 {
		v.rowY = append(v.rowY, y)
		v.nav.Vis = max(full, 1) // the rows that fit, so a page and the wheel go by what is shown
	}
	return b.String()
}

// cells draws a row that is neither the cursor's, marked nor dimmed: the
// cart's ● in Flag when it is carted, the
// kind cell in its kind's colour, the tags each in its class's, and the
// string in the kind's colour when it is not plain file text. head is
// the row up to the string, one cell a rune.
func (v *View) cells(b *strings.Builder, tk *theme.Tokens, w int, head, kind, tags, text string, carted bool) {
	role := views.StrKindRole(kind)
	hr := []rune(head)
	x := 0
	if carted && w > 0 && len(hr) > 0 { // the gutter's first cell
		b.WriteString(tk.Render(theme.Flag, CartGlyph))
		x = 1
	}
	if len(hr) >= w {
		b.WriteString(truncate(string(hr[x:])+text, w-x)) // no room for the string: nothing to colour
		return
	}
	put := func(to int) {
		b.WriteString(string(hr[x:to]))
		x = to
	}
	l := v.lay
	if l.kindX >= 0 && role != theme.Text {
		put(l.kindX)
		b.WriteString(tk.Render(role, kind))
		x += len(kind)
	}
	if l.tagX >= 0 && tags != "" {
		put(l.tagX)
		b.WriteString(tags)
		x += tagW
	}
	put(len(hr))
	rest := truncate(text, w-len(hr))
	if role == theme.Text {
		b.WriteString(rest)
		return
	}
	b.WriteString(tk.RenderEsc(role, rest))
}

// CartGlyph is drawn in the gutter's first cell of a string in the cart,
// in the Flag role: the Evidence panel's marker.
const CartGlyph = "●"

// MarkGlyph is drawn in the gutter's second cell of a marked row.
const MarkGlyph = "✓"

// KeptGlyph is drawn in the gutter of a string with a kept agent answer.
const KeptGlyph = "✦"

// markBar is the row over the list while rows are marked, in place of
// the column headings: how many, and a button for each thing that can be
// done with all of them.
func (v *View) markBar(b *strings.Builder, tk *theme.Tokens, w int) {
	v.bar = v.bar[:0]
	x := 0
	put := func(role theme.Role, s string, z views.Zone) {
		n := len([]rune(s))
		if x+n > w {
			return
		}
		if z != views.ZoneNone {
			v.bar = append(v.bar, chip{x0: x, x1: x + n, zone: z})
		}
		b.WriteString(tk.Render(role, s))
		x += n
	}
	// [uncart] is there only while a marked row is in the cart. With it
	// the buttons are a row of 59 cells: where the head would push
	// [clear] off the row, the head is the count alone.
	uncart := false
	if v.carted != nil {
		for k := range v.marks {
			if v.carted(k) {
				uncart = true
				break
			}
		}
	}
	head, btnW := MarkGlyph+" "+commas(len(v.marks))+" marked", len("[cart] [copy] [YARA-X] [mutate] [clear]")
	if uncart {
		btnW += len("[uncart] ")
	}
	if len([]rune(head))+2+btnW > w {
		head = MarkGlyph + commas(len(v.marks))
	}
	put(theme.Selection, head, views.ZoneNone)
	put(theme.Text, "  ", views.ZoneNone)
	for _, bt := range [...]struct {
		label string
		zone  views.Zone
		on    bool
	}{{"[cart]", views.ZoneMarkCart, true}, {"[uncart]", views.ZoneMarkUncart, uncart}, {"[copy]", views.ZoneMarkCopy, true},
		{"[YARA-X]", views.ZoneMarkYara, true}, {"[mutate]", views.ZoneMarkMutate, true}, {"[clear]", views.ZoneMarkClear, true}} {
		if !bt.on {
			continue
		}
		put(theme.Button, bt.label, bt.zone)
		put(theme.Text, " ", views.ZoneNone)
	}
	put(theme.Dim, " space marks a row · a marks all shown", views.ZoneNone)
}

// gwCell is a string's gw column: the goodware file count of an exact
// hit, else its n-gram coverage; "…" while scoring, "—" without a chaff
// build.
func (v *View) gwCell(e *session.Entry) string {
	if !v.chaff {
		return "—"
	}
	if e.Chaff != nil {
		return e.Chaff.Column()
	}
	return "…"
}

// layout is where a frame's columns are: the gutter (the cart's ●, then
// the mark or the ✦), then offset, kind, len, gw, FLOSS's tags (or
// from, the stack list's) and the string. Narrow frames keep only
// the gutter's first cell, slim ones all but the offset and the string; the tags (tagW
// cells) are drawn only from tagCols, with FLOSS's words. An x of -1: the
// column is not drawn. The stack list keeps its from column in a narrow
// frame, where it takes the place of kind (every row's is stack), len
// and gw.
type layout struct {
	offX, offW        int
	kindX, lenX, lenW int
	gwX, tagX         int
	strX              int
}

const (
	kindW = 6 // "stack+", "dotnet"
	gwW   = 4 // "9999", "0.94", "999k"
)

func (v *View) layout() layout {
	l := layout{offX: v.offsetCol(), offW: 2 + v.od, kindX: -1, lenX: -1, gwX: -1, tagX: -1}
	x := l.offX + l.offW
	if v.slim {
		l.strX = x + 1
		return l
	}
	if v.narrow && v.from {
		l.tagX = x + 1
		l.strX = l.tagX + tagW + 1
		return l
	}
	gap := 2
	if v.narrow {
		gap = 1
	}
	// len is as wide as the longest string's length needs, and its
	// heading with the sort mark.
	l.lenW = max(len(strconv.Itoa(v.words.maxLen)), 3)
	if v.sortCol == ColLen {
		l.lenW = max(l.lenW, 4)
	}
	l.kindX = x + gap
	l.lenX = l.kindX + kindW + 1
	l.gwX = l.lenX + l.lenW + 1
	x = l.gwX + gwW
	if !v.narrow && (v.tagged || v.from) {
		l.tagX = x + 2
		x = l.tagX + tagW
	}
	l.strX = x + 2
	return l
}

// row is a row up to its string: every cell a rune, so a column is at
// the same x in each.
func (l layout) row(off, kind, n, gw, tags string) string {
	var b strings.Builder
	pad := func(to int) {
		if d := to - utf8.RuneCountInString(b.String()); d > 0 {
			b.WriteString(strings.Repeat(" ", d))
		}
	}
	right := func(x, w int, s string) {
		pad(x + w - utf8.RuneCountInString(s))
		b.WriteString(s)
	}
	pad(l.offX)
	b.WriteString(off)
	if l.kindX >= 0 {
		pad(l.kindX)
		b.WriteString(kind)
		right(l.lenX, l.lenW, n)
		right(l.gwX, gwW, gw)
	}
	if l.tagX >= 0 {
		pad(l.tagX)
		b.WriteString(tags)
	}
	pad(l.strX)
	return b.String()
}

// offsetCol is the gutter's width: the cart's cell, and from wideCols
// the mark's.
func (v *View) offsetCol() int {
	if v.narrow {
		return 1
	}
	return 2
}

// chipLine draws the options over the list: how many strings are listed,
// then the chips, on as many rows as they need (chipRows). The count is
// first, so it is always on the first row.
func (v *View) chipLine(b *strings.Builder, tk *theme.Tokens, w int) {
	v.chips = v.chips[:0]
	// The row's parts are gathered first: a chip is a block, "[len≥5]",
	// but where the blocks' ends would cost the row a second line and
	// the chips fit on one without them, they are drawn without (as wide
	// as they were before they were blocks).
	type part struct {
		role theme.Role
		s    string
		zone views.Zone
	}
	var parts []part
	put := func(role theme.Role, s string, z views.Zone) { parts = append(parts, part{role, s, z}) }
	status := fmt.Sprintf("%s of %s", commas(len(v.rows)), commas(v.n))
	if !v.done() {
		status += " · scanning…"
	} else if v.stale {
		status += " …"
	}
	put(theme.Dim, status, views.ZoneNone)
	// A chip that is not at its default is lit.
	hide := v.curFilters().Hide
	put(views.ChipRole(v.minIdx != 0), "[len≥"+strconv.Itoa(minLens[v.minIdx])+"]", views.ZoneMinLen)
	put(views.ChipRole(v.kind != kindAll), "[kinds: "+v.kind.String()+"]", views.ZoneKind)
	put(views.ChipRole(hide != views.ShowAll), "["+FilterChip+hide.Label()+"]", views.ZoneEvProfile)
	v.putFLOSSChips(put)
	if v.deob != nil {
		if l := v.deob(); l != "" {
			put(theme.Button, "["+l+"]", views.ZoneDeob)
		}
	}
	isChip := func(p part) bool { return p.role == theme.Chip || p.role == theme.ChipOn }
	total, ends := 0, 0
	for i, p := range parts {
		total += ansi.StringWidth(p.s)
		if i > 0 {
			total += 2
		}
		if isChip(p) {
			ends += 2
		}
	}
	bare := total > w && total-ends <= w
	x, y := 0, 0
	for _, p := range parts {
		s := p.s
		if bare && isChip(p) {
			s = s[1 : len(s)-1]
		}
		n := ansi.StringWidth(s)
		if x > 0 && x+2+n > w {
			b.WriteByte('\n')
			x, y = 0, y+1
		}
		if x > 0 {
			b.WriteString("  ")
			x += 2
		}
		if n > w {
			s, n = truncate(s, w), min(n, w)
		}
		if p.zone != views.ZoneNone {
			v.chips = append(v.chips, chip{x0: x, x1: x + n, zone: p.zone, y: y})
		}
		b.WriteString(tk.Render(p.role, s))
		x += n
	}
	v.chipRows = y + 1
}

// WrapChip is the wrap switch, at the right end of the search row: lit,
// a long string goes on over the next rows.
// WrapChipShort is its label on a narrow row.
const WrapChip, WrapChipShort = "wrap lines", "wrap"

// ClearAllChip is the button before the wrap switch on the search row:
// the search emptied and every chip back on its default. It is dim while
// there is nothing to clear, and a narrow row does not have it.
const ClearAllChip = "clear all"

// SearchButtons implements views.SearchButtoner: [clear all], then
// [wrap lines].
func (v *View) SearchButtons() []views.SearchButton {
	clear := theme.Dim
	if v.Filtered() {
		clear = theme.Button
	}
	return []views.SearchButton{
		{Label: "[" + ClearAllChip + "]", Role: clear, Zone: views.ZoneStrClear},
		{Label: "[" + WrapChip + "]", Short: "[" + WrapChipShort + "]", Role: views.ChipRole(v.wrapOn()), Zone: views.ZoneStrWrap},
	}
}

// FilterChip is the filter chip's name: what goodware has, in the words
// of the Evidence panel's STRINGS chip (all, uncommon, no goodware).
const FilterChip = "filter: "

// quoteEsc is a string value in double quotes for the screen: every hidden character of the string
// (a control, a bidi control, one that draws nothing) is an escape in the
// Hidden role, tabs and newlines among them, and every space
// a faded centre dot (views.EscSpaces), so a space is told from nothing.
func quoteEsc(tk *theme.Tokens, s string) string { return `"` + views.EscSpaces(tk, s) + `"` }

func truncate(s string, w int) string {
	if strings.IndexByte(s, 0x1b) >= 0 { // a hidden character's escape, in its role
		return ansi.Truncate(s, max(w, 0), "…")
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return string(r[:max(w, 0)])
	}
	return string(r[:w-1]) + "…"
}

// commas formats n with thousands separators.
func commas(n int) string { return views.Commas(n) }

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }
