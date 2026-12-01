// Package common is the Common view:
// what the selected samples share
// and goodware does not, ranked. Each row is a string, a masked n-gram of
// code, a feature, a rule match or a capa match, with its score, how many
// of the samples have it and how many goodware files.
// Space (or a click on its box) marks a row and a marks them all; c puts
// the marked rows, or the row under the cursor, in the detection cart.
//
// The finder runs off the UI goroutine and the shell hands the view its
// last result; the view only draws, and draws only the visible rows.
package common

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/finder"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// State is what the shell hands the view.
type State struct {
	// Rows are the finder's rows, best first; Rev changes when they do.
	Rows []finder.Item
	Rev  int
	// N is how many samples the rows are of (0 before a run).
	N int
	// Picked is how many samples are picked now, the open one included
	// when it is; Running is set while a run is under way for them.
	Picked  int
	Running bool
	Err     error
	// Scan says where the confirming goodware scan is ("", "scanning
	// goodware 41%", "goodware scan: 2 dropped"); Scanning marks the
	// unconfirmed rows' good cells as on their way.
	Scan     string
	Scanning bool
	// Note is a line under the title (what was capped or left out).
	Note string
	// Empty is shown when there are no rows.
	Empty string
	// InCart reports the rows already in the detection cart, by item ID.
	InCart map[string]bool
}

const headerRows = 2

// Column widths.
const (
	wScore = 5
	wCover = 6
	wGood  = 4
	lead   = 5 // the cursor mark, the "[x]" checkbox and a space
)

// View is the Common view.
type View struct {
	state func() State
	nav   views.ListNav

	rows   []finder.Item
	rev    int
	marked map[string]bool
	rr     views.RowRange[string] // a drag or shift-click marking a run of rows
	note   bool

	// search is the typed search (views.Searcher) and find its words: a
	// row is listed when its kind and what it names hold each of them.
	// all counts the finder's rows. A marked row the search hides stays
	// marked.
	search   string
	find     []string
	all      int
	every    []finder.Item // the finder's rows, the ones the search hides too
	searched bool          // the search changed: the rows are read again
}

// New makes the view over the shell's finder state.
func New(state func() State) *View {
	v := &View{state: state, marked: map[string]bool{}, rev: -1}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Common" }

// Short implements views.Shorter.
func (v *View) Short() string { return "Com" }

func (v *View) hdr() int {
	if v.note {
		return headerRows + 1
	}
	return headerRows
}

func (v *View) sync() State {
	s := v.state()
	v.note = s.Note != ""
	if s.Rev != v.rev || v.searched {
		v.searched = false
		// The cursor stays on its item when the new rows still have it,
		// and marks of rows that are gone are dropped.
		var at string
		if v.nav.Cur < len(v.rows) {
			at = v.rows[v.nav.Cur].ID
		}
		v.rows, v.every, v.rev, v.all = s.Rows, s.Rows, s.Rev, len(s.Rows)
		keep := make(map[string]bool, len(v.marked))
		for i := range v.rows {
			if v.marked[v.rows[i].ID] {
				keep[v.rows[i].ID] = true
			}
		}
		v.marked = keep
		if len(v.find) > 0 {
			v.rows = slices.DeleteFunc(slices.Clone(v.rows), func(it finder.Item) bool {
				return !views.MatchWords(v.find, it.Kind.String(), it.Label(), it.Text, it.Key)
			})
		}
		for i := range v.rows {
			if v.rows[i].ID == at {
				v.nav.Cur = i
			}
		}
		v.nav.N = len(v.rows)
		v.nav.EnsureVisible()
	}
	return s
}

// SetFilter implements views.Filterer: the search.
func (v *View) SetFilter(text string, _ bool) {
	if text == v.search {
		return
	}
	v.search, v.find, v.searched = text, views.SearchWords(text), true
	v.nav.Top = 0
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	s := v.sync()
	return views.SearchCount{Shown: len(v.rows), Total: v.all, Busy: s.Running}
}

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy); v.rr.Reset() }

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
		v.rr.Reset()
	}
	return ok
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if _, ok := v.nav.RowAt(p.Y, v.hdr()); ok && p.X >= 0 {
		if p.X >= 1 && p.X < lead {
			return views.ZoneFold // the checkbox: a click marks the row
		}
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// CursorItem is the row under the cursor.
func (v *View) CursorItem() (*finder.Item, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) {
		return &v.rows[v.nav.Cur], true
	}
	return nil, false
}

// ItemAt is the row at p; it moves the cursor there.
func (v *View) ItemAt(p views.Point) (*finder.Item, bool) {
	if !v.MoveTo(p) {
		return nil, false
	}
	return v.CursorItem()
}

// CursorIndex is the cursor's row.
func (v *View) CursorIndex() int { v.sync(); return v.nav.Cur }

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// ToggleMark implements views.Marker.
func (v *View) ToggleMark(p *views.Point) bool {
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	it, ok := v.CursorItem()
	if !ok {
		return false
	}
	if v.marked[it.ID] {
		delete(v.marked, it.ID)
	} else {
		v.marked[it.ID] = true
	}
	v.rr.Reset()
	return true
}

// MarkAll implements views.Marker.
func (v *View) MarkAll() int {
	v.sync()
	// Every row listed: a search's rows are marked or unmarked, and the
	// marks of the rows it hides stay.
	on := 0
	for i := range v.rows {
		if v.marked[v.rows[i].ID] {
			on++
		}
	}
	for i := range v.rows {
		if on == len(v.rows) {
			delete(v.marked, v.rows[i].ID)
		} else {
			v.marked[v.rows[i].ID] = true
		}
	}
	v.rr.Reset()
	return len(v.marked)
}

// ClearMarks unmarks every row (after they went to the cart).
func (v *View) ClearMarks() { clear(v.marked); v.rr.Reset() }

// --- a run of rows (views.Selecter, views.RowRange) ---

// ToggleSelect implements views.Selecter (v), as in Strings: the marks
// are dropped, or with none the cursor's row is marked.
func (v *View) ToggleSelect() {
	v.sync()
	if len(v.marked) > 0 {
		v.ClearMarks()
		return
	}
	if it, ok := v.CursorItem(); ok {
		v.marked[it.ID] = true
	}
}

// Extend implements views.Selecter (shift+up, shift+down).
func (v *View) Extend(_, dy int) { v.sync(); v.rr.Extend(v, dy) }

// ExtendTo implements views.Selecter (shift-click, drag): every row from
// the cursor's to the one at p is marked.
func (v *View) ExtendTo(p views.Point) bool { v.sync(); return v.rr.To(v, p) }

// Selecting implements views.Selecter: marks are kept until cleared.
func (v *View) Selecting() bool { return false }

// RangeRow, RangeCursor, RangeMove, RangeKey, RangeMarked and RangeMark
// implement views.RangeRows.
func (v *View) RangeRow(p views.Point) (int, bool) {
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	return r, ok && r < len(v.rows)
}
func (v *View) RangeCursor() int { return v.nav.Cur }
func (v *View) RangeMove(dy int) { v.nav.MoveRows(dy) }
func (v *View) RangeKey(i int) (string, bool) {
	if i < 0 || i >= len(v.rows) {
		return "", false
	}
	return v.rows[i].ID, true
}
func (v *View) RangeMarked(k string) bool { return v.marked[k] }
func (v *View) RangeMark(k string, on bool) {
	if on {
		v.marked[k] = true
	} else {
		delete(v.marked, k)
	}
}

// Marked lists the marked rows, in row order.
func (v *View) Marked() []finder.Item {
	v.sync()
	var out []finder.Item
	for i := range v.every { // a marked row a search hides is marked still
		if v.marked[v.every[i].ID] {
			out = append(out, v.every[i])
		}
	}
	return out
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return views.ObjCommon
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.CursorItem(); ok {
		return views.ObjCommon
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	s := v.sync()
	it, ok := v.CursorItem()
	if !ok {
		return "no shared items"
	}
	w := fmt.Sprintf("row %d/%d · %s in %d of %d", v.nav.Cur+1, len(v.rows), it.Kind, it.Cover, max(s.N, it.Cover))
	if n := len(v.marked); n > 0 {
		w += fmt.Sprintf(" · %d marked", n)
	}
	return w
}

// --- rendering ---

// Text is a row's item cell: the kind and what it is.
func Text(it *finder.Item) string {
	switch it.Kind {
	case finder.KindString:
		enc := ""
		switch {
		case it.Wide && it.ASCII:
			enc = "  (ascii, wide)"
		case it.Wide:
			enc = "  (wide)"
		}
		return "string " + it.Label() + enc
	case finder.KindGram:
		return "hex " + it.Label() + "  (disasm-masked)"
	case finder.KindCapa:
		return "capa: " + it.Label()
	}
	return it.Kind.String() + " " + it.Label()
}

// scoreRole colours a score as prevalence is coloured: the best rule
// material stands out.
func scoreRole(s float64) theme.Role {
	switch {
	case s >= 0.8:
		return theme.Rare
	case s >= 0.5:
		return theme.Uncommon
	}
	return theme.Dim
}

func good(it *finder.Item, scanning bool) (string, theme.Role) {
	switch {
	case it.GoodKnown && it.Good == 0:
		return "0", theme.Text
	case it.GoodKnown:
		return views.Commas(it.Good), theme.Common
	case scanning:
		return "…", theme.Dim
	}
	return "?", theme.Dim // not indexed and not scanned for
}

func pad(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)+1)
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

	// The title: what the rows are of.
	head := "commonality"
	switch {
	case s.Err != nil:
		head += "  failed: " + s.Err.Error()
	case s.Running && s.N == 0:
		head += fmt.Sprintf("  reading %d samples…", s.Picked)
	case s.N > 0:
		head += fmt.Sprintf("  %d selected · %d rows", s.N, len(v.rows))
		if s.Running {
			head += " · updating…"
		} else if s.Scan != "" {
			head += " · " + s.Scan
		}
	default:
		head += fmt.Sprintf("  %d selected", s.Picked)
	}
	b.WriteString(tk.Render(theme.Title, ansi.Truncate(head, c.W, "…")))
	if v.note {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" "+s.Note, c.W, "…")))
	}
	cols := strings.Repeat(" ", lead) + pad("score", wScore) + pad("cover", wCover) + pad("good", wGood) + "item"
	b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(cols, c.W, "")))

	if len(v.rows) == 0 {
		msg := s.Empty
		if v.search != "" && v.all > 0 {
			msg = views.NothingFound
		}
		if msg == "" {
			msg = "nothing yet"
		}
		// The reason the list is empty, wrapped, with what to do about it
		// under it: one cut-off dim line did not say what was wrong.
		for i, para := range strings.Split(msg, "\n") {
			role := theme.Text
			if i > 0 {
				role = theme.Dim
			}
			for _, l := range strings.Split(ansi.Wordwrap(para, max(c.W-2, 8), ""), "\n") {
				b.WriteString("\n" + tk.Render(role, " "+l))
			}
		}
		return b.String()
	}
	for i := v.nav.Top; i < len(v.rows) && i < v.nav.Top+v.nav.Vis; i++ {
		b.WriteByte('\n')
		it := &v.rows[i]
		cur := i == v.nav.Cur
		mark, markRole := " "+views.BoxOff+" ", theme.Dim
		if v.marked[it.ID] {
			mark, markRole = " "+views.BoxOn+" ", theme.TestPass
		}
		if cur {
			mark = "▸" + mark[1:]
		}
		score := fmt.Sprintf("%.2f", it.Score)
		cover := fmt.Sprintf("%d/%d", it.Cover, max(s.N, it.Cover))
		g, grole := good(it, s.Scanning)
		text := tk.Esc(Text(it)) // the samples' values: hidden characters shown
		if s.InCart[it.ID] {
			text += "  · in cart"
		}
		if cur {
			l := ansi.Truncate(mark+pad(score, wScore)+pad(cover, wCover)+pad(g, wGood)+text, c.W, "…")
			role := theme.Selection
			if c.Focused {
				role = theme.Cursor
			}
			b.WriteString(tk.RenderEsc(role, l+strings.Repeat(" ", max(c.W-ansi.StringWidth(l), 0))))
			continue
		}
		used := 0
		put := func(role theme.Role, cell string) {
			cell = ansi.Truncate(cell, max(c.W-used, 0), "…")
			used += ansi.StringWidth(cell)
			b.WriteString(tk.RenderEsc(role, cell))
		}
		put(markRole, mark)
		put(scoreRole(it.Score), pad(score, wScore))
		put(theme.Text, pad(cover, wCover))
		put(grole, pad(g, wGood))
		put(kindRole(it.Kind), text)
	}
	return b.String()
}

// kindRole is the evidence colour of a row's kind.
func kindRole(k finder.Kind) theme.Role {
	switch k {
	case finder.KindString:
		return theme.String
	case finder.KindGram:
		return theme.Region
	case finder.KindFeature:
		return theme.Feature
	case finder.KindRule:
		return theme.Yara
	case finder.KindCapa:
		return theme.Capa
	}
	return theme.Text
}
