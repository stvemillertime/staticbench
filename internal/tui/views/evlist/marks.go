package evlist

import (
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Marked rows (views.KeyMarker, as the Strings
// view has them): Space or a click in a row's first cell marks an
// evidence row, shift+up and shift+down, a shift-click or a drag mark a
// run, a marks every row of the cursor's section, v drops the marks.
// With rows marked, c puts them all in the cart, D takes out the ones
// that are in it, and y and K copy them. Marks are by evidence key, so they hold while the list is
// searched, folded or refilled. A heading, a path's row, a "+N more" row
// and a derived buffer's rows are not marked: Space folds those.

// MarkGlyph is a marked row's first cell.
const MarkGlyph = "✓"

// The marks bar's buttons. It takes the search row while rows are marked
// and the search is not being typed.
const (
	MarkCart   = "[cart]"
	MarkUncart = "[uncart]"
	MarkClear  = "[clear]"
)

// markable is the entry of row i when the row can be marked.
func (v *View) markable(i int) *session.Entry {
	if i < 0 || i >= len(v.rows) || v.rows[i].kind != rowEntry {
		return nil
	}
	return v.rows[i].entry
}

// CursorMarkable reports whether Space marks the cursor's row (it folds
// a heading, a path's row and a "+N more" row).
func (v *View) CursorMarkable() bool {
	v.sync()
	return v.markable(v.nav.Cur) != nil
}

func (v *View) setMark(key string, on bool) {
	if !on {
		delete(v.marks, key)
		return
	}
	if v.marks == nil {
		v.marks = map[string]struct{}{}
	}
	v.marks[key] = struct{}{}
}

func (v *View) markedKey(k string) bool {
	_, ok := v.marks[k]
	return ok
}

// listRow is the list row drawn at p; false on the search row, the
// sticky heading and the rail.
func (v *View) listRow(p views.Point) (int, bool) {
	if p.Y < chipRows || v.onRail(p.Y) || (v.sticky >= 0 && p.Y == chipRows) {
		return 0, false
	}
	return v.nav.RowAt(p.Y, chipRows)
}

// ToggleMark implements views.Marker: the row at p, or the cursor's, and
// then the cursor goes to the next row, so Space held marks a run. False
// on a row that is not evidence (Space folds it).
func (v *View) ToggleMark(p *views.Point) bool {
	v.sync()
	r := v.nav.Cur
	if p != nil {
		var ok bool
		if r, ok = v.listRow(*p); !ok {
			return false
		}
	}
	e := v.markable(r)
	if e == nil {
		return false
	}
	v.setMark(e.Key, !v.markedKey(e.Key))
	v.rr.Reset()
	if p == nil {
		v.nav.MoveRows(1)
	}
	return true
}

// MarkAll implements views.Marker: every evidence row listed in the
// cursor's section, or none of them when they all are. It returns how
// many rows are marked now, in every section.
func (v *View) MarkAll() int {
	v.sync()
	if v.nav.Cur >= len(v.rows) {
		return len(v.marks)
	}
	cur := v.rows[v.nav.Cur]
	same := func(r row) bool { return r.kind == rowEntry && r.entry != nil && r.sec == cur.sec }
	if cur.kind == rowGroup || cur.kind == rowDerived {
		return len(v.marks) // a derived buffer's rows are not marked
	}
	all, any := true, false
	for _, r := range v.rows {
		if same(r) {
			any, all = true, all && v.markedKey(r.entry.Key)
		}
	}
	for _, r := range v.rows {
		if same(r) {
			v.setMark(r.entry.Key, !(any && all))
		}
	}
	v.rr.Reset()
	return len(v.marks)
}

// ClearMarks implements views.KeyMarker.
func (v *View) ClearMarks() { v.marks = nil; v.rr.Reset() }

// Marks is how many rows are marked.
func (v *View) Marks() int { return len(v.marks) }

// markedEntries are the marked rows' entries: the rows listed, in their
// order, then the marked ones a fold, a search or a profile leaves out,
// by key.
func (v *View) markedEntries() []*session.Entry {
	v.sync()
	if len(v.marks) == 0 {
		return nil
	}
	out := make([]*session.Entry, 0, len(v.marks))
	seen := make(map[string]struct{}, len(v.marks))
	for i := range v.rows {
		if e := v.markable(i); e != nil && v.markedKey(e.Key) {
			if _, dup := seen[e.Key]; !dup {
				out = append(out, e)
				seen[e.Key] = struct{}{}
			}
		}
	}
	if st := v.store(); st != nil && len(out) < len(v.marks) {
		var rest []string
		for k := range v.marks {
			if _, dup := seen[k]; !dup {
				rest = append(rest, k)
			}
		}
		slices.Sort(rest)
		for _, k := range rest {
			if e, ok := st.Key(k); ok {
				out = append(out, e)
			}
		}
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

// MarkedText implements views.KeyMarker: each row's value, or its label
// when it has none (a rule's name).
func (v *View) MarkedText() []string {
	es := v.markedEntries()
	out := make([]string, len(es))
	for i, e := range es {
		if out[i] = e.Value; out[i] == "" {
			out[i] = labelWith(func(s string) string { return s }, e)
		}
	}
	return out
}

// MarkedAt implements views.KeyMarker: p is on a marked row, or on the
// marks bar.
func (v *View) MarkedAt(p views.Point) bool {
	if len(v.marks) == 0 {
		return false
	}
	if p.Y < chipRows {
		return v.barOn
	}
	r, ok := v.listRow(p)
	if !ok {
		return false
	}
	e := v.markable(r)
	return e != nil && v.markedKey(e.Key)
}

// ToggleSelect implements views.Selecter (v): the marks are dropped, or
// with none the cursor's row is marked.
func (v *View) ToggleSelect() {
	if len(v.marks) > 0 {
		v.ClearMarks()
		return
	}
	v.sync()
	if e := v.markable(v.nav.Cur); e != nil {
		v.setMark(e.Key, true)
	}
}

// Extend implements views.Selecter (shift+up, shift+down).
func (v *View) Extend(_, dy int) {
	v.sync()
	v.rr.Extend(v, dy)
}

// ExtendTo implements views.Selecter (shift-click, drag): the evidence
// rows from the cursor's to the one at p are marked (views.RowRange).
func (v *View) ExtendTo(p views.Point) bool {
	v.sync()
	return v.rr.To(v, p)
}

// DragSelectsText implements views.TextDragger: a drag in the Evidence
// panel selects text (its rows copy as CSV), so it marks no rows.
func (v *View) DragSelectsText() {}

// Selecting implements views.Selecter. It is always false: marks are
// kept until they are cleared, and a plain click does not drop them.
func (v *View) Selecting() bool { return false }

// RangeRow, RangeCursor, RangeMove, RangeKey, RangeMarked and RangeMark
// implement views.RangeRows. A row of a run that is not evidence (a
// heading between two sections) has the key "", which is never marked.
func (v *View) RangeRow(p views.Point) (int, bool) { return v.listRow(p) }
func (v *View) RangeCursor() int                   { return v.nav.Cur }
func (v *View) RangeMove(dy int)                   { v.nav.MoveRows(dy) }
func (v *View) RangeKey(i int) (string, bool) {
	if i < 0 || i >= len(v.rows) {
		return "", false
	}
	if e := v.markable(i); e != nil {
		return e.Key, true
	}
	return "", true
}
func (v *View) RangeMarked(k string) bool { return k == "" || v.markedKey(k) }
func (v *View) RangeMark(k string, on bool) {
	if k != "" {
		v.setMark(k, on)
	}
}

// markBar draws the marks bar in the search row's place: how many rows
// are marked, and what a click does with them. A button the row has no
// room for is left out (the keys and the menu still do it), and [uncart]
// is there only while a marked row is in the cart.
func (v *View) markBar(b *strings.Builder, tk *theme.Tokens, w int) {
	v.bar = v.bar[:0]
	x := 0
	put := func(role theme.Role, s string, z views.Zone) {
		n := ansi.StringWidth(s)
		if x+n > w {
			return
		}
		if z != views.ZoneNone {
			v.bar = append(v.bar, barSpan{x, x + n, z})
		}
		b.WriteString(tk.Render(role, s))
		x += n
	}
	n := views.Commas(len(v.marks))
	uncart := false
	if v.opts.Carted != nil {
		for k := range v.marks {
			if v.opts.Carted(k) {
				uncart = true
				break
			}
		}
	}
	btnW := 1 + ansi.StringWidth(MarkCart) + 1 + ansi.StringWidth(MarkClear)
	if uncart {
		btnW += 1 + ansi.StringWidth(MarkUncart)
	}
	head := MarkGlyph + " " + n + " marked"
	if ansi.StringWidth(head)+btnW > w {
		head = MarkGlyph + n // the side panel: the count alone
	}
	put(theme.Selection, head, views.ZoneNone)
	for _, bt := range [...]struct {
		label string
		zone  views.Zone
		on    bool
	}{{MarkCart, views.ZoneMarkCart, true}, {MarkUncart, views.ZoneMarkUncart, uncart}, {MarkClear, views.ZoneMarkClear, true}} {
		if !bt.on || x+1+ansi.StringWidth(bt.label) > w {
			continue
		}
		put(theme.Text, " ", views.ZoneNone)
		put(theme.Button, bt.label, bt.zone)
	}
	b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", max(w-x, 0))))
}

// barSpan is a button of the marks bar, where the last frame drew it.
type barSpan struct {
	x0, x1 int
	zone   views.Zone
}
