// Package xrefs is the Xrefs view:
// the references to the string, import, address or
// bytes that g x picked (or to the selected evidence), and the references
// from the function the Dis view holds, one a row with the address, where
// it is, how the reference is made and the referencing instruction.
//
// It is the Inspector's xref section at the center panel's width: the
// shell builds one list for both (the row numbers are the same), so
// Enter, a double click or g r on a row opens the referencing function
// from either. The view draws only the visible rows.
package xrefs

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Row is one reference.
type Row struct {
	Tag string // "=" exact, "~" pattern
	// Addr is the VA of the referencing instruction, or of the pointer
	// for a reference from data.
	Addr uint64
	// Where is the function and the offset in it (or the table, or the
	// section) for a reference to the subject; what the reference lands
	// on for a reference from the function.
	Where string
	How   string // the scanner's kind and the operation: "rip lea", "import call", "table ptr"
	Ins   string // the referencing instruction; "" for a reference from data
}

// State is what the shell hands the view.
type State struct {
	// Ver changes whenever the lists do.
	Ver uint64
	// Note replaces the lists while there is nothing to list ("scanning…",
	// "nothing picked…").
	Note string
	// Subject names what To lists references to.
	Subject string
	To      []Row
	ToMore  int // references not listed (a cap)
	// FromTitle names the function From lists references from; "" for
	// none.
	FromTitle string
	From      []Row
	FromMore  int
}

const headerRows = 2

// line is one row of the view: a reference (xref >= 0, its number in To
// then From) or a heading.
type line struct {
	xref int
	text string
}

// View is the Xrefs view.
type View struct {
	state func() State

	built bool
	ver   uint64
	st    State
	rows  []line
	nav   views.ListNav
	// search is the typed search (views.Searcher) and find its words: a
	// reference is listed when what its row shows holds each of them.
	// shown of all references are.
	search     string
	find       []string
	shown, all int
	tk         *theme.Tokens // the last draw's: the rows' names are drawn in its roles
}

// New makes the view over the shell's list.
func New(state func() State) *View {
	v := &View{state: state}
	v.nav.Vis = 12
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Xrefs" }

// Short implements views.Shorter.
func (v *View) Short() string { return "Xr" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver && s.Note == v.st.Note {
		return
	}
	v.built, v.ver, v.st = true, s.Ver, s
	v.rows = v.rows[:0]
	head := func(format string, a ...any) {
		v.rows = append(v.rows, line{xref: -1, text: fmt.Sprintf(format, a...)})
	}
	// list adds one heading and the references under it that hold the
	// search; a searched list with none of them loses its heading too.
	n := 0
	v.all = 0
	list := func(title, name string, rows []Row, more int) {
		start := len(v.rows)
		head("── xrefs %s %s (%s) ──", title, views.Esc(v.tk, name), views.Commas(len(rows)+more))
		if len(rows) == 0 && len(v.find) == 0 {
			head("   no references found")
		}
		kept := 0
		for i := range rows {
			if v.found(&rows[i]) {
				v.rows = append(v.rows, line{xref: n})
				kept++
			}
			n++
		}
		v.all += len(rows)
		v.shown += kept
		switch {
		case len(v.find) > 0 && kept == 0:
			v.rows = v.rows[:start]
		case more > 0 && len(v.find) == 0:
			head("   … %s more", views.Commas(more))
		}
	}
	v.shown = 0
	if s.Note == "" {
		if s.Subject != "" {
			list("to", s.Subject, s.To, s.ToMore)
		}
		if s.FromTitle != "" {
			n = len(s.To)
			list("from", s.FromTitle, s.From, s.FromMore)
		}
	}
	v.nav.N = len(v.rows)
	v.nav.Cur, v.nav.Top = 0, 0
	v.settle(1)
}

// found reports whether r's row holds the search.
func (v *View) found(r *Row) bool {
	if len(v.find) == 0 {
		return true
	}
	return views.MatchWords(v.find, r.Where, r.How, r.Ins, r.Tag, fmt.Sprintf("%#x", r.Addr))
}

// SetFilter implements views.Filterer: the search.
func (v *View) SetFilter(text string, _ bool) {
	if text != v.search {
		v.search, v.find, v.built = text, views.SearchWords(text), false
	}
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	v.sync()
	return views.SearchCount{Shown: v.shown, Total: v.all}
}

// settle puts the cursor on a reference row: the one it is on, else the
// next one in direction dir, else the nearest the other way.
func (v *View) settle(dir int) {
	v.nav.Clamp()
	for _, d := range []int{dir, -dir} {
		for i := v.nav.Cur; i >= 0 && i < len(v.rows); i += d {
			if v.rows[i].xref >= 0 {
				v.nav.Cur = i
				v.nav.EnsureVisible()
				return
			}
		}
	}
}

// row is the n-th reference (To, then From).
func (v *View) row(n int) Row {
	switch {
	case n < 0:
	case n < len(v.st.To):
		return v.st.To[n]
	case n-len(v.st.To) < len(v.st.From):
		return v.st.From[n-len(v.st.To)]
	}
	return Row{}
}

// Seek puts the cursor on the first reference; false when there is none.
func (v *View) Seek() bool {
	v.sync()
	v.nav.Cur, v.nav.Top = 0, 0
	v.settle(1)
	_, ok := v.CursorXref()
	return ok
}

// Rows is the number of references listed.
func (v *View) Rows() int { v.sync(); return len(v.st.To) + len(v.st.From) }

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows); v.settle(sign(rows)) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves); v.settle(sign(halves)) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0; v.settle(1) }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.settle(-1) }

// Move implements views.Navigator: the cursor steps over the headings.
func (v *View) Move(_, dy int) {
	v.sync()
	if dy == 0 {
		return
	}
	at := v.nav.Cur
	v.nav.MoveRows(dy)
	for i := v.nav.Cur; i >= 0 && i < len(v.rows); i += sign(dy) {
		if v.rows[i].xref >= 0 {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			if i <= 1 {
				v.nav.Top = 0 // the first heading comes back into view
			}
			return
		}
	}
	v.nav.Cur = at // nothing further that way
	if dy < 0 {
		v.nav.Top = 0
	}
	v.nav.EnsureVisible()
}

func sign(n int) int {
	if n < 0 {
		return -1
	}
	return 1
}

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, headerRows)
	if !ok || v.rows[r].xref < 0 {
		return false
	}
	v.nav.Cur = r
	v.nav.EnsureVisible()
	return true
}

// Hit implements views.Navigator.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if r, ok := v.nav.RowAt(p.Y, headerRows); ok && v.rows[r].xref >= 0 {
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// CursorXref implements views.XrefPicker.
func (v *View) CursorXref() (int, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].xref >= 0 {
		return v.rows[v.nav.Cur].xref, true
	}
	return 0, false
}

// XrefAt implements views.XrefPicker; it moves the cursor there.
func (v *View) XrefAt(p views.Point) (int, bool) {
	if !v.MoveTo(p) {
		return 0, false
	}
	return v.CursorXref()
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return views.ObjXref
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.CursorXref(); ok {
		return views.ObjXref
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	n, ok := v.CursorXref()
	if !ok {
		return "no xrefs"
	}
	r := v.row(n)
	return fmt.Sprintf("xref %d/%d %#x", n+1, len(v.st.To)+len(v.st.From), r.Addr)
}

// --- rendering ---

// widths are the columns' widths in a view w cells wide: the address,
// where and how; ins reports whether the instruction column fits after
// them. A narrow panel gives what it has to where.
func widths(w int) (addr, where, how int, ins bool) {
	const wide = 3 + 14 + 1 + 1 + 12 + 1 // lead, tag and gap, address, how, and the gaps
	if w < wide+22+12 {
		return 12, max(w-(3+12+1+1+11), 10), 11, false
	}
	return 14, min(max((w-wide)/2, 22), 44), 12, true
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	if v.tk != c.Tokens {
		v.tk, v.built = c.Tokens, false // the rows hold the sample's names drawn in its roles
	}
	v.sync()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	head := "xrefs"
	subject, from := views.Esc(tk, v.st.Subject), views.Esc(tk, v.st.FromTitle)
	switch s := &v.st; {
	case s.Note != "":
	case s.Subject != "" && s.FromTitle != "":
		head = fmt.Sprintf("xrefs  %s to %s · %s from %s", views.Commas(len(s.To)+s.ToMore), subject, views.Commas(len(s.From)+s.FromMore), from)
	case s.Subject != "":
		head = fmt.Sprintf("xrefs  %s to %s", views.Commas(len(s.To)+s.ToMore), subject)
	case s.FromTitle != "":
		head = fmt.Sprintf("xrefs  %s from %s", views.Commas(len(s.From)+s.FromMore), from)
	}
	b.WriteString(tk.RenderEsc(theme.Title, ansi.Truncate(head, c.W, "…")))
	aw, ww, hw, ins := widths(c.W)
	cols := fmt.Sprintf("   %-*s %-*s %-*s", aw, "address", ww, "where", hw, "how")
	if ins {
		cols += " instruction"
	}
	b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(cols, c.W, "")))
	v.nav.Vis = max(c.H-headerRows-1, 1) // the last row is the legend
	v.nav.EnsureVisible()
	if len(v.rows) == 0 {
		msg := v.st.Note
		if msg == "" && v.search != "" && v.all > 0 {
			msg = views.NothingFound
		}
		if msg == "" {
			msg = "nothing picked yet · press g x on a string, an import, an address or an instruction, or right-click → List xrefs to here"
		}
		b.WriteString("\n" + views.EmptyState(tk, msg, c.W, 0))
		return capLines(b.String(), c.H)
	}
	drawn := 0
	for i := v.nav.Top; i < len(v.rows) && drawn < v.nav.Vis; i++ {
		b.WriteByte('\n')
		drawn++
		ln := v.rows[i]
		if ln.xref < 0 {
			b.WriteString(tk.RenderEsc(theme.Dim, ansi.Truncate(ln.text, c.W, "…")))
			continue
		}
		r := v.row(ln.xref)
		lead := " "
		if i == v.nav.Cur {
			lead = "▸"
		}
		text := fmt.Sprintf("%s%s %-*s %-*s %-*s", lead, r.Tag, aw, fmt.Sprintf("%#x", r.Addr), ww, clip(r.Where, ww), hw, clip(r.How, hw))
		if ins {
			text += " " + r.Ins
		}
		text = ansi.Truncate(text, c.W, "…")
		role := theme.Text
		if r.Tag != "=" {
			role = theme.Dim // a pattern match is less sure than an exact one
		}
		switch {
		case i == v.nav.Cur && c.Focused:
			role = theme.Cursor
		case i == v.nav.Cur:
			role = theme.Selection
		}
		if i == v.nav.Cur {
			text += strings.Repeat(" ", max(c.W-ansi.StringWidth(text), 0))
		}
		b.WriteString(tk.Render(role, text))
	}
	for ; drawn < v.nav.Vis; drawn++ {
		b.WriteByte('\n')
	}
	b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" = exact  ~ pattern  ↵ open fn", c.W, "")))
	return capLines(b.String(), c.H)
}

// capLines keeps the first h lines of s (a panel shorter than the
// headings, one row and the legend).
func capLines(s string, h int) string {
	for i, n := 0, 0; i < len(s); i++ {
		if s[i] == '\n' {
			if n++; n == h {
				return s[:i]
			}
		}
	}
	return s
}

func clip(s string, w int) string { return ansi.Truncate(s, w, "…") }
