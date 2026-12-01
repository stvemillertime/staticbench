// Package status is the Status page: the ledger of
// the open sample, one row for every processor and subsystem, whatever
// happened to it, and the table of its strings by kind and source.
//
// The shell builds the rows from the tab's ledger (triage.Steps) and runs
// every action; the view lays them out, moves the cursor between the
// rows and between the links of a row, and says which action a key or a
// click means. A link is a count that lists somewhere: Enter or a click
// on it jumps to exactly the rows it counted. Rows are rebuilt only when
// State.Ver changes and only visible rows are drawn.
//
// The page's scope in the glossary is "Status"; the lowercase "status"
// scope is the status line's.
package status

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Seg is a run of a row's text. Act, when set, makes it a link: Enter
// with the cursor on it, or a click, runs that action. Sample marks text
// that is the sample's or a program's own (an error, a command line, a
// path): it is drawn through the theme's escapes.
type Seg struct {
	Text   string
	Role   theme.Role
	Act    string
	Sample bool
}

// Row is one line. ID names it for good (a step's ID, a group, a row of
// the strings table), so the cursor stays on it when the rows are
// rebuilt; a row with none is a note and the cursor skips it. Act is
// what Enter does on the row when the cursor is on none of its links.
type Row struct {
	ID string
	// Group is the group the row is in, and Head marks the group's
	// heading: folding a group leaves its heading alone on the page.
	Group string
	Head  bool
	Segs  []Seg
	Right []Seg // drawn at the right edge
	Act   string
	// Grid: the row's links are the cells of a table, each ending where
	// its column ends. The cursor walks such rows down a column: it keeps
	// the column it was put in, past a row with no link there.
	Grid bool
	// What says what the row is, for the status bar; Copy is what a copy
	// of the row gives when that is not its text (a command line).
	What string
	Copy string
}

// State is the page.
type State struct {
	Ver  uint64
	Rows []Row
}

type span struct {
	x0, x1 int
	act    string
}

// View is the Status view.
type View struct {
	state func() State
	ver   uint64
	built bool
	all   []Row // the shell's rows
	rows  []Row // the ones listed: all, less the rows of a folded group
	// folded are the groups folded away, by name.
	folded map[string]bool
	nav    views.ListNav
	// link is the cursor's link on its row: an index into the row's
	// links, or -1 for the row itself.
	link int
	// col is the column the cursor keeps in a table's rows (Row.Grid):
	// the cell where its link ends, -1 for none.
	col   int
	spans map[int][]span
}

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, spans: map[int][]span{}, link: -1, col: -1, folded: map[string]bool{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Status" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	v.all, v.ver, v.built = s.Rows, s.Ver, true
	v.list()
}

// list lists the rows that are not folded away, with the cursor kept on
// its row.
func (v *View) list() {
	keep, link := "", v.link
	if v.selectable(v.nav.Cur) {
		keep = v.rows[v.nav.Cur].ID
	}
	v.rows = v.rows[:0:0]
	for _, r := range v.all {
		if r.Head || r.Group == "" || !v.folded[r.Group] {
			v.rows = append(v.rows, r)
		}
	}
	v.nav.N = len(v.rows)
	if keep != "" {
		for i, r := range v.rows {
			if r.ID == keep {
				v.nav.Cur = i
				v.link = min(link, len(v.links(i))-1)
				v.nav.EnsureVisible()
				return
			}
		}
	}
	if !v.selectable(v.nav.Cur) {
		v.first()
	}
	v.land()
	v.nav.Clamp()
}

func (v *View) selectable(r int) bool { return r >= 0 && r < len(v.rows) && v.rows[r].ID != "" }

// links are row r's link actions, in the order drawn.
func (v *View) links(r int) []string {
	if r < 0 || r >= len(v.rows) {
		return nil
	}
	var out []string
	for _, s := range v.rows[r].Segs {
		if s.Act != "" {
			out = append(out, s.Act)
		}
	}
	for _, s := range v.rows[r].Right {
		if s.Act != "" {
			out = append(out, s.Act)
		}
	}
	return out
}

// ends are the cells where row r's links end, in the order of links: a
// table's cells are right-aligned, so a column's links end together.
func (v *View) ends(r int) []int {
	if r < 0 || r >= len(v.rows) {
		return nil
	}
	var out []int
	x := 0
	for _, s := range v.rows[r].Segs {
		x += ansi.StringWidth(s.Text)
		if s.Act != "" {
			out = append(out, x)
		}
	}
	return out
}

// keepCol makes the cursor's link its column when its row is a table's
// (none otherwise): what a sideways move, a click or a jump sets.
func (v *View) keepCol() {
	v.col = -1
	if e := v.ends(v.nav.Cur); v.selectable(v.nav.Cur) && v.rows[v.nav.Cur].Grid && v.link >= 0 && v.link < len(e) {
		v.col = e[v.link]
	}
}

// land puts the cursor on the row's first link, or on the row itself
// when it has an action of its own or no link.
func (v *View) land() {
	v.link, v.col = -1, -1
	if v.selectable(v.nav.Cur) && v.rows[v.nav.Cur].Act == "" && len(v.links(v.nav.Cur)) > 0 {
		v.link = 0
	}
}

func (v *View) first() {
	v.nav.Cur = 0
	for i := range v.rows {
		if v.selectable(i) {
			v.nav.Cur = i
			return
		}
	}
}

// CursorAct is what Enter does at the cursor: its link's action, else
// the row's ("" for nothing).
func (v *View) CursorAct() string {
	v.sync()
	if !v.selectable(v.nav.Cur) {
		return ""
	}
	if ls := v.links(v.nav.Cur); v.link >= 0 && v.link < len(ls) {
		return ls[v.link]
	}
	return v.rows[v.nav.Cur].Act
}

// CursorRow is the cursor's row.
func (v *View) CursorRow() (Row, bool) {
	v.sync()
	if !v.selectable(v.nav.Cur) {
		return Row{}, false
	}
	return v.rows[v.nav.Cur], true
}

// Select puts the cursor on the row named id.
func (v *View) Select(id string) bool {
	v.sync()
	for i, r := range v.rows {
		if r.ID == id {
			v.nav.Cur = i
			v.land()
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// SelectAct puts the cursor on the link whose action is act.
func (v *View) SelectAct(act string) bool {
	v.sync()
	for i := range v.rows {
		if !v.selectable(i) {
			continue
		}
		for k, a := range v.links(i) {
			if a == act {
				v.nav.Cur, v.link = i, k
				v.keepCol()
				v.nav.EnsureVisible()
				return true
			}
		}
	}
	return false
}

// Acts are every link's action on the page, in reading order.
func (v *View) Acts() []string {
	v.sync()
	var out []string
	for i := range v.rows {
		if v.selectable(i) {
			out = append(out, v.links(i)...)
		}
	}
	return out
}

// ActAt is the action of a click at p: the link under it, else the
// row's own; the cursor moves there.
func (v *View) ActAt(p views.Point) (string, bool) {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || !v.selectable(r) {
		return "", false
	}
	v.nav.Cur = r
	v.land()
	k := 0
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			v.link = k
			return s.act, true
		}
		k++
	}
	return v.rows[r].Act, v.rows[r].Act != ""
}

// Fold implements views.Folder: the group of the row at p (the cursor's
// when p is nil) is folded to its heading, or unfolded.
func (v *View) Fold(p *views.Point) bool {
	v.sync()
	r := v.nav.Cur
	if p != nil {
		var ok bool
		if r, ok = v.nav.RowAt(p.Y, 0); !ok {
			return false
		}
	}
	if r < 0 || r >= len(v.rows) || v.rows[r].Group == "" {
		return false
	}
	g := v.rows[r].Group
	v.folded[g] = !v.folded[g]
	if v.folded[g] { // the cursor goes to the heading that is left
		for i, row := range v.rows {
			if row.Group == g && row.Head {
				v.nav.Cur = i
			}
		}
	}
	v.list()
	return true
}

// Folded reports whether group is folded.
func (v *View) Folded(group string) bool { return v.folded[group] }

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// Navigation (views.Navigator).
func (v *View) Scroll(rows int) { v.sync(); v.moved(func() { v.nav.ScrollRows(rows) }) }
func (v *View) Page(halves int) { v.sync(); v.moved(func() { v.nav.PageHalves(halves) }) }

// moved runs a move of the viewport: a cursor it took to another row is
// on that row's first link, not on the link index of the row it left.
func (v *View) moved(move func()) {
	was := v.nav.Cur
	move()
	v.fix(1)
	if v.nav.Cur != was {
		v.land()
	}
}
func (v *View) Top() { v.sync(); v.first(); v.land(); v.nav.Top = 0 }
func (v *View) Bottom() {
	v.sync()
	for i := len(v.rows) - 1; i >= 0; i-- {
		if v.selectable(i) {
			v.nav.Cur = i
			break
		}
	}
	v.land()
	v.nav.EnsureVisible()
}

// fix moves a cursor that is on a note to the next row that is not.
func (v *View) fix(dir int) {
	if v.selectable(v.nav.Cur) {
		return
	}
	for _, d := range []int{dir, -dir} {
		for i := v.nav.Cur; i >= 0 && i < len(v.rows); i += d {
			if v.selectable(i) {
				v.nav.Cur = i
				v.land()
				v.nav.EnsureVisible()
				return
			}
		}
	}
}

// Move moves the cursor: dy between the rows, dx between the links of
// its row (left of the first is the row itself, when it has an action).
func (v *View) Move(dx, dy int) {
	v.sync()
	if dy != 0 {
		step := 1
		if dy < 0 {
			step, dy = -1, -dy
		}
		for n := 0; n < dy; n++ {
			i := v.nav.Cur + step
			for i >= 0 && i < len(v.rows) && !v.selectable(i) {
				i += step
			}
			if i < 0 || i >= len(v.rows) {
				break
			}
			// A column of links is walked down as a column: the link
			// keeps its place when the next row has one there. In a
			// table the place is the column, not the link's number: a
			// row with no number in a column has one link fewer, and
			// the cursor takes the nearest and goes back to its column
			// on the next row that has it.
			keep := v.link
			if v.col < 0 {
				v.keepCol()
			}
			col := v.col
			v.nav.Cur = i
			v.land()
			v.col = col
			n := len(v.links(i))
			switch e := v.ends(i); {
			case v.rows[i].Grid && v.col >= 0 && len(e) > 0 && v.link >= 0:
				best := 0
				for k, x := range e {
					if abs(x-v.col) < abs(e[best]-v.col) {
						best = k
					}
				}
				v.link = best
			case !v.rows[i].Grid:
				v.col = -1
				if keep > 0 && n > 0 && v.link >= 0 {
					v.link = min(keep, n-1)
				}
			}
		}
		v.nav.EnsureVisible()
		if v.nav.Cur < v.nav.Vis { // the heading above the first row stays in view
			v.nav.Top = 0
		}
	}
	if dx != 0 && v.selectable(v.nav.Cur) {
		lo := 0
		if v.rows[v.nav.Cur].Act != "" {
			lo = -1
		}
		if n := len(v.links(v.nav.Cur)); n > 0 {
			v.link = min(max(v.link+dx, lo), n-1)
		}
		v.keepCol()
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || !v.selectable(r) {
		return false
	}
	if r != v.nav.Cur {
		v.nav.Cur = r
		v.land()
	}
	k := 0
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			v.link = k
		}
		k++
	}
	v.keepCol()
	return true
}

// Hit implements views.Navigator: a link, or a row that does something,
// is ZoneSettings (a click runs it); another row of the ledger is data.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || !v.selectable(r) {
		return views.ZoneNone
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return views.ZoneSettings
		}
	}
	if v.rows[r].Act != "" {
		return views.ZoneSettings
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	v.MoveTo(p)
	return views.ObjStatus
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object { return views.ObjStatus }

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if v.selectable(v.nav.Cur) && v.rows[v.nav.Cur].What != "" {
		return v.rows[v.nav.Cur].What
	}
	return "status"
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	clear(v.spans)
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	for r := v.nav.Top; r < len(v.rows) && r < v.nav.Top+c.H; r++ {
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		rw := v.rows[r]
		cursor := r == v.nav.Cur && v.selectable(r)
		// The cursor's link is the cursor; the rest of its row is the
		// selection. A row with the cursor on itself is the cursor.
		rowRole, linkRole := theme.Selection, theme.Selection
		if c.Focused {
			linkRole = theme.Cursor
		}
		if v.link < 0 {
			rowRole = linkRole
		}
		rightW := 0
		for _, s := range rw.Right {
			rightW += ansi.StringWidth(s.Text)
		}
		if rightW > 0 && c.W < rightW+24 {
			rightW = 0
		}
		avail := c.W
		if rightW > 0 {
			avail = c.W - rightW - 1
		}
		x, k := 0, 0
		draw := func(s Seg, limit int) {
			link := -1
			if s.Act != "" {
				link = k
				k++
			}
			text := s.Text
			if s.Sample {
				text = tk.Esc(text) // its hidden characters shown
			}
			t := ansi.Truncate(text, max(limit-x, 0), "…")
			if t == "" {
				return
			}
			w := ansi.StringWidth(t)
			if s.Act != "" {
				v.spans[r] = append(v.spans[r], span{x0: x, x1: x + w, act: s.Act})
			}
			role := s.Role
			switch {
			case cursor && link >= 0 && link == v.link:
				role = linkRole
			case cursor && s.Act == "":
				role = rowRole
			}
			if s.Sample {
				b.WriteString(tk.RenderEsc(role, t))
			} else {
				b.WriteString(tk.Render(role, t))
			}
			x += w
		}
		if rw.Head {
			mark := "▾ "
			if v.folded[rw.Group] {
				mark = "▸ "
			}
			draw(Seg{Text: mark, Role: theme.Dim}, avail)
		}
		for _, s := range rw.Segs {
			draw(s, avail)
		}
		if rightW > 0 {
			fill := strings.Repeat(" ", max(c.W-rightW-x, 0))
			if cursor {
				b.WriteString(tk.Render(rowRole, fill))
			} else {
				b.WriteString(fill)
			}
			x += len(fill)
			for _, s := range rw.Right {
				draw(s, c.W)
			}
		} else if cursor && x < c.W {
			b.WriteString(tk.Render(rowRole, strings.Repeat(" ", c.W-x)))
		}
	}
	return b.String()
}
