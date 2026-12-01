// Package settings is the Settings view: where the
// analyst's corpora and rule sets are and how large, which folders are
// watched for new files, which rule sets are scanned, and the theme.
//
// The shell builds the rows (it owns the data, read off the UI goroutine)
// and runs every action; the view lays them out, moves the cursor between
// the rows that do something, and says which action a key or a click
// means. Rows are rebuilt only when State.Ver changes and only visible
// rows are drawn.
package settings

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
)

// Seg is a run of a row's text. Act, when set, makes it a button: a click
// on it runs that action.
type Seg struct {
	Text string
	Role theme.Role
	Act  string
}

// Row is one line. Act is what Enter does on it; a row with none is a
// heading or a note and the cursor skips it.
type Row struct {
	Segs  []Seg
	Right []Seg // drawn at the right edge
	Act   string
	// What says what the row is, for the status bar.
	What string
}

// State is the page.
type State struct {
	Ver  uint64
	Rows []Row
	// Drawer is the drawer for the cursor's row, given its action, or
	// nil for none (a prompt's text). It is asked at
	// every draw, so it follows the cursor.
	Drawer func(act string) *Drawer
}

// Drawer is the bottom part of the page: a head row (a title and
// buttons), text typed where it is drawn (ruletext) and a status row.
type Drawer struct {
	Head []Seg
	Ed   *ruletext.Editor
	// Editing draws the editor's cursor: keys go to the text.
	Editing bool
	// TextAct is what a click on the text does.
	TextAct string
	Status  []Seg
}

// DrawerMin is the shortest drawer: the head, two lines of text and the
// status; a page too short to keep rowsMin rows above it has none.
const (
	DrawerMin = 4
	rowsMin   = 6
)

// drawerHeight is the drawer's rows in a view h high: two fifths, held
// between DrawerMin and what leaves rowsMin rows; 0 when it cannot fit.
func drawerHeight(h int) int {
	if h < DrawerMin+rowsMin {
		return 0
	}
	return min(max(h*2/5, DrawerMin), h-rowsMin)
}

type span struct {
	x0, x1 int
	act    string
}

// View is the Settings view.
type View struct {
	state func() State
	ver   uint64
	built bool
	rows  []Row
	nav   views.ListNav
	spans map[int][]span
	// The drawer as last drawn: listH rows of the page above it (0: no
	// drawer), its text from row textTop, textH rows.
	drawer         *Drawer
	listH          int
	textTop, textH int
	dspans         map[int][]span // the drawer's buttons, by row of the view
}

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, spans: map[int][]span{}, dspans: map[int][]span{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Settings" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	keep := v.CursorActNoSync()
	v.rows, v.ver, v.built = s.Rows, s.Ver, true
	v.nav.N = len(v.rows)
	if keep != "" {
		for i, r := range v.rows {
			if r.Act == keep {
				v.nav.Cur = i
				v.nav.EnsureVisible()
				return
			}
		}
	}
	if !v.selectable(v.nav.Cur) {
		v.first()
	}
	v.nav.Clamp()
}

func (v *View) selectable(r int) bool { return r >= 0 && r < len(v.rows) && v.rows[r].Act != "" }

func (v *View) first() {
	for i := range v.rows {
		if v.selectable(i) {
			v.nav.Cur = i
			return
		}
	}
	v.nav.Cur = 0
}

// CursorActNoSync is the cursor row's action as last built.
func (v *View) CursorActNoSync() string {
	if v.selectable(v.nav.Cur) {
		return v.rows[v.nav.Cur].Act
	}
	return ""
}

// CursorAct is what Enter does on the cursor's row ("" for nothing).
func (v *View) CursorAct() string { v.sync(); return v.CursorActNoSync() }

// Select puts the cursor on the row whose action is act.
func (v *View) Select(act string) bool {
	v.sync()
	for i, r := range v.rows {
		if r.Act == act {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// ActAt is the action of a click at p: the button under it, else the
// row's own; the cursor moves to the row.
func (v *View) ActAt(p views.Point) (string, bool) {
	v.sync()
	if v.InDrawer(p) {
		for _, s := range v.dspans[p.Y] {
			if p.X >= s.x0 && p.X < s.x1 {
				return s.act, true
			}
		}
		if p.Y >= v.textTop && p.Y < v.textTop+v.textH && v.drawer.TextAct != "" {
			return v.drawer.TextAct, true
		}
		return "", false
	}
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return "", false
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			if v.selectable(r) {
				v.nav.Cur = r
			}
			return s.act, true
		}
	}
	if !v.selectable(r) {
		return "", false
	}
	v.nav.Cur = r
	return v.rows[r].Act, true
}

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// Navigation (views.Navigator).
func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves); v.fix(1) }
func (v *View) Top()            { v.sync(); v.first(); v.nav.Top = 0 }
func (v *View) Bottom() {
	v.sync()
	for i := len(v.rows) - 1; i >= 0; i-- {
		if v.selectable(i) {
			v.nav.Cur = i
			break
		}
	}
	v.nav.EnsureVisible()
}

func (v *View) fix(dir int) {
	for i := v.nav.Cur; i >= 0 && i < len(v.rows); i += dir {
		if v.selectable(i) {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return
		}
	}
	v.first()
}

// Move moves the cursor between the rows that do something.
func (v *View) Move(_, dy int) {
	v.sync()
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
		v.nav.Cur = i
	}
	v.nav.EnsureVisible()
	if v.nav.Cur < v.nav.Vis { // the headings above the first row stay in view
		v.nav.Top = 0
	}
}

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	if v.InDrawer(p) {
		return false
	}
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || !v.selectable(r) {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator: a button or a row that does something
// is ZoneSettings (a click runs it), the rest nothing.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if v.InDrawer(p) {
		if act, ok := v.ActAt(p); ok && act != "" {
			return views.ZoneSettings
		}
		return views.ZoneNone
	}
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return views.ZoneNone
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return views.ZoneSettings
		}
	}
	if v.selectable(r) {
		return views.ZoneData
	}
	return views.ZoneNone
}

// InDrawer reports a point in the drawer, as last drawn.
func (v *View) InDrawer(p views.Point) bool { return v.drawer != nil && p.Y >= v.listH }

// InDrawerText reports a point on the drawer's text.
func (v *View) InDrawerText(p views.Point) bool {
	return v.drawer != nil && p.Y >= v.textTop && p.Y < v.textTop+v.textH
}

// DrawerText is p as a place in the drawer's text: the column from the
// text's left edge and the line shown, for the editor's Click and Drag.
func (v *View) DrawerText(p views.Point) (x, y int) { return p.X, p.Y - v.textTop }

// DrawerRows is how many lines of text the drawer shows (0: none).
func (v *View) DrawerRows() int {
	if v.drawer == nil {
		return 0
	}
	return v.textH
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	v.MoveTo(p)
	return views.ObjSettings
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object { return views.ObjSettings }

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if v.selectable(v.nav.Cur) && v.rows[v.nav.Cur].What != "" {
		return v.rows[v.nav.Cur].What
	}
	return "settings"
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	clear(v.spans)
	clear(v.dspans)
	v.drawer, v.listH = nil, c.H
	if f := v.state().Drawer; f != nil {
		if d := f(v.CursorActNoSync()); d != nil {
			if dh := drawerHeight(c.H); dh > 0 {
				v.drawer, v.listH = d, c.H-dh
			}
		}
	}
	v.nav.Vis = v.listH
	v.nav.EnsureVisible()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	drawn := 0
	for r := v.nav.Top; r < len(v.rows) && r < v.nav.Top+v.listH; r++ {
		drawn++
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		rw := v.rows[r]
		cursor := r == v.nav.Cur && v.selectable(r)
		curRole := theme.Selection
		if c.Focused {
			curRole = theme.Cursor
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
		x := 0
		draw := func(s Seg, limit int) {
			t := ansi.Truncate(s.Text, max(limit-x, 0), "…")
			if t == "" {
				return
			}
			w := ansi.StringWidth(t)
			if s.Act != "" {
				v.spans[r] = append(v.spans[r], span{x0: x, x1: x + w, act: s.Act})
			}
			role := s.Role
			if cursor && s.Act == "" {
				role = curRole
			}
			b.WriteString(tk.Render(role, t))
			x += w
		}
		for _, s := range rw.Segs {
			draw(s, avail)
		}
		if rightW > 0 {
			fill := strings.Repeat(" ", max(c.W-rightW-x, 0))
			if cursor {
				b.WriteString(tk.Render(curRole, fill))
			} else {
				b.WriteString(fill)
			}
			x += len(fill)
			for _, s := range rw.Right {
				draw(s, c.W)
			}
		} else if cursor && x < c.W {
			b.WriteString(tk.Render(curRole, strings.Repeat(" ", c.W-x)))
		}
	}
	if v.drawer != nil {
		for ; drawn < v.listH; drawn++ { // blank rows down to the drawer
			if drawn > 0 {
				b.WriteByte('\n')
			}
		}
		v.renderDrawer(&b, c)
	}
	return b.String()
}

// segs draws a row of the drawer at view row y, recording its buttons.
func (v *View) segs(b *strings.Builder, c views.Context, y int, ss []Seg) {
	x := 0
	for _, s := range ss {
		t := ansi.Truncate(s.Text, max(c.W-x, 0), "…")
		if t == "" {
			continue
		}
		w := ansi.StringWidth(t)
		if s.Act != "" {
			v.dspans[y] = append(v.dspans[y], span{x0: x, x1: x + w, act: s.Act})
		}
		b.WriteString(c.Tokens.Render(s.Role, t))
		x += w
	}
}

// renderDrawer draws the drawer under the rows: its head, the text and
// the status row.
func (v *View) renderDrawer(b *strings.Builder, c views.Context) {
	d := v.drawer
	dh := c.H - v.listH
	b.WriteByte('\n')
	v.segs(b, c, v.listH, d.Head)
	v.textTop, v.textH = v.listH+1, max(dh-2, 0)
	var lines []string
	if d.Ed != nil {
		lines = d.Ed.Render(c.Tokens, ruletext.Opts{W: c.W, H: v.textH, Editing: d.Editing})
	}
	for i := 0; i < v.textH; i++ {
		b.WriteByte('\n')
		if i < len(lines) {
			b.WriteString(lines[i])
		}
	}
	b.WriteByte('\n')
	v.segs(b, c, c.H-1, d.Status)
}
