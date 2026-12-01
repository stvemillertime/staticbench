// Package pluginview is a view plugin's tab of Analysis:
// the rows a plugin drew, each a
// run of cells in theme roles, with the regions of them that do
// something.
//
// The view never talks to the plugin. It draws the last grid the shell
// gave it (State), and the cursor, the scrolling and the hit-testing are
// its own, so a key or a click costs what it costs in any other list
// however slow the plugin is. The shell asks the plugin for a new grid
// in a job (internal/plugin/viewhost) and runs every action.
package pluginview

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/plugin"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Scope is the glossary scope of the words this view draws itself, in
// every plugin's tab: the line over the plugin's rows.
const Scope = "Plugin view"

// Redraw is the button of the line over the rows.
const Redraw = "[draw again]"

// gutter is the cells before the plugin's rows: the cursor's mark.
const gutter = 2

// roles are the theme roles of the names a plugin may give a cell
// (plugin.ViewRoles; TestRoles keeps the two in step).
var roles = map[string]theme.Role{
	"text": theme.Text, "dim": theme.Dim, "title": theme.Title, "button": theme.Button, "tag": theme.Tag,
	"yara": theme.Yara, "capa": theme.Capa, "feature": theme.Feature, "string": theme.String, "region": theme.Region,
	"flag": theme.Flag, "mark": theme.Mark,
	"rare": theme.Rare, "uncommon": theme.Uncommon, "common": theme.Common, "unique": theme.Unique,
	"mal": theme.CountMal, "good": theme.CountGood,
	"ok": theme.TestPass, "warning": theme.LintWarning, "error": theme.LintError, "changed": theme.Changed,
	"code": theme.RegionCode, "data": theme.RegionData, "packed": theme.RegionPacked, "payload": theme.RegionPayload,
	"entropy-low": theme.EntropyLow, "entropy-high": theme.EntropyHigh,
	"keyword": theme.SynKeyword, "literal": theme.SynLiteral, "number": theme.SynNumber, "variable": theme.SynVariable,
	"comment": theme.SynComment,
}

// State is what the shell holds for the view.
type State struct {
	// Ver changes when anything below does.
	Ver uint64
	// Grid is the last grid the plugin drew that was kept; nil before
	// the first. It is checked (plugin.CheckGrid) and never changed.
	Grid *plugin.Grid
	// Asking says the plugin is being asked now.
	Asking bool
	// Err is why the plugin's last answer could not be used, or how it
	// was stopped: a sentence. The grid before it stays.
	Err string
}

// View is one view plugin's tab for one sample.
type View struct {
	title, name, version string
	state                func() State

	ver   uint64
	built bool
	st    State
	byRow map[int][]int // a row's regions, as indexes into Grid.Regions, by column
	nav   views.ListNav
	reg   int // which of the cursor row's regions the cursor is on

	head    int    // rows over the grid, as last drawn
	w, h    int    // the cells the plugin's rows had, as last drawn
	redrawX [2]int // the columns of [draw again], as last drawn
}

// New makes the tab titled title of the plugin name, at version.
func New(title, name, version string, state func() State) *View {
	v := &View{title: title, name: name, version: version, state: state}
	v.nav.Vis = 16
	return v
}

// Name implements views.View: the tab's label.
func (v *View) Name() string { return v.title }

// Plugin is the plugin's name.
func (v *View) Plugin() string { return v.name }

// GlossScope is the glossary scope of the plugin name's own words.
func GlossScope(name string) string { return "plugin." + name }

// GlossScopes implements views.Scoped: the plugin's words, then the
// view's own.
func (v *View) GlossScopes() []string { return []string{GlossScope(v.name), Scope} }

// Room is the cells a plugin's rows have in a view of w by h cells.
func Room(w, h int) (int, int) { return max(w-gutter, 0), max(h-1, 0) }

// Size is the cells the plugin's rows had in the last frame; ok is false
// before the first.
func (v *View) Size() (w, h int, ok bool) { return v.w, v.h, v.w > 0 && v.h > 0 }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	regrid := !v.built || s.Grid != v.st.Grid
	v.st, v.ver, v.built = s, s.Ver, true
	if !regrid {
		return
	}
	v.byRow = map[int][]int{}
	v.nav.N = 0
	if g := s.Grid; g != nil {
		v.nav.N = len(g.Rows)
		for i, r := range g.Regions {
			v.byRow[r.Row] = append(v.byRow[r.Row], i)
		}
		for _, idx := range v.byRow {
			slices.SortStableFunc(idx, func(a, b int) int { return g.Regions[a].Col - g.Regions[b].Col })
		}
	}
	v.nav.Clamp()
	v.reg = min(v.reg, max(len(v.byRow[v.nav.Cur])-1, 0))
}

// Rows is the number of rows of the grid the view holds.
func (v *View) Rows() int { v.sync(); return v.nav.N }

// Cursor is the cursor's row of the grid.
func (v *View) Cursor() int { v.sync(); return v.nav.Cur }

// region is the cursor row's region the cursor is on.
func (v *View) region() (plugin.Region, bool) {
	idx := v.byRow[v.nav.Cur]
	if v.st.Grid == nil || len(idx) == 0 {
		return plugin.Region{}, false
	}
	return v.st.Grid.Regions[idx[min(max(v.reg, 0), len(idx)-1)]], true
}

// CursorRegion is the region Enter activates: the one the cursor is on.
func (v *View) CursorRegion() (plugin.Region, bool) { v.sync(); return v.region() }

// at maps a point to a grid row and a column of it.
func (v *View) at(p views.Point) (row, col int, ok bool) {
	row, ok = v.nav.RowAt(p.Y, v.head)
	return row, p.X - gutter, ok
}

// regionAt is the region drawn at p, as an index into the row's list.
func (v *View) regionAt(p views.Point) (row, i int, ok bool) {
	row, col, ok := v.at(p)
	if !ok || col < 0 {
		return 0, 0, false
	}
	for i, ri := range v.byRow[row] {
		if r := v.st.Grid.Regions[ri]; col >= r.Col && col < r.Col+r.Width {
			return row, i, true
		}
	}
	return 0, 0, false
}

// RegionAt is the region under p; the cursor moves to it.
func (v *View) RegionAt(p views.Point) (plugin.Region, bool) {
	v.sync()
	row, i, ok := v.regionAt(p)
	if !ok {
		return plugin.Region{}, false
	}
	v.nav.Cur, v.reg = row, i
	return v.region()
}

// Navigation (views.Navigator).
func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows); v.reg = 0 }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves); v.reg = 0 }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top, v.reg = 0, 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur, v.reg = v.nav.N-1, 0; v.nav.EnsureVisible() }

// Move moves the cursor by dy rows, and by dx among its row's regions.
func (v *View) Move(dx, dy int) {
	v.sync()
	if dy != 0 {
		v.nav.MoveRows(dy)
		v.reg = 0
	}
	if dx != 0 {
		v.reg = min(max(v.reg+dx, 0), max(len(v.byRow[v.nav.Cur])-1, 0))
	}
}

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	row, _, ok := v.at(p)
	if !ok {
		return false
	}
	v.nav.Cur, v.reg = row, 0
	if _, i, hit := v.regionAt(p); hit {
		v.reg = i
	}
	return true
}

// Hit implements views.Navigator: a region is ZonePlugin (a click does
// what it does), [draw again] asks the plugin again, another row of the
// grid takes the cursor.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if p.Y == 0 && v.redrawX[1] > 0 && p.X >= v.redrawX[0] && p.X < v.redrawX[1] {
		return views.ZonePluginRedraw
	}
	if _, _, ok := v.regionAt(p); ok {
		return views.ZonePlugin
	}
	if _, _, ok := v.at(p); ok {
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	v.MoveTo(p)
	return views.ObjPlugin
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object { return views.ObjPlugin }

// CursorSpan implements views.Locator: the bytes the cursor's region
// jumps to or selects.
func (v *View) CursorSpan() (off, length int64, ok bool) {
	v.sync()
	r, has := v.region()
	if !has {
		return 0, 0, false
	}
	return r.Action.Span()
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	v.sync()
	row, i, hit := v.regionAt(p)
	if !hit {
		return 0, 0, false
	}
	return v.st.Grid.Regions[v.byRow[row][i]].Action.Span()
}

// Does says what a region does, in a few words.
func Does(r plugin.Region) string {
	a := r.Action
	if a == nil {
		return "asks the plugin (" + r.ID + ")"
	}
	what := ""
	switch off, n, ok := a.Span(); {
	case ok && n > 1:
		what = fmt.Sprintf("%#x+%d", off, n)
	case ok:
		what = fmt.Sprintf("%#x", off)
	case a.Key != "":
		what = ansi.Truncate(a.Key, 48, "…")
	}
	switch a.Type {
	case plugin.ActJump:
		return "jumps to " + what
	case plugin.ActSelect:
		return "selects " + what
	case plugin.ActOpenBuffer:
		return "opens " + a.Buffer[:4] + "…" + a.Buffer[len(a.Buffer)-4:]
	}
	return a.Type
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if v.nav.N == 0 {
		return v.title
	}
	s := fmt.Sprintf("%s row %d/%d", v.title, v.nav.Cur+1, v.nav.N)
	if r, ok := v.region(); ok {
		s += " · Enter " + Does(r)
	}
	return s
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 64))

	// The line over the rows: whose they are, and how the asking goes.
	head := "plugin " + v.name + " " + v.version
	x := ansi.StringWidth(head)
	b.WriteString(tk.Render(theme.Dim, ansi.Truncate(head, c.W, "…")))
	v.redrawX = [2]int{}
	if x+2+len(Redraw) <= c.W {
		b.WriteString("  " + tk.Render(theme.Button, Redraw))
		v.redrawX = [2]int{x + 2, x + 2 + len(Redraw)}
		x += 2 + len(Redraw)
	}
	state, role := "", theme.Dim
	switch {
	case v.st.Asking:
		state, role = "asking…", theme.Uncommon
	case v.st.Grid != nil && v.st.Err == "":
		state = plural(len(v.st.Grid.Rows), "row")
	}
	if state != "" && x+2+ansi.StringWidth(state) <= c.W {
		b.WriteString("  " + tk.Render(role, state))
	}
	v.head = 1
	if v.st.Err != "" { // the sentence, in full: it is why the rows are old or missing
		// It may carry the plugin's own words: their controls are drawn
		// as escapes.
		for _, l := range strings.Split(ansi.Wordwrap(tk.Esc(v.st.Err), c.W, ""), "\n") {
			if v.head >= c.H || v.head > 4 {
				break
			}
			b.WriteString("\n" + tk.RenderEsc(theme.LintError, l))
			v.head++
		}
	}
	v.w, v.h = Room(c.W, c.H)
	v.nav.Vis = max(c.H-v.head, 1)
	v.nav.EnsureVisible()
	if v.st.Grid == nil || v.nav.N == 0 {
		note := "no rows"
		switch {
		case v.st.Grid == nil && v.st.Asking:
			note = "asking the plugin for its rows…"
		case v.st.Grid == nil && v.st.Err == "":
			note = "not drawn yet"
		case v.st.Grid == nil:
			note = ""
		}
		if note != "" && v.head < c.H {
			b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate("  "+note, c.W, "…")))
		}
		return b.String()
	}
	room := c.W - gutter
	for r := v.nav.Top; r < v.nav.N && r < v.nav.Top+v.nav.Vis; r++ {
		b.WriteByte('\n')
		row := v.st.Grid.Rows[r]
		if r != v.nav.Cur {
			b.WriteString("  ")
			v.cells(&b, tk, row, room, -1, -1, theme.Text)
			continue
		}
		curRole := theme.Selection
		if c.Focused {
			curRole = theme.Cursor
		}
		b.WriteString(tk.Render(curRole, "▸") + " ")
		lo, hi := -1, -1
		if reg, ok := v.region(); ok {
			lo, hi = reg.Col, reg.Col+reg.Width
		}
		v.cells(&b, tk, row, room, lo, hi, curRole)
	}
	return b.String()
}

// cells draws a row's cells in room cells, the columns [lo, hi) in the
// cursor's role.
func (v *View) cells(b *strings.Builder, tk *theme.Tokens, row []plugin.Cell, room, lo, hi int, cur theme.Role) {
	x := 0
	for _, cell := range row {
		if x >= room {
			return
		}
		role := roles[cell.Role]
		text := cell.Text
		w := ansi.StringWidth(text)
		if x+w > room {
			text = ansi.Truncate(text, room-x, "")
			w = ansi.StringWidth(text)
		}
		if hi <= x || lo >= x+w { // no part of the cursor's region is in this cell
			b.WriteString(tk.Render(role, text))
			x += w
			continue
		}
		// The cell is cut where the region starts and ends.
		var run strings.Builder
		in := false
		flush := func() {
			if run.Len() == 0 {
				return
			}
			if in {
				b.WriteString(tk.Render(cur, run.String()))
			} else {
				b.WriteString(tk.Render(role, run.String()))
			}
			run.Reset()
		}
		for _, r := range text {
			if now := x >= lo && x < hi; now != in {
				flush()
				in = now
			}
			run.WriteRune(r)
			x += ansi.StringWidth(string(r))
		}
		flush()
	}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
