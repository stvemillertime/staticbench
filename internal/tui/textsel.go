package tui

import (
	"encoding/csv"
	"fmt"
	"regexp"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// Text selection. The analyst wants a line, or a few, of
// whatever is on the screen somewhere else, and wants that to be the same
// gesture in every view, page, overlay and bar. So the selection is the
// shell's and it reads the finished frame: no view is asked for anything,
// and none can be left out.
//
// A drag selects with the mouse, and the selection stays when the button
// is let go: y copies it as plain text, c as CSV, and a
// right-click on it opens a menu with both. A left click or esc drops it.
// "copy.select"
// (ctrl+t, which is read before every other key handler, so it works over
// an overlay and while text is typed) does it with the keys. Along one row
// the selection is the cells between its ends; over several rows it is
// whole lines. It stays inside the region it began in: a panel's body, an
// overlay's box, one row of a bar.
//
// What is copied is what is drawn: a line cut with "…" is copied cut.

// textSel is a selection over the frame, in screen cells.
type textSel struct {
	region layout.Rect
	ax, ay int  // where it began
	cx, cy int  // where it is now
	anchor bool // keys: v was pressed, so the selection runs from (ax, ay)
	keys   bool // made with the keys: it stays until y, enter or esc
	held   bool // a drag that was let go: it stays until it is copied or dropped
	// What a held selection copies, read when the button was let go, so a
	// frame drawn since (the status line, a list that grew) does not
	// change it. Nil once the keys move the selection.
	snap *selSnap
}

// selSnap is a selection read for copying: its lines as plain text, and
// as CSV.
type selSnap struct {
	text []string
	csv  string
	rows int // the CSV's records
}

// selPoint is a left press a drag may start from.
type selPoint struct {
	x, y int
	alt  bool // alt was down: the drag is text, whatever is under it
}

func selectCommands() []Command {
	return []Command{{
		ID: "copy.select", Title: "Select text to copy",
		Bindings: []Binding{{Keys: []string{selectKey}, Title: "Select text to copy (any view, page, overlay or bar)", Short: "Select text to copy"}},
		Run:      (*App).cmdCopySelect, Keep: true,
	}, {
		ID: "copy.selection", Title: "Copy the selected text",
		Bindings: []Binding{
			{Keys: []string{"g ,"}, Args: Args{Name: "text"}, Title: "Copy the selected text as plain text (y while it is selected)", Short: "Copy selection as text"},
			{Keys: []string{"E"}, Args: Args{Name: "csv"}, Title: "Copy the selected rows as CSV (c while they are selected)", Short: "Copy selection as CSV"},
		},
		Run: (*App).cmdCopySelection, Keep: true,
	}}
}

// cmdCopySelection copies the text selection as plain text or, with Name
// "csv", as CSV.
func (a *App) cmdCopySelection(args Args) tea.Cmd {
	if a.tsel == nil {
		a.status = noSelection
		return nil
	}
	return a.copySel(args.Name == "csv")
}

const noSelection = "nothing is selected: drag over text, or press ctrl+t"

func canCopySelection(a *App, _ Args) (bool, string) {
	if a.tsel == nil {
		return false, noSelection
	}
	return true, ""
}

// selectionMenu is the left column of the menu a right-click on a text
// selection opens.
var selectionMenu = []menuSpec{
	{Title: "Copy selection as plain text", Command: "copy.selection", Args: Args{Name: "text"}, Key: "g ,"},
	{Title: "Copy selection as CSV", Command: "copy.selection", Args: Args{Name: "csv"}, Key: "E"},
	{Title: "Drop the selection", Command: "copy.select", Key: selectKey},
}

// selectKey is the key copy.select is built with.
const selectKey = "ctrl+t"

// isSelectKey: k is the key that starts text selection now.
func (a *App) isSelectKey(k string) bool {
	now, ok := a.reg.KeyNow(selectKey)
	return ok && k == now
}

// --- regions ---

// panelRegion is the body of panel id: inside the border, under the title
// and the breadcrumbs.
func (a *App) panelRegion(id layout.ID) (layout.Rect, bool) {
	r, ok := a.layout.Rect(id)
	top := a.bodyTop(id)
	if !ok || r.W <= 2 || r.H-1-top <= 0 {
		return layout.Rect{}, false
	}
	return layout.Rect{X: r.X + 1, Y: r.Y + top, W: r.W - 2, H: r.H - 1 - top}, true
}

func (a *App) rowRegion(y int) layout.Rect { return layout.Rect{X: 0, Y: y, W: a.w, H: 1} }

func inRect(r layout.Rect, x, y int) bool {
	return x >= r.X && x < r.X+r.W && y >= r.Y && y < r.Y+r.H
}

// textRegion is the region the cell (x, y) of the last frame is in: the
// body of a panel, the box of an overlay, or the one row of a bar, a
// title or a border.
func (a *App) textRegion(x, y int) layout.Rect {
	hid, b, hit := a.scr.hit(x, y)
	if !a.shown || !hit {
		return a.rowRegion(y)
	}
	if id, ok := strings.CutPrefix(hid, "panel:"); ok {
		if r, ok := a.panelRegion(layout.ID(id)); ok && inRect(r, x, y) {
			return r
		}
		return layout.Rect{X: b.Min.X, Y: y, W: b.Dx(), H: 1} // its title or a border
	}
	return layout.Rect{X: b.Min.X, Y: b.Min.Y, W: b.Dx(), H: b.Dy()}
}

// selRegions lists the regions the keys can select in, the one to start
// in first: the overlay in front, the focused panel, the other panels,
// the bars.
func (a *App) selRegions(first layout.ID) []layout.Rect {
	var out []layout.Rect
	if !a.front.Empty() {
		out = append(out, a.front)
	}
	if r, ok := a.panelRegion(first); ok {
		out = append(out, r)
	}
	for _, id := range a.layout.Visible() {
		if r, ok := a.panelRegion(id); ok && id != first {
			out = append(out, r)
		}
	}
	rows := []int{0}
	if a.toolbarOn() {
		rows = append(rows, headerRows)
	}
	if a.hintOn() {
		rows = append(rows, a.hintRow())
	}
	rows = append(rows, a.h-2, a.h-1)
	for _, y := range rows {
		if y >= 0 && y < a.h {
			out = append(out, a.rowRegion(y))
		}
	}
	return out
}

// --- the selection ---

// span is the rows the selection covers and, when it is along one row,
// the cells [x0, x1) of it; otherwise whole rows of the region.
func (s *textSel) span() (y0, y1, x0, x1 int) {
	x0, x1 = s.region.X, s.region.X+s.region.W
	if s.keys && !s.anchor {
		return s.cy, s.cy, x0, x1
	}
	y0, y1 = min(s.ay, s.cy), max(s.ay, s.cy)
	if y0 == y1 && s.ax != s.cx {
		x0, x1 = min(s.ax, s.cx), max(s.ax, s.cx)+1
	}
	return y0, y1, x0, x1
}

func (s *textSel) clamp() {
	r := s.region
	s.cx = min(max(s.cx, r.X), r.X+r.W-1)
	s.cy = min(max(s.cy, r.Y), r.Y+r.H-1)
}

// frameRow is row y of the last frame with its colour.
func (a *App) frameRow(y int) string {
	if a.frameLines == nil {
		a.frameLines = strings.Split(a.frame, "\n")
	}
	if y < 0 || y >= len(a.frameLines) {
		return ""
	}
	return a.frameLines[y]
}

// isBoxRune: r is a box-drawing rune (a border, a rule).
func isBoxRune(r rune) bool { return r >= 0x2500 && r <= 0x257f }

// textLine is one row of a region as text: no border at its ends, no
// cursor mark, no blanks after it. ok is false for a row that is only a
// box's edge. A box's edge with a title in it ("┌─ Open ───┐") is the
// title.
func textLine(s string) (string, bool) {
	edge := func(r rune) bool { return isBoxRune(r) || r == ' ' }
	rs := []rune(s)
	for len(rs) > 0 && edge(rs[len(rs)-1]) {
		rs = rs[:len(rs)-1]
	}
	if len(rs) == 0 {
		return "", strings.TrimSpace(s) == "" // a blank row is a row; an edge is not
	}
	switch rs[0] {
	case '┌', '└', '╭', '╰', '├', '╔', '╚':
		for len(rs) > 0 && edge(rs[0]) {
			rs = rs[1:]
		}
	case '│', '┃', '║':
		rs[0] = ' '
	}
	for i, r := range rs {
		if r == ' ' {
			continue
		}
		if r == '▸' {
			rs[i] = ' ' // the cursor mark is not part of the line
		}
		break
	}
	return strings.TrimRight(string(rs), " "), true
}

// textLines is rows of a region as the text to copy: each cleaned, the
// blank rows at both ends dropped, and the indent every row shares taken
// off (the rows keep their indents against each other).
func textLines(rows []string) []string {
	var out []string
	for _, r := range rows {
		if l, ok := textLine(r); ok {
			out = append(out, l)
		}
	}
	for len(out) > 0 && strings.TrimSpace(out[0]) == "" {
		out = out[1:]
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	indent := -1
	for _, l := range out {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(l) - len(strings.TrimLeft(l, " "))
		if indent < 0 || n < indent {
			indent = n
		}
	}
	for i, l := range out {
		if indent > 0 && len(l) >= indent {
			out[i] = l[indent:]
		}
	}
	return out
}

// selText is the selection as plain lines.
func (a *App) selText() []string {
	s := a.tsel
	if s == nil {
		return nil
	}
	if s.snap != nil {
		return s.snap.text
	}
	y0, y1, x0, x1 := s.span()
	whole := x0 == s.region.X && x1 == s.region.X+s.region.W
	var rows []string
	for y := y0; y <= y1; y++ {
		rows = append(rows, ansi.Strip(ansi.Cut(a.frameRow(y), x0, x1)))
	}
	if whole {
		return textLines(rows)
	}
	if t := strings.TrimSpace(rows[0]); t != "" {
		return []string{t} // part of one row: the cells as they are
	}
	return nil
}

// paintSel draws the selection over frame: its cells in the selection
// role and, with the keys, the cursor's cell in the cursor role.
func (a *App) paintSel(frame string) string {
	s := a.tsel
	if s == nil {
		return frame
	}
	lines := strings.Split(frame, "\n")
	y0, y1, x0, x1 := s.span()
	for y := y0; y <= y1 && y < len(lines); y++ {
		if y < 0 {
			continue
		}
		l := lines[y]
		mid := ansi.Strip(ansi.Cut(l, x0, x1))
		mid += strings.Repeat(" ", max(x1-x0-ansi.StringWidth(mid), 0))
		var b strings.Builder
		b.WriteString(ansi.Cut(l, 0, x0))
		b.WriteString(ansi.ResetStyle)
		if cx := s.cx - x0; s.keys && y == s.cy && cx >= 0 && cx < x1-x0 {
			b.WriteString(a.tk.Render(theme.Selection, ansi.Cut(mid, 0, cx)))
			b.WriteString(a.tk.Render(theme.Cursor, ansi.Cut(mid, cx, cx+1)))
			b.WriteString(a.tk.Render(theme.Selection, ansi.Cut(mid, cx+1, x1-x0)))
		} else {
			b.WriteString(a.tk.Render(theme.Selection, mid))
		}
		b.WriteString(ansi.Cut(l, x1, max(ansi.StringWidth(l), x1)))
		lines[y] = b.String()
	}
	return strings.Join(lines, "\n")
}

// selCSV is the selection as CSV and the number of records in it. In a
// panel whose view is a views.Tabler (the Evidence panel) the records are
// the view's own, whole, under its heading; anywhere else each line is
// split into cells where the screen drew a gap of two blanks or more.
func (a *App) selCSV() (string, int) {
	s := a.tsel
	if s == nil {
		return "", 0
	}
	if s.snap != nil {
		return s.snap.csv, s.snap.rows
	}
	var recs [][]string
	if tb, ok := a.selTabler(s.region); ok {
		y0, y1, _, _ := s.span()
		for y := y0; y <= y1; y++ {
			if f, ok := tb.FieldsAt(views.Point{X: 0, Y: y - s.region.Y}); ok {
				recs = append(recs, f)
			}
		}
		if len(recs) > 0 {
			return toCSV(append([][]string{tb.Columns()}, recs...)), len(recs)
		}
	}
	for _, l := range a.selText() {
		recs = append(recs, splitCells(l))
	}
	return toCSV(recs), len(recs)
}

// selTabler is the view drawn in region r when r is a panel's body and
// the view is a views.Tabler.
func (a *App) selTabler(r layout.Rect) (views.Tabler, bool) {
	for _, id := range a.layout.Visible() {
		if pr, ok := a.panelRegion(id); ok && pr == r {
			if p := a.panels[id]; p != nil {
				tb, ok := p.view().(views.Tabler)
				return tb, ok
			}
		}
	}
	return nil, false
}

// splitCells is a drawn line's cells: the runs of text between gaps of
// two blanks or more.
func splitCells(l string) []string {
	var out []string
	for _, c := range cellGap.Split(strings.TrimSpace(l), -1) {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

var cellGap = regexp.MustCompile(`\s{2,}`)

// toCSV writes recs as CSV (RFC 4180: a field with a comma, a quote or a
// line break is quoted), lines ended with "\n".
func toCSV(recs [][]string) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.WriteAll(recs) // a strings.Builder does not fail
	return b.String()
}

// snapSel reads the held selection for copying, now.
func (a *App) snapSel() {
	s := a.tsel
	if s == nil {
		return
	}
	s.snap = nil
	text := a.selText()
	csvText, rows := a.selCSV()
	s.snap = &selSnap{text: text, csv: csvText, rows: rows}
}

// copySel puts the selection on the clipboard, as plain text or as CSV,
// says so, and ends it.
func (a *App) copySel(asCSV bool) tea.Cmd {
	if asCSV {
		text, n := a.selCSV()
		a.tsel = nil
		if n == 0 {
			a.status = "nothing to copy there"
			return nil
		}
		a.copied = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		a.status = fmt.Sprintf("copied %s as CSV", plural(n, "row"))
		return a.clip(text)
	}
	lines := a.selText()
	a.tsel = nil
	if len(lines) == 0 {
		a.status = "nothing to copy there"
		return nil
	}
	a.copied = lines
	a.status = copiedStatus(lines)
	return a.clip(strings.Join(lines, "\n"))
}

// copiedStatus says what a copy took, and that a line was cut on the
// screen when one was: the copy is what is drawn.
func copiedStatus(lines []string) string {
	s := fmt.Sprintf("copied %d lines", len(lines))
	if len(lines) == 1 {
		s = "copied: " + ansi.Truncate(lines[0], 60, "…")
	}
	for _, l := range lines {
		if strings.HasSuffix(l, "…") {
			return s + "  (cut where the screen cut it: zoom the panel, z, for all of it)"
		}
	}
	return s
}

// --- the mouse ---

// selDragOK: a drag from press p is a text selection. A drag that already
// means something keeps it (a border resizes; in Hex it selects bytes and
// in Strings it marks rows), unless alt was down at the press.
func (a *App) selDragOK(p *selPoint) bool {
	if p.alt {
		return true
	}
	if a.drag != nil || a.drawerDrag != nil {
		return false
	}
	if a.selDrag != "" {
		if pn := a.panels[a.selDrag]; pn != nil {
			if _, ok := pn.view().(views.Selecter); ok {
				_, text := pn.view().(views.TextDragger)
				return text
			}
		}
	}
	return true
}

// selMotion is the mouse moved to m with the left button down: it starts
// a selection at the press, or moves the end of the one being dragged.
// handled is false when the motion is somebody else's.
func (a *App) selMotion(m tea.Mouse) (handled bool) {
	if m.Button != tea.MouseLeft {
		return false
	}
	if s := a.tsel; s != nil && !s.keys && !s.held {
		s.cx, s.cy = m.X, m.Y
		s.clamp()
		return true
	}
	p := a.selPress
	if p == nil || (m.X == p.x && m.Y == p.y) || !a.selDragOK(p) {
		return false
	}
	a.drag, a.selDrag, a.tip = nil, "", nil
	a.tsel = &textSel{region: a.textRegion(p.x, p.y), ax: p.x, ay: p.y, cx: m.X, cy: m.Y, anchor: true}
	a.tsel.clamp()
	return true
}

// selRelease is the left button let go: a dragged selection is held, to
// be copied as plain text or CSV (y, c, or the right-click menu).
func (a *App) selRelease() {
	a.selPress = nil
	hold := a.explainHold
	a.explainHold = false
	if s := a.tsel; s != nil && !s.keys && !s.held {
		s.held = true
		a.snapSel()
		n := len(s.snap.text)
		if n == 0 {
			a.tsel = nil
			a.status = "nothing to copy there"
			return
		}
		what := plural(n, "line")
		if y0, y1, _, _ := s.span(); y0 == y1 && n == 1 {
			what = "“" + ansi.Truncate(s.snap.text[0], 40, "…") + "”"
		}
		a.status = "selected " + what + " · " + heldHelp
		return
	}
	if hold {
		a.explain = nil // a click on the Explain box that was not a drag closes it
	}
}

const heldHelp = "y copy as text · c copy as CSV · right-click for more · esc drop"

// keepSelOnPress: a press at m leaves the selection alone. A right press
// on it opens its menu, and a press on the menu or the palette runs one
// of their items, which may copy it. Any other press drops it.
func (a *App) keepSelOnPress(m tea.Mouse) bool {
	s := a.tsel
	switch {
	case s == nil:
		return false
	case a.menu != nil:
		return a.menu.rect.Contains(m.X, m.Y)
	case a.palette != nil:
		return true
	}
	return m.Button == tea.MouseRight && inRect(s.region, m.X, m.Y)
}

// --- the keys ---

// cmdCopySelect starts selecting with the keys: in the overlay in front,
// or in the target panel, on its cursor's row. With a selection made, it
// drops it.
func (a *App) cmdCopySelect(args Args) tea.Cmd {
	if a.tsel != nil {
		a.tsel = nil
		a.status = ""
		return nil
	}
	id := a.target(args)
	regs := a.selRegions(id)
	if len(regs) == 0 {
		return nil
	}
	s := &textSel{region: regs[0], keys: true}
	s.cx, s.cy = s.region.X, s.region.Y
	if pr, ok := a.panelRegion(id); ok && pr == s.region {
		if _, cur := a.panelLines(id); cur >= 0 {
			s.cy = s.region.Y + cur
		}
		if args.Point {
			s.cy = s.region.Y + args.Y
		}
	}
	s.clamp()
	a.tsel = s
	a.status = selHelp
	return nil
}

const selHelp = "select text: j/k move · v select · y copy · c copy as CSV · esc leave · a all · tab next place"

// heldKey is a key while a dragged selection is held. y, enter or K copy
// it as plain text, c as CSV, esc or the select key drop it; a key that
// moves takes it to the keys, extending it from where the drag began.
// Any other key is not the selection's (handled false).
func (a *App) heldKey(m tea.KeyPressMsg) (tea.Cmd, bool) {
	k := m.String()
	if a.isSelectKey(k) {
		k = "esc"
	}
	switch k {
	case "esc", "q", "y", "enter", "K", "c":
		return a.selKey(m), true
	case "j", "down", "k", "up", "h", "left", "l", "right", "g", "home", "G", "end",
		"pgdown", "ctrl+d", "pgup", "ctrl+u", "a":
		s := a.tsel
		s.held, s.keys, s.snap = false, true, nil
		return a.selKey(m), true
	}
	return nil, false
}

// selKey is a key while the keys are selecting. Every key is the
// selection's: nothing under it is typed into or run.
func (a *App) selKey(m tea.KeyPressMsg) tea.Cmd {
	s := a.tsel
	k := m.String()
	if a.isSelectKey(k) {
		k = "esc"
	}
	r := s.region
	switch k {
	case "esc", "q":
		a.tsel = nil
		a.status = ""
		return nil
	case "y", "enter", "K":
		return a.copySel(false)
	case "c":
		return a.copySel(true)
	case "j", "down":
		s.cy++
	case "k", "up":
		s.cy--
	case "h", "left":
		s.cx--
	case "l", "right":
		s.cx++
	case "g", "home":
		s.cy = r.Y
	case "G", "end":
		s.cy = r.Y + r.H - 1
	case "pgdown", "ctrl+d":
		s.cy += max(r.H/2, 1)
	case "pgup", "ctrl+u":
		s.cy -= max(r.H/2, 1)
	case "v":
		if s.anchor {
			s.anchor = false
		} else {
			s.anchor, s.ax, s.ay = true, s.cx, s.cy
		}
	case "a":
		s.anchor, s.ax, s.ay, s.cx, s.cy = true, r.X, r.Y, r.X, r.Y+r.H-1
	case "tab", "shift+tab":
		regs := a.selRegions(a.focus)
		at := 0
		for i, g := range regs {
			if g == r {
				at = i
			}
		}
		step := 1
		if k == "shift+tab" {
			step = len(regs) - 1
		}
		s.region = regs[(at+step)%len(regs)]
		s.anchor, s.cx, s.cy = false, s.region.X, s.region.Y
	}
	s.clamp()
	a.status = selHelp
	return nil
}

// Selecting reports a text selection being made (the budget tests).
func (a *App) Selecting() bool { return a.tsel != nil }
