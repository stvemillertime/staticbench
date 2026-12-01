// Package cart is the Cart view:
// the case's items as cart items,
// each with the YARA-X it renders, grouped as a rule would use them:
// STRINGS ($sN, $hN), CONDITIONS (byte blobs, module features), RULES
// (copies of existing rules, folded to one line until space opens them)
// and WAITING (items still hashing or loading, and items that cannot
// become YARA-X, with the reason).
//
// The view is a CartPicker over the items, so the item commands (Enter
// jumps to the target, e edits the note, D takes it out) work on the
// item under the cursor. The shell hands it a State whose Ver changes whenever the items
// do; rows are rebuilt only then, and only visible rows are drawn.
package cart

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Badge is an item's background-probe badge ("3 mal / 0 good ·
// 41% scanned", or the chaff first guess), drawn at the row's right edge.
type Badge struct {
	Text string
	Role theme.Role
}

// State is the cart as the view shows it.
type State struct {
	Ver   uint64
	Items []cart.Item
	// Badges by cart item; BadgeVer changes whenever they do.
	Badges   map[evidence.CartID]Badge
	BadgeVer uint64
	// Note is shown under the header ("loading case…"), or "".
	Note string
	// Sample is the name of the sample the cart is of, for the header
	// (the Rules page shows one cart for whichever tab is active).
	Sample string
	// Rule is how the rule in progress shown in the drawer uses each
	// item, when that rule is this sample's; nil with no such rule.
	// RuleVer changes whenever it does. The cart is the one place an
	// item is put in a rule or left out of it.
	Rule    map[evidence.CartID]Use
	RuleVer uint64
}

// Use is one item in the rule in progress.
type Use struct {
	// In: the rule uses the item.
	In bool
	// Clause is the item's clause as its chip says it ("N of", "must",
	// "cond", "off"); "" for an item that takes none (the rule is typed
	// by hand or is a copy, or the item cannot be used): it has a ✓
	// when it is in the rule.
	Clause string
	// Mods are the string modifiers of a text string, in the order
	// drawn; nil for an item that takes none.
	Mods []Mod
}

// Mod is one string modifier of an item.
type Mod struct {
	Name  string // the modifier, as the shell names it
	Label string // as drawn
	On    bool
}

type rowKind uint8

const (
	rowHeader rowKind = iota
	rowNote
	rowItem
	rowLine // an item's warning, or its badge on a narrow panel
	rowMods // an item's string modifiers in the rule in progress
	rowBar  // the cart's buttons: add to the rule shown, clear
)

type row struct {
	kind  rowKind
	i     int // item index (rowItem, rowLine)
	text  string
	role  theme.Role
	badge Badge // rowItem
	// chip is the item's clause in the rule in progress, drawn before
	// the text ("" when it has none); off: the rule leaves the item out.
	chip string
	off  bool
	mods []Mod // rowMods
}

// View is the Cart view.
type View struct {
	state    func() State
	ver      uint64
	badgeVer uint64
	ruleVer  uint64
	built    bool
	cur      State
	rows     []row
	nav      views.ListNav
	// The header's button as last drawn: its cells on the first row.
	btnX0, btnX1 int
	// narrow: the view is drawn under badgeBeside columns wide (the Cart
	// pane beside the Rules page), so an item's badge is a row under it.
	// w is the width it was last drawn in: an item's string modifiers
	// are as many rows as that takes.
	narrow bool
	w      int
	// marks are the marked items: what "add to
	// rule" puts in the rule shown, by key, a click or a drag. They are
	// by cart item, so they hold while the cart changes; rr is a run of
	// them being dragged or shift-clicked.
	marks map[evidence.CartID]bool
	rr    views.RowRange[evidence.CartID]
}

// badgeBeside is the width from which a badge is drawn at its item's
// right edge: the longest badge and minText of the item.
const badgeBeside = 64

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, marks: map[evidence.CartID]bool{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Cart" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver && s.RuleVer == v.ruleVer && (!v.narrow || s.BadgeVer == v.badgeVer) {
		if s.BadgeVer != v.badgeVer {
			v.cur.Badges, v.badgeVer = s.Badges, s.BadgeVer
			for i := range v.rows {
				if v.rows[i].kind == rowItem {
					v.rows[i].badge = s.Badges[v.cur.Items[v.rows[i].i].ID]
				}
			}
		}
		return
	}
	v.rebuild(s)
}

func (v *View) rebuild(s State) {
	keep, hadItem := v.cursorItem()
	v.cur, v.ver, v.badgeVer, v.ruleVer, v.built = s, s.Ver, s.BadgeVer, s.RuleVer, true
	v.rows = v.rows[:0]
	var nStr, nCond, nWait int
	for _, it := range s.Items {
		switch it.Section() {
		case cart.SecStrings:
			nStr++
		case cart.SecCondition:
			nCond++
		default:
			nWait++
		}
	}
	head := "CART"
	if s.Sample != "" {
		head += " · " + termsafe.Line(s.Sample) // a file's name
	}
	head += fmt.Sprintf(" · %d items", len(s.Items))
	if hs := cart.Hoods(s.Items); len(hs) == 1 {
		head += " · 1 neighborhood (" + strings.TrimPrefix(hs[0], "fn ") + ")"
	} else if len(hs) > 1 {
		head += fmt.Sprintf(" · %d neighborhoods", len(hs))
	}
	v.rows = append(v.rows, row{kind: rowHeader, role: theme.Title, text: head})
	if s.Note != "" {
		v.rows = append(v.rows, row{kind: rowNote, role: theme.Dim, text: " " + s.Note})
	}
	if len(s.Items) == 0 {
		v.rows = append(v.rows, row{kind: rowNote, role: theme.Dim, text: " empty: c adds the selection, string or evidence under the cursor"})
	} else {
		v.rows = append(v.rows, row{kind: rowBar})
	}
	for f := range v.marks { // an item that left the cart is not marked
		if !slices.ContainsFunc(s.Items, func(it cart.Item) bool { return it.ID == f && markable(it) }) {
			delete(v.marks, f)
		}
	}
	chips := false // the rule gives its items clauses
	for _, u := range s.Rule {
		chips = chips || u.Clause != ""
	}
	section := func(sec cart.Section, title string, n int) {
		if n == 0 {
			return
		}
		v.rows = append(v.rows, row{kind: rowHeader, role: theme.Title, text: fmt.Sprintf("%s · %d", title, n)})
		for i, it := range s.Items {
			if it.Section() != sec {
				continue
			}
			// With a rule in progress an item starts with its clause
			// (a chip), or with a ✓ when it is in a rule that has no
			// clauses to give.
			u, lead, chip := s.Rule[it.ID], " ", ""
			switch {
			case u.Clause != "":
				lead, chip = "", fmt.Sprintf("[%-4s]", u.Clause)
			case chips && u.In:
				lead = " ✓" + strings.Repeat(" ", chipLead-2)
			case chips:
				lead = strings.Repeat(" ", chipLead)
			case u.In:
				lead = " ✓ "
			case s.Rule != nil:
				lead = "   "
			}
			badge := s.Badges[it.ID]
			if v.narrow {
				badge = Badge{} // on a row of its own, after the item's lines
			}
			role := itemRole(it)
			if chip != "" && !u.In {
				role = theme.Dim
			}
			v.rows = append(v.rows, row{kind: rowItem, i: i, text: lead + ItemLine(it), role: role, badge: badge, chip: chip, off: !u.In})
			for _, ms := range foldMods(u.Mods, v.w) {
				v.rows = append(v.rows, row{kind: rowMods, i: i, mods: ms})
			}
			if it.Warn != "" {
				v.rows = append(v.rows, row{kind: rowLine, i: i, text: "     ! " + it.Warn, role: theme.Uncommon})
			}
			if b := s.Badges[it.ID]; v.narrow && b.Text != "" {
				v.rows = append(v.rows, row{kind: rowLine, i: i, text: "   " + b.Text, role: b.Role})
			}
		}
	}
	section(cart.SecStrings, "STRINGS", nStr)
	section(cart.SecCondition, "CONDITIONS", nCond)
	section(cart.SecNone, "WAITING OR NOT RENDERABLE", nWait)
	v.nav.N = len(v.rows)
	if !hadItem || !v.SelectItem(keep) {
		if v.nav.Cur == 0 || !v.isItemRow(v.nav.Cur) {
			v.first()
		}
	}
	v.nav.Clamp()
}

// first puts the cursor on the first item row, if any.
func (v *View) first() {
	for i, r := range v.rows {
		if r.kind == rowItem {
			v.nav.Cur = i
			return
		}
	}
}

func (v *View) isItemRow(r int) bool {
	return r >= 0 && r < len(v.rows) && v.rows[r].kind != rowHeader && v.rows[r].kind != rowNote && v.rows[r].kind != rowBar
}

// markable: the item is YARA-X that can go in a rule already written (a
// string, a hex pattern, a condition): not an item still waiting.
func markable(it cart.Item) bool {
	return it.Section() == cart.SecStrings || it.Section() == cart.SecCondition
}

// The bar's buttons, and the mark of a marked item.
const (
	AddButton   = "[+ add to rule]"
	ClearButton = "[× clear]"
	MarkGlyph   = "●"
)

// barZone is the button at cell x of the bar row.
func barZone(x int) views.Zone {
	a0 := 1
	a1 := a0 + ansi.StringWidth(AddButton)
	c0 := a1 + 1
	switch {
	case x >= a0 && x < a1:
		return views.ZoneCartAdd
	case x >= c0 && x < c0+ansi.StringWidth(ClearButton):
		return views.ZoneCartClear
	}
	return views.ZoneNone
}

// ToggleMark implements views.Marker: Space, or a click on the first
// cell of an item, marks it.
func (v *View) ToggleMark(p *views.Point) bool {
	v.sync()
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	it, ok := v.CursorCartItem()
	if !ok || !markable(it) {
		return false
	}
	v.setMark(it.ID, !v.marks[it.ID])
	v.rr.Reset()
	return true
}

func (v *View) setMark(f evidence.CartID, on bool) {
	if on {
		v.marks[f] = true
	} else {
		delete(v.marks, f)
	}
}

// MarkAll implements views.Marker (a): every item that can be marked,
// or none when they all are.
func (v *View) MarkAll() int {
	v.sync()
	n := 0
	for _, it := range v.cur.Items {
		if markable(it) {
			n++
		}
	}
	if n == len(v.marks) {
		v.ClearMarks()
		return 0
	}
	for _, it := range v.cur.Items {
		if markable(it) {
			v.marks[it.ID] = true
		}
	}
	v.rr.Reset()
	return n
}

// Marked are the marked items, in the cart's order.
func (v *View) Marked() []cart.Item {
	v.sync()
	var out []cart.Item
	for _, it := range v.cur.Items {
		if v.marks[it.ID] {
			out = append(out, it)
		}
	}
	return out
}

// CartItemAt is the item drawn at p; the cursor stays where it is.
func (v *View) CartItemAt(p views.Point) (cart.Item, bool) {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if !ok || !v.isItemRow(r) {
		return cart.Item{}, false
	}
	return v.cur.Items[v.rows[r].i], true
}

// MarkedAt reports whether the item at p is marked.
func (v *View) MarkedAt(p views.Point) bool {
	v.sync()
	r, ok := v.rowAt(p.Y)
	return ok && v.isItemRow(r) && v.marks[v.cur.Items[v.rows[r].i].ID]
}

// ClearMarks unmarks every item.
func (v *View) ClearMarks() {
	clear(v.marks)
	v.rr.Reset()
}

// ToggleSelect implements views.Selecter (v): the marks are dropped, or
// with none the cursor's item is marked.
func (v *View) ToggleSelect() {
	if len(v.marks) > 0 {
		v.ClearMarks()
		return
	}
	v.ToggleMark(nil)
}

// Extend implements views.Selecter (shift+up, shift+down).
func (v *View) Extend(_, dy int) { v.sync(); v.rr.Extend(v, dy) }

// ExtendTo implements views.Selecter (shift-click, a drag): every item
// from the cursor's to the one at p is marked.
func (v *View) ExtendTo(p views.Point) bool { v.sync(); return v.rr.To(v, p) }

// Selecting implements views.Selecter: always false, the marks are kept
// until they are cleared.
func (v *View) Selecting() bool { return false }

// RangeRow, RangeCursor, RangeMove, RangeKey, RangeMarked and RangeMark
// implement views.RangeRows. A row that is no item to mark (a heading)
// has key 0: it is in a run and never marked.
func (v *View) RangeRow(p views.Point) (int, bool) { return v.rowAt(p.Y) }
func (v *View) RangeCursor() int                   { return v.nav.Cur }
func (v *View) RangeMove(dy int)                   { v.nav.MoveRows(dy) }
func (v *View) RangeKey(i int) (evidence.CartID, bool) {
	if i < 0 || i >= len(v.rows) {
		return 0, false
	}
	if !v.isItemRow(i) || !markable(v.cur.Items[v.rows[i].i]) {
		return 0, true
	}
	return v.cur.Items[v.rows[i].i].ID, true
}
func (v *View) RangeMarked(k evidence.CartID) bool { return k == 0 || v.marks[k] }
func (v *View) RangeMark(k evidence.CartID, on bool) {
	if k != 0 {
		v.setMark(k, on)
	}
}

// itemRole colours an item: warnings Uncommon, waiting and problems Dim.
func itemRole(it cart.Item) theme.Role {
	switch {
	case it.Problem != "" || it.Pending != "":
		return theme.Dim
	case it.Warn != "":
		return theme.Uncommon
	}
	return theme.Text
}

// ItemLine is an item's row: "F-0003 $s1 = "…" ascii", "F-0007
// pe.imphash() == "…"", "F-0006 blob 1.0 KB · hashing…".
func ItemLine(it cart.Item) string {
	s := it.ID.String() + " "
	switch {
	case it.Pending != "":
		s += fmt.Sprintf("%-7s %s · %s", it.Kind, termsafe.Line(it.Short), it.Pending) // a string's first runes: the sample's
	case it.Problem != "":
		s += fmt.Sprintf("%-7s %s · %s", it.Kind, termsafe.Line(it.Short), it.Problem)
	default:
		s += it.Snippet
	}
	if it.Hood != "" {
		s += " · " + termsafe.Line(it.Hood) // a function's name
	}
	if it.Note != "" {
		s += " · " + it.Note
	}
	return s
}

func (v *View) cursorItem() (views.CartRef, bool) {
	if !v.built || !v.isItemRow(v.nav.Cur) {
		return views.CartRef{}, false
	}
	return views.CartRef{ID: v.cur.Items[v.rows[v.nav.Cur].i].ID}, true
}

// CursorCartItem is the item under the cursor.
func (v *View) CursorCartItem() (cart.Item, bool) {
	v.sync()
	if !v.isItemRow(v.nav.Cur) {
		return cart.Item{}, false
	}
	return v.cur.Items[v.rows[v.nav.Cur].i], true
}

// SelectItem puts the cursor on the item it.ID; false when it is
// not in the cart.
func (v *View) SelectItem(it views.CartRef) bool {
	for i, r := range v.rows {
		if r.kind == rowItem && it.ID != 0 && v.cur.Items[r.i].ID == it.ID {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// Rows is the number of rows (headers included).
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// CursorItem implements views.CartPicker.
func (v *View) CursorItem() (views.CartRef, bool) { v.sync(); return v.cursorItem() }

// ItemAt implements views.CartPicker.
func (v *View) ItemAt(p views.Point) (views.CartRef, bool) {
	if !v.MoveTo(p) {
		return views.CartRef{}, false
	}
	return v.cursorItem()
}

// InspectKey implements views.Inspectable: the Inspector follows the
// evidence an item came from (not a selection's region:sel key, which is
// not in the store).
func (v *View) InspectKey() (string, bool) {
	it, ok := v.CursorCartItem()
	if !ok || it.Key == "" || evidence.IsSelectionKey(it.Key) {
		return "", false
	}
	return it.Key, true
}

// Navigation (views.Navigator).
func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if !ok {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if ok && r == 0 && p.X >= v.btnX0 && p.X < v.btnX1 {
		return views.ZoneCartWizard
	}
	if ok && v.rows[r].kind == rowBar {
		return barZone(p.X)
	}
	if !ok || !v.isItemRow(r) {
		return views.ZoneNone
	}
	switch rw := v.rows[r]; {
	case rw.kind == rowItem && p.X == 0 && markable(v.cur.Items[rw.i]):
		return views.ZoneMark
	case rw.chip != "" && p.X >= 1 && p.X < chipLead-1:
		return views.ZoneWizSlot
	case rw.kind == rowMods:
		if _, on := modAt(rw.mods, p.X); on {
			return views.ZoneWizMod
		}
	}
	return views.ZoneData
}

// ModAt is the string modifier whose chip is at p, as the shell names
// it.
func (v *View) ModAt(p views.Point) (string, bool) {
	v.sync()
	r, ok := v.rowAt(p.Y)
	if !ok || v.rows[r].kind != rowMods {
		return "", false
	}
	return modAt(v.rows[r].mods, p.X)
}

// chipLead is the cells before an item's text when the rule gives its
// items clauses: a space, the chip ("[N of]") and a space.
const chipLead = 8

// modLead is the cells before the first modifier of a modifiers row
// (a modifier's cell has a space, or a bracket, at each end).
const modLead = 2

// modCell is a modifier as drawn: in brackets when it is on.
func modCell(m Mod) string {
	if m.On {
		return "[" + m.Label + "]"
	}
	return " " + m.Label + " "
}

// foldMods cuts an item's modifiers into rows w cells wide (one row
// when the width is not known yet).
func foldMods(mods []Mod, w int) [][]Mod {
	var out [][]Mod
	at := modLead
	for i, m := range mods {
		cw := ansi.StringWidth(modCell(m))
		if i == 0 || (w > 0 && at+cw > w) {
			out, at = append(out, nil), modLead
		}
		out[len(out)-1] = append(out[len(out)-1], m)
		at += cw
	}
	return out
}

// modAt is the modifier drawn at cell x of a modifiers row.
func modAt(mods []Mod, x int) (string, bool) {
	at := modLead
	for _, m := range mods {
		w := ansi.StringWidth(modCell(m))
		if x >= at && x < at+w {
			return m.Name, true
		}
		at += w
	}
	return "", false
}

// rowAt is the row drawn on line y: the header stays on the first line
// while the items scroll under it.
func (v *View) rowAt(y int) (int, bool) {
	if y == 0 && len(v.rows) > 0 {
		return 0, true
	}
	return v.nav.RowAt(y, 0)
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.CursorItem(); ok {
		return views.ObjCartItem
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	it, ok := v.CursorCartItem()
	if !ok {
		return fmt.Sprintf("cart %d", len(v.cur.Items))
	}
	return fmt.Sprintf("%v %s", it.ID, it.Kind)
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	if c.W != v.w {
		// The badges go under the items, or back beside them, and the
		// modifiers are folded to the width.
		v.w, v.narrow, v.built = c.W, c.W < badgeBeside, false
	}
	v.sync()
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	if v.nav.Top > 0 && v.nav.Cur == v.nav.Top && c.H > 1 {
		v.nav.Top-- // the first line is the header's
	}
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	v.btnX0, v.btnX1 = 0, 0
	for y := 0; y < c.H; y++ {
		r := v.nav.Top + y
		if y == 0 {
			r = 0 // the header stays while the items scroll under it
		}
		if r >= len(v.rows) {
			break
		}
		if y > 0 {
			b.WriteByte('\n')
		}
		rw := v.rows[r]
		text := strings.ReplaceAll(rw.text, "\t", " ")
		if r == 0 && len(v.cur.Items) > 0 {
			// The header's button: a rule from these items. A narrow
			// pane (the Cart pane beside the Rules page) has the short
			// button, then the count alone before it.
			short := fmt.Sprintf("CART · %d items", len(v.cur.Items))
			for _, h := range [][2]string{{text, WizardButton}, {text, WizardShort}, {short, WizardShort}} {
				tw := ansi.StringWidth(h[0])
				if tw+3+ansi.StringWidth(h[1]) > c.W {
					continue
				}
				v.btnX0 = tw + 3
				v.btnX1 = v.btnX0 + ansi.StringWidth(h[1])
				b.WriteString(tk.Render(rw.role, h[0]) + tk.Render(theme.Dim, " · ") + tk.Render(theme.Button, h[1]))
				break
			}
			if v.btnX1 > 0 {
				continue
			}
		}
		cursor := r == v.nav.Cur
		if rw.kind == rowBar {
			b.WriteString(tk.Render(theme.Text, " ") + tk.Render(theme.Button, AddButton) + tk.Render(theme.Text, " ") + tk.Render(theme.Button, ClearButton))
			continue
		}
		marked := rw.kind == rowItem && v.marks[v.cur.Items[rw.i].ID]
		if rw.kind == rowMods {
			// The item's string modifiers: the ones that are on in
			// brackets, each a chip to click.
			var plain, drawn strings.Builder
			plain.WriteString(strings.Repeat(" ", modLead))
			drawn.WriteString(tk.Render(theme.Text, strings.Repeat(" ", modLead)))
			for _, m := range rw.mods {
				cell, mr := modCell(m), views.ChipRole(m.On)
				if ansi.StringWidth(plain.String())+ansi.StringWidth(cell) > c.W {
					break
				}
				plain.WriteString(cell)
				drawn.WriteString(tk.Render(mr, cell))
			}
			if cursor {
				line := ansi.Truncate(plain.String(), c.W, "")
				b.WriteString(tk.Render(cursorRole(c.Focused), line+strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))))
			} else {
				b.WriteString(drawn.String())
			}
			continue
		}
		if rw.chip != "" && c.W > chipLead {
			// The clause chip, then the item in what is left of the row.
			// A chip either way: an item left out of the rule is dim
			// in its own text, and its chip says so. The chip keeps its
			// block on the cursor's row, as an Evidence heading's does.
			gap := theme.Text
			if cursor {
				gap = cursorRole(c.Focused)
			}
			gutter := tk.Render(gap, " ")
			switch {
			case marked && cursor:
				gutter = tk.Render(gap, MarkGlyph)
			case marked:
				gutter = tk.Render(theme.Tag, MarkGlyph)
			}
			b.WriteString(gutter + tk.Render(theme.Chip, rw.chip) + tk.Render(gap, " "))
			b.WriteString(v.itemCells(c, rw, text, c.W-chipLead, cursor))
			continue
		}
		if rw.chip != "" {
			text = " " + rw.chip + " " + text
		}
		if marked && strings.HasPrefix(text, " ") {
			if text = MarkGlyph + text[1:]; !cursor && c.W > 1 {
				// The mark in its own colour, then the item.
				b.WriteString(tk.Render(theme.Tag, MarkGlyph))
				b.WriteString(v.itemCells(c, rw, text[len(MarkGlyph):], c.W-1, false))
				continue
			}
		}
		b.WriteString(v.itemCells(c, rw, text, c.W, cursor))
	}
	return b.String()
}

// itemCells draws a row's text in w cells, its badge at the right edge.
func (v *View) itemCells(c views.Context, rw row, text string, w int, cursor bool) string {
	tk := c.Tokens
	badge := rw.badge.Text
	if bw := ansi.StringWidth(badge); badge != "" && w >= bw+minText+2 {
		// The badge keeps the right edge; the item text gives way.
		line := ansi.Truncate(text, w-bw-2, "…")
		pad := strings.Repeat(" ", w-bw-ansi.StringWidth(line))
		if cursor {
			return tk.Render(cursorRole(c.Focused), line+pad+badge)
		}
		return tk.Render(rw.role, line+pad) + tk.Render(rw.badge.Role, badge)
	}
	line := ansi.Truncate(text, w, "…")
	if cursor {
		return tk.Render(cursorRole(c.Focused), line+strings.Repeat(" ", max(w-ansi.StringWidth(line), 0)))
	}
	return tk.Render(rw.role, line)
}

// WizardButton is the header's button: W, a rule from the cart's items.
const WizardButton = "[W new rule from the cart]"

// WizardShort is the button in a pane too narrow for WizardButton.
const WizardShort = "[W rule]"

// minText is the item text a row keeps before its badge is dropped.
const minText = 24

func cursorRole(focused bool) theme.Role {
	if focused {
		return theme.Cursor
	}
	return theme.Selection
}

// BadgeOf is the badge drawn for item f (tests).
func (v *View) BadgeOf(f evidence.CartID) Badge {
	v.sync()
	return v.cur.Badges[f]
}
