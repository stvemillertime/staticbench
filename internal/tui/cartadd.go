package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	cartview "staticbench/internal/tui/views/cart"
	rulesview "staticbench/internal/tui/views/rules"
	"staticbench/internal/wizard"
)

// Cart items into any rule, and the cart cleared.
// The analyst: "I need the ability to add items from the cart to
// whatever rule I want, not just a new rule. I also want the ability to
// multi select multiple cart items and 'drag them in' to the rule. I
// also need the ability to 'clear the cart' easily (and undo a clear
// easily)."
//
//   - Items are marked in the Cart as rows are in Strings: Space or a
//     click on an item's first cell, shift+↑/↓, a shift-click or a drag
//     for a run, a for all, v for none.
//   - w a, the Cart's [+ add to rule], its menu, or a drag of the items
//     onto the Rules page puts the marked items (with none marked, the
//     one under the cursor) in the rule under the Rules list's cursor,
//     whichever it is. A drag carries the item pressed and nothing
//     else, or every marked item when the one pressed is marked: in
//     the Cart pane a drag marks no rows (it did, and a drag of one
//     item to the rule took the rows it crossed with it). The rule this sample's cart generates gets them
//     switched on. Any other rule (typed by hand, begun blank, another
//     sample's, a copy, a saved or published one) gets them written
//     into its text (cart.AppendTo) as one step of the typing, so
//     ctrl+z takes them back; a saved rule is not written until it is
//     saved (g w, ctrl+s).
//   - w C or [× clear] takes every item out of the cart, and
//     ctrl+z puts them all back (undoCartAll).

func cartAddCommands() []Command {
	return []Command{
		{
			ID: "cart.add", Title: "Cart: add the marked items (or the one under the cursor) to the rule shown",
			Bindings: []Binding{{Keys: []string{"w a"}, Short: "Add to the rule shown"}},
			Run:      (*App).cmdCartAdd,
		},
		{
			ID: "cart.clear", Title: "Cart: clear it (ctrl+z undoes the clear)",
			Bindings: []Binding{{Keys: []string{"w C"}, Short: "Clear the cart"}},
			Run:      (*App).cmdCartClear,
		},
	}
}

// cartPicked are the items cart.add works on: the marked ones, or with
// none marked (or a click on one that is not) the one under the cursor.
func (a *App) cartPicked(args Args, move bool) ([]cart.Item, string) {
	cv := a.cartOf(a.sampleTab)
	if cv == nil {
		return nil, "no sample open, so no cart"
	}
	items := cv.Marked()
	if p := (views.Point{X: args.X, Y: args.Y}); args.Point && a.onCart(args) {
		if z := cv.Hit(p); (z == views.ZoneData || z == views.ZoneMark) && !cv.MarkedAt(p) {
			if items = nil; move {
				cv.MoveTo(p)
			}
		}
	}
	if len(items) > 0 {
		return items, ""
	}
	it, ok := cv.CursorCartItem()
	if !ok {
		return nil, "no cart item is marked or under the Cart's cursor (space marks one)"
	}
	return []cart.Item{it}, ""
}

func canCartAdd(a *App, args Args) (bool, string) {
	if _, why := a.cartPicked(args, false); why != "" {
		return false, why
	}
	if _, page := a.rulesPage(); !page {
		return false, "the Rules page has the rule to add to (C shows it with the cart)"
	}
	if dr := &a.lib.dr; dr.prog == nil && dr.ed == nil {
		return false, noAddTarget
	}
	return true, ""
}

const noAddTarget = "no rule under the Rules list's cursor to add to: put the cursor on one (L), or W begins one from the cart"

func (a *App) cmdCartAdd(args Args) tea.Cmd {
	if ok, why := canCartAdd(a, args); !ok {
		a.status = why
		return nil
	}
	items, _ := a.cartPicked(args, true)
	return a.cartAddItems(items)
}

// cartAddItems puts items in the rule under the Rules list's cursor.
func (a *App) cartAddItems(items []cart.Item) tea.Cmd {
	t, cv, dr := a.sampleTab, a.cartOf(a.sampleTab), &a.lib.dr
	if pt := dr.prog; pt != nil {
		w := &pt.wiz
		if w.draft == nil {
			a.status = "the rule is still loading"
			return nil
		}
		if pt == t && w.draft.Hand == "" {
			// The rule this cart generates: the items are switched on.
			on, had, bad := 0, 0, 0
			for _, it := range items {
				switch e, ok := entryOf(w.r, it.ID); {
				case !ok || e.Why != "":
					bad++
				case e.Used():
					had++
				case w.draft.SetSlot(it.ID, wizard.SlotsFor(e.Item)[0]) == nil:
					on++
				default:
					bad++
				}
			}
			if on > 0 {
				w.changed()
				cv.ClearMarks()
			}
			a.status = fmt.Sprintf("%s put in %s", plural(on, "item"), w.draft.Name)
			if had > 0 {
				a.status += fmt.Sprintf(" · %d in it already", had)
			}
			if bad > 0 {
				a.status += fmt.Sprintf(" · %d cannot be used in a rule", bad)
			}
			return nil
		}
		out, res, err := cart.AppendTo(w.draft.Sync().Text, items)
		if err != nil {
			a.status = w.draft.Name + ": " + err.Error()
			return nil
		}
		// One step of the typing, as rule.clear is: ctrl+z takes it back.
		a.wip.shown = pt
		a.editWizText(pt, 0, nil)
		if a.textEdit == nil || w.ed == nil {
			return nil
		}
		w.ed.Replace(out)
		a.textChanged()
		cv.ClearMarks()
		a.status = addedStatus(w.draft.Name, res)
		return nil
	}
	// A rule of the library: its text in the drawer, not saved yet.
	switch {
	case a.publisher == nil:
		a.status = "no staticbench home"
		return nil
	case a.lib.busy[dr.rule] != "":
		a.status = dr.rule + ": " + a.lib.busy[dr.rule]
		return nil
	}
	out, res, err := cart.AppendTo(dr.ed.Value(), items)
	if err != nil {
		a.status = dr.rule + ": " + err.Error()
		return nil
	}
	a.keys.Reset()
	if a.rulesView != nil {
		a.rulesView.SetFocus(rulesview.List)
	}
	a.textEdit = &textEdit{panel: PanelCenter, ed: dr.ed, ver: dr.ed.Ver()}
	a.focus = PanelCenter
	dr.ed.Replace(out)
	a.textChanged()
	cv.ClearMarks()
	a.status = addedStatus(dr.rule, res) + " · not saved: ctrl+s saves it as a draft"
	return nil
}

func entryOf(r wizard.Rendered, f evidence.CartID) (wizard.Entry, bool) {
	for _, e := range r.Entries {
		if e.Item.ID == f {
			return e, true
		}
	}
	return wizard.Entry{}, false
}

// addedStatus says what cart.AppendTo did to rule name.
func addedStatus(name string, res cart.Appended) string {
	var parts []string
	if res.Strings > 0 {
		parts = append(parts, plural(res.Strings, "string")+" ("+strings.Join(res.Names, ", ")+")")
	}
	if res.Conds > 0 {
		parts = append(parts, plural(res.Conds, "condition"))
	}
	s := "added " + strings.Join(parts, " and ") + " to " + name
	if res.Widened {
		s += " · the condition did not cover the strings: it now ends “or any of ($cart_*)”"
	}
	if res.Conds > 0 {
		s += " · the conditions are ANDed on"
	}
	if res.Had > 0 {
		s += fmt.Sprintf(" · %d in it already", res.Had)
	}
	if res.Skipped > 0 {
		s += fmt.Sprintf(" · %d left (not YARA-X to add)", res.Skipped)
	}
	return s + " · ctrl+z takes it back · Esc when done"
}

// --- the drag ---

// cartDragFrom is a press at p on view v: on an item of the Cart pane,
// a drag from it carries that item, or every marked item when it is
// one of them.
func (a *App) cartDragFrom(v views.View, p views.Point) {
	a.cartDrag = nil
	cv, ok := v.(*cartview.View)
	if !ok || !a.cartAside() {
		return
	}
	if cv.MarkedAt(p) {
		a.cartDrag = cv.Marked()
	} else if it, ok := cv.CartItemAt(p); ok {
		a.cartDrag = []cart.Item{it}
	}
}

// cartDragOver: a drag that began on the Cart pane's items has the
// pointer on the Rules page: letting go there adds them to the rule.
func (a *App) cartDragOver(m tea.Mouse) bool {
	if len(a.cartDrag) == 0 || a.selDrag != PanelEvidence || !a.cartAside() {
		return false
	}
	r, ok := a.layout.Rect(PanelCenter)
	return ok && m.X >= r.X && m.X < r.X+r.W && m.Y >= r.Y && m.Y < r.Y+r.H
}

// cartDragMotion is the pointer during a drag from the Cart pane's
// items (false: the drag is not one). The drag marks no rows; over the
// Rules page the status line says what letting go does.
func (a *App) cartDragMotion(m tea.Mouse) bool {
	if len(a.cartDrag) == 0 || a.selDrag != PanelEvidence || !a.cartAside() {
		return false
	}
	a.dragScr.dir = 0 // nothing scrolls
	items := a.cartDrag
	if a.cartDrop = a.cartDragOver(m); !a.cartDrop {
		a.status = fmt.Sprintf("dragging %s: let go on the Rules page to add to the rule shown", plural(len(items), "cart item"))
		return true
	}
	if ok, why := canCartAdd(a, Args{Panel: PanelEvidence}); !ok {
		a.status = "cannot add here: " + why
		return true
	}
	name := a.lib.dr.rule
	if pt := a.lib.dr.prog; pt != nil && pt.wiz.draft != nil {
		name = pt.wiz.draft.Name
	}
	a.status = fmt.Sprintf("let go to add %s to %s", plural(len(items), "cart item"), name)
	return true
}

// cartDragDrop is the button let go: over the Rules page, the items
// dragged go in the rule shown.
func (a *App) cartDragDrop(m tea.Mouse) tea.Cmd {
	drop, items := a.cartDrop && a.cartDragOver(m), a.cartDrag
	a.cartDrop, a.cartDrag = false, nil
	if !drop {
		return nil
	}
	if ok, why := canCartAdd(a, Args{Panel: PanelEvidence}); !ok {
		a.status = why
		return nil
	}
	return a.cartAddItems(items)
}

// --- clear ---

// cartWas is an item a clear took out: the item as it was and its index
// in the case's list.
type cartWas struct {
	item evidence.CartItem
	at   int
}

func canCartClear(a *App, _ Args) (bool, string) {
	if a.sampleTab == nil || a.buf == nil || a.cartCount() == 0 {
		return false, "the cart is empty"
	}
	return true, ""
}

// cmdCartClear takes every item out of the cart, as c does one: each is
// deleted. One ctrl+z puts them all back.
func (a *App) cmdCartClear(Args) tea.Cmd {
	if !a.caseReady() {
		return nil
	}
	t, c := a.sampleTab, a.cs.kase
	var was []cartWas
	for i := range c.Items {
		was = append(was, cartWas{c.Items[i], i})
	}
	for _, w := range was {
		c.Remove(w.item.ID, a.now())
	}
	if len(was) == 0 {
		a.status = "the cart is empty"
		return nil
	}
	if cv := a.cartOf(t); cv != nil {
		cv.ClearMarks()
	}
	a.caseChanged(t)
	a.status = fmt.Sprintf("cart cleared: %s out", plural(len(was), "item"))
	a.pushUndo(t, undoEntry{kind: undoCartAll, label: fmt.Sprintf("clear of the cart (%s)", plural(len(was), "item")), cart: was})
	return nil
}

// undoCartClear puts back what a clear took out, each at the place it
// had (was is in list order, so the earlier ones are back first).
func (a *App) undoCartClear(t *sampleTab, was []cartWas) {
	c := t.cs.kase
	n := 0
	for _, w := range was {
		if c.Restore(w.item, w.at, a.now()) {
			n++
		}
	}
	a.caseChanged(t)
	a.status = fmt.Sprintf("%s back in the cart (undo)", plural(n, "item"))
}

// cartMarkHint is the status line after the Cart's marks changed.
func cartMarkHint(n int) string {
	if n == 0 {
		return "no cart item marked"
	}
	return fmt.Sprintf("%s marked · w a adds them to the rule shown, or drag them onto it · v unmarks", plural(n, "cart item"))
}

// cartHasMarks: the Cart has marked items (menus).
func cartHasMarks(a *App, _ layout.ID) bool {
	cv := a.cartOf(a.sampleTab)
	return cv != nil && len(cv.Marked()) > 0
}
