// Package rules is the Rules page: one page for every
// YARA-X rule. From the top it stacks the list of rules (the ones in
// progress, then the library's) and a drawer that holds the rule under
// the list's cursor: a library rule's text, or a rule in progress with
// the rule wizard's report. The cart of the sample on screen is not on
// the page: it is the Evidence panel's while the page shows (the Cart
// pane).
//
// The page draws nothing of its own. Its parts are the Library and
// Wizard views, each with its own cursor, rows and hit-testing; one of
// them has the keys (Focus), and a point belongs to the part it is on
// (At). The shell asks the page for the part and then works with it as
// it would with a page of its own.
package rules

import (
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	wizview "staticbench/internal/tui/views/wizard"
)

// Part is a part of the page.
type Part uint8

const (
	// List is the list of rules with the drawer of a library rule.
	List Part = iota
	// Cart is the cart of the sample on screen. It is not a part of the
	// page: it is the Cart pane beside it, and the shell's ring of parts
	// has it (rules.focus).
	Cart
	// Rule is the rule in progress in the drawer: the wizard.
	Rule
)

func (p Part) String() string {
	switch p {
	case Cart:
		return "cart"
	case Rule:
		return "rule in progress"
	}
	return "list"
}

// Parts are the page's views as they are now.
type Parts struct {
	Lib *libview.View
	// Wizard is the wizard over the rule in progress under the list's
	// cursor; nil when the cursor is on a library rule.
	Wizard *wizview.View
}

// View is the page.
type View struct {
	parts func() Parts
	focus Part
	// As last drawn: the wizard's first row and rows (0 rows when it is
	// not drawn).
	wizTop, wizH int
	listH        int // the list's rows, over its drawer
}

// New makes the page over the shell's parts.
func New(parts func() Parts) *View { return &View{parts: parts} }

// Name implements views.View.
func (v *View) Name() string { return "Rules" }

// NoCart is the Cart pane's row with no sample open.
const NoCart = "CART · no sample open: the cart is a sample's"

// Focus is the part that has the keys: the one asked for, or the list
// when that part is not there (no rule in progress under the cursor).
func (v *View) Focus() Part {
	if v.focus == Rule && v.parts().Wizard != nil {
		return Rule
	}
	return List
}

// SetFocus gives a part the keys.
func (v *View) SetFocus(part Part) { v.focus = part }

// Next is the part after (or before) the one with the keys, of the parts
// that are there: list, rule in progress.
func (v *View) Next(step int) Part {
	order := v.Order()
	cur := v.Focus()
	for i, o := range order {
		if o == cur {
			n := len(order)
			if step < 0 {
				return order[(i+n-1)%n]
			}
			return order[(i+1)%n]
		}
	}
	return List
}

// Order are the parts that are there, in the order Next steps through
// them.
func (v *View) Order() []Part {
	p := v.parts()
	order := make([]Part, 0, 2)
	order = append(order, List)
	if p.Wizard != nil {
		order = append(order, Rule)
	}
	return order
}

// Focused is the view of the part that has the keys.
func (v *View) Focused() views.View {
	p := v.parts()
	if v.Focus() == Rule {
		return p.Wizard
	}
	return p.Lib
}

// At is the part a point of the page is on, its view, and the point in
// that view.
func (v *View) At(pt views.Point) (Part, views.View, views.Point) {
	p := v.parts()
	if p.Wizard != nil && v.wizH > 0 && pt.Y >= v.wizTop {
		return Rule, p.Wizard, views.Point{X: pt.X, Y: pt.Y - v.wizTop}
	}
	return List, p.Lib, pt
}

// ViewAt implements views.Composite.
func (v *View) ViewAt(pt views.Point) (views.View, views.Point) {
	_, part, at := v.At(pt)
	return part, at
}

// FocusSpan implements views.Composite.
func (v *View) FocusSpan() (top, n int) { return v.Span(v.Focus()) }

// Top is the first row of a part on the page, as last drawn.
func (v *View) Top(part Part) int {
	if part == Rule {
		return v.wizTop
	}
	return 0
}

// Span is a part's rows on the page as last drawn: the first, and how
// many.
func (v *View) Span(part Part) (top, n int) {
	switch part {
	case Cart:
		return 0, 0
	case Rule:
		return v.wizTop, v.wizH
	}
	return 0, v.listH
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	p := v.parts()
	v.wizTop, v.wizH = 0, 0
	out := p.Lib.Render(views.Context{W: c.W, H: c.H, Focused: c.Focused, Tokens: c.Tokens})
	if top, n := p.Lib.Body(); n > 0 && p.Wizard != nil {
		v.wizTop, v.wizH = top, n
	}
	v.listH = p.Lib.ListRows()
	return out
}
