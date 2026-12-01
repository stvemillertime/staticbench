package tui

import (
	"staticbench/internal/tui/layout"
	cartview "staticbench/internal/tui/views/cart"
	"staticbench/internal/tui/views/placeholder"
	rulesview "staticbench/internal/tui/views/rules"
	wizview "staticbench/internal/tui/views/wizard"
)

// The Cart pane. The Evidence panel says nothing
// about a rule, so on the Rules page it was a folded strip and the cart
// had three rows on top of the list. While the Rules page shows, the
// Evidence panel is the cart instead: the panel shows the cart of the
// sample on screen (Panel.over), is never folded (fitFolds) and has
// borders of its own, kept apart from the layout's (sizesKey), so a wide
// cart is not a wide Evidence panel.
//
// The cart is the view it was at the top of the page, so the keys, the
// mouse and the commands find it by its type in the panel that has the
// focus.

const (
	// cartSizesKey is after the layout's name in ui.toml's layout_sizes
	// for its borders with the Cart pane on ("triage@rules").
	cartSizesKey = "@rules"
	// cartCols is the width the Cart pane starts with, or as much of it
	// as leaves the center centerCols (the width the rule wizard draws
	// its test beside the rule in): the Evidence panel's 28 cut every
	// item.
	cartCols   = 42
	centerCols = wizview.SideBySide + 2
)

// cartAside reports whether the cart is in the Evidence panel now: the
// Rules page shows.
func (a *App) cartAside() bool {
	_, ok := a.rulesPage()
	return ok && a.layout != nil && a.panels[PanelEvidence] != nil
}

// onCartPane: panel id is the Cart pane.
func onCartPane(a *App, id layout.ID) bool {
	return id == PanelEvidence && a.cartAside()
}

// cartOf is t's cart view, or nil for a tab that has no cart (no sample,
// a rule with no sample).
func (a *App) cartOf(t *sampleTab) *cartview.View {
	if t == nil || t.buf == nil || t.scratch {
		return nil
	}
	if t.cart.view == nil {
		t.cart.view = cartview.New(func() cartview.State { return a.cartState(t) })
	}
	return t.cart.view
}

// fitCart makes the active tab's Evidence panel the Cart pane, or itself
// again. It reports whether the pane came or went with the screen laid
// out: the borders are then the other ones (cartSizes).
func (a *App) fitCart() bool {
	aside := a.cartAside()
	if p := a.panels[PanelEvidence]; p != nil {
		switch cv := a.cartOf(a.sampleTab); {
		case !aside:
			if p.over != nil && a.focus == PanelEvidence {
				a.focus = PanelCenter // the keys were the Rules page's: they stay with the page shown now
			}
			p.over = nil
		case cv != nil:
			p.over = cv
		default:
			if a.noCart == nil {
				a.noCart = placeholder.New("Cart", rulesview.NoCart)
			}
			p.over = a.noCart
		}
	}
	if aside == a.cartPane || a.w <= 0 {
		return false
	}
	a.cartPane = aside
	return true
}

// sizesKey names the borders on screen in ui.toml's layout_sizes.
func (a *App) sizesKey() string {
	switch {
	case a.cartPane:
		return layout.Name + cartSizesKey
	case a.statPane:
		return layout.Name + statSizesKey // the Detail pane's (statuspane.go)
	}
	return layout.Name
}

// ownSizes are the layout's borders without a side pane: as dragged,
// or as the layout has them.
func (a *App) ownSizes() []float64 {
	if sz, dragged := a.set.ui.LayoutSizes[layout.Name]; dragged {
		return sz
	}
	return layout.Sizes(layout.Triage())
}

// focusCart gives the Cart pane the keys. Text being typed in a rule is
// kept and its typing ends.
func (a *App) focusCart() {
	if te := a.textEdit; te != nil && te.prompt == "" {
		a.endTextEdit()
	}
	if z := a.layout.Zoomed(); z != "" && z != PanelEvidence {
		a.layout.Zoom(z) // the pane is not on a zoomed screen: the zoom ends
	}
	a.focus = PanelEvidence
}
