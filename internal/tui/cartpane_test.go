package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	cartview "staticbench/internal/tui/views/cart"
	"staticbench/internal/tui/views/evlist"
)

// TestRulesCartPane: while the Rules page shows,
// the Evidence panel is the Cart pane. It is the cart of the sample on
// screen, it is never folded (not under 98 columns either), the
// Inspector still is, and its border is its own: dragged on Rules, it is
// kept as "triage@rules" and the Evidence panel has its width back on
// Analysis.
func TestRulesCartPane(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	wizardCart(t, a)
	addFixtureTab(t, a, secondSample(), "/samples/second.dll")
	press(a, "g", "T")
	ev := func() *Panel { return a.Panel(PanelEvidence) }
	width := func() int { r, _ := a.layout.Rect(PanelEvidence); return r.W }
	frame := func() string { return strings.Join(plain(a), "\n") }
	edge := func() string { return plain(a)[a.headRows()] }

	if _, ok := ev().view().(*evlist.View); !ok || width() != 28 || !strings.Contains(edge(), "─ Evidence ") {
		t.Fatalf("Analysis: the Evidence panel is %T, %d wide\n%s", ev().view(), width(), frame())
	}

	// L: the list has the keys, and the Evidence panel is the cart.
	pressDrain(a, "L")
	if _, ok := ev().view().(*cartview.View); !ok || ev().view() != a.CartView() || !strings.Contains(edge(), "─ Cart ") || strings.Contains(edge(), "Evidence") {
		t.Fatalf("Rules: the Evidence panel is %T\n%s", ev().view(), frame())
	}
	if a.focus != PanelCenter || a.layout.Folded(PanelEvidence) || !a.layout.Folded(PanelInspector) {
		t.Errorf("Rules: focus %s, Cart pane folded %v, Inspector folded %v", a.focus, a.layout.Folded(PanelEvidence), a.layout.Folded(PanelInspector))
	}
	// It starts wider than the Evidence panel, and the center keeps the
	// width the wizard draws two columns in.
	cart := width()
	if c, _ := a.layout.Rect(PanelCenter); cart <= 28 || cart > cartCols || c.W < centerCols {
		t.Errorf("the Cart pane starts %d wide, the center %d", cart, c.W)
	}
	if hasLine(centerLines(a), "CART ·") || !hasLine(plain(a), "CONDITIONS · 1") {
		t.Errorf("the cart is not the pane's alone:\n%s", frame())
	}

	// Under 98 columns every other side panel folds; the Cart pane does
	// not, with the keys in the center.
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 30})
	if a.focus != PanelCenter || a.layout.Folded(PanelEvidence) || width() != 28 {
		t.Errorf("80 columns: focus %s, Cart pane folded %v, %d wide\n%s", a.focus, a.layout.Folded(PanelEvidence), width(), frame())
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	if width() != cart {
		t.Errorf("160 columns again: the Cart pane is %d wide, was %d", width(), cart)
	}

	// Its border is dragged: kept under the layout's name with @rules,
	// and the layout's own borders are not touched.
	x := width() - 1
	a.Update(tea.MouseClickMsg{X: x, Y: 20, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: x + 20, Y: 20, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: x + 20, Y: 20, Button: tea.MouseLeft})
	dragged := width()
	if dragged != cart+20 {
		t.Fatalf("the drag made the Cart pane %d wide, from %d", dragged, cart)
	}
	sz := a.set.ui.LayoutSizes
	if _, own := sz["triage"]; own || len(sz["triage"+cartSizesKey]) == 0 {
		t.Errorf("the drag was kept as %v", sz)
	}

	// Analysis: the Evidence panel is itself, at its own width, and the
	// keys that were the cart's are the center's.
	pressDrain(a, "C")
	if a.focus != PanelEvidence {
		t.Fatalf("C: focus %s", a.focus)
	}
	clickTool(t, a, "Analysis")
	if _, ok := ev().view().(*evlist.View); !ok || width() != 28 || a.focus != PanelCenter || !strings.Contains(edge(), "─ Evidence ") {
		t.Fatalf("back on Analysis: the Evidence panel is %T, %d wide, focus %s\n%s", ev().view(), width(), a.focus, frame())
	}
	// Rules again: the dragged width is back.
	pressDrain(a, "L")
	if width() != dragged {
		t.Errorf("Rules again: the Cart pane is %d wide, was dragged to %d", width(), dragged)
	}

	// Another sample's tab under Rules: the pane is that sample's cart.
	first := ev().view()
	press(a, "g", "t")
	if v, ok := ev().view().(*cartview.View); !ok || v == first || !hasLine(plain(a), "CART · second.dll") {
		t.Errorf("gt under Rules: the pane is %T\n%s", ev().view(), frame())
	}
	press(a, "g", "T")

	// ctrl+w 0: the borders go back, the Cart pane's too.
	pressDrain(a, "ctrl+w", "0")
	if _, kept := a.set.ui.LayoutSizes["triage"+cartSizesKey]; kept || width() != cart {
		t.Errorf("the borders reset: the Cart pane is %d wide, sizes %v", width(), a.set.ui.LayoutSizes)
	}
}

// TestRulesCartPaneNoSample: with no file open the pane is there and
// says why it has no cart.
func TestRulesCartPaneNoSample(t *testing.T) {
	a := newApp(t, 160, 48)
	clickTool(t, a, "Rules")
	lines := plain(a)
	if a.layout.Folded(PanelEvidence) || !strings.Contains(lines[a.headRows()], "─ Cart ") || !hasLine(lines, "no sample open") {
		t.Errorf("no sample:\n%s", strings.Join(lines, "\n"))
	}
	if hasLine(centerLines(a), "CART ·") {
		t.Errorf("the page has a cart row too:\n%s", strings.Join(lines, "\n"))
	}
	clickTool(t, a, "Analysis")
	if a.Panel(PanelEvidence).over != nil || a.Panel(PanelEvidence).page().Name() != "Evidence" {
		t.Errorf("back on Analysis the Evidence panel is %s", a.Panel(PanelEvidence).page().Name())
	}
}
