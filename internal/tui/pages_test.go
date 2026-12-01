package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	libview "staticbench/internal/tui/views/library"
)

// litPages are the labels of the toolbar's lit page buttons.
func litPages(a *App) []string {
	a.Render()
	var out []string
	for _, b := range a.Toolbar() {
		if b.Active {
			out = append(out, b.Label)
		}
	}
	return out
}

// TestPages: the center panel shows one of five pages, the
// toolbar's page buttons pick it and exactly one is lit, a page is
// neither in the tab strip nor closed, Analysis comes back on the view
// that was left, and anything that shows one of the sample's views
// lands on Analysis.
func TestPages(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	p := a.Panel(PanelCenter)
	center := func() string { return p.page().Name() }
	edge := func() string {
		r, _ := a.layout.Rect(PanelCenter)
		return string([]rune(plain(a)[a.headRows()])[r.X : r.X+r.W])
	}
	lit := func() string { return strings.Join(litPages(a), ",") }

	if lit() != "Analysis" || !strings.Contains(edge(), "Hex │ Strings │ Structures │ Functions") {
		t.Fatalf("start: lit %q, edge %q", lit(), edge())
	}
	press(a, "3") // Struct: the view Analysis must come back to
	for _, c := range []struct{ label, view string }{
		{"Rules", "Rules"}, {"⚙", "Settings"},
	} {
		clickTool(t, a, c.label)
		e := edge()
		if center() != c.view || lit() != c.label {
			t.Fatalf("%s: center %s, lit %q (%q)", c.label, center(), lit(), a.Status())
		}
		// The page's name alone: no tabs, no ×.
		if !strings.HasPrefix(e, "┌─ "+c.view+" ─") || strings.Contains(e, "Hex") || strings.Contains(e, "│") || strings.Contains(e, "×") {
			t.Errorf("%s: edge %q", c.label, e)
		}
		if a.focus != PanelCenter {
			t.Errorf("%s: focus %s", c.label, a.focus)
		}
		// The lit button is not a switch: a second press stays.
		clickTool(t, a, c.label)
		if center() != c.view || lit() != c.label {
			t.Errorf("%s pressed twice: center %s, lit %q", c.label, center(), lit())
		}
		// A page does not close, by key or by Esc, and has no views to step.
		press(a, "ctrl+w", "c")
		if center() != c.view || !strings.Contains(a.Status(), "is a page") {
			t.Errorf("%s: ctrl+w c: center %s, %q", c.label, center(), a.Status())
		}
		if ok, why := a.Can("view.close", Args{Panel: PanelCenter}); ok || !strings.Contains(why, "is a page") {
			t.Errorf("%s: view.close applies (%q)", c.label, why)
		}
		press(a, "esc")
		if center() != c.view {
			t.Errorf("%s: esc left the page for %s", c.label, center())
		}
		a.Run("view.select", Args{Panel: PanelCenter, Step: 1})
		if center() != c.view || !strings.Contains(a.Status(), "Analysis (g a) has the views") {
			t.Errorf("%s: ] v: center %s, %q", c.label, center(), a.Status())
		}
	}
	// Every page is still in the stack and none is in the strip.
	if n := len(p.Views) - len(p.shown()); n != 2 {
		t.Errorf("%d pages in the stack", n)
	}

	// Analysis: the view that was left, by the button and by g a.
	clickTool(t, a, "Analysis")
	if center() != "Structures" || lit() != "Analysis" || !strings.Contains(edge(), "Hex │ Strings │ Structures │ Functions") ||
		strings.Contains(edge(), "Rules") || strings.Contains(edge(), "Settings") {
		t.Fatalf("Analysis: center %s, lit %q, edge %q", center(), lit(), edge())
	}
	press(a, "L", "g", "a")
	if center() != "Structures" || lit() != "Analysis" {
		t.Errorf("g a: center %s, lit %q (%q)", center(), lit(), a.Status())
	}
	// From page to page, Analysis is still the view left first.
	press(a, "2", "L", ",", "W", "g", "a")
	if center() != "Strings" {
		t.Errorf("g a after three pages: %s", center())
	}
	// The palette has it.
	press(a, "L")
	a.Run("palette.open", Args{})
	typeText(a, "Analysis: the sample")
	press(a, "enter")
	if center() != "Strings" {
		t.Errorf("palette: %s (%q)", center(), a.Status())
	}

	// A view's number picks it from a page; a jump lands on Analysis.
	press(a, "L", "1")
	if center() != "Hex" || lit() != "Analysis" {
		t.Errorf("1 from the Library: %s, lit %q", center(), lit())
	}
	press(a, "L")
	a.Run("jump.to", Args{Offset: 0x100, HasOffset: true})
	if lit() != "Analysis" {
		t.Errorf("a jump from the Library: center %s, lit %q", center(), lit())
	}
	// ] v steps the sample's views only.
	press(a, "1")
	for range len(p.Views) + 2 {
		press(a, "]", "v")
		if isPage(p.page()) {
			t.Fatalf("] v reached the page %s", center())
		}
	}

	// A narrow row keeps its page buttons (the Agent's goes first):
	// Analysis, Status, Rules, Queue and Settings.
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 30})
	a.Render()
	n := 0
	for _, b := range a.Toolbar() {
		if b.Page {
			n++
		}
	}
	if n != 5 {
		t.Errorf("80 columns: %d page buttons", n)
	}
}

// TestPagesNoSample: with no file open Analysis is the lit page, Rules
// and Settings are shown and left, and the cart says why it cannot have
// the keys.
func TestPagesNoSample(t *testing.T) {
	a := newApp(t, 120, 30)
	center := func() string { return a.Panel(PanelCenter).page().Name() }
	if got := litPages(a); len(got) != 1 || got[0] != "Analysis" {
		t.Fatalf("lit %q", got)
	}
	clickTool(t, a, "⚙")
	if got := litPages(a); center() != "Settings" || len(got) != 1 || got[0] != "⚙" {
		t.Fatalf("Settings: %s, lit %q", center(), got)
	}
	press(a, "C")
	if center() != "Settings" || !strings.Contains(a.Status(), "no sample open") {
		t.Errorf("C with no sample: %s, %q", center(), a.Status())
	}
	clickTool(t, a, "Rules")
	if got := litPages(a); center() != "Rules" || len(got) != 1 || got[0] != "Rules" {
		t.Fatalf("Rules: %s, lit %q", center(), got)
	}
	// The page says there is no cart, and its list has the keys.
	if !hasLine(plain(a), "CART · no sample open") {
		t.Errorf("no cart row:\n%s", strings.Join(plain(a), "\n"))
	}
	if _, ok := a.Panel(PanelCenter).view().(*libview.View); !ok {
		t.Errorf("the keys are in %T", a.Panel(PanelCenter).view())
	}
	clickTool(t, a, "Analysis")
	if center() != "Hex" {
		t.Errorf("Analysis: %s", center())
	}
}

// TestFnsTab: the function list is one of a sample's own views, a tab
// to click, and a rule tab has none.
func TestFnsTab(t *testing.T) {
	a, _, _ := newFnApp(t, fnFixture(), fnHit)
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	p := a.Panel(PanelCenter)
	row := plain(a)[a.headRows()]
	i := strings.Index(row, "Functions")
	if i < 0 {
		t.Fatalf("no Fns tab in %q", row)
	}
	r, _ := a.layout.Rect(PanelCenter)
	click(a, len([]rune(row[:i])), r.Y)
	if p.view().Name() != "Functions" || p.closable(p.Active) {
		t.Fatalf("click on Fns: %s, closable %v", p.view().Name(), p.closable(p.Active))
	}
	press(a, "ctrl+w", "c")
	if p.view().Name() != "Functions" || !strings.Contains(a.Status(), "always here") {
		t.Errorf("Fns closed: %s (%q)", p.view().Name(), a.Status())
	}
	// g i is the same view.
	press(a, "1", "g", "i")
	if p.view() != a.hood.view {
		t.Errorf("g i: %s", p.view().Name())
	}

	// A rule with no sample opens no tab of its own.
	tabs := a.Tabs()
	pressDrain(a, "ctrl+n")
	if a.Tabs() != tabs {
		t.Errorf("ctrl+n opened a tab: %d, was %d", a.Tabs(), tabs)
	}
	if got := litPages(a); len(got) != 1 || got[0] != "Rules" {
		t.Errorf("a rule tab starts on %q", got)
	}
}
