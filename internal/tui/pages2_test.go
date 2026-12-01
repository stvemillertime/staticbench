package tui

import (
	"strings"
	"testing"

	cartview "staticbench/internal/tui/views/cart"
)

// TestPagesCrumbs: the breadcrumb row is the Analysis
// page's. Rules (by C, W or L) and Settings start on the panel's first
// row, and a view's own rows are where a click lands.
func TestPagesCrumbs(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	first := func() string {
		r, _ := a.layout.Rect(PanelCenter)
		return string([]rune(plain(a)[r.Y+1])[r.X+1 : r.X+r.W-1])
	}
	if !a.hasCrumbs(PanelCenter) || a.bodyTop(PanelCenter) != 3 || !strings.Contains(first(), "› 0x0") {
		t.Fatalf("Analysis: crumbs %v, first row %q", a.hasCrumbs(PanelCenter), first())
	}
	for _, c := range []struct{ key, view string }{{"C", "Rules"}, {"W", "Rules"}, {"L", "Rules"}, {",", "Settings"}} {
		press(a, c.key)
		if got := a.Panel(PanelCenter).page().Name(); got != c.view {
			t.Fatalf("%s: center %s (%q)", c.key, got, a.Status())
		}
		if a.hasCrumbs(PanelCenter) || a.bodyTop(PanelCenter) != 1 || strings.Contains(first(), "›") {
			t.Errorf("%s: crumbs %v, first row %q", c.view, a.hasCrumbs(PanelCenter), first())
		}
	}
	// g u is the sample's command from a page too: it jumps, which lands
	// on Analysis with the row back.
	a.Run("jump.to", Args{Offset: 0x40, HasOffset: true})
	press(a, "L")
	pressDrain(a, "g", "u")
	if got := a.Panel(PanelCenter).page().Name(); got != "Hex" || !a.hasCrumbs(PanelCenter) || !strings.Contains(first(), "›") {
		t.Errorf("g u from the Library: center %s, first row %q (%q)", got, first(), a.Status())
	}
}

// TestPagesShared: Rules and Settings
// are one page for every sample tab. Switching tab under one keeps it,
// with its cursor; the tab that was left is on its own page when it is
// come back to; the Cart pane beside Rules is the sample's on screen.
func TestPagesShared(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	addFixtureTab(t, a, secondSample(), "/samples/second.dll")
	if a.Tabs() != 2 || a.ActiveTab() != 1 {
		t.Fatalf("tabs %d, active %d", a.Tabs(), a.ActiveTab())
	}
	center := func() string { return a.Panel(PanelCenter).page().Name() }
	lit := func() string { return strings.Join(litPages(a), ",") }

	press(a, "g", "T") // the first sample
	press(a, "2")      // Str: its own view
	for _, c := range []struct{ key, view, lit string }{{"L", "Rules", "Rules"}, {",", "Settings", "⚙"}} {
		press(a, c.key)
		v := a.Panel(PanelCenter).page()
		press(a, "g", "t")
		if a.ActiveTab() != 1 || center() != c.view || lit() != c.lit {
			t.Fatalf("%s then gt: tab %d, center %s, lit %q", c.view, a.ActiveTab(), center(), lit())
		}
		if a.Panel(PanelCenter).page() != v {
			t.Errorf("%s: the second tab shows another view of it", c.view)
		}
		if !strings.Contains(a.Status(), c.view+" is the same for every sample") {
			t.Errorf("%s: status %q", c.view, a.Status())
		}
		// The tab left is back on its own page, though it is not shown.
		if got := a.samples[0].panels[PanelCenter].page().Name(); got != "Strings" {
			t.Errorf("%s: the first tab was left on %s", c.view, got)
		}
		// Analysis is the tab's own: the second sample's Hex.
		press(a, "g", "a")
		if center() != "Hex" || lit() != "Analysis" {
			t.Errorf("%s: g a in the second tab: %s, lit %q", c.view, center(), lit())
		}
		// And the first tab did not keep the app page.
		press(a, "g", "T")
		if a.ActiveTab() != 0 || center() != "Strings" || lit() != "Analysis" {
			t.Fatalf("%s: back in the first tab: %s, lit %q", c.view, center(), lit())
		}
	}

	// One Library: its view is the same object in both tabs.
	press(a, "L")
	lv := a.LibraryView()
	press(a, "g", "t", "g", "a", "L")
	if a.LibraryView() != lv || a.Panel(PanelCenter).view() != lv {
		t.Error("the second tab made a Library view of its own")
	}
	press(a, "g", "a")

	// The Cart pane beside Rules is the sample's on screen: C in the
	// first tab, then the second tab under the same page.
	press(a, "g", "T", "C")
	if _, ok := a.Panel(a.focus).view().(*cartview.View); !ok || a.focus != PanelEvidence || center() != "Rules" || !hasLine(plain(a), "CART · fixture.dll") {
		t.Errorf("C in the first tab: keys in %T of %s\n%s", a.Panel(a.focus).view(), a.focus, strings.Join(plain(a), "\n"))
	}
	first := a.CartView()
	press(a, "g", "t")
	if center() != "Rules" || a.CartView() == first || !hasLine(plain(a), "CART · second.dll") {
		t.Errorf("gt under Rules: center %s\n%s", center(), strings.Join(plain(a), "\n"))
	}
	press(a, "g", "a")
	// Back (the trail) returns to the tab and the page left.
	press(a, "g", "T", "g", "a", "L", "g", "t")
	if center() != "Rules" {
		t.Fatalf("gt under Rules: %s", center())
	}
	pressDrain(a, "ctrl+o")
	if a.ActiveTab() != 0 || center() != "Rules" {
		t.Errorf("Back: tab %d, center %s", a.ActiveTab(), center())
	}
}
