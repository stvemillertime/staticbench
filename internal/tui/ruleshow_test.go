package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/publish"
)

// TestRuleShow: g G, the Evidence row's menu and the palette each show a
// YARA-X match's rule on the Rules page with the list's cursor on it:
// when the library has not been read yet (the page's first showing),
// when it has, and when the list's filter hides the rule. A row that is
// no rule's match has no such item, and g G there says why.
func TestRuleShow(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, c)
	a.publisher = &fakePublisher{fp: &fakeProber{}, entries: []publish.Entry{
		{Rule: "Alpha_One", Key: "yara:prod/Alpha_One", Text: "rule Alpha_One {\n  condition: true\n}\n"},
		{Rule: "SB_Loader", Key: "yara:prod/SB_Loader", Text: "rule SB_Loader {\n  condition: true\n}\n"},
	}}
	onRule := func(how string) {
		t.Helper()
		settle(a)
		e, ok := a.LibraryView().CursorEntry()
		if !a.libShown() || !ok || e.Rule != "SB_Loader" {
			t.Fatalf("%s: Rules shown %v, cursor on %+v, status %q", how, a.libShown(), e, a.Status())
		}
		if !hasLine(plain(a), "rule SB_Loader {") {
			t.Errorf("%s: the drawer has no rule text:\n%s", how, strings.Join(plain(a), "\n"))
		}
	}
	back := func() {
		t.Helper()
		pressDrain(a, "g", "a")
		press(a, "ctrl+w", "h")
		if a.libShown() || a.focus != PanelEvidence {
			t.Fatalf("not back on Analysis with Evidence focused: %v", a.focus)
		}
	}

	// The key, with the library not read yet.
	press(a, "n", "n", "ctrl+w", "h")
	if a.sel.key != "yara:prod/SB_Loader" {
		t.Fatalf("selected %q", a.sel.key)
	}
	pressDrain(a, "g", "G")
	onRule("g G, first showing")
	if !strings.HasPrefix(a.Status(), "rules: SB_Loader · ") {
		t.Errorf("the status after the library was read: %q", a.Status())
	}

	// The menu, with the filter hiding the rule.
	a.LibraryView().SetFilter("alpha", false)
	a.LibraryView().SelectRule("Alpha_One")
	back()
	er, _ := a.Layout().Rect(PanelEvidence)
	rclick := func(y int) []string {
		c.t = c.t.Add(time.Second)
		a.Update(tea.MouseClickMsg{X: er.X + 4, Y: y, Button: tea.MouseRight})
		a.Render()
		_, items := a.MenuOpen()
		return items
	}
	rclick(er.Y + 4) // SB_Loader
	it := menuIt(t, a, "Show this rule in Rules")
	if it.Off {
		t.Fatalf("the item is off: %+v", it)
	}
	c.t = c.t.Add(time.Second)
	click(a, it.X, it.Y)
	settle(a)
	onRule("menu")
	if f := a.LibraryView().Filter(); f != "" {
		t.Errorf("the filter still hides rules: %q", f)
	}

	// The palette.
	a.LibraryView().SelectRule("Alpha_One")
	back()
	paletteRun(t, a, "show this rule", "rule.show")
	onRule("palette")

	// A feature row: no item, and the key says why.
	back()
	for !strings.HasPrefix(a.sel.key, "feature:") {
		before := a.sel.key
		press(a, "n")
		if a.sel.key == before {
			t.Fatal("no feature row")
		}
	}
	pressDrain(a, "g", "G")
	if a.libShown() || !strings.Contains(a.Status(), "not a YARA-X rule") {
		t.Errorf("g G on a feature: Rules shown %v, status %q", a.libShown(), a.Status())
	}
	if ok, why := a.Can("rule.show", Args{}); ok || why == "" {
		t.Errorf("rule.show can on a feature: %v %q", ok, why)
	}
	press(a, "shift+f10")
	if _, items := a.MenuOpen(); slices.Contains(items, "Show this rule in Rules") {
		t.Errorf("a feature's menu: %v", items)
	}
}
