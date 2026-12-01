package tui

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/placeholder"
)

// TestBaseTabs: a new tab has the Analysis page's
// eight views, in order, and none of them closes, by key, by the
// command or by an ×; the empty ones say how to fill them.
func TestBaseTabs(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	p := a.Panel(PanelCenter)
	want := []string{"Hex", "Strings", "Structures", "Functions", "Dis", "Xrefs", "Common", "Diff"}
	var got []string
	for _, i := range p.shown() {
		got = append(got, p.Views[i].Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") || p.Base != len(want) {
		t.Fatalf("center views %q (base %d), want %q", got, p.Base, want)
	}
	for i := range want {
		if p.closable(i) {
			t.Errorf("%s can be closed", want[i])
		}
		a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
		a.Run("view.close", Args{Panel: PanelCenter})
		if len(p.Views) != len(want) || p.view().Name() != want[i] || !strings.Contains(a.Status(), "always here") {
			t.Fatalf("closing %s: %d views, %s, %q", want[i], len(p.Views), p.view().Name(), a.Status())
		}
		if row := plain(a)[a.headRows()]; strings.Contains(row, "×") {
			t.Errorf("%s has an ×: %q", want[i], row)
		}
	}
	// Each starts empty, saying how to fill it (Xrefs: TestXrefsTab). The
	// pivot list is the Inspector pane's, and says why it lists nothing.
	if text := inspectorText(a); !strings.Contains(text, "pivot: ") {
		t.Errorf("the pane has no pivot line:\n%s", text)
	}
	if !glossed([]string{"Pivot"}, "pivot:") {
		t.Error("pivot: has no glossary entry")
	}
	for name, empty := range map[string]string{
		"Dis":    "nothing disassembled yet",
		"Common": "Nothing to compare yet", "Diff": "nothing diffed yet",
	} {
		a.Run("view.select", Args{Panel: PanelCenter, View: slices.Index(want, name) + 1})
		if text := centerText(a); !strings.Contains(text, empty) {
			t.Errorf("%s empty: no %q in\n%s", name, empty, text)
		}
		if !glossed(viewScopes(p.view()), empty) {
			t.Errorf("%s: %q has no glossary entry", name, empty)
		}
	}
	// Showing one fills the view in place: Dis is the same view.
	dv := p.Views[slices.Index(want, "Dis")]
	a.showDis(a.active())
	if len(p.Views) != len(want) || p.view() != dv {
		t.Errorf("showDis: %d views, %s", len(p.Views), p.view().Name())
	}
	// A rule with no sample opens no tab: the views stay the sample's.
	tabs := a.Tabs()
	a.newRule(ruleStart{name: "r", from: "blank"})
	if a.Tabs() != tabs || a.Panel(PanelCenter) != p {
		t.Errorf("a new rule opened a tab: %d tabs, was %d", a.Tabs(), tabs)
	}
}

// glossed reports whether term has an entry in one of scopes.
func glossed(scopes []string, term string) bool {
	for _, g := range glossary {
		for _, sc := range scopes {
			if g.scope == sc && strings.Contains(strings.Join(g.terms, "\x00"), term) {
				return true
			}
		}
	}
	return false
}

// TestViewClose: a view opened beside the panel's own (a view plugin's
// tab, here a stand-in) closes by key and by its ×, and the view it was
// opened from comes back; the panel's own views do not close.
func TestViewClose(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	p := a.Panel(PanelCenter)
	center := func() string { return p.view().Name() }
	titleRow := func() string { return plain(a)[a.headRows()] }
	own := len(p.Views)
	extra := views.View(placeholder.New("Extra", "a view that was opened"))

	press(a, "2") // Str
	p.show(extra)
	if center() != "Extra" || !strings.Contains(titleRow(), "Extra ×") {
		t.Fatalf("not open with its ×: %s in %q", center(), titleRow())
	}
	// ctrl+w c.
	press(a, "ctrl+w", "c")
	if center() != "Strings" || strings.Contains(titleRow(), "Extra") {
		t.Fatalf("ctrl+w c: %s in %q (%q)", center(), titleRow(), a.Status())
	}
	// A click on the ×.
	p.show(extra)
	r, _ := a.layout.Rect(PanelCenter)
	x := strings.Index(titleRow(), "Extra ×")
	col := len([]rune(titleRow()[:x])) + len("Extra ")
	click(a, col, r.Y)
	if center() != "Strings" {
		t.Fatalf("click on × at %d,%d: %s (%q)", col, r.Y, center(), a.Status())
	}
	// The panel's own views are always there.
	press(a, "ctrl+w", "c")
	if center() != "Strings" || len(p.Views) != own || !strings.Contains(a.Status(), "always here") {
		t.Fatalf("a panel's own view closed: %s, %q", center(), a.Status())
	}
	// Closing a view that is not the active one keeps the active one.
	p.show(extra)
	press(a, "1")
	a.Run("view.close", Args{Panel: PanelCenter, View: own + 1})
	if center() != "Hex" || len(p.Views) != own {
		t.Fatalf("closing a view behind: %s, %d views", center(), len(p.Views))
	}
}
