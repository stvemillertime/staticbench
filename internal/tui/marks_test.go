package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/views/evlist"
)

// TestBulkStrings: in the Strings view rows are marked with Space, with
// shift+down and with a click in the gutter, and f, c, K and y then act
// on every marked row; v unmarks.
func TestBulkStrings(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	press(a, "2")
	a.Run("panel.focus", Args{Panel: PanelCenter})
	sv := strsView(a, PanelCenter)
	if sv.Rows() < 5 {
		t.Fatalf("the fixture has %d strings", sv.Rows())
	}
	press(a, "space", "space", "shift+down")
	want := sv.MarkedText()
	if len(want) != 4 || !strings.Contains(a.Status(), "4 rows marked") {
		t.Fatalf("marked %q (%q)", want, a.Status())
	}
	if !slices.ContainsFunc(plain(a), func(l string) bool {
		return strings.Contains(l, "✓ 4 marked") && strings.Contains(l, "[cart]") && !strings.Contains(l, "[flag]")
	}) {
		t.Fatalf("no bar of buttons:\n%s", strings.Join(plain(a), "\n"))
	}
	// K: the strings themselves, a line each.
	press(a, "K")
	if !slices.Equal(a.copied, want) {
		t.Errorf("K copied %q, want %q", a.copied, want)
	}
	// c: a cart item each, and no editor.
	press(a, "c")
	if _, open := a.EditorOpen(); open {
		t.Error("c on marked rows opened the note editor")
	}
	if a.cartCount() != 4 || len(a.CaseItems()) != 4 || !strings.Contains(a.Status(), "4 strings added to the cart") {
		t.Fatalf("c: %d in the cart, %d items (%q)", a.cartCount(), len(a.CaseItems()), a.Status())
	}
	keys := sv.MarkedKeys()
	for _, f := range a.CaseItems() {
		if !slices.Contains(keys, f.Key) {
			t.Errorf("item %+v", f)
		}
	}
	press(a, "c")
	if len(a.CaseItems()) != 4 || !strings.Contains(a.Status(), "4 in the cart already") {
		t.Errorf("c again: %d items (%q)", len(a.CaseItems()), a.Status())
	}
	// y: their YARA-X, one definition a string.
	_, cmd := a.Update(keyMsg("y"))
	if cmd == nil || !strings.Contains(a.Status(), "copied 4 strings as YARA-X") {
		t.Errorf("y: %q", a.Status())
	}
	// The menu names the bulk actions.
	press(a, "g", "m")
	_, items := a.MenuOpen()
	for _, w := range []string{"Add every marked string to the cart", "Copy the marked strings", "Unmark every row"} {
		if !slices.Contains(items, w) {
			t.Errorf("the menu lacks %q: %v", w, items)
		}
	}
	press(a, "esc")
	// A click on the [clear] button unmarks; a click in a row's gutter marks it.
	x, y := chipAt(t, a, "marked", "[clear]")
	click(a, x, y)
	if sv.Marks() != 0 {
		t.Fatalf("[clear] left %d marked (%q)", sv.Marks(), a.Status())
	}
	r, _ := a.Layout().Rect(PanelCenter)
	row := r.Y + a.bodyTop(PanelCenter) + 2 + 3
	click(a, r.X+1, row)
	if sv.Marks() != 1 {
		t.Errorf("a click in the gutter marked %d", sv.Marks())
	}
	// A shift-click two rows down marks the run from the cursor.
	a.Update(tea.MouseClickMsg{X: r.X + 20, Y: row + 2, Button: tea.MouseLeft, Mod: tea.ModShift})
	a.Update(tea.MouseReleaseMsg{X: r.X + 20, Y: row + 2, Button: tea.MouseLeft})
	if sv.Marks() < 2 {
		t.Errorf("shift-click marked %d", sv.Marks())
	}
	press(a, "v")
	if sv.Marks() != 0 {
		t.Error("v did not unmark")
	}
	// With nothing marked e is the one row again, with its note editor.
	press(a, "e")
	if _, open := a.EditorOpen(); !open {
		t.Errorf("e with no marks did not open the note editor (%q)", a.Status())
	}
}

// TestMarkedRowsCart: the Evidence panel's
// rows are marked as the Strings view's are (a click in a row's first
// cell, shift-click, Space, a, v), c puts the marked rows in the cart,
// and D or [uncart] takes them out again in one step that ctrl+z undoes,
// in Evidence and in Strings.
func TestMarkedRowsCart(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.Run("panel.focus", Args{Panel: PanelEvidence})
	ev := a.Panel(PanelEvidence).view().(*evlist.View)
	er, _ := a.Layout().Rect(PanelEvidence)
	rowOf := func(s string) int {
		t.Helper()
		for y, l := range plain(a) {
			if i := strings.Index(l, s); i >= 0 && len([]rune(l[:i])) < er.X+er.W {
				return y
			}
		}
		t.Fatalf("no %q in Evidence:\n%s", s, screen(a))
		return 0
	}
	// A click in a row's first cell marks it; the search row is the bar.
	click(a, er.X+1, rowOf(" SB_Loader"))
	if ev.Marks() != 1 || !strings.Contains(a.Status(), "1 row marked") {
		t.Fatalf("a click in the first cell: %d marked (%q)", ev.Marks(), a.Status())
	}
	if l := plain(a)[er.Y+1]; !strings.Contains(l, "✓ 1 marked") || !strings.Contains(l, "[cart]") || strings.Contains(l, "[uncart]") {
		t.Errorf("the marks bar: %q", l)
	}
	// A shift-click marks the run from the cursor's row.
	click(a, er.X+6, rowOf(" SB_Condition"))
	y := rowOf(" SB_Stale")
	a.Update(tea.MouseClickMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft, Mod: tea.ModShift})
	a.Update(tea.MouseReleaseMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft})
	if ev.Marks() != 3 {
		t.Fatalf("shift-click: %d marked, want the three rules (%q)", ev.Marks(), a.Status())
	}
	// c on rules' matches: none goes in the cart, and the status says why.
	press(a, "c")
	if a.cartCount() != 0 || a.Status() != noRuleInCart {
		t.Fatalf("c on three rules: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	// Three features and a rule: the features go in, the rule is left out.
	press(a, "g", "V")
	click(a, er.X+1, rowOf(" SB_Stale"))
	click(a, er.X+6, rowOf("chr 8226"))
	y = rowOf("data_dir.size 0 ")
	a.Update(tea.MouseClickMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft, Mod: tea.ModShift})
	a.Update(tea.MouseReleaseMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft})
	if ev.Marks() != 4 {
		t.Fatalf("a rule and three features: %d marked (%q)", ev.Marks(), a.Status())
	}
	press(a, "c")
	if a.cartCount() != 3 || !strings.Contains(a.Status(), "3 rows added to the cart") || !strings.Contains(a.Status(), "1 rule left out") {
		t.Fatalf("c on a rule and three features: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	// The features alone: c again leaves them in.
	press(a, "g", "V")
	click(a, er.X+6, rowOf("chr 8226"))
	a.Update(tea.MouseClickMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft, Mod: tea.ModShift})
	a.Update(tea.MouseReleaseMsg{X: er.X + 6, Y: y, Button: tea.MouseLeft})
	press(a, "D")
	if a.cartCount() != 0 {
		t.Fatalf("D: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	// c: all of them in the cart; again: they stay.
	press(a, "c")
	if a.cartCount() != 3 || !strings.Contains(a.Status(), "3 rows added to the cart") {
		t.Fatalf("c: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	press(a, "c")
	if a.cartCount() != 3 {
		t.Errorf("c again took rows out: %d", a.cartCount())
	}
	// D takes the marked rows out, and one ctrl+z puts them all back.
	press(a, "D")
	if a.cartCount() != 0 || !strings.Contains(a.Status(), "3 rows out of the cart") {
		t.Fatalf("D: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	press(a, "ctrl+z")
	if a.cartCount() != 3 {
		t.Fatalf("ctrl+z put back %d (%q)", a.cartCount(), a.Status())
	}
	// [uncart] is on the bar while a marked row is in the cart (in the
	// 26-column panel the bar's head is the count alone then).
	x, y := chipAt(t, a, "✓3", "[uncart]")
	click(a, x, y)
	if a.cartCount() != 0 {
		t.Errorf("[uncart]: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	press(a, "g", "m")
	_, items := a.MenuOpen()
	for _, w := range []string{"Add every marked row to the cart", "Copy the marked rows", "Unmark every row"} {
		if !slices.Contains(items, w) {
			t.Errorf("the menu lacks %q: %v", w, items)
		}
	}
	if slices.Contains(items, "Take the marked rows out of the cart") {
		t.Error("the menu offers a take-out with no marked row in the cart")
	}
	press(a, "esc")
	x, y = chipAt(t, a, "marked", "[clear]")
	click(a, x, y)
	if ev.Marks() != 0 || !strings.Contains(plain(a)[er.Y+1], "/ search") {
		t.Fatalf("[clear]: %d marked, row %q", ev.Marks(), plain(a)[er.Y+1])
	}
	// Space marks a row and goes down; a marks the section, and again
	// unmarks it; v drops the marks. Space on a heading still folds it.
	click(a, er.X+6, rowOf(" SB_Condition"))
	press(a, "space", "space")
	if ev.Marks() != 2 {
		t.Errorf("space twice: %d marked", ev.Marks())
	}
	press(a, "a")
	if ev.Marks() != 3 {
		t.Errorf("a: %d marked, want the section's three", ev.Marks())
	}
	press(a, "v")
	if ev.Marks() != 0 {
		t.Error("v did not unmark")
	}
	click(a, er.X+1, rowOf("YARA-X"))
	if ev.Marks() != 0 || strings.Contains(strings.Join(plain(a), "\n"), " SB_Loader") {
		t.Errorf("a click on the heading: %d marked, or the section is not folded", ev.Marks())
	}

	// Strings: D takes the marked strings out, [uncart] too.
	press(a, "2")
	a.Run("panel.focus", Args{Panel: PanelCenter})
	sv := strsView(a, PanelCenter)
	press(a, "space", "space", "space", "c")
	if a.cartCount() != 3 {
		t.Fatalf("Strings c: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	press(a, "D")
	if a.cartCount() != 0 || !strings.Contains(a.Status(), "3 strings out of the cart") || sv.Marks() != 3 {
		t.Fatalf("Strings D: %d in the cart, %d marked (%q)", a.cartCount(), sv.Marks(), a.Status())
	}
	press(a, "D")
	if !strings.Contains(a.Status(), "none of the 3 marked strings is in the cart") {
		t.Errorf("D with none in the cart: %q", a.Status())
	}
	press(a, "ctrl+z") // the D that took nothing out left nothing to undo
	if a.cartCount() != 3 {
		t.Fatalf("Strings ctrl+z: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	x, y = chipAt(t, a, "marked", "[uncart]")
	click(a, x, y)
	if a.cartCount() != 0 {
		t.Errorf("Strings [uncart]: %d in the cart (%q)", a.cartCount(), a.Status())
	}
}
