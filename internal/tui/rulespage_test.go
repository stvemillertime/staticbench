package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/layout"
	cartview "staticbench/internal/tui/views/cart"
	libview "staticbench/internal/tui/views/library"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// keysIn names the part of the Rules page that has the keys.
func keysIn(a *App) string {
	if onCartPane(a, a.focus) {
		return "cart" // the Cart pane (cartpane.go)
	}
	switch a.Panel(PanelCenter).view().(type) {
	case *cartview.View:
		return "cart"
	case *libview.View:
		return "list"
	case *wizview.View:
		return "rule"
	}
	return "?"
}

// TestRulesPage: Cart, Wizard and Library are one page,
// the cart in the Evidence panel beside it.
// C, L and W show it with the keys in the cart, the list and the rule in
// progress; Tab and a click move them; a rule in progress is a row of
// the list, with the wizard as its drawer, and the cart ticks the items
// it uses; a row's keys and its [× close] act on that rule; the drawer
// is sized from any part; the wheel scrolls a part and leaves the keys.
func TestRulesPage(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 199, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	wizardCart(t, a)
	center := func() string { return a.Panel(PanelCenter).page().Name() }
	frame := func() string { return strings.Join(plain(a), "\n") }

	// L: the list has the keys; the cart is the pane beside the page,
	// all of it, and the page has no cart rows.
	pressDrain(a, "L")
	if center() != "Rules" || keysIn(a) != "list" || !hasLine(plain(a), "CART · fixture.dll · 3 items · [W rule]") ||
		!hasLine(plain(a), "RULES · 0 in the library") {
		t.Fatalf("L: %s, keys in the %s\n%s", center(), keysIn(a), frame())
	}
	if !hasLine(plain(a), "CONDITIONS · 1") || hasLine(plain(a), "✓ F-0001") || hasLine(centerLines(a), "CART ·") {
		t.Errorf("the Cart pane is not the whole cart, ticks with no rule, or the page has a cart too:\n%s", frame())
	}
	// C: the cart has them.
	pressDrain(a, "C")
	if keysIn(a) != "cart" || a.focus != PanelEvidence || center() != "Rules" {
		t.Fatalf("C: keys in the %s\n%s", keysIn(a), frame())
	}
	// Tab: the next part that is there (no rule in progress yet).
	pressDrain(a, "tab")
	if keysIn(a) != "list" || !strings.Contains(a.Status(), "the list has the keys") {
		t.Fatalf("Tab from the cart: keys in the %s (status %q)", keysIn(a), a.Status())
	}
	pressDrain(a, "tab")
	if keysIn(a) != "cart" {
		t.Fatalf("Tab from the list with no rule in progress: keys in the %s", keysIn(a))
	}

	// W: a rule from the cart is a row of IN PROGRESS, the wizard is its
	// drawer and has the keys, and the cart ticks what the rule uses.
	pressDrain(a, "W")
	settle(a)
	rule := a.sampleTab
	if keysIn(a) != "rule" || a.lib.dr.prog != rule || a.Tabs() != 1 {
		t.Fatalf("W: keys in the %s, %d tabs (status %q)\n%s", keysIn(a), a.Tabs(), a.Status(), frame())
	}
	for _, want := range []string{"IN PROGRESS · 1", "● MAL_Win_5057250e · fixture.dll", "↕─ MAL_Win_5057250e in progress · fixture.dll",
		"[i type in it] [T test] [S save] [P publish] [+ A/B] [× close]", `[N of] F-0001 $s1 = "krnl32.dll" ascii`} {
		if !hasLine(plain(a), want) {
			t.Errorf("W: no %q\n%s", want, frame())
		}
	}
	// Tab goes round the three parts, shift+Tab back.
	for _, want := range []string{"cart", "list", "rule"} {
		pressDrain(a, "tab")
		if keysIn(a) != want {
			t.Fatalf("Tab: keys in the %s, want the %s", keysIn(a), want)
		}
	}
	pressDrain(a, "shift+tab")
	if keysIn(a) != "list" {
		t.Fatalf("shift+Tab from the rule: keys in the %s", keysIn(a))
	}
	// The palette has it, and the command says where it does not apply.
	if ok, _ := a.Can("rules.focus", Args{Panel: PanelCenter}); !ok {
		t.Error("rules.focus does not apply on the Rules page")
	}

	// In the list, on the rule's row, the wizard's keys act on the rule:
	// i types in it (the keys go to the drawer), Enter gives it the keys.
	pressDrain(a, "i")
	if a.textEdit == nil || a.textEdit.tab != rule || keysIn(a) != "rule" {
		t.Fatalf("i on the row: typing %v, keys in the %s (status %q)", a.textEdit != nil, keysIn(a), a.Status())
	}
	pressDrain(a, "esc", "shift+tab")
	if keysIn(a) != "list" || a.textEdit != nil {
		t.Fatalf("back to the list: keys in the %s, typing %v", keysIn(a), a.textEdit != nil)
	}
	pressDrain(a, "enter")
	if keysIn(a) != "rule" {
		t.Fatalf("Enter on the row: keys in the %s (status %q)", keysIn(a), a.Status())
	}
	// The drawer is sized from the rule too: { makes it taller, g } puts
	// the default back.
	pressDrain(a, "}")
	if a.libView.DrawerWant() == 0 {
		t.Errorf("} in the rule did not size the drawer (status %q)", a.Status())
	}
	pressDrain(a, "g", "}")
	if a.libView.DrawerWant() != 0 {
		t.Errorf("g } did not put the default back: %d", a.libView.DrawerWant())
	}

	// A click gives the keys to the part clicked: the cart, a row of
	// the list, the drawer.
	if !clickText(t, a, "F-0001 $s1") || keysIn(a) != "cart" {
		t.Fatalf("a click on the cart: keys in the %s", keysIn(a))
	}
	if it, ok := a.CartView().CursorCartItem(); !ok || it.ID != evidence.CartID(1) {
		t.Errorf("the click did not put the cart's cursor on F-0001: %+v", it)
	}
	if !clickText(t, a, "● MAL_Win") || keysIn(a) != "list" {
		t.Fatalf("a click on the rule's row: keys in the %s", keysIn(a))
	}
	if !clickText(t, a, "RULE · 2") || keysIn(a) != "rule" {
		t.Fatalf("a click in the drawer: keys in the %s", keysIn(a))
	}
	// The wheel over the cart scrolls it and leaves the keys in the rule.
	cr, _ := a.layout.Rect(PanelEvidence)
	a.Update(tea.MouseWheelMsg{X: cr.X + 10, Y: cr.Y + 2, Button: tea.MouseWheelDown})
	if keysIn(a) != "rule" {
		t.Errorf("the wheel over the cart moved the keys to the %s", keysIn(a))
	}

	// A second rule, with no sample: a second row, no tab, and the cart
	// ticks nothing (the rule shown is not this sample's).
	pressDrain(a, "ctrl+n")
	settle(a)
	pressDrain(a, "esc")
	blank := a.wizTab()
	if a.Tabs() != 1 || len(a.ruleTabs()) != 2 || !blank.scratch || a.lib.dr.prog != blank {
		t.Fatalf("ctrl+n: %d tabs, %d rules (status %q)", a.Tabs(), len(a.ruleTabs()), a.Status())
	}
	if !hasLine(plain(a), "IN PROGRESS · 2") || !hasLine(plain(a), "● NEW_Rule_1") || a.cartState(rule).Rule != nil {
		t.Errorf("two rules in progress:\n%s", frame())
	}
	// ] R and [ R move the list's cursor through them, the keys staying.
	pressDrain(a, "[", "R")
	if a.wizTab() != rule || a.lib.dr.prog != rule || keysIn(a) != "rule" || !a.cartState(rule).Rule[evidence.CartID(1)].In {
		t.Fatalf("[ R: on the sample's rule %v, keys in the %s (status %q)", a.wizTab() == rule, keysIn(a), a.Status())
	}
	// A row's [× close] closes that row's rule, not the one shown.
	x, y := chipAt(t, a, "● NEW_Rule_1", "[× close]")
	clickDrain(a, x, y, tea.MouseLeft)
	if rs := a.ruleTabs(); len(rs) != 1 || rs[0] != rule || !strings.Contains(a.Status(), "closed rule NEW_Rule_1") {
		t.Fatalf("[× close] on the blank rule's row: %d rules (status %q)", len(a.ruleTabs()), a.Status())
	}
	pressDrain(a, "ctrl+z")
	if len(a.ruleTabs()) != 2 || a.lib.dr.prog != blank {
		t.Fatalf("ctrl+z: %d rules, the blank one under the cursor %v (status %q)", len(a.ruleTabs()), a.lib.dr.prog == blank, a.Status())
	}

	// Words of each part are explained where they are drawn.
	for _, c := range []struct{ row, word string }{
		{"IN PROGRESS · 2", "IN PROGRESS"}, {"CART · fixture.dll", "rule]"}, {"↕─ ", "in progress"}, {"[S save]", "save]"},
	} {
		x, y := chipAt(t, a, c.row, c.word)
		if _, text, ok := a.explainAt(x, y); !ok || text == "" {
			t.Errorf("%q has no explanation where it is drawn", c.word)
		}
	}
}

// TestRulesPageLibraryRow: the cursor on a rule of the library, the
// drawer is that rule's text and the wizard's keys are the drawer's;
// work on a copy (g e) begins a rule in progress from it, with no tab;
// the cursor back on the library's rule, the wizard is gone from the
// page and the copy stays in the list.
func TestRulesPageLibraryRow(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	a.publisher = &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, evidence.BufferID{1})}
	pressDrain(a, "L")
	settle(a)
	if !a.LibraryView().SelectRule("MAL_Win_Alpha") {
		t.Fatalf("no MAL_Win_Alpha in the list:\n%s", strings.Join(plain(a), "\n"))
	}
	settle(a)
	if a.lib.dr.prog != nil || !hasLine(plain(a), "[i edit] [save as v3] [update v2] [T test] [disable] [work on a copy]") {
		t.Fatalf("a library rule's drawer:\n%s", strings.Join(plain(a), "\n"))
	}
	if !a.inLibrary(Args{Panel: PanelCenter}) {
		t.Error("the wizard's keys are not the drawer's on a library rule")
	}
	tabs := a.Tabs()
	pressDrain(a, "g", "e")
	settle(a)
	pressDrain(a, "esc")
	cp := a.wizTab()
	if a.Tabs() != tabs || !cp.scratch || cp.wiz.draft == nil || cp.wiz.draft.Name != "MAL_Win_Alpha" || a.lib.dr.prog != cp || keysIn(a) != "rule" {
		t.Fatalf("work on a copy: %d tabs, keys in the %s (status %q)", a.Tabs(), keysIn(a), a.Status())
	}
	if !hasLine(plain(a), "IN PROGRESS · 1") || !hasLine(plain(a), "● MAL_Win_Alpha") || !hasLine(plain(a), "· library") {
		t.Errorf("the copy's row:\n%s", strings.Join(plain(a), "\n"))
	}
	if a.inLibrary(Args{Panel: PanelCenter}) {
		t.Error("on a rule in progress the wizard's keys are still the library drawer's")
	}
	// Back on the library's rule: its own drawer; the copy stays listed.
	pressDrain(a, "shift+tab")
	if !a.LibraryView().SelectRule("MAL_Win_Alpha") {
		t.Fatal("the library's rule is gone from the list")
	}
	settle(a)
	if a.lib.dr.prog != nil || keysIn(a) != "list" || !hasLine(plain(a), "[work on a copy]") || !hasLine(plain(a), "IN PROGRESS · 1") {
		t.Fatalf("back on the library's rule: keys in the %s\n%s", keysIn(a), strings.Join(plain(a), "\n"))
	}
	// The wizard's keys act on the rule on screen only: with the cursor
	// on the library's rule, w q closes nothing and w X clears nothing.
	text := cp.wiz.r.Text
	pressDrain(a, "w", "q")
	if len(a.ruleTabs()) != 1 || !strings.Contains(a.Status(), "no rule in progress") {
		t.Fatalf("w q on a library rule closed the copy (status %q)", a.Status())
	}
	drain(a, a.Run("rule.clear", Args{Panel: PanelCenter}))
	a.Run("wizard.close", Args{})
	if len(a.ruleTabs()) != 1 || cp.wiz.draft.Sync().Text != text || a.textEdit != nil {
		t.Fatalf("a wizard command acted on the rule that is not on screen (status %q)", a.Status())
	}
	// A library-only key on a rule in progress says what to do.
	a.LibraryView().SelectProgress(ruleKey(cp))
	settle(a)
	pressDrain(a, "g", "w")
	if !strings.Contains(a.Status(), "in progress") {
		t.Errorf("g w on a rule in progress: %q", a.Status())
	}
}

// wideCart drags the Cart pane to cols columns: a test that reads the
// cart's rows whole wants them uncut.
func wideCart(t *testing.T, a *App, cols int) {
	t.Helper()
	r, ok := a.layout.Rect(PanelEvidence)
	if !ok || !a.cartAside() {
		t.Fatalf("no Cart pane to widen (page %s)", a.Panel(PanelCenter).page().Name())
	}
	a.layout.Grow(PanelEvidence, layout.Horizontal, cols-r.W)
}

// centerLines are the frame's rows of the center panel only: a test that
// says what the Rules page does not draw must not read the Cart pane.
func centerLines(a *App) []string {
	r, _ := a.layout.Rect(PanelCenter)
	var out []string
	for y, l := range plain(a) {
		if y < r.Y || y >= r.Y+r.H {
			continue
		}
		cells := []rune(l)
		out = append(out, string(cells[min(r.X, len(cells)):min(r.X+r.W, len(cells))]))
	}
	return out
}
