package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
)

// TestCartAnyRule: the Cart's items are marked several at a time and put
// in whichever rule is under the Rules list's cursor: switched on in the
// rule the cart generates, written into the text of any other (here a
// blank rule with no sample), by w a, the button, the menu or a drag
// onto the Rules page. ctrl+z takes the text back. w C clears the cart
// and ctrl+z puts every item back.
func TestCartAnyRule(t *testing.T) {
	a, _ := wizHandApp(t)
	cv := a.CartView()
	marked := func() []evidence.CartID {
		var out []evidence.CartID
		for _, it := range cv.Marked() {
			out = append(out, it.ID)
		}
		return out
	}

	// The cart's own rule: an item left out is put back by w a.
	cartItem(a, 1)
	pressDrain(a, "C")
	pressDrain(a, "w", "o")
	if got := usedFlags(a); len(got) != 2 {
		t.Fatalf("w o: used %v (%q)", got, a.Status())
	}
	pressDrain(a, "space")
	if got := marked(); len(got) != 1 || got[0] != 1 || !hasLine(plain(a), "●[off ] F-0001") {
		t.Fatalf("space: marked %v (%q)\n%s", got, a.Status(), strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "w", "a")
	if got := usedFlags(a); len(got) != 3 || len(marked()) != 0 || !strings.Contains(a.Status(), "1 item put in") {
		t.Fatalf("w a on the cart's rule: used %v, marked %v (%q)", got, marked(), a.Status())
	}

	// Another rule: a blank one with no sample. a marks every item, and
	// w a writes them into its text as one step of the typing.
	pressDrain(a, "ctrl+n")
	settle(a)
	pressDrain(a, "esc")
	blank := a.wizTab()
	if !blank.scratch || a.lib.dr.prog != blank {
		t.Fatalf("ctrl+n: scratch %v (%q)", blank.scratch, a.Status())
	}
	was := blank.wiz.draft.Sync().Text
	pressDrain(a, "C")
	pressDrain(a, "a")
	if got := marked(); len(got) != 3 {
		t.Fatalf("a: marked %v (%q)", got, a.Status())
	}
	pressDrain(a, "w", "a")
	text := blank.wiz.draft.Sync().Text
	for _, want := range []string{`$cart_1 = "krnl32.dll" ascii  // F-0001`, "$cart_2 = { 6B 72 6E 6C 33 32 2E 64 }  // F-0002", "or any of ($cart_*))", "and pe.imphash() == "} {
		if !strings.Contains(text, want) {
			t.Errorf("w a on a blank rule: no %q (%q)\n%s", want, a.Status(), text)
		}
	}
	if a.textEdit == nil || len(marked()) != 0 || !strings.Contains(a.Status(), "added 2 strings ($cart_1, $cart_2) and 1 condition to") {
		t.Errorf("w a: typing %v, marked %v (%q)", a.textEdit != nil, marked(), a.Status())
	}
	if a.wiz.r.Text == text || len(usedFlags(a)) != 3 {
		t.Errorf("the cart's own rule changed with the blank one")
	}
	// ctrl+z is the typing's undo: the text as it was.
	pressDrain(a, "ctrl+z")
	if got := blank.wiz.draft.Sync().Text; got != was {
		t.Errorf("ctrl+z: the text is not back:\n%s\nwas:\n%s", got, was)
	}
	pressDrain(a, "esc")

	// A drag of an item onto the Rules page adds it to the rule shown:
	// that item alone, though others are marked and the pointer crosses
	// other rows on its way.
	cartItem(a, 3)
	pressDrain(a, "C")
	pressDrain(a, "space")
	x, y := chipAt(t, a, "F-0001", "F-0001")
	cr, _ := a.layout.Rect(PanelCenter)
	_, c := a.Update(tea.MouseClickMsg{X: x + 2, Y: y, Button: tea.MouseLeft})
	drain(a, c)
	for dy := 1; dy <= 4; dy++ { // down the pane, over the other items
		_, c = a.Update(tea.MouseMotionMsg{X: x + 2, Y: y + dy, Button: tea.MouseLeft})
		drain(a, c)
	}
	if got := marked(); len(got) != 1 || got[0] != 3 {
		t.Errorf("a drag in the Cart pane marked rows: %v", got)
	}
	_, c = a.Update(tea.MouseMotionMsg{X: cr.X + 10, Y: cr.Y + 8, Button: tea.MouseLeft})
	drain(a, c)
	if !strings.Contains(a.Status(), "let go to add 1 cart item to") {
		t.Errorf("drag over the page: %q", a.Status())
	}
	_, c = a.Update(tea.MouseReleaseMsg{X: cr.X + 10, Y: cr.Y + 8, Button: tea.MouseLeft})
	drain(a, c)
	if got := blank.wiz.draft.Sync().Text; !strings.Contains(got, `$cart_1 = "krnl32.dll" ascii`) || strings.Contains(got, "$cart_2") || strings.Contains(got, "pe.imphash") {
		t.Errorf("drop: %q\n%s", a.Status(), got)
	}
	pressDrain(a, "esc")
	// A drag of a marked item carries every marked one.
	pressDrain(a, "C")
	cartItem(a, 2)
	pressDrain(a, "space")
	cartItem(a, 3)
	pressDrain(a, "space")
	x, y = chipAt(t, a, "F-0003", "F-0003")
	_, c = a.Update(tea.MouseClickMsg{X: x + 2, Y: y, Button: tea.MouseLeft})
	drain(a, c)
	_, c = a.Update(tea.MouseMotionMsg{X: cr.X + 10, Y: cr.Y + 8, Button: tea.MouseLeft})
	drain(a, c)
	if !strings.Contains(a.Status(), "let go to add 2 cart items to") {
		t.Errorf("drag of the marked items: %q", a.Status())
	}
	_, c = a.Update(tea.MouseReleaseMsg{X: cr.X + 10, Y: cr.Y + 8, Button: tea.MouseLeft})
	drain(a, c)
	if got := blank.wiz.draft.Sync().Text; !strings.Contains(got, "$cart_2 = { 6B 72") || !strings.Contains(got, "pe.imphash") {
		t.Errorf("drop of the marked items: %q\n%s", a.Status(), got)
	}
	pressDrain(a, "ctrl+z")
	pressDrain(a, "esc")

	// The button and the menu run the same command.
	x, y = chipAt(t, a, "[+ add to rule]", "[+ add to rule]")
	cartItem(a, 2)
	clickDrain(a, x+1, y, tea.MouseLeft)
	if got := blank.wiz.draft.Sync().Text; !strings.Contains(got, "$cart_2 = { 6B 72") {
		t.Errorf("[+ add to rule]: %q\n%s", a.Status(), got)
	}
	pressDrain(a, "esc")
	x, y = chipAt(t, a, "F-0003", "F-0003")
	a.Update(tea.MouseClickMsg{X: x + 2, Y: y, Button: tea.MouseRight})
	a.Render()
	_, items := a.MenuOpen()
	for _, want := range []string{"Add to the rule shown (the marked items, or this one)", "Clear the cart (ctrl+z undoes it)"} {
		found := false
		for _, it := range items {
			found = found || it == want
		}
		if !found {
			t.Errorf("cart item menu: no %q in %v", want, items)
		}
	}
	pressDrain(a, "esc")

	// w C clears the cart; ctrl+z puts all three back.
	pressDrain(a, "C")
	before := slices.Clone(a.CaseItems())
	pressDrain(a, "w", "C")
	if n := len(a.CartItems()); n != 0 || !strings.Contains(a.Status(), "cart cleared: 3 items out") || !strings.Contains(a.Status(), undoButton) {
		t.Fatalf("w C: %d items (%q)", n, a.Status())
	}
	if len(a.CaseItems()) != 0 { // the items are deleted, not kept as anything
		t.Fatalf("w C left %+v", a.CaseItems())
	}
	pressDrain(a, "ctrl+z")
	if n := len(a.CartItems()); n != 3 || !strings.Contains(a.Status(), "3 items back in the cart") {
		t.Fatalf("ctrl+z after the clear: %d items (%q)", n, a.Status())
	}
	if !slices.EqualFunc(a.CaseItems(), before, func(x, y evidence.CartItem) bool { return x.ID == y.ID && x.Key == y.Key }) {
		t.Fatalf("ctrl+z after the clear: %+v, was %+v", a.CaseItems(), before)
	}
	x, y = chipAt(t, a, "[× clear]", "[× clear]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	if n := len(a.CartItems()); n != 0 {
		t.Errorf("[× clear]: %d items (%q)", n, a.Status())
	}
}
