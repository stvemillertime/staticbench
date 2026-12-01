package bench

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestBudgetTextSelect: text selection draws over the
// finished frame, so a key or a mouse move while every row of a panel is
// selected still redraws inside the keystroke budget.
func TestBudgetTextSelect(t *testing.T) {
	budgetTest(t)
	s := cartItemsApp(t)
	key := func(r rune, mod tea.KeyMod) tea.KeyPressMsg {
		k := tea.KeyPressMsg{Code: r, Mod: mod}
		if mod == 0 {
			k.Text = string(r)
		}
		return k
	}
	s.App.Update(key('t', tea.ModCtrl))
	s.App.Update(key('a', 0)) // every row of the panel
	_ = s.App.View()
	if !s.App.Selecting() {
		t.Fatal("ctrl+t did not start a text selection")
	}
	up := false
	got := p95(t, 500, func() error {
		k := key('j', 0)
		if up = !up; up {
			k = key('k', 0)
		}
		s.App.Update(k)
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "KeystrokeTextSelect", got, keystrokeBudget)
	s.App.Update(keyEsc)

	// A drag across the screen.
	s.App.Update(tea.MouseClickMsg{X: 40, Y: 8, Button: tea.MouseLeft, Mod: tea.ModAlt})
	y := 8
	got = p95(t, 500, func() error {
		y = 8 + (y-7)%12
		s.App.Update(tea.MouseMotionMsg{X: 60, Y: y, Button: tea.MouseLeft, Mod: tea.ModAlt})
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "DragTextSelect", got, keystrokeBudget)
	if !s.App.Selecting() {
		t.Fatal("the drag did not start a text selection")
	}
	s.App.Update(tea.MouseReleaseMsg{X: 60, Y: y, Button: tea.MouseLeft})
}
