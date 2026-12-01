package rules

import (
	"strings"
	"testing"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
)

// TestNoCartPart: the cart is the
// Evidence panel's, so the page has no cart rows, the list starts at its
// first row, and the cart is not one of its parts.
func TestNoCartPart(t *testing.T) {
	lib := libview.New(func() libview.State { return libview.State{} })
	v := New(func() Parts { return Parts{Lib: lib} })
	out := v.Render(views.Context{W: 80, H: 20, Tokens: theme.Resolve(theme.MonoTheme())})
	if top, n := v.Span(Cart); top != 0 || n != 0 {
		t.Errorf("the cart has rows %d+%d", top, n)
	}
	if v.Top(List) != 0 || strings.Contains(out, "CART") || strings.HasPrefix(out, "\n") {
		t.Errorf("the list starts at row %d:\n%s", v.Top(List), out)
	}
	v.SetFocus(Cart)
	if v.Focus() != List || v.Next(1) != List || len(v.Order()) != 1 {
		t.Errorf("focus %s, next %s, order %v", v.Focus(), v.Next(1), v.Order())
	}
	if part, at, pt := v.At(views.Point{X: 3, Y: 0}); part != List || at != views.View(lib) || pt.Y != 0 {
		t.Errorf("row 0 is the %s's, at %+v", part, pt)
	}
}
