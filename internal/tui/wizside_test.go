package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// wizSideApp is the wizard with a finished test in a terminal w wide.
func wizSideApp(t *testing.T, w int, o ...wizview.Options) *App {
	t.Helper()
	a := newEvidenceApp(t, fixtureSample(), w, 48, nil)
	if len(o) > 0 {
		a.wizOpts = o[0]
	}
	withCases(t, a)
	a.wizHome = &wizhome.Home{Author: "sm"}
	a.wizTester = &fakeTester{}
	wizardCart(t, a)
	pressDrain(a, "W", "T")
	return a
}

// TestWizardSideBySide: in a panel 120 columns wide or wider the test is
// drawn beside the rule, under the row with the name and
// the buttons; narrower, it is under the rule as before. h and l move the
// cursor between the columns, a click lands in the column it is made in,
// and each column scrolls by itself.
func TestWizardSideBySide(t *testing.T) {
	both := func(lines []string) bool {
		for _, l := range lines {
			if strings.Contains(l, "▸ CONDITION") && strings.Contains(l, "│TEST · [T run test]") {
				return true
			}
		}
		return false
	}
	a := wizSideApp(t, 118, wizview.Options{}) // the page has the window's width: under 120, one column
	if lines := plain(a); both(lines) || !hasLine(lines, "TEST · [T run test]") {
		t.Fatalf("a narrow panel draws two columns:\n%s", strings.Join(lines, "\n"))
	}
	a = wizSideApp(t, 260, wizview.Options{})
	lines := plain(a)
	if !both(lines) {
		t.Fatalf("a wide panel does not draw the test beside the rule:\n%s", strings.Join(lines, "\n"))
	}
	for _, want := range []string{"[T test] [S save] [P publish] [+ A/B]", "│ goals     fp_files == 0", "│ verdict", "  1  rule MAL_Win_"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	v := a.WizardView()
	v.SelectRow(wizview.RowTune)
	pressDrain(a, "l")
	if got := v.CursorTarget().Row; got != wizview.RowTest {
		t.Fatalf("l put the cursor on row kind %d, not the test's first row", got)
	}
	pressDrain(a, "j", "h")
	if got := v.CursorTarget().Row; got != wizview.RowTune {
		t.Fatalf("h put the cursor on row kind %d, not back on the condition row", got)
	}
	pressDrain(a, "l")
	if got := v.CursorTarget(); got.Row != wizview.RowSpec || got.Field != "goals" {
		t.Fatalf("l did not go back to the row the cursor left: %+v", got)
	}
	// A click on the right column is a click on the test.
	pressDrain(a, "h")
	x, y := chipAt(t, a, "│ goals", "goals")
	clickDrain(a, x, y, tea.MouseLeft)
	if got := v.CursorTarget(); got.Row != wizview.RowSpec || got.Field != "goals" {
		t.Fatalf("a click on the goals row gave %+v", got)
	}
	// And one on the rule's text types there.
	x, y = chipAt(t, a, "  1  rule MAL_", "rule MAL_")
	clickDrain(a, x, y, tea.MouseLeft)
	if a.textEdit == nil {
		t.Fatal("a click on the rule's first line did not start typing")
	}
	if lines := plain(a); !both(lines) && !hasLine(lines, "│TEST · [T run test]") {
		t.Fatalf("typing in the rule lost the test's column:\n%s", strings.Join(lines, "\n"))
	}
	pressDrain(a, "esc")
	// The right column scrolls and the left stays (a short terminal, so
	// that neither column fits).
	a.Update(tea.WindowSizeMsg{Width: 260, Height: 20})
	a.Render()
	v.SelectRow(wizview.RowTest)
	_, _, total := v.ScrollPos()
	v.Bottom()
	if top, vis, n := v.ScrollPos(); n != total || top == 0 || top != n-vis {
		t.Fatalf("the test's column is at %d of %d rows (%d shown)", top, n, vis)
	}
	if !hasLine(plain(a), "  1  rule MAL_Win_") {
		t.Fatalf("scrolling the test moved the rule:\n%s", strings.Join(plain(a), "\n"))
	}
	// The wheel scrolls the column it is over: the cursor is in the test's
	// column, the wheel over the rule.
	x, y = chipAt(t, a, "  1  rule MAL_", "rule MAL_")
	a.Update(tea.MouseWheelMsg(tea.Mouse{X: x, Y: y, Button: tea.MouseWheelDown}))
	if got := v.CursorTarget().Row; hasLine(plain(a), "  1  rule MAL_Win_") || (got != wizview.RowHit && got != wizview.RowStat) {
		t.Fatalf("the wheel over the rule did not scroll it alone (cursor on row kind %d):\n%s", got, strings.Join(plain(a), "\n"))
	}
	if !hasLine(plain(a), "[T test] [S save] [P publish] [+ A/B]") {
		t.Fatalf("the row of buttons scrolled away:\n%s", strings.Join(plain(a), "\n"))
	}
	// Narrowed, it is one column again.
	a.Update(tea.WindowSizeMsg{Width: 118, Height: 48})
	v.Top()
	if lines := plain(a); both(lines) || !hasLine(lines, "RULE · ") {
		t.Fatalf("a narrowed panel still draws two columns:\n%s", strings.Join(lines, "\n"))
	}
}

// TestGoldenWizardSide: the zoomed wizard with a finished test's report.
// At 160 columns the test is beside the rule; at 98 it is under it.
func TestGoldenWizardSide(t *testing.T) {
	goldenEvidence(t, "wizardside", func(a *App) {
		a.wizOpts = wizview.Options{} // drawn as the wizard opens: the cart is one row
		withCases(t, a)
		a.wizHome = &wizhome.Home{Author: "sm"}
		a.wizTester = &fakeTester{}
		wizardCart(t, a)
		pressDrain(a, "W", "T", "z")
		a.Render()
	})
}
