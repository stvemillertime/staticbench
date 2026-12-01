package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/views"
	wizview "staticbench/internal/tui/views/wizard"
)

// The wizard's tests work the cart's items and the tuning, which are one
// folded row until asked for. They are unfolded here;
// the goldens fold them again to draw the wizard as it opens,
// and TestWizardCartFold covers the row itself.
// unfoldedWizard is how the tests' wizard views open: unfolded. A test
// that draws the wizard as the analyst first sees it folds it on its App.
var unfoldedWizard = wizview.Options{TuneOpen: true}

// cartItem puts the Cart's cursor on cart item f's item: the item the rule's
// item commands (] c, w o, w O, the modifiers) work on, wherever the keys
// are.
func cartItem(a *App, f evidence.CartID) {
	a.CartView().SelectItem(views.CartRef{ID: f})
}

// wizMetaLine is text with the meta field set to lit (as written in a
// rule: a quoted string or a number): its line changed, or a line added
// at the end of the meta section.
func wizMetaLine(text, field, lit string) string {
	ls := strings.Split(text, "\n")
	end := -1
	for i, l := range ls {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, field+" =") {
			ls[i] = "        " + field + " = " + lit
			return strings.Join(ls, "\n")
		}
		if end < 0 && (t == "strings:" || t == "condition:") {
			end = i
		}
	}
	ls = slices.Insert(ls, end, "        "+field+" = "+lit)
	return strings.Join(ls, "\n")
}

// wizRetype types over the wizard's rule text where it is drawn: w e, the
// text changed by f, Esc.
func wizRetype(a *App, f func(text string) string) {
	pressDrain(a, "w", "e")
	ed := a.textEdit.ed
	ed.Set(f(ed.Value()))
	a.textChanged()
	pressDrain(a, "esc")
}

// TestWizardTuneFold: the wizard opens with the tuning as one row; Space
// or a click on it unfolds it, and folds it again. The cart's items are
// the Cart's and never the wizard's. The metadata
// has no list of its own, and no row of variants is drawn for a rule
// with one.
func TestWizardTuneFold(t *testing.T) {
	a, _ := wizHandApp(t, wizview.Options{})
	lines := centerLines(a) // the Cart pane has a CONDITIONS of its own
	if !hasLine(lines, "▸ CONDITION 3 of the cart's 3 items · [feature-anchor] · [show the tuning]") {
		t.Fatalf("no folded tuning row:\n%s", strings.Join(lines, "\n"))
	}
	for _, gone := range []string{"ITEMS · 3", "METADATA", "VARIANTS", "guard [", "] F-0001"} {
		if hasLine(lines, gone) {
			t.Errorf("the folded wizard draws %q:\n%s", gone, strings.Join(lines, "\n"))
		}
	}
	if !hasLine(lines, "  1  rule MAL_Win_") || !hasLine(lines, "[T test] [S save] [P publish] [+ A/B]") {
		t.Errorf("the rule or its buttons are not on the first screen:\n%s", strings.Join(lines, "\n"))
	}
	v := a.WizardView()
	v.SelectRow(wizview.RowTune)
	pressDrain(a, "space")
	if lines = centerLines(a); !v.TuneShown() || !hasLine(lines, "guard [is_pe") || hasLine(lines, "] F-0001") || hasLine(lines, "ITEMS") {
		t.Fatalf("space did not unfold the tuning alone:\n%s", strings.Join(lines, "\n"))
	}
	x, y := chipAt(t, a, "CONDITION ", "[hide it]")
	clickDrain(a, x, y, tea.MouseLeft)
	if v.TuneShown() || hasLine(centerLines(a), "guard [is_pe") {
		t.Fatalf("a click did not fold the tuning:\n%s", strings.Join(plain(a), "\n"))
	}
}

// TestWizardLintFold: the lint is one row that says whether the rule
// compiles, how many findings there are and what the worst is; Space or a
// click on it lists the findings and folds them again; i on the folded
// row types on the line of the finding it names.
func TestWizardLintFold(t *testing.T) {
	a, _ := wizHandApp(t, wizview.Options{})
	count := func(s string) (n int) {
		for _, l := range plain(a) {
			if strings.Contains(l, s) {
				n++
			}
		}
		return n
	}
	const finding = "⚠ line 14: hex pattern could be"
	if !hasLine(plain(a), "▸ LINT ✓ compiles · 1 warning · [show the findings] · "+finding+" written as text") || count("line 14: hex pattern") != 1 {
		t.Fatalf("the lint is not one row:\n%s", strings.Join(plain(a), "\n"))
	}
	v := a.WizardView()
	if !v.SelectRow(wizview.RowLintHead) || v.CursorTarget().Line != 14 {
		t.Fatalf("the lint row's target: %+v", v.CursorTarget())
	}
	pressDrain(a, "space")
	if !v.LintShown() || !hasLine(plain(a), "▾ LINT ✓ compiles (yara-x 1.25.0) · 1 warning · [hide the findings]") || !hasLine(plain(a), "   "+finding) {
		t.Fatalf("space did not list the findings:\n%s", strings.Join(plain(a), "\n"))
	}
	if !v.SelectRow(wizview.RowLint) || v.CursorTarget().Line != 14 {
		t.Fatalf("the finding's row: %+v", v.CursorTarget())
	}
	x, y := chipAt(t, a, "LINT ", "[hide the findings]")
	clickDrain(a, x, y, tea.MouseLeft)
	if v.LintShown() || count("line 14: hex pattern") != 1 {
		t.Fatalf("a click did not fold the lint:\n%s", strings.Join(plain(a), "\n"))
	}
	// i on the folded row: the line of the finding it names.
	v.SelectRow(wizview.RowLintHead)
	pressDrain(a, "i")
	if a.textEdit == nil {
		t.Fatal("i on the lint row did not start typing")
	}
	if line, _ := a.textEdit.ed.Cursor(); line != 14 {
		t.Fatalf("typing starts on line %d, not the finding's", line)
	}
	pressDrain(a, "esc")
}
