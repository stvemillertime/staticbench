package tui

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
)

// wizHandCommands are the rule text's commands: edit the rule text by
// hand, go back to the generated rule, and leave items out of the rule in
// one step.
func wizHandCommands() []Command {
	return []Command{
		{
			ID: "wizard.text", Title: "Wizard: type in the rule text, where it is drawn",
			Bindings: []Binding{{Keys: []string{"w e"}, Title: "Wizard: edit the whole rule text by hand (ctrl+s applies)"}},
			Run:      (*App).cmdWizardText,
		},
		{
			ID: "wizard.unhand", Title: "Wizard: back to the generated rule",
			Bindings: []Binding{{Keys: []string{"w E"}, Short: "Drop the hand-edited text", Title: "Wizard: drop the hand-edited text, generate the rule from the cart again"}},
			Run:      (*App).cmdWizardUnhand,
		},
		{
			ID: "rule.clear", Title: "Clear the rule text (start it over)",
			Bindings: []Binding{{Keys: []string{"w X"}, Short: "Clear the rule text", Title: "Clear the rule text: blank in a rule tab, the cart's rule in the Wizard (ctrl+z undoes it)"}},
			Run:      (*App).cmdRuleClear,
		},
		{
			ID: "wizard.off", Title: "Cart: leave the item out of the rule",
			Bindings: []Binding{{Keys: []string{"w o"}}},
			Run:      (*App).cmdWizardOff,
		},
		{
			ID: "wizard.only", Title: "Cart: use only this item in the rule (every other item out of it)",
			Bindings: []Binding{{Keys: []string{"w O"}}},
			Run:      (*App).cmdWizardOnly,
		},
	}
}

// cmdWizardText is w e: the rule text editor over the current rule, the
// cursor on the rule line under the wizard's cursor.
func (a *App) cmdWizardText(args Args) tea.Cmd {
	if a.inLibrary(args) {
		return a.cmdLibraryEdit(args)
	}
	w, t, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	_ = w
	line := 0
	switch {
	case (t.Row == wizview.RowRule || t.Row == wizview.RowLint || t.Row == wizview.RowLintHead) && t.Line > 0:
		line = t.Line
	case t.Row == wizview.RowTitle:
		line = 1
	}
	if t.Row != wizview.RowRule {
		args.Point = false // a click on a button or a finding names the line, not the column
	}
	var at *views.Point
	if args.Point && line > 0 {
		at = &views.Point{X: args.X, Y: args.Y}
	}
	a.editWizText(a.wizTab(), line, at)
	return nil
}

func (a *App) cmdWizardUnhand(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	if w.draft.Hand == "" {
		a.status = "the rule is generated from the cart already (w e edits its text)"
		return nil
	}
	w.draft.ClearHand()
	w.changed()
	a.status = "back to the generated rule: the cart and the clauses shape it again (name and metadata kept)"
	return nil
}

// cmdRuleClear is rule.clear: the rule text starts
// over. In a rule tab it is the blank rule; in the Wizard it is the rule
// the cart generates, or the blank one when the cart is empty. It is one
// step of the editor's undo, so it asks nothing: the typing goes on, and
// ctrl+z puts the old text back.
func (a *App) cmdRuleClear(args Args) tea.Cmd {
	if a.inLibrary(args) {
		a.status = "clear is for the Wizard's rule: in the Library, select the text (ctrl+a) and delete it"
		return nil
	}
	t := a.wizTab()
	if t == nil || t.wiz.draft == nil {
		a.status = "no rule to clear here (W opens the wizard)"
		return nil
	}
	if !a.ruleOnScreen(t) {
		a.status = noRuleHere
		return nil
	}
	w := &t.wiz
	name := w.draft.Name
	if wizard.CheckName(name) != "" {
		name = t.scratchName
	}
	text, what := wizard.BlankRule(name), "a blank rule"
	var gen *wizard.Draft
	if !t.scratch {
		if t.cartCount() > 0 {
			gen = w.draft.Clone()
			gen.ClearHand()
			text, what = gen.Sync().Text, "the rule generated from the cart"
		} else {
			what = "a blank rule (the cart is empty)"
		}
	}
	if te := a.textEdit; te == nil || te.tab != t {
		a.editWizText(t, 0, nil)
	}
	if a.textEdit == nil || w.ed == nil {
		return nil
	}
	if gen != nil {
		// The text the cart generates, taken over a draft built from the
		// cart: the cart and the clauses go on shaping it.
		w.edBase = gen
	}
	w.ed.Replace(text)
	a.textChanged()
	a.status = "rule text cleared to " + what + " · ctrl+z puts the old text back · Esc when done"
	return nil
}

func (a *App) cmdWizardOff(args Args) tea.Cmd {
	w, f, ok := a.ruleItem(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	if err := w.draft.SetSlot(f, wizard.SlotOff); err != nil {
		a.status = err.Error()
		return nil
	}
	w.changed()
	a.status = fmt.Sprintf("%v left out of the rule (it stays in the cart; ] c brings it back)", f)
	return nil
}

func (a *App) cmdWizardOnly(args Args) tea.Cmd {
	w, f, ok := a.ruleItem(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	n, err := w.draft.Only(f)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	w.changed()
	a.status = fmt.Sprintf("only %v in the rule: %d other item(s) left out (they stay in the cart)", f, n)
	return nil
}

// wizTuneRowHere: the cursor is on the wizard's folded tuning row.
func wizTuneRowHere(a *App, id layout.ID) bool {
	v, ok := a.wizAt(id)
	return ok && v.CursorTarget().Row == wizview.RowTune
}

// wizHandHere: the active draft's text is hand-edited (menus).
func wizHandHere(a *App, _ layout.ID) bool {
	return a.wizTab().wiz.draft != nil && a.wizTab().wiz.draft.Hand != ""
}

// wizItemUsable: the item under the Cart's cursor can take a clause in
// the rule in progress (menus).
func wizItemUsable(a *App, id layout.ID) bool {
	e, why := a.ruleEntry(Args{Panel: id})
	return why == "" && e.Why == ""
}

// wizItemIn: that item is in the rule (menus).
func wizItemIn(a *App, id layout.ID) bool {
	e, why := a.ruleEntry(Args{Panel: id})
	return why == "" && e.Why == "" && e.Used()
}
