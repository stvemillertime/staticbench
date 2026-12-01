package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	rulesview "staticbench/internal/tui/views/rules"
	"staticbench/internal/tui/views/ruletext"
	setview "staticbench/internal/tui/views/settings"
	wizview "staticbench/internal/tui/views/wizard"
)

// Rule text is typed into where it is drawn. The
// analyst, on the wizard: "Why can I not edit directly in that view? I
// dont like a separate pop up editor." The editor that opened over the
// screen is gone: i, Enter or a click on the rule text of the Wizard or
// of the Library's drawer starts typing there, the status line's mode
// reads EDIT, and Esc goes back to the keys with the text kept. Every
// key changes the rule at once: the wizard's draft takes the text as it
// is (wizard.Draft.SetHandText) and the lint follows it; there is no
// apply step and nothing to discard.

// textEdit is rule text being typed into.
type textEdit struct {
	panel layout.ID
	ed    *ruletext.Editor
	// tab is the wizard's tab; nil for the Library's drawer or a prompt.
	tab *sampleTab
	// prompt is the agent prompt typed into in Settings' drawer.
	prompt string
	ver    uint64 // the editor's version the owner last took
	// drag: the left button went down on the text and is held, so a
	// drag selects in the editor, not on the screen.
	drag bool
}

// textPressed is after a left press at (x, y): a press on the text being
// typed in (it placed the cursor there) makes a drag select in it.
func (a *App) textPressed(m tea.Mouse) {
	te := a.textEdit
	if te == nil || m.Button != tea.MouseLeft || m.Mod.Contains(tea.ModAlt) {
		return
	}
	_, ok := a.textAt(te, m.X, m.Y, true)
	te.drag = ok
}

// textDrag is the mouse moved to m with the button held after a press on
// the text: the editor's selection runs from the press to m.
func (a *App) textDrag(m tea.Mouse) bool {
	te := a.textEdit
	if te == nil || !te.drag || m.Button != tea.MouseLeft {
		return false
	}
	if move, ok := a.textAt(te, m.X, m.Y, false); ok {
		move()
		a.textChanged()
	}
	return true
}

// textAt is the cell (x, y) of the screen as a place in te's text: the
// move that drags the editor's cursor there. strict wants (x, y) on the
// text itself; otherwise a place above, below or beside it is the
// nearest line.
func (a *App) textAt(te *textEdit, x, y int, strict bool) (func(), bool) {
	r, ok := a.layout.Rect(te.panel)
	if !ok {
		return nil, false
	}
	top := a.bodyTop(te.panel)
	p := views.Point{X: x - r.X - 1, Y: y - r.Y - top}
	if strict && (p.X < 0 || p.X > r.W-3 || p.Y < 0 || p.Y > r.H-2-top) {
		return nil, false
	}
	p = a.partPoint(te.panel, p) // on the Rules page, in the part typed in
	switch v := a.panels[te.panel].view().(type) {
	case *wizview.View:
		if strict && v.Hit(p) != views.ZoneWizText {
			return nil, false
		}
		line, sub, col, ok := v.EditAt(p)
		return func() { te.ed.DragLineRow(line, sub, col) }, ok
	case *setview.View:
		if strict && !v.InDrawerText(p) {
			return nil, false
		}
		tx, ty := v.DrawerText(p)
		ty = min(max(ty, -1), v.DrawerRows())
		return func() { te.ed.Drag(tx, ty) }, true
	case *libview.View:
		if strict {
			if z, _ := v.DrawerHit(p); z != views.ZoneLibText {
				return nil, false
			}
		}
		tx, ty := v.DrawerText(p)
		ty = min(max(ty, -1), v.DrawerRows())
		return func() { te.ed.Drag(tx, ty) }, true
	}
	return nil, false
}

// editWizText starts typing in t's wizard: on a rule line (from 1; 0
// keeps the cursor where it was), and at a point of the view when the
// mouse chose the place.
func (a *App) editWizText(t *sampleTab, line int, at *views.Point) {
	if t == nil || t.wiz.draft == nil {
		return
	}
	w := &t.wiz
	a.keys.Reset()
	a.menu, a.palette, a.wizEdit = nil, nil, nil
	// The rule as it is now (the view's rendering may be a change behind).
	if text := w.draft.Sync().Text; w.ed == nil || w.ed.Value() != text {
		w.ed = ruletext.New(text)
	}
	if line > 0 {
		w.ed.SetCursor(line)
		if at != nil {
			w.ed.ClickLine(line, at.X)
		}
	}
	// The draft the typing starts from: each key gives the rule that
	// draft becomes with the text as it then is (wizard.Draft.WithText).
	w.edBase = w.draft.Clone()
	if a.rulesView != nil {
		a.rulesView.SetFocus(rulesview.Rule) // the keys are the rule's
	}
	a.textEdit = &textEdit{panel: PanelCenter, ed: w.ed, tab: t, ver: w.ed.Ver()}
	a.focus = PanelCenter
	w.viewVer++
	a.status = "typing in the rule · Esc when done · ctrl+s saves the draft"
}

// endTextEdit goes back to the keys. The text is the rule's already.
func (a *App) endTextEdit() {
	te := a.textEdit
	if te == nil {
		return
	}
	a.textEdit = nil
	if te.prompt != "" {
		a.set.ver++
		return
	}
	if te.tab == nil {
		a.lib.ver++
		return
	}
	w := &te.tab.wiz
	w.viewVer++
	// The fields the wizard keeps (date, version, status) and the
	// required ones go back into a text that left them out, now that the
	// typing is done: adding them under the cursor would move the text
	// being typed.
	if d := w.draft; d != nil && d.Hand != "" && d.HandErr == "" {
		if before := d.Hand; d.SetHand(before) == nil && d.Hand != before {
			w.changed()
		}
	}
}

// textChanged gives the text to its owner after a key or a paste.
func (a *App) textChanged() {
	te := a.textEdit
	if te == nil {
		return
	}
	if te.prompt != "" {
		a.set.ver++ // the drawer and the row's * are drawn from the editor
		te.ver = te.ed.Ver()
		return
	}
	if te.tab == nil {
		a.lib.ver++ // the drawer is drawn from the editor
		te.ver = te.ed.Ver()
		return
	}
	w := &te.tab.wiz
	w.viewVer++ // the cursor moved
	if te.ed.Ver() == te.ver || w.draft == nil {
		return
	}
	te.ver = te.ed.Ver()
	// A name or a metadata value typed into a rule built from the cart
	// leaves it built from the cart; any other change makes the text
	// the rule.
	*w.draft = *w.edBase.WithText(te.ed.Value())
	w.saved, w.saveErr = "", false
	w.changed()
}

func (a *App) textEditKey(m tea.KeyPressMsg) tea.Cmd {
	te := a.textEdit
	switch m.String() {
	case "esc":
		if te.ed.HasSelection() { // the first Esc drops the selection
			te.ed.Unselect()
			a.textChanged()
			return nil
		}
		a.endTextEdit()
		a.status = "rule text kept · i types in it again"
		if te.prompt != "" {
			a.status = "prompt text kept · q v saves it · q e types in it again"
		}
		return nil
	case "ctrl+s":
		if te.prompt != "" {
			return a.promptSave(te.prompt)
		}
		if te.tab == nil {
			return a.Run("library.save", Args{Panel: te.panel})
		}
		// The save waits for the lint of the text as it now is.
		a.endTextEdit()
		te.tab.wiz.saveAfterLint = true
		a.status = "saving the draft once the rule is checked…"
		return nil
	case "ctrl+x", "ctrl+t", "alt+c":
		return a.textCopy(te, m.String() == "ctrl+x")
	case "ctrl+z":
		if !te.ed.Undo() {
			a.status = "nothing to undo"
			return nil
		}
		a.textChanged()
		a.status = "undone · ctrl+y redoes it"
		return nil
	case "ctrl+y":
		if !te.ed.Redo() {
			a.status = "nothing to redo"
			return nil
		}
		a.textChanged()
		a.status = "redone"
		return nil
	}
	page := 10
	if r, ok := a.layout.Rect(te.panel); ok {
		page = max(r.H/2, 1)
	}
	te.ed.Key(m, page)
	a.textChanged()
	return nil
}

// textCopy puts the editor's selection on the clipboard (ctrl+t, or
// alt+c where the terminal sends it) and, for ctrl+x, takes it out of
// the text. ctrl+c is not it: it quits from everywhere.
func (a *App) textCopy(te *textEdit, cut bool) tea.Cmd {
	s := te.ed.Selection()
	if s == "" {
		a.status = "nothing selected · shift+arrows or a drag select, ctrl+a selects all"
		return nil
	}
	a.copied = strings.Split(s, "\n")
	a.status = copiedStatus(a.copied)
	if cut {
		te.ed.Cut()
		a.textChanged()
		a.status = "cut" + strings.TrimPrefix(a.status, "copied") + " · ctrl+z puts it back"
	}
	return a.clip(s)
}

// TextEditing is the rule text being typed into, if any (tests and the
// gate). A change made to it is taken with the next key.
func (a *App) TextEditing() (*ruletext.Editor, bool) {
	if a.textEdit == nil {
		return nil, false
	}
	return a.textEdit.ed, true
}
