package tui

import (
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/publish"
	"staticbench/internal/tui/layout"
)

// Undo: each sample tab keeps the last three kinds of thing
// that take something away, newest last, so ctrl+z puts them back:
//
//   - an item taken out of the cart (c or D on it): it comes back as it was,
//     with its own ID, at its place in the list; a cleared cart (w C) is
//     one step that puts every item back;
//   - a draft discarded (g D twice in the Library): its rule file, test
//     and A/B history are written back exactly (publish.RestoreDraft, the
//     bytes kept in memory at the discard, through fsutil on an os.Root of
//     drafts), off the UI goroutine.
//
// Ways to reach it: ctrl+z; the status line's [ctrl+z undo] right after
// the action; "Undo …" in every right-click menu's PANEL column; the
// palette. While rule text is typed, ctrl+z is the editor's own undo.
// The stack lives as long as the tab; nothing of it is saved.

// undoKeep is how many undos a tab keeps.
const undoKeep = 20

// undoButton is the status line's button after an undoable action.
const undoButton = "[ctrl+z undo]"

type undoKind int

const (
	undoCart    undoKind = iota // a cart item taken out
	undoDraft                   // a discarded draft
	undoRule                    // a closed rule in progress (rules.go)
	undoCartAll                 // a cleared cart (cartadd.go)
)

// undoEntry is one thing to put back.
type undoEntry struct {
	kind  undoKind
	label string // "take-out of F-0002"
	// undoCart: the item as it was and its index.
	item  evidence.CartItem
	at    int
	draft *publish.Discarded
	rule  *closedRule
	cart  []cartWas // undoCartAll: every item the clear took out
}

func undoCommands() []Command {
	return []Command{{
		ID: "undo", Title: "Undo the last cart take-out or clear, draft discard or rule close in this tab",
		Bindings: []Binding{{Keys: []string{"ctrl+z"}, Short: "Undo"}},
		Run:      (*App).cmdUndo,
	}}
}

// pushUndo adds e to t's stack, and says on the status line (with its
// button) how to undo it.
func (a *App) pushUndo(t *sampleTab, e undoEntry) {
	if t == nil {
		return
	}
	t.undo = append(t.undo, e)
	if n := len(t.undo); n > undoKeep {
		t.undo = slices.Delete(t.undo, 0, n-undoKeep)
	}
	a.status += " · " + undoButton
	a.undoStatus = a.status
}

// hasUndo shows the menus' Undo item: only while the tab has something
// to put back, so a menu is no longer for it the rest of the time.
func hasUndo(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && len(a.undo) > 0
}

// undoTitle is the menu item's title: what ctrl+z would put back.
func (a *App) undoTitle() string {
	if a.sampleTab == nil || len(a.undo) == 0 {
		return "Undo"
	}
	return "Undo: " + a.undo[len(a.undo)-1].label
}

func (a *App) cmdUndo(Args) tea.Cmd {
	t := a.sampleTab
	if t == nil || len(t.undo) == 0 {
		a.status = "nothing to undo in this tab (ctrl+z undoes a cart take-out or clear, a draft discard or a rule close)"
		return nil
	}
	e := t.undo[len(t.undo)-1]
	t.undo = t.undo[:len(t.undo)-1]
	switch e.kind {
	case undoCart:
		c := t.cs.kase
		if c == nil {
			a.status = "undo: this tab's case is not open"
			return nil
		}
		if !c.Restore(e.item, e.at, a.now()) {
			a.status = fmt.Sprintf("undo: %v is there already", e.item.ID)
			return nil
		}
		a.status = fmt.Sprintf("%v back in the cart (undo)", e.item.ID)
		a.caseChanged(t)
		return nil
	case undoRule:
		a.reopenRule(e.rule)
		return nil
	case undoCartAll:
		if t.cs.kase == nil {
			a.status = "undo: this tab's case is not open"
			return nil
		}
		a.undoCartClear(t, e.cart)
		return nil
	case undoDraft:
		pub := a.publisher
		if pub == nil {
			a.status = "undo: no rule sets"
			return nil
		}
		d := e.draft
		a.libBusy(d.Rule, "putting the draft back…")
		return func() tea.Msg {
			err := pub.RestoreDraft(d)
			m := libActMsg{Rule: d.Rule, Text: "restored drafts/" + d.Rel + " as it was (undo)", Err: err}
			if err != nil {
				m.undoTab, m.undoAgain = t, &e // kept: the analyst can try again
			}
			return m
		}
	}
	return nil
}
