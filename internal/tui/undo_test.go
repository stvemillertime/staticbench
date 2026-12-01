package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
)

// statusButton is the status line's undo button's middle cell.
func statusButton(t *testing.T, a *App) (x, y int) {
	t.Helper()
	a.Render()
	line := plain(a)[a.h-1]
	i := strings.Index(line, undoButton)
	if i < 0 || a.undoBt.x1 == 0 {
		t.Fatalf("no %s on the status line: %q", undoButton, line)
	}
	x = len([]rune(line[:i])) + 3
	if x < a.undoBt.x0 || x >= a.undoBt.x1 {
		t.Fatalf("button drawn at %d, recorded at %+v", x, a.undoBt)
	}
	return x, a.h - 1
}

// TestUndoCart: c or D takes a cart item out and ctrl+z puts it back
// with its ID at its place; a click on the status line's [ctrl+z undo]
// does the same; the right-click menu's Undo names what it puts back and
// runs it; each tab has its own stack; an empty stack says so.
func TestUndoCart(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	pressDrain(a, "ctrl+z")
	if !strings.HasPrefix(a.status, "nothing to undo in this tab") {
		t.Fatalf("empty stack: %q", a.status)
	}
	// Three cart items in Hex: bytes 0x500, 0x510, 0x520.
	pressDrain(a, "ctrl+w", "h", "ctrl+w", "l", ":", "0", "x", "5", "0", "0", "enter", "c")
	pressDrain(a, ":", "0", "x", "5", "1", "0", "enter", "c")
	pressDrain(a, ":", "0", "x", "5", "2", "0", "enter", "c")
	if len(a.CaseItems()) != 3 {
		t.Fatalf("%d items", len(a.CaseItems()))
	}
	before := slices.Clone(a.CaseItems())
	// D on the middle one.
	press(a, ":", "0", "x", "5", "1", "0", "enter")
	pressDrain(a, "D")
	if len(a.CaseItems()) != 2 || !strings.Contains(a.status, "F-0002 out of the cart") || !strings.HasSuffix(a.status, undoButton) {
		t.Fatalf("D: %d items, %q", len(a.CaseItems()), a.status)
	}
	statusButton(t, a)
	if _, text := hoverOn(t, a, undoButton, a.h-1); !strings.Contains(text, "Puts back what was just taken away") {
		t.Errorf("hover on the button: %q", text)
	}
	pressDrain(a, "ctrl+z")
	if got := a.CaseItems(); len(got) != 3 || got[1].ID != 2 || got[1].Span == nil || got[1].Span.Offset != 0x510 || !slices.EqualFunc(got, before, func(x, y evidence.CartItem) bool { return x.ID == y.ID }) {
		t.Fatalf("undo: %+v", got)
	}
	if !strings.HasPrefix(a.status, "F-0002 back in the cart") {
		t.Errorf("status %q", a.status)
	}
	a.Render()
	if strings.Contains(plain(a)[a.h-1], undoButton) || a.undoBt.x1 != 0 {
		t.Error("the button outlived its action")
	}

	// c on a cart item takes it out too; the status line's button undoes it.
	press(a, ":", "0", "x", "5", "0", "0", "enter")
	pressDrain(a, "c")
	if _, ok := a.cs.kase.Item(1); ok || len(a.CaseItems()) != 2 || !strings.Contains(a.status, "out of the cart") {
		t.Fatalf("take-out: %d items, %q", len(a.CaseItems()), a.status)
	}
	x, y := statusButton(t, a)
	clickDrain(a, x, y, tea.MouseLeft)
	if got := a.CaseItems(); len(got) != 3 || got[0].ID != 1 || !strings.HasPrefix(a.status, "F-0001 back in the cart") {
		t.Fatalf("click undo: %+v %q", got, a.status)
	}

	// The menu: shown only with something to undo, named after it.
	cr, _ := a.layout.Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: cr.X + 12, Y: cr.Y + 4, Button: tea.MouseRight})
	a.Render()
	if a.menu == nil || slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "undo" }) {
		t.Fatal("Undo in the menu with nothing to undo")
	}
	press(a, "esc", ":", "0", "x", "5", "0", "0", "enter")
	pressDrain(a, "D")
	if len(a.undo) != 1 {
		t.Fatalf("D on F-0001: %q", a.status)
	}
	a.Update(tea.MouseClickMsg{X: cr.X + 12, Y: cr.Y + 4, Button: tea.MouseRight})
	a.Render()
	i := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "undo" })
	if i < 0 || a.menu.items[i].title != "Undo: take-out of F-0001" {
		t.Fatalf("menu has no undo item (%d items)", len(a.menu.items))
	}
	if !hasLine(plain(a), "Undo: take-out of F-0001") {
		t.Error("the menu does not draw it")
	}
	r := a.menu.items[i].rect
	clickDrain(a, r.X+2, r.Y, tea.MouseLeft)
	if _, ok := a.cs.kase.Item(1); !ok {
		t.Fatalf("menu undo: %q", a.status)
	}

	// Another tab has its own (empty) stack.
	press(a, ":", "0", "x", "5", "0", "0", "enter")
	pressDrain(a, "D")
	if len(a.undo) != 1 {
		t.Fatalf("stack %d", len(a.undo))
	}
	other := a.sampleTab
	a.sampleTab = &sampleTab{}
	a.cmdUndo(Args{})
	if !strings.HasPrefix(a.status, "nothing to undo") {
		t.Errorf("other tab: %q", a.status)
	}
	a.sampleTab = other
	// The palette has it.
	if c, ok := a.reg.Get("undo"); !ok || !strings.Contains(c.Title, "Undo the last cart take-out") {
		t.Error("no undo command")
	}
}

// TestUndoDiscard: g D twice discards a draft, the status line offers
// the undo, and ctrl+z restores it (off the UI goroutine) so the Library
// lists it again; a failed restore keeps the undo for another try.
func TestUndoDiscard(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	pub := &fakePublisher{fp: &fakeProber{}, entries: libEntries(a.buf.ID, a.buf.ID)}
	a.publisher = pub
	pressDrain(a, "L")
	a.LibraryView().SelectRule("MAL_Mac_Echo")
	pressDrain(a, "g", "U")
	pressDrain(a, "g", "U")
	a.LibraryView().SelectRule("MAL_Mac_Echo")
	pressDrain(a, "g", "D")
	if !strings.Contains(a.status, "ctrl+z puts it back") {
		t.Fatalf("first g D: %q", a.status)
	}
	pressDrain(a, "g", "D")
	if !slices.Equal(pub.discards, []string{"MAL_Mac_Echo"}) || !strings.HasSuffix(a.status, undoButton) || a.LibraryView().SelectRule("MAL_Mac_Echo") {
		t.Fatalf("discard: %v %q", pub.discards, a.status)
	}
	statusButton(t, a)

	pub.restoreErr = errors.New("drafts/x/MAL_Mac_Echo.yar exists again: not restored")
	pressDrain(a, "ctrl+z")
	if !strings.Contains(a.status, "exists again") || len(a.undo) != 1 {
		t.Fatalf("failed restore: %q, stack %d", a.status, len(a.undo))
	}
	pub.restoreErr = nil
	pressDrain(a, "ctrl+z")
	if !slices.Equal(pub.restores, []string{"MAL_Mac_Echo"}) || !strings.HasPrefix(a.status, "restored drafts/x/MAL_Mac_Echo.yar") || len(a.undo) != 0 {
		t.Fatalf("restore: %v %q", pub.restores, a.status)
	}
	if !a.LibraryView().SelectRule("MAL_Mac_Echo") {
		t.Error("the Library does not list the restored draft")
	}
}
