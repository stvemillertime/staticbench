package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/memgate"
	"staticbench/internal/storage"
	"staticbench/internal/theme"
)

// The open gate: the Queue's memory gate on the open of
// a tab. A tab keeps what its open cost (the stores, the views' models)
// while it is open, so a file whose estimate (memgate.Estimate, about
// what a triage of it peaks at), with the estimates of the tabs open and
// parked, would pass the budget is not opened at once. Its mapping is
// held (a mapping costs no heap) and the status line says what it would
// cost, with a button. Ways to open it anyway: ctrl+w O; the status
// line's [ctrl+w O open anyway]; the palette. Another open lets it go.
//
// The budget is ui.toml's [limits] memory_mb when it is set, else
// openBudgetDefault.

// openBudgetDefault is the open gate's budget with no memory_mb: four
// times the Queue's, since a tab is one file the analyst picked, not a
// folder's worth at once.
const openBudgetDefault = 4 * memgate.DefaultBudget

// openButton is the status line's button while an open is held.
const openButton = "[ctrl+w O open anyway]"

func openGateCommands() []Command {
	return []Command{{
		ID: "open-anyway", Title: "Open anyway: the file the memory gate held back (ui.toml [limits] memory_mb)",
		Bindings: []Binding{{Keys: []string{"ctrl+w O"}, Short: "Open anyway"}},
		Run:      (*App).cmdOpenAnyway,
	}}
}

// openBudget is the open gate's budget in bytes.
func (a *App) openBudget() int64 {
	if n := a.set.ui.MemoryLimit(); n > 0 {
		return n
	}
	return openBudgetDefault
}

// openCost is what the tabs open and parked are estimated to hold, and
// what opening a file of size bytes would add.
func (a *App) openCost(size int64) (held, add int64) {
	for _, t := range a.allTabs() {
		if t.buf != nil {
			held += memgate.Estimate(t.buf.Size)
		}
	}
	return held, memgate.Estimate(size)
}

// gateOpen holds m when it would pass the budget: the status line says
// so, with its button. held is false when m may open now. Either way an
// earlier held open is let go: cmd closes its mapping.
func (a *App) gateOpen(m sampleOpenedMsg, name string) (cmd tea.Cmd, held bool) {
	if m.anyway || m.buf == nil {
		return nil, false
	}
	have, add := a.openCost(m.buf.Size)
	budget := a.openBudget()
	if have+add <= budget {
		return a.dropHeldOpen(), false // another open lets a held one go
	}
	cmd = a.dropHeldOpen()
	a.heldOpen = &m
	what := "with the tabs open"
	if have == 0 {
		what = "alone"
	}
	a.status = fmt.Sprintf("%s (%s) may take about %s %s, over the %s memory budget ([limits] memory_mb) · %s",
		name, storage.Human(m.buf.Size), storage.Human(have+add), what, storage.Human(budget), openButton)
	a.heldStatus = a.status
	return cmd, true
}

// dropHeldOpen lets the held open go: its mapping closes off the UI
// goroutine.
func (a *App) dropHeldOpen() tea.Cmd {
	h := a.heldOpen
	a.heldOpen, a.heldStatus = nil, ""
	if h == nil || h.buf == nil {
		return nil
	}
	buf := h.buf
	return func() tea.Msg { _ = buf.Close(); return nil }
}

func (a *App) cmdOpenAnyway(Args) tea.Cmd {
	h := a.heldOpen
	if h == nil {
		a.status = "nothing is held back: the memory gate holds a file whose open would pass [limits] memory_mb, and ctrl+w O opens it"
		return nil
	}
	a.heldOpen, a.heldStatus = nil, ""
	m := *h
	m.anyway = true
	return a.applyOpened(m)
}

// heldName is how the status line names a held open.
func heldName(m sampleOpenedMsg, short string) string {
	if m.file {
		return filepath.Base(m.path)
	}
	return short
}

// statusButton is the button the status line draws now, if any: the
// open gate's while its status is shown, else undo's.
func (a *App) statusButton() (label string, on bool) {
	switch {
	case a.status == "":
		return "", false
	case a.heldOpen != nil && a.status == a.heldStatus:
		return openButton, true
	case a.status == a.undoStatus && a.sampleTab != nil && len(a.undo) > 0:
		return undoButton, true
	}
	return "", false
}

// buttonSpan finds label in the status line's text (already cut to the
// screen) and returns the text around it; ok is false when it is cut off.
func buttonSpan(rest, label string) (before, after string, ok bool) {
	i := strings.LastIndex(rest, label)
	if i < 0 {
		return rest, "", false
	}
	return rest[:i], rest[i+len(label):], true
}

// statusRest draws the status line's text after the mode tag, with its
// button (statusButton) in the button role, and records the button's
// columns: undoBt for undo, openBt for the open gate.
func (a *App) statusRest(x0 int, rest string) string {
	a.undoBt, a.openBt = tabSpan{}, tabSpan{}
	label, on := a.statusButton()
	if !on {
		return a.tk.RenderEsc(theme.Status, rest)
	}
	before, after, ok := buttonSpan(rest, label)
	if !ok {
		return a.tk.RenderEsc(theme.Status, rest)
	}
	x := x0 + ansi.StringWidth(before)
	sp := tabSpan{x, x + ansi.StringWidth(label)}
	if label == openButton {
		a.openBt = sp
	} else {
		a.undoBt = sp
	}
	return a.tk.RenderEsc(theme.Status, before) + a.tk.Render(theme.Button, label) + a.tk.RenderEsc(theme.Status, after)
}
