package tui

import (
	"strings"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// Folded and hidden side panels. On a screen
// narrower than the minimum workbench, and beside the Rules and Queue
// pages at any width, the panels beside the center fold to a one-column
// strip, so the center keeps the width: at 80×24 the views got 30
// columns. The focused panel is never folded, so a click on a strip
// or ctrl+w h/l opens it (and folds the center's other neighbour);
// focusing the center folds them again.
//
// On the Rules page the Evidence panel is the Cart pane (cartpane.go):
// it is never folded, at any width.
//
// A page a side panel has nothing to say about does not show the panel
// at all: Settings hides both, and Status hides
// the Evidence panel. A hidden panel has no strip, no cell to click and
// no place in the focus's round. On the Status page the Inspector panel
// is the Detail pane (statuspane.go): never folded, at any width.

// foldBelow is the width under which the side panels fold: the minimum
// workbench.
const foldBelow = 98

// appPage reports a page the side panels fold beside at any width: Rules
// and Queue, the app's own, which are not about the sample.
func (a *App) appPage() bool {
	switch a.pageCmd() {
	case "library.open", "queue.open":
		return true
	}
	return false
}

// hidesPanel reports whether the page showing hides side panel id.
func (a *App) hidesPanel(id layout.ID) bool {
	switch a.pageCmd() {
	case "settings.open":
		return id != PanelCenter
	case "status.page":
		return id == PanelEvidence
	}
	return false
}

// fitFolds folds and hides what should be folded and hidden now.
func (a *App) fitFolds() {
	if a.layout == nil {
		return
	}
	moved := a.fitCart() // the Evidence panel is the Cart pane, or is itself again
	if a.fitDetail() {   // the Inspector panel is the Detail pane, or is itself again
		moved = true
	}
	var ids, hidden []layout.ID
	if a.layout.Zoomed() == "" {
		if _, ok := a.layout.Rect(PanelCenter); ok {
			fold := a.w < foldBelow || a.appPage()
			for _, id := range a.layout.Panels() {
				switch {
				case id == PanelCenter:
				case a.hidesPanel(id):
					hidden = append(hidden, id)
					if a.focus == id {
						a.focus = PanelCenter // the keys are the page's
					}
				case id == PanelEvidence && a.cartPane, id == PanelInspector && a.statPane:
					// a side pane of the page: never folded
				case fold && id != a.focus:
					ids = append(ids, id)
				}
			}
		}
	}
	a.layout.SetFolded(ids, hidden)
	if moved {
		a.paneSizes()
	}
}

// foldedStrip draws a folded panel: its name down the strip, under a
// ▸ (or ◂ for one right of the center) that says a click opens it.
func (a *App) foldedStrip(p *Panel, r layout.Rect) string {
	mark := "▸"
	if c, ok := a.layout.Rect(PanelCenter); ok && r.X > c.X {
		mark = "◂"
	}
	name := ""
	if p != nil && p.page() != nil {
		name = p.page().Name()
	}
	rows := make([]string, r.H)
	letters := []rune(name)
	for y := range rows {
		switch {
		case y == 0:
			rows[y] = a.tk.Render(theme.Button, mark)
		case y-1 < len(letters):
			rows[y] = a.tk.Render(theme.Dim, string(letters[y-1]))
		default:
			rows[y] = a.tk.Render(theme.Border, "│")
		}
	}
	return strings.Join(rows, "\n")
}
