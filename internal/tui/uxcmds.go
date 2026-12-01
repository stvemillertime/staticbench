package tui

import (
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
)

// uxCommands are these commands of the chrome:
// the toolbar's ›N menu, the status history and the side panels'
// fold.
func uxCommands() []Command {
	return []Command{
		{
			ID: "toolbar.more", Title: "Toolbar: the buttons a narrow toolbar left out (its ›N)",
			Bindings: []Binding{{Keys: []string{"ctrl+w t"}, Short: "Toolbar buttons left out"}},
			Run:      (*App).cmdToolbarMore, Keep: true,
		},
		{
			ID: "status.history", Title: "Status history: the last 20 status messages, whole",
			Bindings: []Binding{{Keys: []string{"ctrl+w ;"}, Short: "Status history"}},
			Run:      (*App).cmdStatusHistory, Keep: true,
		},
	}
}

// statusKeep is how many status messages the history keeps.
const statusKeep = 20

// noteStatus adds the status line's message to the history when it is a
// new one; Update calls it after every message, so each of the places
// that set a.status is kept without a call of its own.
func (a *App) noteStatus() {
	s := a.status
	if s == "" || s == a.statusLast {
		return
	}
	a.statusLast = s
	a.statusHist = append(a.statusHist, statusNote{at: a.now(), text: s})
	if n := len(a.statusHist); n > statusKeep {
		a.statusHist = slices.Delete(a.statusHist, 0, n-statusKeep)
	}
}

// statusNote is one message of the status history.
type statusNote struct {
	at   time.Time
	text string
}

// cmdStatusHistory is status.history (a click on the status line, ctrl+w ;,
// the palette): the history in the Explain overlay's box, newest first,
// each message whole and wrapped.
func (a *App) cmdStatusHistory(Args) tea.Cmd {
	a.keys.Reset()
	a.tip = nil
	w := min(a.w-6, 96)
	var lines []explainLine
	if len(a.statusHist) == 0 {
		lines = append(lines, explainLine{text: "nothing has been said on the status line yet", role: theme.Dim})
	}
	for i := len(a.statusHist) - 1; i >= 0; i-- {
		n := a.statusHist[i]
		lines = append(lines, explainLine{text: n.at.Format("15:04:05"), role: theme.Dim})
		for _, l := range strings.Split(ansi.Wordwrap(termsafe.Line(n.text), max(w-2, 10), " "), "\n") {
			lines = append(lines, explainLine{text: "  " + l, role: theme.Text})
		}
	}
	a.explain = &explainBox{title: " Status history ", help: " the last 20 messages, newest first · Esc closes ", lines: lines}
	return nil
}
