package tui

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	agentview "staticbench/internal/tui/views/agent"
	qview "staticbench/internal/tui/views/queue"
	rulesview "staticbench/internal/tui/views/rules"
	setview "staticbench/internal/tui/views/settings"
	statusview "staticbench/internal/tui/views/status"
)

// The toolbar is a row of buttons under the header for
// the actions that otherwise need a chord. A button runs a registered
// command with the Args its key binding has, so it adds no action of its
// own: key, palette and button do the same thing. A button that does not
// apply is drawn dim, and a click on it says why in the status bar.
//
// The buttons are of two kinds. A page button (Analysis,
// Status, Rules, Agent, Queue, ⚙ for Settings) picks what the center panel shows and
// is drawn lit (theme.ButtonOn) while its page is the one showing; one of
// them always is. Nothing is opened or closed: another page is another
// button. The other buttons run a command (Back, Open…) or put
// an overlay over the screen (? Keys, Explain).

// toolbarMinH is the shortest terminal that gets the toolbar: below it
// the row goes to the panels.
const toolbarMinH = 12

// toolButton is one toolbar button.
type toolButton struct {
	label string
	// name is the button in words where its label is a mark (⚙): the
	// status line and the menu of the buttons left out say it.
	name  string
	cmd   CommandID
	args  Args
	group int // buttons of one group sit together; "│" parts the groups
	// panel picks the panel the command acts on; nil: the focused one.
	panel func(a *App) layout.ID
	// extra marks a button that is left out when the row is too narrow
	// for every button, before any is cut from the right: 1 goes first
	// (History, since the row has the Status button),
	// then 2 (Ask), 3 (Agent), 4 (Explain) and 5 (Queue). 0 stays. (The hint line, the menus and the palette
	// still have what a dropped button does.)
	extra int
	// page marks a page button: its command shows a page of the center
	// panel, and the button is lit while that page is showing.
	page bool
	// mark, when set, is a mark the button carries after its label and
	// the mark's colour ("" for none now): the Status button's worst
	// state. The button is as wide with it or
	// without, so the row does not move when the state does.
	mark func(a *App) (string, theme.Role)
}

// gear is the Settings button's label: U+2699
// with no variation selector, which terminals draw one column wide.
const gear = "⚙"

var toolButtons = []toolButton{
	{label: "◂ Back", cmd: "history.walk", args: Args{Step: -1}, group: 0},
	{label: "Fwd ▸", cmd: "history.walk", args: Args{Step: 1}, group: 0},
	{label: "History", cmd: "history.list", group: 0, extra: 1},
	{label: "Open…", cmd: "file.open", group: 1},
	{label: "Status", cmd: "status.page", group: 2, page: true, mark: (*App).statusMark},
	{label: "Analysis", cmd: "analysis.open", group: 2, page: true},
	{label: "Rules", cmd: "library.open", group: 2, page: true},
	{label: "Agent", cmd: "agent.page", group: 2, page: true, extra: 3},
	{label: "Queue", cmd: "queue.open", group: 2, page: true, extra: 5},
	{label: gear, name: "Settings", cmd: "settings.open", group: 2, page: true},
	{label: "? Keys", cmd: "keys.sheet", group: 3},
	{label: "Explain", cmd: "explain.view", group: 3, extra: 4},
	{label: "Ask", cmd: "agent.ask", group: 3, extra: 2},
}

// title is the button in words: its name, or its label.
func (bt *toolButton) title() string {
	if bt.name != "" {
		return bt.name
	}
	return bt.label
}

// width is the button's columns: its label, and its mark's two when it
// can carry one.
func (bt *toolButton) width() int {
	if bt.mark != nil {
		return ansi.StringWidth(bt.label) + 2
	}
	return ansi.StringWidth(bt.label)
}

// pageCmd is the command of the page the center panel shows: the page
// button that runs it is the lit one.
func (a *App) pageCmd() CommandID {
	p := a.panels[PanelCenter]
	if p == nil {
		return ""
	}
	switch p.page().(type) {
	case *rulesview.View:
		return "library.open"
	case *setview.View:
		return "settings.open"
	case *agentview.View:
		return "agent.page"
	case *statusview.View:
		return "status.page"
	case *qview.View:
		return "queue.open"
	}
	return "analysis.open"
}

// wizardPanel is the visible panel showing the rule wizard, or "".
func wizardPanel(a *App) layout.ID {
	for _, id := range a.layout.Visible() {
		if _, ok := a.wizAt(id); ok {
			return id
		}
	}
	return ""
}

// toolbarOn reports whether the frame has the toolbar row.
func (a *App) toolbarOn() bool { return a.h >= toolbarMinH }

// headRows is the chrome above the panels: the header, and the toolbar
// when it is shown.
func (a *App) headRows() int {
	if a.toolbarOn() {
		return headerRows + 1
	}
	return headerRows
}

// toolbarLine draws the toolbar and records the buttons' columns. Groups
// are parted by " │ ". When the row does not fit, the extra buttons go
// first, one level at a time, with the separators kept (the
// row grew past the minimum workbench, and a row of words with no
// separators is harder to read than a row with a button fewer); then the
// groups are parted by two spaces, then everything by one; buttons that
// still do not fit are left out.
func (a *App) toolbarLine() string {
	line, dropped := a.toolbarFit(a.w)
	if dropped > 0 {
		// The row says what it left out, as the strip's ›N
		// does: a ›N button at its end opens them as a menu.
		more := toolMoreLabel(dropped)
		line, dropped = a.toolbarFit(a.w - 1 - ansi.StringWidth(more))
		more = toolMoreLabel(dropped)
		x := a.toolEnd + 1
		a.toolMore = tabSpan{x, x + ansi.StringWidth(more)}
		return line + a.tk.Render(theme.Status, " ") + a.tk.Render(theme.Button, more) +
			a.tk.Render(theme.Status, strings.Repeat(" ", max(a.w-a.toolMore.x1, 0)))
	}
	a.toolMore = tabSpan{}
	return line + a.tk.Render(theme.Status, strings.Repeat(" ", max(a.w-a.toolEnd, 0)))
}

func toolMoreLabel(n int) string { return "›" + strconv.Itoa(n) }

// toolbarFit draws the buttons that fit in w columns, records their
// columns (and a.toolEnd, the column after the last), and says how many
// it left out.
func (a *App) toolbarFit(w int) (string, int) {
	a.toolSpans = append(a.toolSpans[:0], make([]tabSpan, len(toolButtons))...)
	gap, level := "  ", 0
	shown := func(i int) bool { return toolButtons[i].extra == 0 || toolButtons[i].extra > level }
	lead := func(i int, sep string) string {
		prev := i - 1
		for prev >= 0 && !shown(prev) {
			prev--
		}
		switch {
		case prev < 0:
			return ""
		case toolButtons[i].group != toolButtons[prev].group:
			return sep
		}
		return gap
	}
	sep := " │ "
	type try struct {
		sep, gap string
		level    int
	}
	for _, t := range []try{{" │ ", "  ", 0}, {" │ ", "  ", 1}, {" │ ", "  ", 2}, {" │ ", "  ", 3}, {" │ ", "  ", 4}, {" │ ", "  ", 5}, {"  ", "  ", 5}, {" ", " ", 5}} {
		sep, gap, level = t.sep, t.gap, t.level
		full := 1
		for i, bt := range toolButtons {
			if shown(i) {
				full += ansi.StringWidth(lead(i, sep)) + bt.width()
			}
		}
		if full <= w {
			break
		}
	}
	var b strings.Builder
	b.WriteString(a.tk.Render(theme.Status, " "))
	x := 1
	page := a.pageCmd()
	drawn := 0
	for i := range toolButtons {
		if !shown(i) {
			continue
		}
		bt := &toolButtons[i]
		l := lead(i, sep)
		bw := bt.width()
		if x+ansi.StringWidth(l)+bw > w {
			break
		}
		b.WriteString(a.tk.Render(theme.Status, l))
		x += ansi.StringWidth(l)
		role := theme.Button
		if ok, _ := bt.applies(a); !ok {
			role = theme.ButtonOff
		}
		if bt.page && bt.cmd == page {
			role = theme.ButtonOn // the page that is showing, even when its command no longer applies
		}
		b.WriteString(a.tk.Render(role, bt.label))
		if bt.mark != nil {
			// The mark has its state's colour on a button that is not
			// lit; the mark itself says the state on one that is.
			m, mrole := bt.mark(a)
			if role == theme.ButtonOn || m == "" {
				mrole = role
			}
			b.WriteString(a.tk.Render(role, " ") + a.tk.Render(mrole, pad(m, 1)))
		}
		a.toolSpans[i] = tabSpan{x, x + bw}
		x += bw
		drawn++
	}
	a.toolEnd = x
	return b.String(), len(toolButtons) - drawn
}

// toolDropped are the buttons the last toolbar left out, in order.
func (a *App) toolDropped() []int {
	var out []int
	for i, s := range a.toolSpans {
		if s.x1 == 0 {
			out = append(out, i)
		}
	}
	return out
}

// cmdToolbarMore is toolbar.more (the toolbar's ›N, ctrl+w t, the
// palette): the buttons a narrow toolbar left out, as a menu.
func (a *App) cmdToolbarMore(Args) tea.Cmd {
	drop := a.toolDropped()
	if len(drop) == 0 {
		a.status = "the toolbar has room for every button: none is left out"
		return nil
	}
	a.toolSpecs = a.toolSpecs[:0]
	for _, i := range drop {
		bt := &toolButtons[i]
		a.toolSpecs = append(a.toolSpecs, menuSpec{Title: bt.title(), Command: bt.cmd, Args: bt.run(a)})
	}
	a.keys.Reset()
	x := max(a.toolMore.x0-24, 0)
	a.menu = &contextMenu{title: "toolbar", head: "MORE BUTTONS", items: a.menuItems(a.focus, a.toolSpecs), x: x, y: headerRows + 1}
	return nil
}

// run is the Args the button runs its command with.
func (bt *toolButton) run(a *App) Args {
	args := bt.args
	if bt.panel != nil {
		args.Panel = bt.panel(a)
	}
	return args
}

// applies reports whether the button can run now and, when not, why: the
// command's own answer (applies.go), as a context menu item gives.
func (bt *toolButton) applies(a *App) (bool, string) { return a.Can(bt.cmd, bt.run(a)) }

// toolbarPress runs the button at column x; a button that does not
// apply only says why.
func (a *App) toolbarPress(x int) tea.Cmd {
	if s := a.toolMore; s.x1 > 0 && x >= s.x0 && x < s.x1 {
		return a.Run(mouseCommand(Click, TargetToolMore), Args{})
	}
	for i, s := range a.toolSpans {
		if x < s.x0 || x >= s.x1 {
			continue
		}
		bt := &toolButtons[i]
		a.keys.Reset()
		// The page that is showing stays: its button is not a switch
		// that is pressed off.
		if bt.page && bt.cmd == a.pageCmd() {
			a.focus = PanelCenter
			a.status = bt.title() + " is showing"
			return nil
		}
		if ok, why := bt.applies(a); !ok {
			a.status = bt.title() + ": " + why
			return nil
		}
		a.status = ""
		return a.Run(bt.cmd, bt.run(a))
	}
	return nil
}

// ToolButton is a drawn toolbar button, for tests and the gate.
type ToolButton struct {
	Label  string
	X0, X1 int    // screen columns [X0, X1) on the toolbar row
	On     bool   // it applies
	Page   bool   // it picks a page of the center panel
	Active bool   // its page is the one showing (drawn lit)
	Why    string // when not On: the reason a click shows
}

// Toolbar lists the buttons of the last frame; nil when the terminal is
// too short for the row.
func (a *App) Toolbar() []ToolButton {
	if !a.toolbarOn() {
		return nil
	}
	var out []ToolButton
	for i, s := range a.toolSpans {
		if s.x1 == 0 {
			continue
		}
		ok, why := toolButtons[i].applies(a)
		bt := &toolButtons[i]
		label := bt.label
		if bt.mark != nil {
			if m, _ := bt.mark(a); m != "" {
				label += " " + m // as drawn
			}
		}
		out = append(out, ToolButton{Label: label, X0: s.x0, X1: s.x1, On: ok, Why: why, Page: bt.page, Active: bt.page && bt.cmd == a.pageCmd()})
	}
	return out
}
