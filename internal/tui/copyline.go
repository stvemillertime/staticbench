package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	statusview "staticbench/internal/tui/views/status"
)

// Copy as plain text. Every view is a list of lines, and
// the analyst wants a line of it somewhere else: a note, a ticket, a chat.
// "copy.line" copies the cursor's line of the panel as it is drawn, with no
// colour and no trailing blanks; with Name "add" it adds the line to what
// the last copy put on the clipboard, so walking down a list and adding
// lines copies several; with Name "all" it copies every line the panel
// shows. The lines are what is on screen: a view is never asked for text
// it did not draw, so the copy is what the analyst is looking at.

func copyCommands() []Command {
	return []Command{{
		ID: "copy.line", Title: "Copy line as text",
		Bindings: []Binding{
			{Keys: []string{"K"}, Title: "Copy this line as plain text", Short: "Copy line"},
			{Keys: []string{"J"}, Args: Args{Name: "add"}, Title: "Copy: add this line (keeps the lines already copied)", Short: "Copy: add line"},
			{Keys: []string{"V"}, Args: Args{Name: "all"}, Title: "Copy every line shown here as plain text", Short: "Copy shown lines"},
		},
		Run: (*App).cmdCopyLine, Keep: true,
	}, {
		ID: "copy.value", Title: "Copy the whole value",
		Bindings: []Binding{{Keys: []string{"I"}, Short: "Copy whole value",
			Title: "Copy the selected item's whole value: a feature's or string's value, or a row's text, however long (the Inspector shows the first 64 KiB)"}},
		Run: (*App).cmdCopyValue, Keep: true,
	}}
}

// cmdCopyValue puts the whole value of the Inspector's subject on the
// clipboard: the evidence under the target view's
// cursor, or the row that is no evidence, else what is selected. The
// Inspector draws a long value's first ValueCap bytes; this has it all.
func (a *App) cmdCopyValue(args Args) tea.Cmd {
	if a.sampleTab == nil || a.buf == nil {
		a.status = noSample
		return nil
	}
	a.followCursor(a.target(args))
	if e := a.selEntry(); e != nil {
		a.status = fmt.Sprintf("copied the whole value of %s: %s chars", ansi.Truncate(termsafe.Line(e.Key), 40, "…"), views.Commas(utf8.RuneCountInString(e.Value)))
		return a.clip(e.Value)
	}
	if r := a.sel.row; r != nil {
		a.status = "copied the row's text: " + ansi.Truncate(termsafe.Line(r.Title), 40, "…")
		return a.clip(r.String())
	}
	a.status = "nothing selected: put the cursor on a row with a value"
	return nil
}

// panelLines is panel id's view as plain lines, as drawn now, and the
// index of the cursor's line (-1: the view draws no cursor row). The
// cursor's line is the one drawn in the cursor role, which every list
// uses for its current row, so no view needs to say where its cursor is.
func (a *App) panelLines(id layout.ID) (lines []string, cur int) {
	p := a.panels[id]
	r, ok := a.layout.Rect(id)
	if p == nil || !ok || r.Empty() {
		return nil, -1
	}
	v := p.page() // the whole page, as drawn
	if v == nil {
		return nil, -1
	}
	n := r.H - 1 - a.bodyTop(id)
	if n <= 0 || r.W <= 2 {
		return nil, -1
	}
	body := v.Render(views.Context{W: r.W - 2, H: n, Focused: true, Tokens: a.tk})
	open, _ := a.tk.SGR(theme.Cursor)
	cur = -1
	for i, l := range strings.Split(body, "\n") {
		if cur < 0 && open != "" && strings.Contains(l, open) {
			cur = i
		}
		lines = append(lines, strings.TrimRight(ansi.Strip(l), " "))
	}
	return lines, cur
}

func (a *App) cmdCopyLine(args Args) tea.Cmd {
	id := a.target(args)
	if km, keys := a.marksOf(args); keys != nil && args.Name == "" {
		return a.copyMarkedText(km) // every marked row, as its own text
	}
	// A Status row is copied whole, and a program's row as its command
	// line: the page cuts a long one at the panel's edge.
	if sv, ok := a.panels[id].view().(*statusview.View); ok && args.Name == "" {
		if line, ok := a.statusCopy(sv); ok {
			a.copied = []string{line}
			a.status = "copied: " + ansi.Truncate(termsafe.Line(line), 60, "…") + "  (J on another line adds it)"
			return a.clip(line)
		}
	}
	// A line of the Detail pane is a piece of a paragraph the pane's
	// width cut: the paragraph is copied whole (statuspane.go).
	if dv, ok := a.panels[id].view().(*statusview.Detail); ok && args.Name == "" {
		if args.Point {
			dv.MoveTo(views.Point{X: args.X, Y: args.Y})
		}
		if text, ok := dv.CursorPara(); ok {
			a.copied = []string{text}
			a.status = "copied: " + ansi.Truncate(termsafe.Line(text), 60, "…") + "  (J on another line adds it)"
			return a.clip(text)
		}
	}
	lines, cur := a.panelLines(id)
	if args.Point && args.Y >= 0 && args.Y < len(lines) {
		cur = args.Y
	}
	if args.Name == "all" {
		for len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) == 0 {
			a.status = "nothing to copy in " + a.title(id)
			return nil
		}
		a.copied = lines
		a.status = fmt.Sprintf("copied the %d lines shown in %s", len(lines), a.title(id))
		return a.clip(strings.Join(lines, "\n"))
	}
	if cur < 0 || cur >= len(lines) || strings.TrimSpace(lines[cur]) == "" {
		// No cursor row here (a view that draws none): the keys pick the
		// line, as they do everywhere (textsel.go).
		if a.tsel != nil {
			return nil
		}
		return a.cmdCopySelect(Args{Panel: id})
	}
	// The cursor mark is not part of the line.
	line := strings.TrimLeft(lines[cur], "▸ ")
	if args.Name == "add" && len(a.copied) > 0 {
		if a.copied[len(a.copied)-1] != line {
			a.copied = append(a.copied, line)
		}
		a.status = fmt.Sprintf("copied %d lines (J adds another, K starts over)", len(a.copied))
	} else {
		a.copied = []string{line}
		a.status = "copied: " + ansi.Truncate(line, 60, "…") + "  (J on another line adds it)"
	}
	return a.clip(strings.Join(a.copied, "\n"))
}
