package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The history list: "g j" (or the toolbar's History, the
// palette) lists the session's trail, every jump and switch of tab in
// order, with the current entry marked. Enter or a click goes to an entry
// without dropping the ones after it, as Back and Forward do. Before the
// first jump of a session it lists the active tab's own stack, the
// history its case brought.

type histList struct {
	own  bool // the active tab's stack, not the trail
	sel  int
	top  int
	page int
	rect layout.Rect
}

// stack is the list the overlay shows.
func (a *App) histStack(l *histList) *history {
	if l.own {
		return &a.hist
	}
	return &a.jumps
}

func (a *App) cmdHistList(Args) tea.Cmd {
	a.keys.Reset()
	if a.buf == nil {
		a.status = noSample
		return nil
	}
	l := &histList{own: len(a.jumps.locs) == 0 || a.under > 0}
	h := a.histStack(l)
	if len(h.locs) == 0 {
		a.status = "no jumps yet"
		return nil
	}
	// A spot reached by moving from the newest entry is listed too, so
	// the list can come back to it.
	if here := a.here(); h.at == len(h.locs)-1 && !h.locs[h.at].same(here) {
		h.push(here, here)
	}
	l.sel = h.at
	a.histList = l
	return nil
}

// histGo goes to entry i of the list and closes it.
func (a *App) histGo(i int) tea.Cmd {
	l := a.histList
	h := a.histStack(l)
	a.histList = nil
	if i < 0 || i >= len(h.locs) {
		return nil
	}
	h.at = i
	if l.own {
		loc := h.locs[i]
		cmd := a.restore(loc)
		a.status = fmt.Sprintf("history %d/%d @%#x", i+1, len(h.locs), loc.hex.Cur)
		return cmd
	}
	a.under = 0
	cmd := a.showTrail(0)
	a.status = strings.Replace(a.status, "back ", "history ", 1)
	return cmd
}

func (l *histList) move(d, n int) {
	l.sel = min(max(l.sel+d, 0), max(n-1, 0))
}

func (a *App) histKey(m tea.KeyPressMsg) tea.Cmd {
	l := a.histList
	n := len(a.histStack(l).locs)
	switch m.String() {
	case "esc", "q":
		a.histList = nil
	case "enter":
		return a.histGo(l.sel)
	case "j", "down", "ctrl+n":
		l.move(1, n)
	case "k", "up", "ctrl+p":
		l.move(-1, n)
	case "ctrl+d", "pgdown", "space":
		l.move(max(l.page, 1), n)
	case "ctrl+u", "pgup":
		l.move(-max(l.page, 1), n)
	case "g", "home":
		l.sel = 0
	case "G", "end":
		l.move(n, n)
	}
	return nil
}

// histPress goes to the clicked row; a click outside closes the list.
func (a *App) histPress(m tea.Mouse) tea.Cmd {
	l := a.histList
	if !l.rect.Contains(m.X, m.Y) {
		a.histList = nil
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	if row := m.Y - l.rect.Y - 1; row >= 0 && row < l.page {
		if i := l.top + row; i < len(a.histStack(l).locs) {
			return a.histGo(i)
		}
	}
	return nil
}

// sampleOf is the open or parked sample with buffer id.
func (a *App) sampleOf(id evidence.BufferID) *sampleTab {
	for _, t := range a.allTabs() {
		if t.buf != nil && t.buf.ID == id {
			return t
		}
	}
	return nil
}

// histCells are a row's columns: the sample, the view, the place and the
// selected evidence.
func (a *App) histCells(loc location) [4]string {
	var c [4]string
	if t := a.sampleOf(loc.buffer); t != nil {
		c[0] = shortID(t)
		if t.path != "" {
			c[0] += " " + termsafe.Line(filepath.Base(t.path))
		}
	}
	c[1] = loc.viewName
	c[2] = fmt.Sprintf("%#x", loc.hex.Cur)
	if loc.dis.fn != 0 {
		c[2] = fmt.Sprintf("sub_%x @%#x", loc.dis.fn, loc.dis.cur)
	}
	c[3] = termsafe.Line(loc.key)
	if loc.pivot != "" {
		c[3] = "pivot " + termsafe.Line(loc.pivot)
	}
	return c
}

// histLayer draws the list centred.
func (a *App) histLayer() *layer {
	l := a.histList
	h := a.histStack(l)
	n := len(h.locs)
	w := min(a.w-2, 110)
	inner := w - 2
	l.page = max(min(n, a.h-4), 1)
	l.sel = min(max(l.sel, 0), max(n-1, 0))
	if l.sel < l.top {
		l.top = l.sel
	} else if l.sel >= l.top+l.page {
		l.top = l.sel - l.page + 1
	}
	l.top = min(max(l.top, 0), max(n-l.page, 0))
	x, y := (a.w-w)/2, max((a.h-l.page-2)/2, 0)
	l.rect = layout.Rect{X: x, Y: y, W: w, H: l.page + 2}

	cells := make([][4]string, 0, l.page)
	var cw [3]int
	for i := l.top; i < min(l.top+l.page, n); i++ {
		c := a.histCells(h.locs[i])
		cells = append(cells, c)
		for k := range cw {
			cw[k] = max(cw[k], ansi.StringWidth(c[k]))
		}
	}
	cw[0] = min(cw[0], 30)
	tk := a.tk
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	title := fmt.Sprintf(" History · %d of %d ", h.at+1, n)
	if l.own {
		title = fmt.Sprintf(" History · this sample · %d of %d ", h.at+1, n)
	}
	var b strings.Builder
	b.WriteString(a.boxTop(title, " Enter jumps · click a row · Esc closes ", inner))
	for r := range l.page {
		line, role := "", theme.Text
		if r < len(cells) {
			i, c := l.top+r, cells[r]
			mark := "  "
			if i == h.at {
				mark = "▸ "
			}
			line = fmt.Sprintf(" %s%3d  %-*s  %-*s  %-*s  %s", mark, i+1,
				cw[0], ansi.Truncate(c[0], cw[0], "…"), cw[1], c[1], cw[2], c[2], c[3])
			switch {
			case i == l.sel:
				role = theme.Cursor
			case i > h.at:
				role = theme.Dim // ahead of the current entry: Forward goes there
			}
		}
		line = ansi.Truncate(line, inner, "…")
		b.WriteString("\n" + border("│") + tk.Render(role, line+strings.Repeat(" ", max(inner-ansi.StringWidth(line), 0))) + border("│"))
	}
	foot := " j/k move "
	if n > l.page {
		foot = fmt.Sprintf(" j/k move · %d–%d of %d ", l.top+1, min(l.top+l.page, n), n)
	}
	b.WriteString("\n" + a.boxBottom(foot, inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(20).ID("histlist")
}

// HistoryList reports whether the history list is showing, with its
// rows as drawn ("▸" marks the current entry) and the selected row.
func (a *App) HistoryList() (bool, []string, int) {
	l := a.histList
	if l == nil {
		return false, nil, 0
	}
	h := a.histStack(l)
	out := make([]string, 0, len(h.locs))
	for i, loc := range h.locs {
		c := a.histCells(loc)
		mark := ""
		if i == h.at {
			mark = "▸ "
		}
		out = append(out, strings.TrimSpace(mark+strings.Join(c[:], " ")))
	}
	return true, out, l.sel
}
