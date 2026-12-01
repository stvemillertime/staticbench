// Package sidepane is the Inspector panel's page:
// what the selected evidence is, and under it every corpus sample that
// has it. It has two parts, each the view it would be as a panel of its
// own: the detail (views/inspect) and the pivot list (views/pivot). One
// part has the keys, as on the Rules page (views/rules), so a command
// asks for the view by its type as before.
package sidepane

import (
	"strings"

	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
)

// Part is a part of the pane.
type Part uint8

const (
	// Detail is the selected evidence, or the file under the list's cursor.
	Detail Part = iota
	// List is the pivot list.
	List
)

func (p Part) String() string {
	if p == List {
		return "pivot list"
	}
	return "detail"
}

// Parts are the pane's views.
type Parts struct {
	Detail *inspect.View
	// List is nil in a tab with no sample.
	List *pivot.View
}

// View is the pane.
type View struct {
	parts Parts
	focus Part
	// As last drawn: the detail's rows, the divider's (one, or none over a
	// list with nothing to show), then the list's.
	detailH, div, listH int
	// held is the split while the list has the keys: the detail above it
	// is then about the sample under the list's cursor, whose facts are
	// more or fewer rows from one sample to the next, and the list must
	// not move under the cursor it is being read with. It is shared again
	// when the pane's height or the list's own length changes.
	held struct {
		on          bool
		h, listNeed int
	}
}

// New makes the pane over its two views.
func New(p Parts) *View { return &View{parts: p} }

// Name implements views.View.
func (v *View) Name() string { return "Inspector" }

// Focus is the part that has the keys.
func (v *View) Focus() Part {
	if v.focus == List && v.parts.List == nil {
		return Detail
	}
	return v.focus
}

// SetFocus gives a part the keys.
func (v *View) SetFocus(p Part) { v.focus = p }

// Next is the other part, when there are two.
func (v *View) Next() Part {
	if v.Focus() == Detail && v.parts.List != nil {
		return List
	}
	return Detail
}

// Focused implements views.Composite: the view of the part with the keys.
func (v *View) Focused() views.View {
	if v.Focus() == List {
		return v.parts.List
	}
	return v.parts.Detail
}

// PartAt is the part a point of the pane is on.
func (v *View) PartAt(pt views.Point) Part {
	if v.parts.List != nil && v.listH > 0 && pt.Y >= v.detailH+v.div {
		return List
	}
	return Detail
}

// ViewAt implements views.Composite: the view a point of the pane is on,
// and the point in that view.
func (v *View) ViewAt(pt views.Point) (views.View, views.Point) {
	if v.PartAt(pt) == List {
		return v.parts.List, views.Point{X: pt.X, Y: pt.Y - v.detailH - v.div}
	}
	return v.parts.Detail, pt
}

// FocusSpan implements views.Composite: the rows of the part with the
// keys as last drawn, the first and how many.
func (v *View) FocusSpan() (top, n int) {
	if v.Focus() == List {
		return v.detailH + v.div, v.listH
	}
	return 0, v.detailH
}

// Top is the first row of a part as last drawn.
func (v *View) Top(p Part) int {
	if p == List {
		return v.detailH + v.div
	}
	return 0
}

const (
	// listMin is the fewest rows a list with samples keeps: its head, the
	// column titles and three samples.
	listMin = 5
	// detailMin is the fewest rows the detail keeps over a list.
	detailMin = 3
	// Divider is the heading on the row between the parts.
	Divider = "PIVOT"
)

// divide takes the divider's row from a list of n rows: a list with
// samples has it, a list that is one line of words does not.
func divide(n int) (div, list int) {
	if n >= listMin {
		return 1, n - 1
	}
	return 0, n
}

// split is how h rows are shared: the detail gets what it needs up to
// two fifths of the pane (three fifths while it has the keys), and more
// when the list is short; the list gets the rest. A list with nothing to
// show is its one line.
func split(h, detailNeed, listNeed int, focus Part) (detail, list int) {
	if listNeed <= 0 || h < detailMin+1 {
		return h, 0
	}
	if listNeed == 1 {
		return h - 1, 1
	}
	limit := h * 2 / 5
	if focus == Detail {
		limit = h * 3 / 5
	}
	limit = max(limit, h-listNeed)
	detail = min(max(detailNeed, detailMin), limit)
	detail = min(detail, max(h-listMin, detailMin))
	detail = max(min(detail, h-1), 1)
	return detail, h - detail
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	p := v.parts
	focus := v.Focus()
	listNeed := 0
	if p.List != nil {
		if listNeed = p.List.Need(c.W); listNeed > 1 {
			listNeed++ // the divider's row
		}
	}
	detailNeed := p.Detail.Need(c.W, c.Tokens)
	if hd := &v.held; focus != List {
		hd.on = false
		v.detailH, v.listH = split(c.H, detailNeed, listNeed, focus)
		v.div, v.listH = divide(v.listH)
	} else if !hd.on || hd.h != c.H || hd.listNeed != listNeed {
		hd.on, hd.h, hd.listNeed = true, c.H, listNeed
		v.detailH, v.listH = split(c.H, detailNeed, listNeed, focus)
		v.div, v.listH = divide(v.listH)
	}
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	b.WriteString(pad(p.Detail.Render(views.Context{W: c.W, H: v.detailH, Focused: c.Focused && focus == Detail, Tokens: c.Tokens}), v.detailH))
	if v.div > 0 {
		b.WriteByte('\n')
		b.WriteString(views.SectionHead(c.Tokens, Divider, c.W))
	}
	if v.listH > 0 {
		b.WriteByte('\n')
		b.WriteString(p.List.Render(views.Context{W: c.W, H: v.listH, Focused: c.Focused && focus == List, Tokens: c.Tokens}))
	}
	return b.String()
}

// pad makes s exactly n lines.
func pad(s string, n int) string {
	if have := strings.Count(s, "\n") + 1; have < n {
		return s + strings.Repeat("\n", n-have)
	}
	return s
}
