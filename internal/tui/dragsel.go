package tui

import (
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/views"
)

// Drag-select. A press on a row of a list that marks rows
// (views.Selecter: Hex's bytes, Strings' marks, the Common view's, the
// samples picked in Pivot) and a drag from it extend the
// selection over every row the pointer reaches: sel.range with the point,
// which each list does with views.RowRange (Hex with its byte selection).
// Past the panel's top or bottom edge the list scrolls, a row per motion
// and then on its own every dragScrollEvery while the pointer stays there
// with the button down, and the selection follows to the row at the edge.
// A list with no multi-row selection keeps its drag as the screen's text
// selection (textsel.go): rows copied as text or CSV.

// dragScrollEvery is the autoscroll's pace: about 30 rows a second.
const dragScrollEvery = 33 * time.Millisecond

// dragScroll is the autoscroll while the pointer is past an edge.
type dragScroll struct {
	dir  int // -1 above the top, +1 below the bottom, 0 inside
	x    int // the pointer's column in the content
	gen  int // the tick in flight is this one's
	tick bool
}

// dragScrollMsg is the autoscroll's tick.
type dragScrollMsg struct{ gen int }

// selDragMotion is the pointer at m with a drag-select under way in
// panel a.selDrag: the selection goes to the row under it (or at the
// edge it is past), and past an edge the list scrolls.
func (a *App) selDragMotion(m tea.Mouse) tea.Cmd {
	if a.cartDragMotion(m) {
		return nil // cart items dragged onto the rule: letting go adds them
	}
	if pn := a.panels[a.selDrag]; pn != nil {
		if _, text := pn.view().(views.TextDragger); text {
			return nil // its drag is the text selection, never a run of marks
		}
	}
	r, ok := a.layout.Rect(a.selDrag)
	if !ok {
		return nil
	}
	top := a.bodyTop(a.selDrag)
	x := min(max(m.X-r.X-1, 0), r.W-3)
	dir := 0
	switch {
	case m.Y >= r.Y+r.H-1:
		dir = 1 // on the bottom border or below it
	case m.Y < r.Y+top:
		dir = -1 // above the content
	}
	d := &a.dragScr
	d.dir, d.x = dir, x
	if dir == 0 {
		y := min(max(m.Y-r.Y-top, 0), r.H-2-top)
		y = a.partPoint(a.selDrag, views.Point{X: x, Y: y}).Y // on the Rules page, in the part dragged in
		return a.Run(mouseCommandZone(Drag, TargetContent, views.ZoneData), Args{Panel: a.selDrag, Point: true, X: x, Y: y})
	}
	if d.tick {
		return a.dragStep(false) // the tick scrolls: a shaking pointer is no faster
	}
	d.tick = true
	d.gen++
	gen := d.gen
	return tea.Batch(a.dragStep(true), tea.Tick(dragScrollEvery, func(time.Time) tea.Msg { return dragScrollMsg{gen: gen} }))
}

// dragStep scrolls a row toward the edge the pointer is past (scroll)
// and extends the selection to the row at that edge.
func (a *App) dragStep(scroll bool) tea.Cmd {
	id, d := a.selDrag, &a.dragScr
	r, ok := a.layout.Rect(id)
	if !ok || d.dir == 0 {
		return nil
	}
	nav, ok := a.panels[id].view().(views.Navigator)
	if !ok {
		return nil
	}
	if scroll {
		nav.Scroll(d.dir)
	}
	// The row at the edge: the first (or last) line of the content that
	// is a row, past a list's header and below its last row.
	h := r.H - 1 - a.bodyTop(id)
	y, step := 0, 1
	if d.dir > 0 {
		y, step = h-1, -1
	}
	row := func(y int) bool { // at the pointer's column, or mid-row (off a checkbox, an address)
		return nav.Hit(views.Point{X: d.x, Y: y}) == views.ZoneData || nav.Hit(views.Point{X: (r.W - 3) / 2, Y: y}) == views.ZoneData
	}
	for ; y >= 0 && y < h && !row(y); y += step {
	}
	if y < 0 || y >= h {
		return nil
	}
	return a.Run(mouseCommandZone(Drag, TargetContent, views.ZoneData), Args{Panel: id, Point: true, X: d.x, Y: y})
}

// dragScrolled is the autoscroll's tick: another row while the pointer
// is still past the edge with the button down, and the next tick.
func (a *App) dragScrolled(m dragScrollMsg) tea.Cmd {
	d := &a.dragScr
	if m.gen != d.gen {
		return nil
	}
	if a.selDrag == "" || d.dir == 0 {
		d.tick = false
		return nil
	}
	cmd := a.dragStep(true)
	return tea.Batch(cmd, tea.Tick(dragScrollEvery, func(time.Time) tea.Msg { return dragScrollMsg{gen: m.gen} }))
}

// dragEnd is the button let go: the autoscroll stops.
func (a *App) dragEnd() {
	a.dragScr.dir, a.dragScr.tick = 0, false
	a.dragScr.gen++
}
