package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/finder"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// rangeView is a list with views.RowRange.
type rangeView interface {
	views.Selecter
	views.Navigator
	RangeRow(views.Point) (int, bool)
	ScrollPos() (top, visible, total int)
}

// rowY is the screen row list row i is drawn on, false when it is not
// on the screen.
func rowY(a *App, id layout.ID, v rangeView, i int) (int, bool) {
	r, _ := a.layout.Rect(id)
	top := a.bodyTop(id)
	for y := top; y < r.H-1; y++ {
		// A view that is a part of the panel's page (the pivot list in
		// the Inspector pane) has rows of its own.
		pv, pt := a.panels[id].viewAt(views.Point{X: 20, Y: y - top})
		if rv, isIt := pv.(rangeView); !isIt || rv != v {
			continue
		}
		if ri, ok := v.RangeRow(pt); ok && ri == i {
			return r.Y + y, true
		}
	}
	return 0, false
}

// dragList checks drag-select in the list shown in the center panel
// (dragListIn: in panel id):
// a press on row 1 and a drag to row 4 marks rows 1 to 4; back to row 2
// leaves 1 and 2; a second drag adds to what is marked; past the bottom
// edge it scrolls and keeps marking, by itself while the pointer stays
// there; the release stops it. marked counts the rows marked.
func dragList(t *testing.T, a *App, name string, marked func() int) {
	t.Helper()
	dragListIn(t, a, PanelCenter, name, marked)
}

func dragListIn(t *testing.T, a *App, id layout.ID, name string, marked func() int) {
	t.Helper()
	v, ok := a.panels[id].view().(rangeView)
	if !ok {
		t.Fatalf("%s: the view %T has no RowRange", name, a.panels[id].view())
	}
	r, _ := a.layout.Rect(id)
	x := r.X + 20
	y := func(i int) int {
		t.Helper()
		yy, ok := rowY(a, id, v, i)
		if !ok {
			t.Fatalf("%s: row %d is not on the screen", name, i)
		}
		return yy
	}
	base := marked()
	mouse(a, tea.MouseClickMsg{X: x, Y: y(1), Button: tea.MouseLeft})
	mouse(a, tea.MouseMotionMsg{X: x, Y: y(4), Button: tea.MouseLeft})
	if n := marked() - base; n != 4 {
		t.Errorf("%s: a drag from row 1 to 4 marked %d", name, n)
	}
	if a.tsel != nil {
		t.Errorf("%s: the drag started a text selection", name)
	}
	mouse(a, tea.MouseMotionMsg{X: x, Y: y(2), Button: tea.MouseLeft})
	if n := marked() - base; n != 2 {
		t.Errorf("%s: back to row 2: %d marked", name, n)
	}
	mouse(a, tea.MouseReleaseMsg{X: x, Y: y(2), Button: tea.MouseLeft})
	// The autoscroll: from row 0 to below the panel's bottom edge.
	_, vis, total := v.ScrollPos()
	if total <= vis {
		t.Fatalf("%s: %d rows fit the panel (%d): nothing to scroll", name, total, vis)
	}
	mouse(a, tea.MouseClickMsg{X: x, Y: y(0), Button: tea.MouseLeft})
	cmd := mouse(a, tea.MouseMotionMsg{X: x, Y: r.Y + r.H + 1, Button: tea.MouseLeft})
	if cmd == nil || !a.dragScr.tick {
		t.Fatalf("%s: past the edge no autoscroll started", name)
	}
	first, _, _ := v.ScrollPos()
	gen := a.dragScr.gen
	for range 3 {
		if c := mouse(a, dragScrollMsg{gen: gen}); c == nil {
			t.Fatalf("%s: the autoscroll stopped by itself", name)
		}
	}
	if top, _, _ := v.ScrollPos(); top != first+3 && top != total-vis {
		t.Errorf("%s: three ticks scrolled from %d to %d", name, first, top)
	}
	if n := marked(); n <= vis {
		t.Errorf("%s: after the autoscroll %d marked (%d fit, %d rows)", name, n, vis, total)
	}
	// Back inside: the next tick does nothing and asks for none.
	mouse(a, tea.MouseMotionMsg{X: x, Y: r.Y + r.H/2, Button: tea.MouseLeft})
	top, _, _ := v.ScrollPos()
	if c := mouse(a, dragScrollMsg{gen: gen}); c != nil {
		t.Errorf("%s: a tick with the pointer inside asked for another", name)
	}
	if now, _, _ := v.ScrollPos(); now != top {
		t.Errorf("%s: a tick with the pointer inside scrolled", name)
	}
	mouse(a, tea.MouseReleaseMsg{X: x, Y: r.Y + r.H/2, Button: tea.MouseLeft})
	if a.dragScr.tick || mouse(a, dragScrollMsg{gen: gen}) != nil {
		t.Errorf("%s: the autoscroll outlived the release", name)
	}
}

// TestDragSelectStrings: the Strings view's marks.
func TestDragSelectStrings(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 20, nil)
	press(a, "2")
	a.Run("panel.focus", Args{Panel: PanelCenter})
	a.Render()
	sv := strsView(a, PanelCenter)
	dragList(t, a, "Strings", sv.Marks)
}

// TestDragSelectCommon: the Common view's marks.
func TestDragSelectCommon(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 24, nil)
	tab := a.sampleTab
	for i := range 40 {
		id := string(rune('a'+i%26)) + string(rune('a'+i/26))
		tab.fnd.rows = append(tab.fnd.rows, finder.Item{Kind: finder.KindString, ID: "s:" + id, Text: "string-" + id, ASCII: true, Cover: 2, Score: 1 - float64(i)/100})
	}
	tab.fnd.rowsRev++
	tab.fnd.on = true
	f := &tab.fnd // as if the finder had made these rows: no run replaces them
	f.done, f.doneKey = true, finderKey{rev: f.rev, gen: a.gen, nkeys: tab.selfKeys()}
	cv := a.commonView(tab)
	a.panels[PanelCenter].show(cv)
	a.focus = PanelCenter
	a.Render()
	dragList(t, a, "Common", func() int { return len(cv.Marked()) })
	press(a, "v")
	if len(cv.Marked()) != 0 {
		t.Error("Common: v did not unmark")
	}
}

// TestDragSelectPivot: the samples picked in Pivot go to the tab's picked set.
func TestDragSelectPivot(t *testing.T) {
	pw := newPivotWorld(t, 160, 22)
	a := pw.a
	res := pw.db.res[pw.key]
	for i := range 30 { // more samples than the panel has rows
		row := res.Rows[0]
		row.SHA256[0], row.SHA256[1] = 0xee, byte(i)
		res.Rows = append(res.Rows, row)
	}
	res.Total = len(res.Rows)
	pw.db.res[pw.key] = res
	drain(a, a.Run("pivot.open", Args{Key: pw.key}))
	settle(a)
	a.setPick(a.buf.ID, false) // the open sample starts ticked: none are
	if !onPivotList(a) {
		t.Fatalf("no pivot (%q)", a.Status())
	}
	pressDrain(a, "z") // the pane zoomed: a row a sample, and room for some
	a.Render()
	v := a.pivotView
	picked := func() int {
		n := 0
		for _, id := range v.Samples() {
			if a.isPicked(id) {
				n++
			}
		}
		return n
	}
	dragListIn(t, a, PanelInspector, "Pivot", picked)
}

// TestDragSelectHexAutoscroll: Hex's byte selection has the same
// autoscroll past the panel's edge.
func TestDragSelectHexAutoscroll(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 20, nil)
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})
	a.focus = PanelCenter
	a.Render()
	nav := a.panels[PanelCenter].view().(views.Navigator)
	sel := a.panels[PanelCenter].view().(views.Selecter)
	r, _ := a.panelRegion(PanelCenter)
	x := r.X + 12
	mouse(a, tea.MouseClickMsg{X: x, Y: r.Y + 2, Button: tea.MouseLeft})
	mouse(a, tea.MouseMotionMsg{X: x + 3, Y: r.Y + 3, Button: tea.MouseLeft})
	mouse(a, tea.MouseMotionMsg{X: x + 3, Y: r.Y + r.H + 2, Button: tea.MouseLeft})
	top0, _, _ := nav.(interface{ ScrollPos() (int, int, int) }).ScrollPos()
	for range 4 {
		mouse(a, dragScrollMsg{gen: a.dragScr.gen})
	}
	top1, _, _ := nav.(interface{ ScrollPos() (int, int, int) }).ScrollPos()
	if top1 <= top0 || !sel.Selecting() {
		t.Errorf("Hex past the bottom: top %d → %d, selecting %v", top0, top1, sel.Selecting())
	}
	mouse(a, tea.MouseReleaseMsg{X: x, Y: r.Y + r.H + 2, Button: tea.MouseLeft})
}
