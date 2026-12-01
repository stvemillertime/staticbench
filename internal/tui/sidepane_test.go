package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/sidepane"
)

// TestInspectorPaneParts: the Inspector panel is
// the inspector over the pivot list. ] j and a click give a part the
// keys; a command finds each part by its type; while the list has the
// keys the first part is about the sample under its cursor.
func TestInspectorPaneParts(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	side := a.side
	if a.panels[PanelInspector].page() != views.View(side) || a.title(PanelInspector) != "Inspector" {
		t.Fatalf("the Inspector panel shows %T (%q)", a.panels[PanelInspector].page(), a.title(PanelInspector))
	}
	pressDrain(a, "n", "n") // SB_Loader: the list follows
	a.focus = PanelInspector
	if side.Focus() != sidepane.Detail || a.panels[PanelInspector].view() != views.View(a.inspector) {
		t.Fatalf("the keys start in %s", side.Focus())
	}
	if text := inspectorText(a); !strings.Contains(text, "THIS FILE") || strings.Contains(text, "SAMPLE UNDER THE CURSOR") {
		t.Errorf("the detail is not about the open file and the evidence:\n%s", text)
	}
	// ] j: the list; again: the detail.
	pressDrain(a, "]", "j")
	if side.Focus() != sidepane.List || !onPivotList(a) || !strings.Contains(a.Status(), "pivot list") {
		t.Fatalf("] j: keys in %s (%q)", side.Focus(), a.Status())
	}
	if text := inspectorText(a); !strings.Contains(text, "SAMPLE UNDER THE CUR") || !strings.Contains(text, "corpus malware") {
		t.Errorf("with the keys in the list the detail is not about its cursor's sample:\n%s", text)
	}
	if a.pinned() {
		t.Error("giving the list the keys pinned it")
	}
	pressDrain(a, "[", "j")
	if side.Focus() != sidepane.Detail {
		t.Errorf("[ j: keys in %s", side.Focus())
	}
	// A click on a part gives it the keys.
	r, _ := a.layout.Rect(PanelInspector)
	a.focus = PanelCenter
	clickDrain(a, r.X+12, sampleLine(t, a, 1), tea.MouseLeft)
	if !onPivotList(a) {
		t.Errorf("a click on a list row: focus %s, part %s", a.focus, side.Focus())
	}
	if _, y := listLine(a, 0); y <= r.Y+2 {
		t.Fatalf("the list starts at row %d: no detail above it", y)
	}
	clickDrain(a, r.X+4, r.Y+2, tea.MouseLeft)
	if a.focus != PanelInspector || side.Focus() != sidepane.Detail {
		t.Errorf("a click on the detail: focus %s, part %s", a.focus, side.Focus())
	}
	// ctrl+w p from anywhere, the menu and the palette.
	a.focus = PanelCenter
	pressDrain(a, "ctrl+w", "p")
	if !onPivotList(a) {
		t.Errorf("ctrl+w p: focus %s, part %s (%q)", a.focus, side.Focus(), a.Status())
	}
	for _, id := range []CommandID{"pivot.focus", "pivot.pin", "rules.focus"} {
		if !slices.ContainsFunc(a.reg.Palette(), func(e PaletteEntry) bool { return e.Command == id }) {
			t.Errorf("%s is not in the palette", id)
		}
	}
	var titles []string
	for _, it := range a.menuItems(PanelInspector, panelMenu) {
		titles = append(titles, it.title)
	}
	if !slices.Contains(titles, "Inspector: detail / pivot list") {
		t.Errorf("the pane's menu has no part step: %v", titles)
	}
	a.focus = PanelCenter
	titles = titles[:0]
	for _, it := range a.menuItems(PanelCenter, panelMenu) {
		titles = append(titles, it.title)
	}
	if !slices.Contains(titles, "Pivot list (Inspector pane)") {
		t.Errorf("the center's menu cannot reach the list: %v", titles)
	}
	// The scrollbar is the part's that has the keys.
	a.focusPivot()
	a.Render()
	if top, n := side.FocusSpan(); top != side.Top(sidepane.List) || n <= 0 {
		t.Errorf("the list's span: %d rows from %d", n, top)
	}
}

// TestPivotBack: Back from a pivot unpins the list and returns the keys
// to the center; Forward pins it again and gives the list the keys.
func TestPivotBack(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "n", "n")
	a.focus = PanelCenter
	pressDrain(a, "p")
	if !a.pinned() || !onPivotList(a) {
		t.Fatalf("p: pinned %v, focus %s", a.pinned(), a.focus)
	}
	pressDrain(a, "ctrl+o")
	if a.pinned() || a.focus != PanelCenter || a.listKey(a.sampleTab) != pw.key {
		t.Errorf("back: pinned %v, focus %s, the list shows %q", a.pinned(), a.focus, a.listKey(a.sampleTab))
	}
	pressDrain(a, "alt+right")
	if a.pivotKey != pw.key || !onPivotList(a) {
		t.Errorf("forward: pinned on %q, focus %s", a.pivotKey, a.focus)
	}
}

// TestPivotFoldedPane: under 98 columns the side panels are folded
// strips; p opens the Inspector pane on its list.
func TestPivotFoldedPane(t *testing.T) {
	pw := newPivotWorld(t, 90, 30)
	a := pw.a
	pressDrain(a, "n", "n")
	a.focus = PanelCenter
	a.Render()
	if !a.layout.Folded(PanelInspector) {
		t.Fatal("the Inspector is not folded at 90 columns")
	}
	pressDrain(a, "p")
	a.Render()
	if a.layout.Folded(PanelInspector) || !onPivotList(a) {
		t.Fatalf("p left the pane folded (focus %s)", a.focus)
	}
	if text := inspectorText(a); !strings.Contains(text, pivot.ChipPinned+" 5 mal / 0 good") || !strings.Contains(text, "2024-04-10 00:00:00 UTC") {
		t.Errorf("the pane's list:\n%s", text)
	}
}

// TestPivotSavedLocations: a location a case saved when Pivot and Near
// were views of the center still restores: Pivot pins the list and gives
// it the keys, and Near, which is gone, leaves the view alone.
func TestPivotSavedLocations(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "2") // Strings
	drain(a, a.restore(location{buffer: a.buf.ID, view: -1, viewName: "Pivot", pivot: pw.key, match: -1}))
	settle(a)
	if a.pivotKey != pw.key || !onPivotList(a) || a.pivotView.Rows() != 6 {
		t.Errorf("a saved Pivot location: pinned on %q, focus %s, %d rows", a.pivotKey, a.focus, a.pivotView.Rows())
	}
	if got := a.panels[PanelCenter].view().Name(); got != "Strings" {
		t.Errorf("the center shows %s", got)
	}
	drain(a, a.restore(location{buffer: a.buf.ID, view: -1, viewName: "Near", match: -1}))
	if got := a.panels[PanelCenter].view().Name(); got != "Strings" || a.pinned() {
		t.Errorf("a saved Near location: the center shows %s, pinned %v", got, a.pinned())
	}
}

// TestGoldenPivotPane: the pinned list at three widths of the pane: the
// built-in 26 cells (a sample's time under its hash), 44 (the time
// beside it) and 68 (every column and the chips).
func TestGoldenPivotPane(t *testing.T) {
	for _, w := range []int{26, 44, 68} {
		pw := newPivotWorld(t, 160, 48)
		pressDrain(pw.a, "n", "n", "p")
		paneWidth(pw.a, w)
		r, _ := pw.a.layout.Rect(PanelInspector)
		if r.W != w {
			t.Fatalf("the pane is %d cells wide, want %d", r.W, w)
		}
		checkGolden(t, "pivot_pane_"+map[int]string{26: "narrow", 44: "mid", 68: "wide"}[w], 160, 48, pw.a.Render())
	}
}

// TestPaneListStaysPut: while the list has the keys its first row does
// not move as the cursor goes from one sample to the next, though the
// detail above it (the sample under the cursor) has more or fewer rows.
func TestPaneListStaysPut(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "n", "n", "p")
	_, top := listLine(a, 0)
	needs := map[int]bool{}
	for range a.pivotView.Rows() {
		pressDrain(a, "j")
		needs[a.inspector.Need(24, a.tk)] = true
		if _, y := listLine(a, 0); y != top {
			t.Fatalf("the list's head moved from row %d to %d under the cursor", top, y)
		}
	}
	if len(needs) < 2 {
		t.Skip("every sample's detail has the same number of rows: nothing to hold")
	}
	// Giving the keys back shares the pane again.
	pressDrain(a, "]", "j")
	a.Render()
	if a.side.Focus() != sidepane.Detail {
		t.Fatal("] j did not give the detail the keys")
	}
}

// TestInspectorSectionsExplained: the headings
// the Inspector's sections are under, the kind's tag and the divider over
// the pivot list are drawn, and resting the mouse on one explains it.
func TestInspectorSectionsExplained(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "n", "n") // SB_Loader
	for _, word := range []string{"THIS FILE", "EVIDENCE", " yara ", "PREVALENCE", "MATCHES", "META", "PIVOT ─"} {
		x, y := screenAt(t, a, word)
		term := strings.Trim(word, " ─")
		if title, text, ok := a.explainAt(x+1, y); !ok || title != term || text == "" {
			t.Errorf("%q at %d,%d is explained as %q (%v)", term, x+1, y, title, ok)
		}
	}
	// The divider's row is no row of the list: a click there picks nothing.
	_, y := screenAt(t, a, "PIVOT ─")
	if text := strings.Join(plain(a)[y+1:y+2], ""); !strings.Contains(text, "5 mal / 0 good") {
		t.Errorf("the list does not start under its divider: %q", text)
	}
}
