package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/runlog"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	statusview "staticbench/internal/tui/views/status"
)

// detailText is the Detail pane as drawn, and the same with its wrapped
// lines joined.
func detailText(t *testing.T, a *App) (lines []string, joined string) {
	t.Helper()
	a.Render()
	if a.title(PanelInspector) != "Detail" {
		t.Fatalf("the Inspector panel is %q", a.title(PanelInspector))
	}
	lines, _ = a.panelLines(PanelInspector)
	return lines, strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
}

// TestStatusDetail: beside the Status page the
// Evidence panel is hidden and the Inspector panel is the Detail pane,
// which follows the page's cursor, says a step whole, cannot be folded,
// has borders of its own, and goes when the page does.
func TestStatusDetail(t *testing.T) {
	a := statusApp(t, 130, 64)
	v := statusPage(t, a)
	if r, _ := a.layout.Rect(PanelInspector); r.W != detailCols || a.layout.Folded(PanelInspector) || !a.layout.Hidden(PanelEvidence) {
		t.Fatalf("Detail pane %d wide (want %d), folded %v, Evidence hidden %v", r.W, detailCols, a.layout.Folded(PanelInspector), a.layout.Hidden(PanelEvidence))
	}
	steps, _ := a.Ledger()

	// Every row, and every link of every row: the pane has something to
	// say, inside its width.
	v.Top()
	seen := map[string]bool{}
	for range v.Rows() * 8 {
		row, ok := v.CursorRow()
		if !ok {
			t.Fatal("no cursor row")
		}
		subject := row.ID + "|" + v.CursorAct()
		if seen[subject] {
			break
		}
		seen[subject] = true
		lines, joined := detailText(t, a)
		if len(joined) < 20 || !strings.Contains(joined, "KEYS") {
			t.Errorf("%s: the pane says %q", subject, joined)
		}
		r, _ := a.layout.Rect(PanelInspector)
		for _, l := range lines {
			if ansi.StringWidth(l) > r.W-2 {
				t.Errorf("%s: %q is wider than the pane", subject, l)
			}
		}
		before := subject
		press(a, "l") // the next link of the row
		if row, _ = v.CursorRow(); row.ID+"|"+v.CursorAct() == before || seen[row.ID+"|"+v.CursorAct()] {
			press(a, "j")
		}
	}
	if len(seen) < v.Rows()/2 {
		t.Fatalf("walked %d subjects of %d rows", len(seen), v.Rows())
	}

	// A step: its state in words, what it is, its count, and its reason
	// whole where the page cuts it.
	if !v.Select(triage.StepStack) {
		t.Fatal("no stack strings row")
	}
	_, joined := detailText(t, a)
	for _, want := range []string{"stack strings", "CODE", "STATE", "ok The step ran to its end", "FOUND", "4 strings", "NOTE", "rows of their own", "KEYS", "Enter lists these strings in Strings"} {
		if !strings.Contains(joined, want) {
			t.Errorf("stack strings: no %q in %q", want, joined)
		}
	}
	for _, s := range steps {
		if len(s.Why) < 60 || !v.Select(s.ID) {
			continue
		}
		if _, joined = detailText(t, a); !strings.Contains(joined, strings.Join(strings.Fields(s.Why), " ")) {
			t.Errorf("%s: the pane does not have the whole reason %q:\n%s", s.ID, s.Why, joined)
		}
	}
	// A step with parts lists each on a line.
	for _, s := range steps {
		if s.Parent == "" || !v.Select(s.Parent) {
			continue
		}
		if _, joined = detailText(t, a); !strings.Contains(joined, "PARTS") || !strings.Contains(joined, s.Label) {
			t.Errorf("%s: no part %q in %q", s.Parent, s.Label, joined)
		}
		break
	}
	// A group, and a count of the strings table.
	v.Select("group:" + runlog.GroupCode)
	if _, joined = detailText(t, a); !strings.Contains(joined, "CODE a group of steps") || !strings.Contains(joined, "STEPS") || !strings.Contains(joined, "xrefs") {
		t.Errorf("group: %q", joined)
	}
	v.Select("strtab:stack")
	if _, joined = detailText(t, a); !strings.Contains(joined, "of the kind stack") || !strings.Contains(joined, "FOUND 6 strings") {
		t.Errorf("strings table: %q", joined)
	}

	// The pane takes the keys: it scrolls, and K copies a paragraph whole.
	v.Select(triage.StepStack)
	press(a, "ctrl+w", "l")
	dv, ok := a.panels[PanelInspector].view().(*statusview.Detail)
	if a.focus != PanelInspector || !ok {
		t.Fatalf("ctrl+w l: focus %s, view %T", a.focus, a.panels[PanelInspector].view())
	}
	a.Render()
	for range dv.Lines() {
		press(a, "j")
		if text, ok := dv.CursorPara(); ok && strings.Contains(text, "rows of their own") {
			break
		}
	}
	press(a, "K")
	if len(a.copied) != 1 || !strings.Contains(a.copied[0], "rows of their own") || strings.Contains(a.copied[0], "\n") {
		t.Errorf("K in the pane copied %q", a.copied)
	}
	// Never folded: not with the keys on the page, not on a narrow screen.
	press(a, "ctrl+w", "h")
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 30})
	a.Render()
	if a.focus != PanelCenter || a.layout.Folded(PanelInspector) || len(a.layout.Visible()) != 2 {
		t.Errorf("80 columns: focus %s, Inspector folded %v, visible %v", a.focus, a.layout.Folded(PanelInspector), a.layout.Visible())
	}
	press(a, "ctrl+w", "h")
	if a.focus != PanelCenter || !a.layout.Hidden(PanelEvidence) {
		t.Errorf("ctrl+w h opened the hidden Evidence panel: focus %s", a.focus)
	}
	a.Update(tea.WindowSizeMsg{Width: 130, Height: 64})

	// Borders of its own: a drag beside Status is not the Inspector's.
	a.Run("panel.resize", Args{Panel: PanelInspector, Axis: layout.Horizontal, Delta: 6})
	a.Render()
	if _, own := a.set.ui.LayoutSizes[layout.Name]; own || a.set.ui.LayoutSizes[layout.Name+statSizesKey] == nil {
		t.Errorf("sizes kept under %v", a.set.ui.LayoutSizes)
	}
	wide, _ := a.layout.Rect(PanelInspector)
	press(a, "g", "a")
	a.Render()
	if r, _ := a.layout.Rect(PanelInspector); r.W != 26 || a.title(PanelInspector) == "Detail" || a.layout.Hidden(PanelEvidence) || a.focus != PanelCenter {
		t.Errorf("after g a: Inspector %d wide, titled %q, Evidence hidden %v, focus %s", r.W, a.title(PanelInspector), a.layout.Hidden(PanelEvidence), a.focus)
	}
	press(a, "u")
	a.Render()
	if r, _ := a.layout.Rect(PanelInspector); r.W != wide.W || wide.W != detailCols+6 {
		t.Errorf("back on Status: the pane is %d wide, was dragged to %d", r.W, wide.W)
	}
	// Leaving with the keys in the pane: they go to the page shown.
	press(a, "ctrl+w", "l")
	a.Run("analysis.open", Args{})
	a.Render()
	if a.focus != PanelCenter || a.title(PanelInspector) == "Detail" {
		t.Errorf("left from the pane: focus %s, Inspector %q", a.focus, a.title(PanelInspector))
	}
	a.Run("panels.reset", Args{})
	if len(a.set.ui.LayoutSizes) != 0 {
		t.Errorf("panels.reset kept %v", a.set.ui.LayoutSizes)
	}
}
