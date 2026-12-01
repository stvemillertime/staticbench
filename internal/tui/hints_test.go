package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// hintApp is an App on the fixture sample, the Hex view focused.
func hintApp(t *testing.T, w, h int) *App {
	t.Helper()
	buf, closeFn := memBuffer(fixtureSample())
	t.Cleanup(closeFn)
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Buffer: buf})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	a.Render()
	return a
}

// TestHintTableResolves: every hint is a menu item of its object (or of
// the object it names, or of the panel menu), found by its key, so the
// hint line adds no action of its own (CLAUDE.md: keyboard, mouse and
// palette, or none), and a hint's command is registered.
func TestHintTableResolves(t *testing.T) {
	a := newApp(t, 98, 22)
	has := func(specs []menuSpec, key string) *menuSpec {
		for i := range specs {
			if specs[i].Key == key {
				return &specs[i]
			}
		}
		return nil
	}
	check := func(name string, obj views.Object, specs []hintSpec) {
		seen := map[string]bool{}
		for _, hs := range specs {
			if seen[hs.Key] {
				t.Errorf("%s: key %q listed twice", name, hs.Key)
			}
			seen[hs.Key] = true
			var sp *menuSpec
			if hs.From != views.ObjNone {
				sp = has(menuTable[hs.From], hs.Key)
			} else if sp = has(menuTable[obj], hs.Key); sp == nil {
				if sp = has(searchMenu, hs.Key); sp == nil {
					sp = has(panelMenu, hs.Key)
				}
			}
			if sp == nil {
				t.Errorf("%s: no menu item has the key %q", name, hs.Key)
				continue
			}
			if _, ok := a.Registry().Get(sp.Command); !ok {
				t.Errorf("%s: %q runs %s, which is not registered", name, hs.Key, sp.Command)
			}
		}
	}
	for obj, specs := range hintTable {
		if _, ok := menuTable[obj]; !ok {
			t.Errorf("object %d has hints and no menu", obj)
		}
		check(objectHeads[obj], obj, specs)
	}
	check("no object", views.ObjNone, hintsNoObject)
}

// TestHintLine: the row above the tray names the object under the
// cursor and lists actions that can run now with their keys; the columns
// recorded for a hint hold its text; a click runs it as its key would;
// the button at the end opens the context menu.
func TestHintLine(t *testing.T) {
	a := hintApp(t, 98, 22)
	y := a.HintRow()
	if y != 22-3 {
		t.Fatalf("hint row %d", y)
	}
	if r, _ := a.layout.Rect(PanelCenter); r.Y+r.H != y {
		t.Errorf("panels end at %d, the hint row is %d", r.Y+r.H, y)
	}
	row := plain(a)[y]
	head, hints := a.Hints()
	if head != "BYTES" || !strings.HasPrefix(row, " BYTES  v select") {
		t.Errorf("head %q, row %q", head, row)
	}
	if len(hints) < 2 {
		t.Fatalf("%d hints on %q", len(hints), row)
	}
	for _, h := range hints {
		if got := ansi.Cut(row, h.X0, h.X1); got != h.Key+" "+h.Label {
			t.Errorf("%s: columns %d–%d hold %q", h.Key, h.X0, h.X1, got)
		}
		if ok, why := a.Can(h.Command, Args{Panel: a.focus}); !ok {
			t.Errorf("%s %s is listed and cannot run: %s", h.Key, h.Label, why)
		}
	}
	if !strings.HasSuffix(strings.TrimRight(row, " "), hintMore) {
		t.Errorf("row %q does not end with the menu button", row)
	}

	// A click on "v select" starts a selection, as v does.
	if a.hexView.Selecting() {
		t.Fatal("selecting before the click")
	}
	clickDrain(a, hints[0].X0+1, y, tea.MouseLeft)
	if !a.hexView.Selecting() {
		t.Errorf("a click on %q did not start a selection", hints[0].Key+" "+hints[0].Label)
	}
	press(a, "v")

	// The button opens the focused panel's menu.
	a.Render()
	clickDrain(a, a.hint.more.x0, y, tea.MouseLeft)
	if open, _ := a.MenuOpen(); !open {
		t.Error("the button did not open the context menu")
	}
	press(a, "esc")

	// The hints follow the focus: the Evidence panel's rows are not bytes.
	a.focus = PanelEvidence
	a.Render()
	if h2, _ := a.Hints(); h2 == "BYTES" {
		t.Errorf("the Evidence panel's hints are headed %q", h2)
	}
}

// TestHintLineSizes: a terminal shorter than hintMinH has no hint row
// and the panels keep it; a narrow one drops hints from the right and
// never draws past the edge; with no sample the row says how to start.
func TestHintLineSizes(t *testing.T) {
	a := hintApp(t, 98, hintMinH-1)
	if _, hints := a.Hints(); hints != nil || a.footRows() != footerRows {
		t.Errorf("a %d-row terminal has a hint row", hintMinH-1)
	}
	for _, w := range []int{20, 30, 44, 60, 98, 200} {
		a = hintApp(t, w, 22)
		row := plain(a)[a.HintRow()]
		if ansi.StringWidth(row) > w {
			t.Errorf("width %d: the row is %d wide: %q", w, ansi.StringWidth(row), row)
		}
		_, hints := a.Hints()
		for _, h := range hints {
			if h.X1 > w || ansi.Cut(row, h.X0, h.X1) != h.Key+" "+h.Label {
				t.Errorf("width %d: %s at %d–%d on %q", w, h.Key, h.X0, h.X1, row)
			}
		}
	}
	a = newApp(t, 98, 22)
	if a.buf == nil {
		row := plain(a)[a.HintRow()]
		if !strings.Contains(row, "o open file") {
			t.Errorf("no sample: row %q", row)
		}
	}
}

// TestCopyLine: K copies the cursor's line of the focused panel as plain
// text, J adds another line to it, V copies every line shown, and a
// right-click takes the cursor to its row first, so the menu's "Copy line"
// copies the row that was clicked.
func TestCopyLine(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	a.Run("panel.focus", Args{Panel: PanelEvidence})
	press(a, "j")
	a.Render()
	lines, cur := a.panelLines(PanelEvidence)
	if cur < 0 {
		t.Fatalf("no cursor line in the Evidence panel:\n%s", strings.Join(lines, "\n"))
	}
	press(a, "K")
	if len(a.copied) != 1 || a.copied[0] != strings.TrimLeft(lines[cur], "▸ ") || strings.Contains(a.copied[0], "\x1b") {
		t.Fatalf("K copied %q, the line is %q", a.copied, lines[cur])
	}
	press(a, "j", "J")
	if len(a.copied) != 2 || a.copied[1] == a.copied[0] {
		t.Errorf("J after j: %q", a.copied)
	}
	press(a, "K")
	if len(a.copied) != 1 {
		t.Errorf("K starts over: %q", a.copied)
	}
	press(a, "V")
	if len(a.copied) < 5 || !strings.Contains(a.Status(), "lines shown") {
		t.Errorf("V copied %d lines (%q)", len(a.copied), a.Status())
	}
	// Every menu has the three.
	press(a, "g", "m")
	_, items := a.MenuOpen()
	for _, want := range []string{"Copy line as plain text", "Copy: add this line", "Copy every line shown as plain text"} {
		if !slices.Contains(items, want) {
			t.Errorf("the menu lacks %q: %v", want, items)
		}
	}
	press(a, "esc")
	// A right-click two rows below the cursor moves the cursor there.
	r, _ := a.layout.Rect(PanelEvidence)
	_, before := a.panelLines(PanelEvidence)
	a.Update(tea.MouseClickMsg{X: r.X + 3, Y: r.Y + a.bodyTop(PanelEvidence) + before + 2, Button: tea.MouseRight})
	press(a, "esc")
	if _, after := a.panelLines(PanelEvidence); after != before+2 {
		t.Errorf("right-click: cursor line %d, was %d", after, before)
	}
}
