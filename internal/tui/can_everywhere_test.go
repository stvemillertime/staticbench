package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// The palette and the chord popup grey by App.Can and
// give its reason, as the context menu and the toolbar do.

// TestCanCoversViews: a command that cmdViews ties to a view has a check,
// so it is never lit in a view where it does nothing.
func TestCanCoversViews(t *testing.T) {
	for id := range cmdViews {
		if cmdCan[id] == nil {
			t.Errorf("%s is in cmdViews and has no check in cmdCan", id)
		}
	}
}

// paletteRow finds the palette item of a command and its screen row.
func paletteRow(t *testing.T, a *App, id CommandID) (int, int) {
	t.Helper()
	p := a.palette
	if p == nil {
		t.Fatal("the palette is not open")
	}
	for i, it := range p.items {
		if it.Command == id {
			if i < p.top || i >= p.top+p.shown {
				t.Fatalf("%s is item %d, not on screen (top %d, %d rows)", id, i, p.top, p.shown)
			}
			return i, p.rect.Y + 2 + i - p.top
		}
	}
	t.Fatalf("no palette item for %s", id)
	return 0, 0
}

func TestPaletteGreyed(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	_, toolWhy := a.Can("wizard.publish", Args{})
	if toolWhy != noWizard {
		t.Fatalf("publish without a wizard: %q", toolWhy)
	}
	press(a, "ctrl+p", "p", "r", "o", "m", "o", "t", "e")
	i, y := paletteRow(t, a, "wizard.publish")
	for a.palette.sel != i {
		press(a, "down")
	}
	frame := plain(a)
	p := a.palette
	if row := frame[y]; !strings.Contains(row, "▸·") {
		t.Errorf("greyed, selected row: %q", row)
	}
	if line := frame[p.rect.Y+p.rect.H-2]; !strings.Contains(line, ": "+noWizard) {
		t.Errorf("reason line: %q", line)
	}
	// Enter runs nothing, leaves the palette open and says why.
	press(a, "enter")
	if a.palette == nil {
		t.Fatal("Enter on a greyed entry closed the palette")
	}
	if !strings.HasSuffix(a.Status(), ": "+noWizard) {
		t.Errorf("status %q", a.Status())
	}
	// So does a click.
	a.status = ""
	click(a, p.rect.X+4, y)
	if a.palette == nil || !strings.HasSuffix(a.Status(), ": "+noWizard) {
		t.Errorf("click on a greyed entry: open %v, status %q", a.palette != nil, a.Status())
	}
	// A click on the reason line or the rule above it picks nothing.
	click(a, p.rect.X+4, p.rect.Y+p.rect.H-2)
	click(a, p.rect.X+4, p.rect.Y+p.rect.H-3)
	if a.palette == nil {
		t.Fatal("a click on the reason line closed the palette")
	}
	press(a, "esc")

	// An entry that applies has no mark, an empty reason line, and runs.
	press(a, "ctrl+p", "z", "o", "o", "m")
	i, y = paletteRow(t, a, "panel.zoom")
	for a.palette.sel != i {
		press(a, "down")
	}
	frame, p = plain(a), a.palette
	if row := frame[y]; strings.Contains(row, "·") {
		t.Errorf("live row is marked: %q", row)
	}
	if line := frame[p.rect.Y+p.rect.H-2]; strings.Contains(line, "Zoom") {
		t.Errorf("reason line for a live entry: %q", line)
	}
	press(a, "enter")
	if a.palette != nil {
		t.Error("Enter on a live entry left the palette open")
	}
}

// TestPaletteSizes: the palette and its reason line stay inside any
// terminal.
func TestPaletteSizes(t *testing.T) {
	for _, sz := range [][2]int{{20, 6}, {30, 9}, {40, 12}, {60, 14}, {80, 22}, {98, 22}, {160, 48}} {
		a := newSampleApp(t, fixtureSample(), sz[0], sz[1], nil)
		press(a, "ctrl+p", "w", "i", "z")
		frame := plain(a)
		if len(frame) > sz[1] {
			t.Errorf("%v: %d lines", sz, len(frame))
		}
		for i, l := range frame {
			if w := ansi.StringWidth(l); w > sz[0] {
				t.Errorf("%v: line %d is %d wide: %q", sz, i, w, l)
			}
		}
		if r := a.palette.rect; r.Y < 0 || r.Y+r.H > sz[1] {
			t.Errorf("%v: palette at %+v", sz, r)
		}
	}
}

func TestWhichKeyGreyed(t *testing.T) {
	// 28 rows: at 22 the g popup needs a third column since
	// g B and g Z were added, and at 26 since g = was, and the
	// labels this test reads are cut; at 28 since
	// g U and g D; at 34 since g Y and g H; at 36
	// since g -; at 38 since
	// g I and g Q.
	a := newSampleApp(t, fixtureSample(), 98, 38, nil)
	press(a, "g")
	b := whichEntry(t, a, "b")
	if _, why := a.Can("dis.follow", Args{}); b.Why == "" || b.Why != why || b.Tag != "Dis" {
		t.Errorf("g b in the hex view: %+v, Can says %q", b, why)
	}
	if l := plain(a)[b.Y]; !strings.Contains(l, "·b") || !strings.Contains(l, "Follow branch target · the cursor") {
		t.Errorf("row of g b: %q", l)
	}
	if d := whichEntry(t, a, "d"); d.Why != "" {
		t.Errorf("g d: %+v", d)
	}
	// Every greyed row has Can's reason, every other row none.
	for _, e := range a.WhichKey() {
		l := plain(a)[e.Y]
		before, _, found := strings.Cut(l, e.Label)
		if !found || (e.Why != "") != strings.Contains(before, "·"+e.Keys) {
			t.Errorf("%s: why %q, row %q", e.Keys, e.Why, l)
		}
	}
	// A click on a greyed row runs nothing, keeps the prefix and says why.
	click(a, b.X, b.Y)
	if a.Keymap().Pending() != "g" || a.Status() != "Follow branch target: "+b.Why {
		t.Errorf("click on greyed g b: pending %q, status %q", a.Keymap().Pending(), a.Status())
	}
	// Its key still runs the command, which answers for itself.
	press(a, "b")
	if a.Keymap().Pending() != "" || a.WhichKey() != nil {
		t.Errorf("g b typed: pending %q", a.Keymap().Pending())
	}
}
