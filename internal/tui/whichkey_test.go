package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// TestKeyHelpTable: cmdViews names registered commands and known views,
// and every binding has a label that fits a popup cell.
func TestKeyHelpTable(t *testing.T) {
	a := newApp(t, 98, 22)
	for id, vs := range cmdViews {
		if _, ok := a.Registry().Get(id); !ok {
			t.Errorf("cmdViews names %s, which is not registered", id)
		}
		if len(vs) == 0 {
			t.Errorf("%s: no views (leave it out: it then works everywhere)", id)
		}
		for _, v := range vs {
			if !slices.Contains(viewOrder, v) {
				t.Errorf("%s: unknown view %q", id, v)
			}
		}
	}
	for _, c := range a.Registry().All() {
		for i := range c.Bindings {
			l := bindLabel(c, &c.Bindings[i])
			if l == "" || ansi.StringWidth(l) > labelMax {
				t.Errorf("%s %v: label %q is empty or wider than %d (set Binding.Short)", c.ID, c.Bindings[i].Keys, l, labelMax)
			}
		}
	}
}

func TestShortLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Wizard: next clause for the item (N of, must, condition, off)":         "Next clause for the item",
		"Wizard: test the rule, or cancel the test":                             "Test the rule",
		"Detection cart: add what is under the cursor, or take a cart item out": "Add what is under the cursor",
		"Command palette: goto": "Command palette: goto",
		"Wizard: promote the draft: save, test, commit, index (P cancels during its test)":    "Promote the draft",
		"Interesting functions: rank every function's neighborhood (rare strings, rule hits)": "Interesting functions",
	} {
		if got := shortLabel(in); got != want {
			t.Errorf("shortLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

// whichEntry is the popup row for the key.
func whichEntry(t *testing.T, a *App, keys string) WhichEntry {
	t.Helper()
	for _, e := range a.WhichKey() {
		if e.Keys == keys {
			return e
		}
	}
	t.Fatalf("no popup row %q in %+v", keys, a.WhichKey())
	return WhichEntry{}
}

// TestWhichKeyPopup: a pending prefix lists every key that may follow;
// the next key, Esc and a click all end it.
func TestWhichKeyPopup(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	if a.WhichKey() != nil {
		t.Fatal("popup with nothing pending")
	}
	for _, prefix := range []string{"g", "w", "]", "[", "ctrl+w", `\`} {
		press(a, prefix)
		rows := a.WhichKey()
		if len(rows) == 0 {
			t.Fatalf("%s: no popup", prefix)
		}
		// Every continuation the keymap has is on a row.
		listed := map[string]bool{}
		for _, r := range rows {
			if lo, hi, ok := strings.Cut(r.Keys, "–"); ok {
				for c := lo[0]; c <= hi[0]; c++ {
					listed[string(c)] = true
				}
				continue
			}
			for _, k := range strings.Split(r.Keys, "/") {
				listed[k] = true
			}
			if r.Label == "" {
				t.Errorf("%s %s: no label", prefix, r.Keys)
			}
		}
		for _, c := range a.Keymap().Continuations() {
			if !listed[c.Key] && a.keyShown(c.Key) {
				t.Errorf("%s: continuation %q is not listed", prefix, c.Key)
			}
		}
		frame := plain(a)
		top := frame[a.which.rect.Y]
		if !strings.HasPrefix(top, "┌─ "+prefix+" … ") || !strings.Contains(top, "Esc cancels") {
			t.Errorf("%s: top edge %q", prefix, top)
		}
		if a.which.rect.Y+a.which.rect.H != 22-a.footRows() {
			t.Errorf("%s: popup at %+v, not above the hint line", prefix, a.which.rect)
		}
		for i, l := range frame {
			if ansi.StringWidth(l) > 98 {
				t.Errorf("%s: line %d is %d wide", prefix, i, ansi.StringWidth(l))
			}
		}
		press(a, "esc")
		if a.WhichKey() != nil || a.Keymap().Pending() != "" {
			t.Fatalf("%s: Esc left the popup up", prefix)
		}
	}

	// Rows for the focused view come first; the others name their view.
	press(a, "g")
	rows := a.WhichKey()
	tagged := false
	for _, r := range rows {
		if r.Tag != "" {
			tagged = true
		} else if tagged {
			t.Errorf("row %q (works here) is after a row for another view", r.Keys)
		}
	}
	if e := whichEntry(t, a, "b"); e.Tag != "Dis" || e.Label != "Follow branch target" {
		t.Errorf("g b: %+v", e)
	}
	if e := whichEntry(t, a, "d"); e.Tag != "" || e.Label != "Disassemble selection" {
		t.Errorf("g d: %+v", e)
	}
	// The row text is on the screen where WhichKey says.
	e := whichEntry(t, a, "o")
	if l := plain(a)[e.Y]; !strings.Contains(l, "o    Jump to offset…") {
		t.Errorf("row of g o: %q", l)
	}
	// The next key still completes the chord.
	press(a, "o")
	if !a.PaletteOpen() || a.WhichKey() != nil {
		t.Fatal("g o did not open jump-to")
	}
	press(a, "esc")

	// A click on a row runs it.
	press(a, "g")
	e = whichEntry(t, a, "o")
	click(a, e.X, e.Y)
	if !a.PaletteOpen() || a.palette.query != ":" || a.Keymap().Pending() != "" {
		t.Fatalf("click on g o: palette %v, pending %q", a.palette, a.Keymap().Pending())
	}
	press(a, "esc")

	// A click elsewhere drops the prefix and still does what it does.
	// At 22 rows the g popup now covers every panel (the transforms added
	// g X, g R, g . and g S), so the terminal grows to leave a row above it.
	// (34 since g U and g D; 36 since
	// g Y and g H; 38 since g -; 40 since
	// g I and g Q.)
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 40})
	press(a, "g")
	r, _ := a.layout.Rect(PanelEvidence)
	if es := a.WhichKey(); len(es) == 0 || es[0].Y <= r.Y+1 {
		t.Fatalf("the popup covers the Evidence panel's first row: %+v", es)
	}
	click(a, r.X+2, r.Y+2) // a heading (the first row is the search: a click there types)
	if a.Keymap().Pending() != "" || a.WhichKey() != nil || a.Focus() != PanelEvidence {
		t.Errorf("click outside: pending %q, focus %s", a.Keymap().Pending(), a.Focus())
	}

}

// TestWhichKeyAliases: keys of one binding share a row.
func TestWhichKeyAliases(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	press(a, "ctrl+w")
	if e := whichEntry(t, a, "h/left"); e.Label != "Focus panel left" {
		t.Errorf("ctrl+w h: %+v", e)
	}
	e := whichEntry(t, a, "l/right")
	click(a, e.X, e.Y)
	if a.Focus() != PanelInspector {
		t.Errorf("click on ctrl+w l: focus %s", a.Focus())
	}
}

// sheetHitFor is a clickable cell of the sheet row with the label.
func sheetHitFor(t *testing.T, a *App, label string) sheetHit {
	t.Helper()
	a.Render()
	for _, h := range a.sheet.hits {
		if h.label == label {
			return h
		}
	}
	t.Fatalf("no sheet row %q on screen", label)
	return sheetHit{}
}

// TestKeySheet: ? lists the focused view's keys and the ones that work
// everywhere, Tab every view's; a click runs a row.
func TestKeySheet(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	press(a, "?")
	open, lines := a.KeySheet()
	if !open || lines[0] != "Hex" || !slices.Contains(lines, "Everywhere") {
		t.Fatalf("?: %v %q", open, lines)
	}
	for _, want := range []string{
		"v  Start or clear a selection", "g d  Disassemble selection", "h j k l  Move cursor",
		"ctrl+w h/j/k/l  Focus panel", "1–9  ] v  [ v  Switch view",
		"ctrl+o  ] ]  Back / Forward", "g t/T  Next / previous sample tab", "?  Keys for this view",
		"ctrl+w >/</+/-  Resize panel", "g o  ctrl+g  Jump to offset…",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("? has no line %q", want)
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "next template") || l == "Wizard" {
			t.Errorf("the Hex sheet lists a wizard line: %q", l)
		}
	}
	if top := plain(a)[a.sheet.rect.Y]; !strings.Contains(top, " Keys · Hex ") || !strings.Contains(top, "Esc closes") {
		t.Errorf("top edge %q", top)
	}

	// The sheet scrolls and stays inside its lines.
	n := len(a.sheet.rows)
	press(a, "G")
	if a.sheet.top != max(n-a.sheet.page*a.sheet.cols, 0) || a.sheet.top == 0 {
		t.Errorf("G: top %d of %d rows", a.sheet.top, n)
	}
	press(a, "g", "k")
	if a.sheet.top != 0 {
		t.Errorf("g k: top %d", a.sheet.top)
	}
	a.Update(tea.MouseWheelMsg{X: 10, Y: 10, Button: tea.MouseWheelDown})
	if a.sheet.top != wheelRows {
		t.Errorf("wheel: top %d", a.sheet.top)
	}
	press(a, "g")

	// Tab: every view.
	press(a, "tab")
	_, lines = a.KeySheet()
	if lines[0] != "Everywhere" {
		t.Errorf("tab: first line %q", lines[0])
	}
	for _, v := range viewOrder {
		if v != "Cart" && !slices.Contains(lines, v) { // no command is theirs alone
			t.Errorf("tab: no section %s", v)
		}
	}
	if !slices.Contains(lines, "] t  [ t  Next / previous template") {
		t.Errorf("tab: no wizard template line in %q", lines)
	}
	press(a, "tab", "esc")
	if open, _ := a.KeySheet(); open {
		t.Fatal("Esc left the sheet open")
	}

	// A click on a label runs the row; on a key, that key.
	// The Hex section grew by three rows, three more,
	// one, four and one:
	// scroll the row into view.
	// One more for g a, one for g ^ and
	// one for g >. Two for the search
	// (f and F).
	press(a, "?", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j", "j")
	h := sheetHitFor(t, a, "Jump to offset…")
	click(a, h.x0, h.y)
	if open, _ := a.KeySheet(); open || !a.PaletteOpen() || a.palette.query != ":" {
		t.Fatalf("click on g o: sheet %v, palette %v", open, a.palette)
	}
	press(a, "esc")
	press(a, "g", "?")
	if open, lines := a.KeySheet(); !open || lines[0] != "Everywhere" {
		t.Fatalf("g ?: %v %q", open, lines)
	}
	click(a, 0, 21) // outside
	if open, _ := a.KeySheet(); open {
		t.Fatal("a click outside left the sheet open")
	}

	// The palette has it too.
	found := false
	for _, e := range a.Registry().Palette() {
		found = found || e.Command == "keys.sheet" && e.Title == "Keys: cheat sheet for this view"
	}
	if !found {
		t.Error("no palette entry for the cheat sheet")
	}
}

// TestKeyHelpSizes: the popup and the sheet stay inside any terminal.
func TestKeyHelpSizes(t *testing.T) {
	for _, sz := range [][2]int{{20, 6}, {30, 9}, {40, 12}, {60, 14}, {80, 22}, {98, 22}, {132, 30}, {160, 48}, {220, 60}} {
		for _, keys := range [][]string{{"g"}, {"]"}, {"m"}, {"?"}, {"g", "?"}} {
			a := newSampleApp(t, fixtureSample(), sz[0], sz[1], nil)
			press(a, keys...)
			frame := plain(a)
			if len(frame) > sz[1] {
				t.Errorf("%v %v: %d lines", sz, keys, len(frame))
			}
			for i, l := range frame {
				if w := ansi.StringWidth(l); w > sz[0] {
					t.Errorf("%v %v: line %d is %d wide: %q", sz, keys, i, w, l)
				}
			}
			for _, e := range a.WhichKey() {
				click(a, e.X, e.Y) // every drawn row is on the screen and takes a click
				break
			}
		}
	}
}

func TestGoldenWhichKey(t *testing.T) {
	goldenScenario(t, "whichkey", func(a *App) { press(a, "g") })
}

func TestGoldenKeySheet(t *testing.T) {
	goldenScenario(t, "keysheet", func(a *App) { press(a, "?") })
}
