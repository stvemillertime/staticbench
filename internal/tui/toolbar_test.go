package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// toolBt is the drawn toolbar button with the label.
func toolBt(t *testing.T, a *App, label string) ToolButton {
	t.Helper()
	a.Render()
	for _, b := range a.Toolbar() {
		if b.Label == label {
			return b
		}
	}
	// An extra button the row had no room for: a wider window has it.
	if a.w < 140 {
		a.Update(tea.WindowSizeMsg{Width: 140, Height: a.h})
		return toolBt(t, a, label)
	}
	t.Fatalf("no toolbar button %q in %+v", label, a.Toolbar())
	return ToolButton{}
}

// clickTool clicks the button and runs what it started.
func clickTool(t *testing.T, a *App, label string) {
	t.Helper()
	b := toolBt(t, a, label)
	clickDrain(a, b.X0, headerRows, tea.MouseLeft)
	a.Render()
}

// TestToolbarCommands: every button runs a registered command that has a
// key binding with the same Args, so the button adds no action of its
// own (CLAUDE.md: keyboard, mouse and palette, or none).
func TestToolbarCommands(t *testing.T) {
	a := newApp(t, 98, 22)
	seen := map[string]bool{}
	for _, bt := range toolButtons {
		if seen[bt.label] {
			t.Errorf("%s: label used twice", bt.label)
		}
		seen[bt.label] = true
		c, ok := a.Registry().Get(bt.cmd)
		if !ok {
			t.Errorf("%s: command %s is not registered", bt.label, bt.cmd)
			continue
		}
		bound := false
		for _, b := range c.Bindings {
			bound = bound || b.Args == bt.args
		}
		// The palette prefixes are typed into the palette, which ctrl+p opens.
		if !bound && bt.cmd != "palette.open" {
			t.Errorf("%s: no key binding of %s has its Args %+v", bt.label, bt.cmd, bt.args)
		}
	}
}

// TestToolbarLayout: the row sits under the header, fits the minimum
// workbench with its group separators, drops them and then buttons when
// narrower, and gives its row back to the panels in a short terminal.
func TestToolbarLayout(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	row := plain(a)[headerRows]
	// Since the Status button the minimum workbench
	// is short of the whole row; with Settings a gear
	// it is one button short: History goes
	// first, and ›1 has it. Status carries the worst state's mark (the
	// fixture has no FLOSS).
	want := " ◂ Back  Fwd ▸ │ Open… │ Status !  Analysis  Rules  Agent  Queue  ⚙ │ ? Keys  Explain  Ask ›1"
	if row != want {
		t.Errorf("row %q, want %q", row, want)
	}
	if len(a.Toolbar()) != len(toolButtons)-1 {
		t.Errorf("%d buttons drawn", len(a.Toolbar()))
	}
	a.Update(tea.WindowSizeMsg{Width: 107, Height: 22})
	if row = plain(a)[headerRows]; row != " ◂ Back  Fwd ▸  History │ Open… │ Status !  Analysis  Rules  Agent  Queue  ⚙ │ ? Keys  Explain  Ask" ||
		len(a.Toolbar()) != len(toolButtons) {
		t.Errorf("107 columns: %q (%d buttons)", row, len(a.Toolbar()))
	}
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	row = plain(a)[headerRows]
	for _, b := range a.Toolbar() {
		if got := ansi.Cut(row, b.X0, b.X1); got != b.Label {
			t.Errorf("%s: columns %d–%d hold %q", b.Label, b.X0, b.X1, got)
		}
	}
	if r, _ := a.layout.Rect(PanelCenter); r.Y != 2 || r.H != 22-2-a.footRows() {
		t.Errorf("panels at %+v", r)
	}

	a.Update(tea.WindowSizeMsg{Width: 80, Height: 22})
	row = plain(a)[headerRows]
	// The first extras go (History, Ask, Agent, then Explain) and ›4
	// says so; the other page buttons and the separators stay.
	if want := " ◂ Back  Fwd ▸ │ Open… │ Status !  Analysis  Rules  Queue  ⚙ │ ? Keys ›4"; row != want ||
		len(a.Toolbar()) != len(toolButtons)-4 || ansi.StringWidth(row) > 80 {
		t.Errorf("80 columns: %q (%d buttons), want %q", row, len(a.Toolbar()), want)
	}
	// A click on ›4 opens the four as a menu, and an item runs its button.
	if x := strings.Index(row, "›4"); x < 0 {
		t.Fatalf("80 columns: no ›4 in %q", row)
	} else {
		clickDrain(a, len([]rune(row[:x])), headerRows, tea.MouseLeft)
	}
	if a.menu == nil || len(a.menu.items) != 4 || a.menu.items[0].title != "History" {
		t.Fatalf("›4: menu %+v", a.menu)
	}
	press(a, "esc")
	a.Update(tea.WindowSizeMsg{Width: 130, Height: 22})
	if row = plain(a)[headerRows]; !strings.Contains(row, "History") || len(a.Toolbar()) != len(toolButtons) {
		t.Errorf("120 columns: %q (%d buttons)", row, len(a.Toolbar()))
	}
	a.Update(tea.WindowSizeMsg{Width: 40, Height: 22})
	row = plain(a)[headerRows]
	if n := len(a.Toolbar()); n == 0 || n >= len(toolButtons) || ansi.StringWidth(row) > 40 {
		t.Errorf("40 columns: %q (%d buttons)", row, n)
	}
	for _, b := range a.Toolbar() {
		if got := ansi.Cut(row, b.X0, b.X1); got != b.Label {
			t.Errorf("40 columns, %s: columns %d–%d hold %q", b.Label, b.X0, b.X1, got)
		}
	}

	a.Update(tea.WindowSizeMsg{Width: 98, Height: toolbarMinH - 1})
	if a.Toolbar() != nil || strings.Contains(plain(a)[1], "Back") {
		t.Errorf("short terminal still has the toolbar: %q", plain(a)[1])
	}
	if r, _ := a.layout.Rect(PanelCenter); r.Y != 1 {
		t.Errorf("short terminal: panels at %+v", r)
	}
}

// TestToolbarGreyed: buttons that do not apply are off and a click on
// one only says why.
func TestToolbarGreyed(t *testing.T) {
	// No sample: the pages that need none and the overlays apply. Agent
	// and Ask are off: this app has no agent.
	a := newApp(t, 98, 22)
	for _, b := range a.Toolbar() {
		if want := b.Label == "Analysis" || b.Label == "Rules" || b.Label == "Queue" || b.Label == "? Keys" || b.Label == "Open…" || b.Label == "Explain" || b.Label == "⚙"; b.On != want {
			t.Errorf("no sample: %s on=%v", b.Label, b.On)
		}
		if !b.On && b.Why == "" {
			t.Errorf("no sample: %s has no reason", b.Label)
		}
	}
	for _, label := range []string{"Agent", "Ask"} {
		if b := toolBt(t, a, label); !strings.HasPrefix(b.Why, "no agent: ") {
			t.Errorf("no agent: %s says %q", label, b.Why)
		}
	}
	// With an agent they are on.
	withAgent, _ := agentApp(t, 98, 22, agentFake(nil))
	for _, label := range []string{"Agent", "Ask"} {
		if b := toolBt(t, withAgent, label); !b.On {
			t.Errorf("an agent: %s is off: %q", label, b.Why)
		}
	}
	// A button that is off says why: nothing to go back to.
	clickTool(t, a, "◂ Back")
	if a.Status() != "◂ Back: no sample open" {
		t.Errorf("status %q", a.Status())
	}
	// W needs a sample's cart, and says so.
	pressDrain(a, "W")
	if !strings.Contains(a.Status(), "no sample open") {
		t.Errorf("W with no sample: %q", a.Status())
	}

	a = newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	for label, why := range map[string]string{
		"◂ Back":  "nothing to go back to",
		"Fwd ▸":   "nothing to go forward to",
		"History": "no jump made yet",
	} {
		b := toolBt(t, a, label)
		if b.On || !strings.Contains(b.Why, why) {
			t.Errorf("%s: on=%v why=%q", label, b.On, b.Why)
		}
		before := a.Panel(PanelCenter).Active
		clickTool(t, a, label)
		if !strings.HasPrefix(a.Status(), label+": ") || a.PaletteOpen() || a.Panel(PanelCenter).Active != before {
			t.Errorf("%s clicked while off: status %q", label, a.Status())
		}
	}
	if ok, why := a.Can("wizard.open", Args{}); !ok {
		t.Errorf("W off with a sample and a case: %q", why)
	}
	// A pending chord does not survive a toolbar click.
	press(a, "g")
	clickTool(t, a, "◂ Back")
	if a.Keymap().Pending() != "" {
		t.Errorf("pending %q after a click", a.Keymap().Pending())
	}
}

// TestToolbarHistory: Back and Fwd follow the jump history.
func TestToolbarHistory(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	a.Run("jump.to", Args{Offset: 0x100, HasOffset: true})
	a.Run("jump.to", Args{Offset: 0x200, HasOffset: true})
	if !toolBt(t, a, "◂ Back").On || toolBt(t, a, "Fwd ▸").On {
		t.Fatalf("after two jumps: %+v", a.Toolbar())
	}
	clickTool(t, a, "◂ Back")
	if off, _, _ := a.Hex().CursorSpan(); off != 0x100 {
		t.Errorf("Back → %#x", off)
	}
	if !toolBt(t, a, "Fwd ▸").On {
		t.Fatal("Fwd off after Back")
	}
	clickTool(t, a, "Fwd ▸")
	if off, _, _ := a.Hex().CursorSpan(); off != 0x200 {
		t.Errorf("Fwd → %#x", off)
	}
}

// TestToolbarOpenAndKeys: Open… opens the file picker, History the
// history list, and Keys the focused view's cheat sheet.
func TestToolbarOpenAndKeys(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	addFixtureTab(t, a, secondSample(), "/samples/second.exe")
	clickTool(t, a, "Open…")
	if open, _, rows, _ := a.OpenPicker(); !open || a.PaletteOpen() || len(rows) < 3 || rows[0] != "OPEN TABS" {
		t.Fatalf("Open…: picker %v rows %q", open, rows)
	}
	press(a, "esc")
	a.Run("jump.to", Args{Offset: 0x100, HasOffset: true})
	clickTool(t, a, "History")
	if open, rows, _ := a.HistoryList(); !open || len(rows) != 2 {
		t.Fatalf("History: list %v rows %q", open, rows)
	}
	press(a, "esc")
	clickTool(t, a, "? Keys")
	open, lines := a.KeySheet()
	if a.PaletteOpen() || !open || len(lines) == 0 || lines[0] != "Hex" {
		t.Fatalf("? Keys: palette %v, sheet %v %q", a.PaletteOpen(), open, lines)
	}
}

// TestToolbarCode: the function list is a tab of the Analysis page, and
// the wizard that "New rule from this function" shows is a page.
func TestToolbarCode(t *testing.T) {
	a, _, key := newFnApp(t, fnFixture(), fnHit)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Author: "sm"}
	if ok, _ := a.Can("code.label", Args{}); ok {
		t.Fatal("New rule from this function applies with no function shown")
	}
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	if ok, why := a.Can("code.label", Args{}); !ok {
		t.Fatalf("New rule from this function does not apply in a function view: %q", why)
	}
	if b := toolBt(t, a, "Analysis"); !b.Active {
		t.Errorf("Analysis not lit over Dis: %+v", b)
	}
	pressDrain(a, "g", "L") // New rule from this function (ctrl+n is the blank one)
	if _, ok := a.Panel(PanelCenter).view().(*wizview.View); !ok {
		t.Fatalf("g L did not show the wizard (status %q)", a.Status())
	}
	if b := toolBt(t, a, "Rules"); !b.Active || toolBt(t, a, "Analysis").Active {
		t.Errorf("Rules not the lit page: %+v", a.Toolbar())
	}
}

// TestGoldenToolbar: the row with a function open (New rule applies).
func TestGoldenToolbar(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _, key := newFnApp(t, fnFixture(), fnHit)
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		a.selectEvidence(key)
		a.focus = PanelEvidence
		pressDrain(a, "g", "F")
		checkGolden(t, "toolbar", sz[0], sz[1], a.Render())
	}
}
