package tui

import (
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// layoutApp starts the app over home as `staticbench open` does: ui.toml
// as it is on disk, the fixture PE open.
func layoutApp(t *testing.T, paths config.Paths) *App {
	t.Helper()
	ui, err := readUI(paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	data := fixtureSample()
	buf := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	buf.Format = format.Sniff(data)
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Buffer: buf, Path: "/samples/fixture.dll",
		Settings: SettingsOptions{UI: ui, UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 50})
	settle(a)
	return a
}

func rectOf(t *testing.T, a *App, id layout.ID) layout.Rect {
	t.Helper()
	r, ok := a.Layout().Rect(id)
	if !ok {
		t.Fatalf("no %s panel on screen", id)
	}
	return r
}

// TestOneLayout: there is one layout, triage. The app
// comes back with its borders where they were dragged, ctrl+w 0 (the
// key, a panel's menu, the palette) puts them back, and nothing picks,
// saves or binds a layout.
func TestOneLayout(t *testing.T) {
	paths := config.PathsFor(t.TempDir())
	// An older ui.toml: another layout picked, a file type bound to one,
	// sizes for layouts there were then.
	old := "layout = \"hex-focus\"\n[layout_sizes]\nhex-focus = [40.0, 0.5]\ncompare = [30.0]\n[layout_types]\npe = \"strings-focus\"\n"
	if err := os.WriteFile(paths.UIPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	a := layoutApp(t, paths)
	if rectOf(t, a, PanelEvidence).W != 28 || rectOf(t, a, PanelInspector).W != 26 || rectOf(t, a, PanelCenter).X != 28 {
		t.Fatalf("start: evidence %+v center %+v inspector %+v", rectOf(t, a, PanelEvidence), rectOf(t, a, PanelCenter), rectOf(t, a, PanelInspector))
	}
	if s := a.Status(); strings.Contains(s, "layout") {
		t.Errorf("an older ui.toml is said in the status bar: %q", s)
	}

	// A border dragged: ui.toml has the sizes once the border is let go,
	// and not before. The older file's keys are gone with that write.
	a.Update(tea.MouseClickMsg{X: 27, Y: 20, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: 37, Y: 20, Button: tea.MouseLeft})
	if ui, _ := readUI(paths.UIPath()); len(ui.LayoutSizes) != 0 {
		t.Errorf("ui.toml was written during the drag: %+v", ui)
	}
	a.Update(tea.MouseReleaseMsg{X: 37, Y: 20, Button: tea.MouseLeft})
	if w := rectOf(t, a, PanelEvidence).W; w != 38 {
		t.Fatalf("dragged: Evidence is %d wide", w)
	}
	ui, err := readUI(paths.UIPath())
	if err != nil || len(ui.LayoutSizes) != 1 || len(ui.LayoutSizes["triage"]) != 2 || ui.LayoutSizes["triage"][0] != 38 {
		t.Fatalf("ui.toml: %+v %v", ui.LayoutSizes, err)
	}
	text, _ := os.ReadFile(paths.UIPath())
	for _, gone := range []string{"hex-focus", "compare", "layout_types", "strings-focus", "layout ="} {
		if strings.Contains(string(text), gone) {
			t.Errorf("ui.toml still has %q:\n%s", gone, text)
		}
	}

	// The app comes back with the border there.
	b := layoutApp(t, paths)
	if w := rectOf(t, b, PanelEvidence).W; w != 38 {
		t.Fatalf("restart: Evidence is %d wide", w)
	}

	// ctrl+w 0 puts the borders back and ui.toml forgets them.
	pressDrain(b, "ctrl+w", "0")
	if w := rectOf(t, b, PanelEvidence).W; w != 28 || !strings.Contains(b.Status(), "borders are back") {
		t.Errorf("ctrl+w 0: Evidence is %d wide (%q)", w, b.Status())
	}
	if ui, _ := readUI(paths.UIPath()); len(ui.LayoutSizes) != 0 {
		t.Errorf("ui.toml after the reset: %+v", ui.LayoutSizes)
	}

	// A right-click on a panel's border opens the panel's menu, which
	// has the reset; so has the palette.
	b.Update(tea.MouseClickMsg{X: 27, Y: 20, Button: tea.MouseLeft})
	b.Update(tea.MouseMotionMsg{X: 33, Y: 20, Button: tea.MouseLeft})
	b.Update(tea.MouseReleaseMsg{X: 33, Y: 20, Button: tea.MouseLeft})
	r := rectOf(t, b, PanelCenter)
	b.Update(tea.MouseClickMsg{X: r.X + r.W - 1, Y: r.Y + r.H - 1, Button: tea.MouseRight})
	if b.menu == nil || !hasLine(plain(b), "Reset the borders") || hasLine(plain(b), "Layouts…") {
		t.Fatalf("a border right-click: %+v\n%s", b.menu, strings.Join(plain(b), "\n"))
	}
	if !clickText(t, b, "Reset the borders") || rectOf(t, b, PanelEvidence).W != 28 {
		t.Errorf("the menu's reset: Evidence is %d wide", rectOf(t, b, PanelEvidence).W)
	}
	b.Update(tea.MouseClickMsg{X: 27, Y: 20, Button: tea.MouseLeft})
	b.Update(tea.MouseMotionMsg{X: 33, Y: 20, Button: tea.MouseLeft})
	b.Update(tea.MouseReleaseMsg{X: 33, Y: 20, Button: tea.MouseLeft})
	paletteRun(t, b, "borders back", "panels.reset")
	if w := rectOf(t, b, PanelEvidence).W; w != 28 {
		t.Errorf("the palette's reset: Evidence is %d wide", w)
	}

	// No layout is picked, saved or bound: the commands and their keys
	// are not there, and Settings has no LAYOUT section.
	for _, id := range []CommandID{"layout.pick", "layout.save", "layout.bind", "layout.menu"} {
		if _, ok := b.Registry().Get(id); ok {
			t.Errorf("%s is still a command", id)
		}
	}
	pressDrain(b, ",")
	if lines := plain(b); hasLine(lines, "LAYOUT") || hasLine(lines, "hex-focus") {
		t.Errorf("Settings still lists layouts:\n%s", strings.Join(lines, "\n"))
	}
	if _, err := os.Stat(paths.Home + "/layouts"); err == nil {
		t.Error("a layouts folder was made")
	}
}
