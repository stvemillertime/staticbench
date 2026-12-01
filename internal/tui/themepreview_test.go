package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/config"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// previewApp is an App on Settings with the built-in themes, mono on.
func previewApp(t *testing.T) (*App, *setview.View, config.Paths) {
	t.Helper()
	paths := config.PathsFor(t.TempDir())
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
	clickTool(t, a, "⚙")
	settle(a)
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is not Settings (status %q)", a.Status())
	}
	return a, v, paths
}

// savedTheme is ui.toml's theme ("" with no file).
func savedTheme(t *testing.T, a *App, paths config.Paths) string {
	t.Helper()
	settle(a)
	ui, err := readUI(paths.UIPath())
	if err != nil {
		return ""
	}
	return ui.Theme
}

// TestThemePreview: the Settings cursor moved onto a theme's
// row draws the whole screen in it and saves nothing; moving on to
// another theme previews that one; a row that is not a theme, Esc, or
// another page puts the theme that is on back; Enter keeps it and
// ui.toml remembers it; a click on a row keeps it too.
func TestThemePreview(t *testing.T) {
	a, v, paths := previewApp(t)
	monoFrame := a.Render()
	// latte is above gruvbox: onto it from mocha with j.
	if !v.Select("theme:mocha") {
		t.Fatal("no mocha row")
	}
	pressDrain(a, "j") // latte
	if a.tk.Name != "latte" || !a.thPrev.on {
		t.Fatalf("onto latte: drawn in %q (preview %v), status %q", a.tk.Name, a.thPrev.on, a.Status())
	}
	if !hasLine(plain(a), " ● mono") || !hasLine(plain(a), "   latte") || !hasLine(plain(a), "previewing · Enter keeps it · Esc goes back") {
		t.Errorf("the rows while latte is previewed:\n%s", strings.Join(plain(a), "\n"))
	}
	if got := savedTheme(t, a, paths); got != "" {
		t.Errorf("a preview saved ui.toml's theme %q", got)
	}
	// The whole screen: every row of the frame, the tab row and the status
	// line included, is drawn with latte's colours, which mono has none of.
	frame := a.Render()
	if frame == monoFrame {
		t.Fatal("the preview did not change the frame")
	}
	// latte's bars, its background and its low bar (#ccd0da, #eff1f5, #dce0e8).
	latte := []string{"48;2;204;208;218", "48;2;239;241;245", "48;2;220;224;232"}
	lines := strings.Split(frame, "\n")
	for j, i := range []int{0, len(lines) / 2, len(lines) - 1} {
		if !strings.Contains(lines[i], latte[j]) {
			t.Errorf("row %d is not on latte's %s under the preview: %q", i, latte[j], ansi.Strip(lines[i]))
		}
		if strings.Contains(monoFrame, latte[j]) {
			t.Errorf("mono's frame has latte's %s", latte[j])
		}
	}
	// On to the next theme: it is previewed, and mono is still what goes back.
	pressDrain(a, "j")
	if a.tk.Name != "tokyo-night" || a.themeOn() != "mono" {
		t.Errorf("onto tokyo-night: drawn %q, on %q", a.tk.Name, a.themeOn())
	}
	// Esc puts mono back and the cursor stays; the next key does not preview again.
	pressDrain(a, "esc")
	if a.tk.Name != "mono" || a.thPrev.on || !strings.Contains(a.Status(), "mono is back") {
		t.Errorf("Esc: drawn %q, preview %v, status %q", a.tk.Name, a.thPrev.on, a.Status())
	}
	if v.CursorAct() != "theme:tokyo-night" {
		t.Errorf("Esc moved the cursor to %q", v.CursorAct())
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
	if a.tk.Name != "mono" {
		t.Errorf("the preview came back without a move: %q", a.tk.Name)
	}
	// A row that is not a theme puts mono back.
	pressDrain(a, "j") // gruvbox
	if a.tk.Name != "gruvbox" {
		t.Fatalf("onto gruvbox: %q", a.tk.Name)
	}
	v.Select("splash")
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
	if a.tk.Name != "mono" || a.thPrev.on {
		t.Errorf("off the themes: drawn %q", a.tk.Name)
	}
	// Another page puts it back too.
	// (A cursor put on a row by something other than the analyst's key,
	// click or wheel previews nothing: the move onto gruvbox is a key.)
	v.Select("theme:tokyo-night")
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
	if a.tk.Name != "mono" || a.thPrev.on {
		t.Fatalf("a cursor that was not moved by hand previewed %q", a.tk.Name)
	}
	pressDrain(a, "j")
	if a.tk.Name != "gruvbox" {
		t.Fatalf("gruvbox again: %q", a.tk.Name)
	}
	clickTool(t, a, "Rules")
	if a.tk.Name != "mono" {
		t.Errorf("the Rules page kept the preview: %q", a.tk.Name)
	}
	clickTool(t, a, "⚙")
	settle(a)
	// Enter keeps it: ● moves, ui.toml has it, and the cursor's row stays it.
	v.Select("theme:gruvbox")
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 70})
	pressDrain(a, "enter")
	if a.tk.Name != "gruvbox" || a.thPrev.on || !hasLine(plain(a), " ● gruvbox") {
		t.Errorf("Enter: drawn %q, preview %v", a.tk.Name, a.thPrev.on)
	}
	if got := savedTheme(t, a, paths); got != "gruvbox" {
		t.Errorf("ui.toml after Enter: %q", got)
	}
	pressDrain(a, "k", "j")
	if a.tk.Name != "gruvbox" {
		t.Errorf("back onto the theme that is on: %q", a.tk.Name)
	}
	// A click on a row keeps it as well.
	x, y := chipAt(t, a, "   latte", "latte")
	clickDrain(a, x, y, tea.MouseLeft)
	if a.tk.Name != "latte" || a.thPrev.on {
		t.Errorf("click on latte: drawn %q, preview %v", a.tk.Name, a.thPrev.on)
	}
	if got := savedTheme(t, a, paths); got != "latte" {
		t.Errorf("ui.toml after the click: %q", got)
	}
}
