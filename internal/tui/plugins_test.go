package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// TestSettingsPlugins is the screen half of the plugin host: Settings
// lists the plugins folder, a folder that is not a plugin with what is
// wrong; nothing is started by listing; Enter switches a plugin on,
// which is kept in ui.toml and starts it once to see that it answers; a
// plugin that hangs is a sentence under its row and in the status line,
// not a hang; [check] and g l check again; Enter switches it off; a
// plugin whose folder is gone is no longer switched on; and the words
// are in the glossary.
func TestSettingsPlugins(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	plugintest.Install(t, paths.Plugins, "xorbf", "ok", plugintest.Manifest("xorbf", "transform", `about = "Tries every XOR key"`))
	plugintest.Install(t, paths.Plugins, "sleepy", "hang", plugintest.Manifest("sleepy", "view"))
	if err := os.MkdirAll(filepath.Join(paths.Plugins, "half"), 0o700); err != nil {
		t.Fatal(err)
	}
	var started []string
	check := func(ctx context.Context, m *plugin.Manifest) (plugin.CheckResult, error) {
		started = append(started, m.Name)
		res, err := plugin.Check(ctx, m, plugin.Options{HandshakeTimeout: 300 * time.Millisecond})
		res.Took = 12 * time.Millisecond
		return res, err
	}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), PluginCheck: check, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 126})
	clickTool(t, a, "⚙")
	settle(a)
	v := a.Panel(PanelCenter).view().(*setview.View)
	lines := plain(a)
	for _, want := range []string{
		"PLUGINS  programs that add views, engines and transforms · in ",
		"   name      version   adds       runs as  switched on  what it is",
		"   half      cannot be used",
		"             no plugin.toml in it",
		"   sleepy    0.1.0     view       exec     no",
		"   xorbf     0.1.0     transform  exec     no           Tries every XOR key",
		"so it is started only while it is switched on: Enter on its row",
		"staticbench plugin new view my-view",
		"   plugins            ",
	} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if hasLine(lines, "[check]") {
		t.Error("a plugin that is off has a [check]")
	}
	if v.Select("plugin:half") {
		t.Error("a folder that is not a plugin has an action")
	}
	// Off means not started: by the button's action, by g l.
	drain(a, a.settingsAct("plugcheck:xorbf"))
	if !strings.Contains(a.Status(), "xorbf is switched off") {
		t.Errorf("a check of a plugin that is off: %q", a.Status())
	}
	pressDrain(a, "g", "l")
	if !strings.Contains(a.Status(), "no plugin is switched on") {
		t.Errorf("g l with none on: %q", a.Status())
	}
	if len(started) != 0 {
		t.Fatalf("started with nothing switched on: %v", started)
	}

	// On.
	if !v.Select("plugin:xorbf") {
		t.Fatal("no xorbf row")
	}
	pressDrain(a, "enter")
	lines = plain(a)
	if !hasLine(lines, "   xorbf     0.1.0     transform  exec     yes          Tries every XOR key") || !hasLine(lines, "[check]") ||
		!hasLine(lines, "             answers: api 1, version 9.9.9, in 12 ms") || a.Status() != "plugin xorbf answers: api 1, version 9.9.9, in 12 ms" {
		t.Errorf("Enter on xorbf (status %q):\n%s", a.Status(), strings.Join(lines, "\n"))
	}
	if ui, err := readUI(paths.UIPath()); err != nil || !slices.Equal(ui.Plugins, []string{"xorbf"}) {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
	if !slices.Equal(started, []string{"xorbf"}) {
		t.Errorf("started %v", started)
	}
	// A plugin that hangs: a sentence, in bounded time.
	if !v.Select("plugin:sleepy") {
		t.Fatal("no sleepy row")
	}
	t0 := time.Now()
	pressDrain(a, "enter")
	const hung = "plugin sleepy did not answer the handshake within 300ms and was stopped"
	if lines = plain(a); time.Since(t0) > 5*time.Second || a.Status() != hung || !hasLine(lines, "             "+hung+" ") ||
		!hasLine(lines, "   sleepy    0.1.0     view       exec     yes") {
		t.Errorf("Enter on sleepy after %s (status %q):\n%s", time.Since(t0), a.Status(), strings.Join(lines, "\n"))
	}
	// [check] by the mouse, and g l for all that are on.
	plugintest.SetMode(t, filepath.Join(paths.Plugins, "sleepy"), "crash")
	for y, l := range plain(a) {
		if before, _, ok := strings.Cut(l, "[check]"); ok && strings.Contains(l, "   sleepy ") {
			clickDrain(a, len([]rune(before))+2, y, tea.MouseLeft)
		}
	}
	if !strings.HasPrefix(a.Status(), "plugin sleepy stopped: it ended with exit status 3; it last wrote: fakeplugin: cannot find my license file") {
		t.Errorf("a click on [check]: %q", a.Status())
	}
	started = nil
	pressDrain(a, "g", "l")
	if slices.Sort(started); !slices.Equal(started, []string{"sleepy", "xorbf"}) {
		t.Errorf("g l started %v", started)
	}
	if lines = plain(a); !hasLine(lines, "answers: api 1, version 9.9.9, in 12 ms") || !hasLine(lines, "it ended with exit status 3") {
		t.Errorf("after g l:\n%s", strings.Join(lines, "\n"))
	}
	if ok, why := a.Can("plugins.check", Args{}); !ok {
		t.Errorf("plugins.check cannot run: %s", why)
	}
	// The words are explained.
	for what, want := range map[string]string{"PLUGINS": "never started until you switch it on", "switched on": "Whether staticbench may start", "adds": "What the plugin adds",
		"runs as": "exec is a program", "check": "Starts the plugin", "answers:": "said who it is", "cannot be used": "not a plugin staticbench can start"} {
		if _, text := hoverOn(t, a, what, -1); !strings.Contains(text, want) {
			t.Errorf("hover on %q: %q", what, text)
		}
	}
	// Off again.
	v.Select("plugin:xorbf")
	pressDrain(a, "enter")
	if lines = plain(a); !hasLine(lines, "   xorbf     0.1.0     transform  exec     no ") || hasLine(lines, "answers: api") || !strings.Contains(a.Status(), "xorbf is switched off") {
		t.Errorf("Enter on xorbf again (status %q):\n%s", a.Status(), strings.Join(lines, "\n"))
	}
	if ui, _ := readUI(paths.UIPath()); !slices.Equal(ui.Plugins, []string{"sleepy"}) {
		t.Errorf("ui.toml: %+v", ui)
	}
	// A folder that is gone is no longer switched on, so one that comes
	// back under its name starts off.
	if err := os.RemoveAll(filepath.Join(paths.Plugins, "sleepy")); err != nil {
		t.Fatal(err)
	}
	clickTool(t, a, "Analysis")
	clickTool(t, a, "⚙")
	settle(a)
	if lines = plain(a); hasLine(lines, "   sleepy ") {
		t.Errorf("sleepy is still listed:\n%s", strings.Join(lines, "\n"))
	}
	if ui, _ := readUI(paths.UIPath()); len(ui.Plugins) != 0 {
		t.Errorf("ui.toml after the folder went: %+v", ui)
	}
}

// TestRVSEC013PluginBuildRecorded:
// a plugin rebuilt while it is on still runs at its next start, and
// Settings says so. Switching it on records its entry's sha256 in
// ui.toml; a rebuilt entry is marked "rebuilt since it was switched on"
// with both builds; switching it off and on approves the new one; and
// switching it off forgets the build.
func TestRVSEC013PluginBuildRecorded(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	dir := plugintest.Install(t, paths.Plugins, "xorbf", "ok", plugintest.Manifest("xorbf", "transform"))
	check := func(ctx context.Context, m *plugin.Manifest) (plugin.CheckResult, error) {
		return plugin.Check(ctx, m, plugin.Options{HandshakeTimeout: 2 * time.Second})
	}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), PluginCheck: check, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 200, Height: 100})
	clickTool(t, a, "⚙")
	settle(a)
	v := a.Panel(PanelCenter).view().(*setview.View)
	first := plugin.List(paths.Plugins)[0].Build
	if len(first) != 64 {
		t.Fatalf("the listed build %q", first)
	}
	if !v.Select("plugin:xorbf") {
		t.Fatal("no xorbf row")
	}
	pressDrain(a, "enter")
	if ui, err := readUI(paths.UIPath()); err != nil || ui.PluginBuilds["xorbf"] != first {
		t.Fatalf("ui.toml after the switch-on: %+v %v", ui.PluginBuilds, err)
	}
	if want := "build: " + first[:12] + ", the one switched on"; !hasLine(plain(a), want) {
		t.Errorf("no %q in:\n%s", want, strings.Join(plain(a), "\n"))
	}
	// Rebuilt: another program at the entry (the fake, with a byte more).
	entry := filepath.Join(dir, "run")
	b, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, append(b, 0), 0o700); err != nil { //nolint:gosec // the test's own plugin
		t.Fatal(err)
	}
	drain(a, a.settingsAct("refresh"))
	settle(a)
	now := plugin.List(paths.Plugins)[0].Build
	want := "build: rebuilt since it was switched on (" + first[:12] + ", now " + now[:12] + ") ·"
	if !hasLine(plain(a), want) {
		t.Errorf("no %q in:\n%s", want, strings.Join(plain(a), "\n"))
	}
	// Off forgets it; on again approves the new build.
	if !v.Select("plugin:xorbf") {
		t.Fatal("no xorbf row")
	}
	pressDrain(a, "enter")
	if ui, _ := readUI(paths.UIPath()); len(ui.PluginBuilds) != 0 {
		t.Errorf("switched off, ui.toml keeps %v", ui.PluginBuilds)
	}
	pressDrain(a, "enter")
	if ui, _ := readUI(paths.UIPath()); ui.PluginBuilds["xorbf"] != now {
		t.Errorf("switched on again: %v, want %s", ui.PluginBuilds, now)
	}
}

// TestRVSEC014SettingsWASMMemory: Settings shows the wasm memory cap, 512
// MB at first; Enter on its row steps it (1024, 2048, 4096, then 512),
// tells the runner, and keeps it in ui.toml.
func TestRVSEC014SettingsWASMMemory(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	plugintest.Install(t, paths.Plugins, "xorbf", "ok", plugintest.Manifest("xorbf", "transform"))
	var told []int
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), SetWASMMemory: func(mb int) { told = append(told, mb) }, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 200, Height: 100})
	clickTool(t, a, "⚙")
	settle(a)
	v := a.Panel(PanelCenter).view().(*setview.View)
	if !hasLine(plain(a), "   wasm memory  512 MB  the most one wasm transform may take") {
		t.Errorf("no cap row in:\n%s", strings.Join(plain(a), "\n"))
	}
	if !v.Select("wasmmem") {
		t.Fatal("no cap row to select")
	}
	for range 4 {
		pressDrain(a, "enter")
	}
	if !slices.Equal(told, []int{1024, 2048, 4096, 512}) {
		t.Errorf("told %v", told)
	}
	pressDrain(a, "enter")
	if ui, _ := readUI(paths.UIPath()); ui.WASMMemoryMB != 1024 {
		t.Errorf("ui.toml wasm_memory_mb = %d", ui.WASMMemoryMB)
	}
	if !hasLine(plain(a), "   wasm memory  1024 MB") {
		t.Errorf("the row after a step:\n%s", strings.Join(plain(a), "\n"))
	}
}
