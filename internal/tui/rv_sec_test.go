package tui

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/theme"
)

// TestRVSEC001PluginSwitchedOffOnDiskStaysOff:
// a plugin that something other than this App switched off in ui.toml
// (staticbench plugin install-draft does, for a draft that takes the name
// of a plugin that was on) is not switched on again by the App's next
// write of ui.toml, nor kept on in the running App.
func TestRVSEC001PluginSwitchedOffOnDiskStaysOff(t *testing.T) {
	paths := config.PathsFor(t.TempDir())
	dir := filepath.Join(paths.Plugins, "foo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestName), []byte(plugintest.Manifest("foo", "engine")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteUI(paths.UIPath(), config.UI{Plugins: []string{"foo"}}); err != nil {
		t.Fatal(err)
	}
	ui, err := readUI(paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	var told [][]string
	names := func(on []*plugin.Manifest) []string {
		var n []string
		for _, m := range on {
			n = append(n, m.Name)
		}
		return n
	}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Settings: SettingsOptions{
		UI: ui, UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), SweepEvery: -1,
		SetEngines: func(on []*plugin.Manifest) []error { told = append(told, names(on)); return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	if !a.set.pluginOn("foo") {
		t.Fatal("foo is not on at start")
	}

	// Another program switches foo off, then the App writes ui.toml for
	// something else (a layout drag, a setting).
	if err := config.WriteUI(paths.UIPath(), config.UI{}); err != nil {
		t.Fatal(err)
	}
	a.set.ui.Theme = "mono"
	before := len(told)
	saveUIDrain(a)

	got, err := readUI(paths.UIPath())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Plugins, "foo") {
		t.Errorf("the App switched foo on again in ui.toml: %v", got.Plugins)
	}
	if got.Theme != "mono" {
		t.Errorf("the App's own change was not written: theme %q", got.Theme)
	}
	if a.set.pluginOn("foo") {
		t.Error("foo is still on in the App")
	}
	if len(told) == before || slices.Contains(told[len(told)-1], "foo") {
		t.Errorf("the engines were not told foo is off: %v", told)
	}

	// Switched on here, after that, it stays on: the analyst's own switch.
	a.set.ui.Plugins = []string{"foo"}
	saveUIDrain(a)
	if got, _ = readUI(paths.UIPath()); !slices.Contains(got.Plugins, "foo") {
		t.Errorf("a plugin switched on in the App was not kept: %v", got.Plugins)
	}

	// Switched off on disk again: the Settings load (a job that reads
	// ui.toml) switches it off in the running App before any write.
	if err := config.WriteUI(paths.UIPath(), config.UI{}); err != nil {
		t.Fatal(err)
	}
	a.applySettingsLoaded(settingsLoadedMsg{Plugins: plugin.List(paths.Plugins), DiskRead: true})
	if a.set.pluginOn("foo") {
		t.Error("the Settings load kept foo on")
	}
}
