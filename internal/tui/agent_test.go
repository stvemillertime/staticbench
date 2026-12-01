package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// TestSettingsAgent: Settings lists each agent CLI with
// where it is found, its version and whether it is in use; Enter, a click,
// g O and the menu switch it, ui.toml keeps the pick and config.toml is
// never written; a CLI that is not offered is not switched on; every word
// of the rows is in the glossary.
func TestSettingsAgent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	paths := config.PathsFor(home)
	if err := os.MkdirAll(paths.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgBody := "[llm]\nagent = \"claude\"\n"
	if err := os.WriteFile(paths.Config, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	probed := 0
	probe := func(_ context.Context, kind, path string) agentcli.Found {
		probed++
		if kind == agentcli.Claude {
			return agentcli.Found{Kind: kind, Path: path, Resolved: filepath.Join(home, ".local", "bin", "claude"), Version: "2.1.327 (Claude Code)", Verified: true}
		}
		return agentcli.Found{Kind: kind, Path: path, Err: "not found"}
	}
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Settings: SettingsOptions{UIPath: paths.UIPath(), Home: paths, SweepEvery: -1,
		LLM: config.LLMConfig{Agent: "claude"}, ProbeAgent: probe}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	clickTool(t, a, "⚙")
	settle(a)
	v, ok := a.Panel(PanelCenter).view().(*setview.View)
	if !ok {
		t.Fatalf("the center view is not Settings (status %q)", a.Status())
	}
	if probed == 0 || probed%len(agentcli.Kinds) != 0 { // every CLI, each look
		t.Errorf("probed %d CLIs", probed)
	}
	var frames []string
	shot := func() { frames = append(frames, strings.Join(plain(a), "\n")) }
	if !v.Select("agent:claude") {
		t.Fatal("no row for claude")
	}
	v.Scroll(12) // the notes under the rows in view too
	shot()
	frame := frames[0]
	for _, want := range []string{"AGENT", "found at", "its version", "in use", "~/.local/bin/claude", "2.1.327 (Claude Code)", "not found", "not offered yet",
		"   model   the CLI's own                 config.toml", "   timeout 5m0s", "$0.50 a turn", "every tool off · an empty folder · nothing of your setup loaded · from [llm] in config.toml"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q", want)
		}
	}
	if a.Status() == "" || !strings.Contains(v.Where(), "claude is in use") {
		t.Errorf("where: %q", v.Where())
	}

	// Enter on the one in use switches the agent off; ui.toml keeps it.
	pressDrain(a, "enter")
	ui, _ := readUI(paths.UIPath())
	if ui.Agent != "off" || !strings.Contains(a.Status(), "the agent is off") {
		t.Fatalf("off: ui %q status %q", ui.Agent, a.Status())
	}
	shot()
	// Enter again uses it: config.toml's pick, so ui.toml holds none.
	pressDrain(a, "enter")
	if ui, _ = readUI(paths.UIPath()); ui.Agent != "" || a.set.agentInUse() != "claude" {
		t.Fatalf("on: ui %q in use %q", ui.Agent, a.set.agentInUse())
	}
	// Codex is not offered: nothing changes.
	if !v.Select("agent:codex") {
		t.Fatal("no row for codex")
	}
	pressDrain(a, "enter")
	if a.set.agentInUse() != "claude" || !strings.Contains(a.Status(), "codex is not offered yet") {
		t.Errorf("codex: in use %q status %q", a.set.agentInUse(), a.Status())
	}
	// g O steps off and on again (codex is skipped).
	pressDrain(a, "g", "O")
	if a.set.agentInUse() != "" {
		t.Errorf("g O: in use %q", a.set.agentInUse())
	}
	shot()
	pressDrain(a, "g", "O")
	if a.set.agentInUse() != "claude" {
		t.Errorf("g O again: in use %q", a.set.agentInUse())
	}
	// The palette has it.
	if _, ok := a.reg.Get("settings.agent"); !ok {
		t.Error("no palette command settings.agent")
	}
	if b, _ := os.ReadFile(paths.Config); string(b) != cfgBody {
		t.Errorf("config.toml was written: %q", b)
	}

	all := strings.Join(frames, "\n")
	for _, term := range []string{"AGENT", "cli", "found at", "not found", "its version", "in use", "not offered yet",
		"every tool off · an empty folder · nothing of your setup loaded"} {
		if !strings.Contains(all, term) {
			t.Errorf("Settings: %q is never drawn", term)
		}
		if glossFor("Settings", term) == "" {
			t.Errorf("Settings: %q has no glossary entry", term)
		}
	}
}

func glossFor(scope, term string) string {
	for _, g := range glossary {
		for _, x := range g.terms {
			if g.scope == scope && x == term {
				return g.text
			}
		}
	}
	return ""
}
