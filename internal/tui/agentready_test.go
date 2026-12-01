package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/llm/agentcli"
	agentview "staticbench/internal/tui/views/agent"
)

// agentCmds are the agent's commands: off together when there is no agent.
var agentCmds = []CommandID{"agent.ask", "agent.page", "agent.send", "agent.rule", "agent.followup",
	"agent.keep", "agent.again", "agent.use", "agent.thread", "agent.help", "agent.install"}

// TestAgentReady: there is an agent when a CLI is picked, it is one that
// is offered and its program was found by the start's look; until then
// every agent command is off with the reason, and Settings' own stay on.
func TestAgentReady(t *testing.T) {
	found := map[string]bool{}
	probe := func(_ context.Context, kind, path string) agentcli.Found {
		f := agentcli.Found{Kind: kind, Path: path, Verified: agentcli.Verified[kind]}
		if found[kind] {
			f.Resolved, f.Version = "/opt/bin/"+path, "1.0"
		} else {
			f.Err = "not found"
		}
		return f
	}
	app := func(agent string) *App {
		t.Helper()
		paths := config.PathsFor(t.TempDir())
		fixtureSettings = &SettingsOptions{Home: paths, SweepEvery: -1, LLM: config.LLMConfig{Agent: agent}, ProbeAgent: probe}
		defer func() { fixtureSettings = nil }()
		return newSampleApp(t, fixtureSample(), 98, 22, nil)
	}
	// look is the start's look answering (the fixture drops the commands
	// of the Updates that build it, the look's job among them).
	look := func(a *App) {
		a.set.agentsAsked = false
		settle(a)
	}
	check := func(a *App, want string) {
		t.Helper()
		ok, why := a.agentReady()
		if ok != (want == "") || !strings.Contains(why, want) {
			t.Errorf("agentReady = %v, %q; want %q", ok, why, want)
		}
		for _, id := range agentCmds {
			if can, w := a.Can(id, Args{}); can != ok && (ok || w != why) {
				t.Errorf("%s: can=%v %q with ready=%v", id, can, w, ok)
			} else if !ok && can {
				t.Errorf("%s is on with no agent", id)
			}
		}
		for _, id := range []CommandID{"settings.agent", "settings.open", "agent.stop"} {
			if can, w := a.Can(id, Args{}); !can {
				t.Errorf("%s is off (%q): the agent could not be switched on", id, w)
			}
		}
		for _, label := range []string{"Agent", "Ask"} {
			if b := toolBt(t, a, label); b.On != ok {
				t.Errorf("toolbar %s on=%v with ready=%v", label, b.On, ok)
			}
		}
	}

	a := app("")
	look(a)
	check(a, "no agent: Settings → AGENT picks one (g O)")

	// Picked, and the start's look has not answered yet.
	a = app("claude")
	check(a, "no agent: still looking for claude")
	look(a) // not found
	check(a, "no agent: claude is not found")
	// By key too (a key runs the command without asking Can).
	for _, k := range [][]string{{"Q"}, {"q", "p"}} {
		pressDrain(a, k...)
		if !strings.Contains(a.Status(), "no agent: claude is not found") || a.pageCmd() == "agent.page" {
			t.Errorf("%v with no agent: status %q, page %s", k, a.Status(), a.pageCmd())
		}
	}

	found["claude"] = true
	a = app("claude")
	look(a)
	check(a, "")

	// A CLI that is not offered is no agent, found or not.
	found["antigravity"] = true
	a = app("antigravity")
	look(a)
	check(a, "no agent: antigravity is not offered yet")
}

// TestAgentGone: the Agent page gives way to Analysis when the agent is
// switched off under it.
func TestAgentGone(t *testing.T) {
	a, _ := agentApp(t, 98, 22, agentFake(nil))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	a.Run("agent.page", Args{})
	if _, ok := a.Panel(PanelCenter).page().(*agentview.View); !ok {
		t.Fatalf("the Agent page is not showing (status %q)", a.Status())
	}
	a.setAgent("off")
	if _, ok := a.Panel(PanelCenter).page().(*agentview.View); ok || a.pageCmd() != "analysis.open" {
		t.Errorf("the Agent page still shows with no agent (page %s)", a.pageCmd())
	}
	if !strings.HasPrefix(a.Status(), "no agent: ") {
		t.Errorf("status %q", a.Status())
	}
	if ok, _ := a.Can("agent.page", Args{}); ok {
		t.Error("agent.page is on with no agent")
	}

	// Switched off from Settings, with the Agent page under it: the page
	// does not come back when Settings is left.
	a, _ = agentApp(t, 98, 22, agentFake(nil))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	a.Run("agent.page", Args{})
	a.Run("settings.open", Args{})
	a.setAgent("off")
	a.Run("settings.open", Args{}) // leaves Settings for the page under it
	settle(a)
	if a.pageCmd() == "agent.page" {
		t.Error("the Agent page came back from under Settings with no agent")
	}
}
