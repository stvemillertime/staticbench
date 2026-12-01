package tui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/llm/agentcli"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// The agent's CLI in Settings: which CLI the agent runs
// (config.toml's [llm] agent, or the pick kept in ui.toml), whether each
// is found and its version, and whether it is in use. Enter on a CLI's row
// uses it; Enter on the one in use switches the agent off. The probe
// (`<cli> --version`) runs in the Settings load job; nothing is sent to a
// model here. The model, timeout, budget, llm_confirm and the prompts are
// llmsettings.go.

func agentCommands() []Command {
	return []Command{{
		ID: "settings.agent", Title: "Agent: use the next agent CLI (claude, then codex and antigravity when they are offered) or switch the agent off",
		Bindings: []Binding{{Keys: []string{"g O"}, Short: "Agent CLI on or off"}},
		Run:      (*App).cmdAgentNext, Keep: true,
	}}
}

// agentInUse is the CLI the agent runs ("" when it is off).
func (s *settingsState) agentInUse() string { return agentcli.Pick(s.opts.LLM, s.ui.Agent) }

// probeAgents is the load job's look for each CLI (nil: not looked for).
func (s *settingsState) probeAgents(ctx context.Context) []agentcli.Found {
	probe := s.opts.ProbeAgent
	if probe == nil {
		return nil
	}
	out := make([]agentcli.Found, 0, len(agentcli.Kinds))
	for _, k := range agentcli.Kinds {
		out = append(out, probe(ctx, k, s.opts.LLM.PathOf(k)))
	}
	return out
}

// agentsProbedMsg is the start's look for each CLI.
type agentsProbedMsg struct{ Agents []agentcli.Found }

// wantAgentProbe looks for each agent CLI once at the start, in a job
// (`<cli> --version`; nothing is sent to a model), so the app knows
// whether there is an agent before Settings is ever opened. Each Settings
// load looks again.
func (a *App) wantAgentProbe() {
	s := &a.set
	if s.agentsAsked || s.opts.ProbeAgent == nil {
		return
	}
	s.agentsAsked = true
	probe, ctx := s.probeAgents, a.jobCtx()
	a.queued = append(a.queued, func() tea.Msg { return agentsProbedMsg{Agents: probe(ctx)} })
}

// noAgent leads every reason there is no agent to ask.
const noAgent = "no agent: "

// agentReady says whether there is an agent to ask and, when not, why: a
// CLI is picked, it is one staticbench offers, and its program was found.
// Until the start's look has answered it is "not yet". Every agent.*
// command asks this (cmdCan), so the Agent page's button, Ask and every
// "Ask the LLM" item are off together.
func (a *App) agentReady() (bool, string) {
	s := &a.set
	cfg, ok := a.agentConfig()
	if !ok {
		return false, noAgent + "Settings → AGENT picks one (g O)"
	}
	if s.opts.Agent != nil {
		return true, "" // a test's own provider
	}
	if !agentcli.Verified[cfg.Kind] {
		return false, noAgent + cfg.Kind + " is not offered yet · Settings → AGENT picks another (g O)"
	}
	if s.opts.ProbeAgent == nil {
		return true, "" // not looked for: the run says if it is missing
	}
	f, probed := s.found(cfg.Kind)
	switch {
	case !probed:
		return false, noAgent + "still looking for " + cfg.Kind + " (a moment)"
	case f.Resolved == "":
		return false, noAgent + cfg.Kind + " is not found · install it, or set path under [llm." + cfg.Kind + "] in config.toml"
	}
	return true, ""
}

// canAgent is agentReady as a command's check.
func canAgent(a *App, _ Args) (bool, string) { return a.agentReady() }

// agentGone leaves the Agent page for Analysis when there is no agent any
// more (it was switched off, or its program is not found). It is a
// reconciler as well as what a change calls, so a page that was under
// Settings, or on another sample's tab, gives way when it comes back.
func (a *App) agentGone() {
	if ok, why := a.agentReady(); !ok && a.pageCmd() == "agent.page" {
		a.cmdAnalysis(Args{})
		a.status = why
	}
}

func (s *settingsState) found(kind string) (agentcli.Found, bool) {
	i := slices.IndexFunc(s.agents, func(f agentcli.Found) bool { return f.Kind == kind })
	if i < 0 {
		return agentcli.Found{}, false
	}
	return s.agents[i], true
}

func (a *App) agentRows() []setview.Row {
	s := &a.set
	rows := []setview.Row{{Segs: []setview.Seg{{Text: "AGENT", Role: theme.Title},
		{Text: "  the model that answers an ask: a coding-agent CLI of yours, run once a turn with every tool off", Role: theme.Dim}}}}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(clipCell(text, w-1), w), Role: role}
	}
	rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   cli", 11, theme.Dim), cell("found at", 30, theme.Dim), cell("its version", 26, theme.Dim), cell("in use", 8, theme.Dim)}})
	inUse := s.agentInUse()
	for _, k := range agentcli.Kinds {
		f, probed := s.found(k)
		where, wrole := "looking…", theme.Uncommon
		switch {
		case !probed && s.opts.ProbeAgent == nil:
			where, wrole = "not looked for", theme.Dim
		case !probed:
		case f.Resolved == "":
			where, wrole = "not found", theme.LintError
		default:
			where, wrole = tilde(f.Resolved), theme.Text
		}
		ver, vrole := f.Version, theme.Text
		if f.Resolved != "" && f.Version == "" {
			ver, vrole = f.Err, theme.LintWarning
		}
		on, orole := "no", theme.Dim
		if k == inUse {
			on, orole = "yes", theme.TestPass
		}
		what := "agent CLI " + k + " · Enter uses it for the agent"
		if k == inUse {
			what = "agent CLI " + k + " is in use · Enter switches the agent off"
		}
		segs := []setview.Seg{cell("   "+k, 11, theme.Text), cell(where, 30, wrole), cell(ver, 26, vrole), cell(on, 8, orole)}
		if !agentcli.Verified[k] {
			segs = append(segs, setview.Seg{Text: "not offered yet", Role: theme.LintWarning})
			what = "agent CLI " + k + " is not offered yet: " + agentcli.WhyUnverified(k)
		}
		rows = append(rows, setview.Row{Act: "agent:" + k, What: what, Segs: segs})
	}
	note := func(text string, role theme.Role) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + text, Role: role}}})
	}
	if inUse == "" {
		note("the agent is off: Enter on a CLI uses it (staticbench works fully without one)", theme.Dim)
	}
	src := "from [llm] in config.toml"
	if s.ui.Agent != "" {
		src = "picked here, kept in ui.toml over [llm] in config.toml"
	}
	note("every tool off · an empty folder · nothing of your setup loaded · "+src, theme.Dim)
	rows = append(rows, a.llmValueRows()...)
	note("a value set here is kept in ui.toml over [llm] in config.toml, which is never written · [reset] goes back to config.toml's", theme.Dim)
	return rows
}

// agentAct is Enter on a CLI's row.
func (a *App) agentAct(kind string) {
	s := &a.set
	if !agentcli.Verified[kind] {
		a.status = kind + " is not offered yet: " + agentcli.WhyUnverified(kind)
		return
	}
	if s.agentInUse() == kind {
		a.setAgent("off")
		a.status = "the agent is off: no CLI is run"
		return
	}
	a.setAgent(kind)
	a.status = kind + " answers the agent's asks from now on, with every tool off"
	if f, ok := s.found(kind); ok && f.Resolved == "" {
		a.status += " (it is not found: install it, or set path under [llm." + kind + "] in config.toml)"
	}
}

// setAgent keeps pick in ui.toml: "" when it is what config.toml says.
func (a *App) setAgent(pick string) {
	s := &a.set
	cfgPick := s.opts.LLM.Agent
	if pick == cfgPick || pick == "off" && cfgPick == "" {
		pick = ""
	}
	s.ui.Agent = pick
	a.saveUI()
	a.agentGone()
}

// cmdAgentNext steps through off, then each CLI that is offered.
func (a *App) cmdAgentNext(Args) tea.Cmd {
	s := &a.set
	order := []string{""}
	for _, k := range agentcli.Kinds {
		if agentcli.Verified[k] {
			order = append(order, k)
		}
	}
	i := slices.Index(order, s.agentInUse())
	next := order[(i+1)%len(order)]
	if next == "" {
		a.setAgent("off")
		a.status = "the agent is off: no CLI is run"
		return nil
	}
	a.setAgent(next)
	a.status = next + " answers the agent's asks from now on, with every tool off"
	return nil
}

func clipCell(s string, w int) string {
	if r := []rune(s); len(r) > w {
		return string(r[:max(w-1, 0)]) + "…"
	}
	return strings.TrimRight(s, " ")
}
