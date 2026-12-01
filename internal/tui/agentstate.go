package tui

import (
	"staticbench/internal/llm"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/tui/views"
)

// Read-only views of the agent's state for the M4 gate (bench/
// gate_m4_test.go), which drives the App from outside the package as the
// earlier gates do. Nothing here changes the App.

// AgentThread is one thread of the active tab's Agent page.
type AgentThread struct {
	ID, Subject, Label string
	Kind               llm.SubjectKind
	Help               string          // a help thread's task ("" for an ask)
	Turns              []llmstore.Turn // the turns as the thread keeps them
	Pending            bool            // a turn waits for Send
	Kept               bool
}

// AgentThreads lists the active tab's threads and the index of the one
// shown (-1 for none).
func (a *App) AgentThreads() ([]AgentThread, int) {
	t := a.sampleTab
	if t == nil {
		return nil, -1
	}
	out := make([]AgentThread, 0, len(t.ask.threads))
	for _, th := range t.ask.threads {
		out = append(out, AgentThread{ID: th.th.ID, Subject: th.th.Subject, Label: th.label, Kind: th.th.Kind,
			Help: th.th.Help, Turns: append([]llmstore.Turn(nil), th.th.Turns...), Pending: th.pending != nil, Kept: th.kept})
	}
	return out, t.ask.cur
}

// AgentBusy says a turn of the active tab is being prepared or run.
func (a *App) AgentBusy() bool {
	t := a.sampleTab
	return t != nil && (t.ask.prep || t.ask.run != nil)
}

// AgentDraftsLoaded is how many plugin drafts the Agent page lists.
func (a *App) AgentDraftsLoaded() int { return len(a.agent.drafts) }

// CenterView is the view the center panel shows.
func (a *App) CenterView() views.View {
	if p := a.panels[PanelCenter]; p != nil {
		return p.view()
	}
	return nil
}

// RuleTab is the Wizard's rule when it is one with no sample (a draft,
// rules.go): the name it starts with and its text.
func (a *App) RuleTab() (name, text string, ok bool) {
	t := a.wizTab()
	if t == nil || !t.scratch {
		return "", "", false
	}
	return t.scratchName, t.scratchText, true
}
