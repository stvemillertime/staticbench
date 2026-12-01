package tui

import (
	"crypto/sha256"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/ruletest"
)

// A rule from an idea. The analyst: "Seriously need the
// ability to arbitrarily create a new rule. The cart and wizard is too
// focused on a single pane. Sometimes I want to start with an idea/new
// rule, and not a sample."
//
// "rule.new" (the Rules page's [+ new rule], ctrl+n,
// the palette, the Wizard's [+ new rule]) begins one more rule in
// progress (rules.go): the Wizard over a blank hand-written rule, with
// the rule text editor open. It works with no file open, and it opens no
// tab. The rule is tested over the corpora (T), saved as a draft (S) and
// published (P) as any other; it has no reference binary and no case, so
// its unit test has no file that must match until the analyst adds one
// from a test's hits.
//
// Such a rule is held by a host: a sample tab over an empty buffer with a
// made-up ID (sampleTab.scratch) that is never in the tab strip, so the
// wizard, its variants, the test and the publish run are the ones every
// tab has. No engine, parser or digest job is started for it and no case
// is saved.

func newRuleCommands() []Command {
	return []Command{{
		ID: "rule.new", Title: "New rule: write a rule from scratch, with no sample (one more rule in the Wizard)",
		Bindings: []Binding{{Keys: []string{"ctrl+n"}, Short: "New rule (blank, no sample)"}},
		Run:      (*App).cmdRuleNew, Keep: true,
	}}
}

// testSample is the open sample as a rule test's own sample: nil for a
// rule with no sample.
func (t *sampleTab) testSample() *ruletest.Sample {
	if t.scratch || t.buf == nil {
		return nil
	}
	return &ruletest.Sample{SHA256: t.buf.ID, Data: t.buf.Data, Format: t.buf.Format.Format}
}

func (a *App) cmdRuleNew(Args) tea.Cmd {
	return a.newRule(ruleStart{name: fmt.Sprintf("NEW_Rule_%d", a.ruleSeq+1), from: "blank"})
}

// ruleStart is how a rule with no sample begins.
type ruleStart struct {
	name string // the name a blank rule gets
	text string // the rule it starts with instead of a blank one
	// spec is the rule's saved test, which the wizard's test starts
	// from (the Library's "open in wizard"); specErr why it was not read.
	spec    *ruletest.Spec
	specErr error
	note    string // the status line when the rule is ready (mutations, the agent)
	from    string // where it came from, as the RULES row names it
	// draft: the library rule it is a copy of has a draft in drafts.
	draft bool
}

// newRule begins a rule with no sample and shows it in the Wizard.
func (a *App) newRule(s ruleStart) tea.Cmd {
	a.newRuleHost(s, true)
	return nil
}

// newRuleHost begins a rule with no sample (rules.go): a host tab, never
// in the tab strip, over an empty buffer. show makes it the rule the
// Wizard shows.
func (a *App) newRuleHost(s ruleStart, show bool) *sampleTab {
	a.ruleSeq++
	// The ID only tells this rule's messages from another's: nothing is
	// stored under it.
	id := evidence.BufferID(sha256.Sum256([]byte(fmt.Sprintf("staticbench rule %d %d", a.now().UnixNano(), a.ruleSeq))))
	t := a.newTab(evidence.NewBuffer(id, nil, nil), false, "")
	t.scratch, t.scratchName, t.scratchText, t.scratchSpec = true, s.name, s.text, s.spec
	t.scratchNote, t.ruleFrom, t.scratchDraft = s.note, s.from, s.draft
	if s.specErr != nil {
		t.scratchSpecErr = s.specErr.Error()
	}
	a.wip.hosts = append(a.wip.hosts, t)
	a.applyCase(t, nil, nil, false) // the wizard reads the case's cart: an empty one, never saved
	t.cs.noSave = "a rule with no sample has no case"
	if show {
		a.showRule(t)
		a.status = "new rule: reading the prelude…"
	}
	a.wizStart(t) // the editor opens when the setup has been read (wizSetup)
	return t
}

// scratchNote is what a rule tab's Evidence panel says in place of
// evidence.
const scratchNote = "A rule with no sample.\nWrite it in the Wizard (Edit rule text), test it over your corpora (T), save it (S), publish it (P)."
