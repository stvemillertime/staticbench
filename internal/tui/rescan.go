package tui

// The publish moment: once a rule is published, or
// switched on or off in the Library, every open sample is scanned again
// with prod as it is now, one buffer a tab, so the file the rule was
// written from shows its new hit without a reopen.

import (
	"context"
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

// rescanWant is what a tab's rescan is for: the rule whose hit is
// looked for, and the corpus files it matches (from the publish's index
// step, -1 when not known).
type rescanWant struct {
	rule   string
	corpus int
}

// rulesRefreshedMsg: the rule sets were reloaded for a rescan.
type rulesRefreshedMsg struct {
	want rescanWant
	err  error
}

// rescanRules reloads the rule sets in a job and then scans every open
// tab's sample again with them (rescanTabs). rule is the published
// rule whose hit the status line looks for ("" for a Library switch).
func (a *App) rescanRules(rule string, corpus int) {
	if a.eng == nil {
		return
	}
	want := rescanWant{rule: rule, corpus: corpus}
	refresh := a.refreshRules
	if refresh == nil {
		a.rescanTabs(want)
		return
	}
	ctx := a.jobCtx()
	a.queued = append(a.queued, func() tea.Msg {
		return rulesRefreshedMsg{want: want, err: refresh(ctx)}
	})
}

func (a *App) applyRulesRefreshed(m rulesRefreshedMsg) {
	if m.err != nil {
		a.status = "the rule sets did not reload, so open files keep their old hits: " + m.err.Error()
		return
	}
	a.rescanTabs(m.want)
}

// rescanTabs drops each open tab's YARA-X evidence and runs that slot
// again in the tab's group. A rule tab, a provisional sample and a tab
// whose router has no YARA-X slot are left alone.
func (a *App) rescanTabs(want rescanWant) {
	rt := a.eng
	if rt == nil {
		return
	}
	n := 0
	for _, t := range a.allTabs() {
		if t.buf == nil || t.ev == nil || t.scratch || t.provisional || t.group == nil || !slices.Contains(t.slots, adapters.SlotYara) {
			continue
		}
		t.ev.Reset(adapters.SlotYara)
		w := want
		t.rescan = &w
		rt.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, engine.Hints{Format: t.buf.Format, Path: t.path},
			func(slot string) bool { return slot == adapters.SlotYara })
		n++
	}
	if n > 0 && want.rule == "" {
		a.status = fmt.Sprintf("scanning %s again with prod as it is now…", plural(n, "open file"))
	}
}

// rescanLanded runs after a YARA-X batch lands in t: on the rescan's
// last one, the published rule's hit is selected in the Evidence panel
// (lit), and the status line says it now matches this file and how many
// corpus files.
func (a *App) rescanLanded(t *sampleTab, m bus.EvidenceBatch) {
	want := t.rescan
	if want == nil || m.Engine != adapters.SlotYara || !m.Done {
		return
	}
	t.rescan = nil
	if want.rule == "" || t != a.sampleTab {
		return
	}
	k, err := evidence.YaraKey(rulesets.ProdName, want.rule)
	if err != nil {
		return
	}
	key := k.String()
	corpus := ""
	if want.corpus >= 0 {
		corpus = fmt.Sprintf(", and %s in the corpora", plural(want.corpus, "file"))
	}
	if _, ok := t.ev.Key(key); !ok {
		a.status = want.rule + " is published but does not match this file" + corpus
		return
	}
	if t.evPanel != nil {
		t.evPanel.SelectKey(key)
	}
	a.status = want.rule + " now matches this file" + corpus + " · it decorates every file you open"
}

// RefreshProd is Options.RefreshRules for a session's rule sets: prod
// and the other sets the YARA-X slot scans.
func RefreshProd(rs *engine.RuleSets, sets func() []string) func(context.Context) error {
	return func(ctx context.Context) error {
		names := []string{rulesets.ProdName}
		if sets != nil {
			names = sets()
		}
		for _, n := range names {
			if _, _, err := rs.Refresh(ctx, n); err != nil {
				return fmt.Errorf("rule set %s: %w", n, err)
			}
		}
		return nil
	}
}
