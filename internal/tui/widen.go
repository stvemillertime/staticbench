package tui

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
)

// The overfit hint's two actions. A
// cluster rule whose corpus test leaves as many malware
// near-misses as half its matches was tuned to one build line of
// several. wizard.widen puts the near-misses in the finder's
// selection and opens the Common view, where c on the rows the wider
// cluster shares retunes the rule; wizard.loosen takes the conditions
// every selected member has (an imphash) out of the rule.

const noOverfit = "no corpus test of a cluster rule has near-misses to act on (T tests the rule)"

func widenCommands() []Command {
	return []Command{
		{
			ID: "wizard.widen", Title: "Wizard: add the test's malware near-misses to the selection and list what they share",
			Bindings: []Binding{{Keys: []string{"w +"}, Short: "Near-misses → selection",
				Title: "Wizard: the malware near-misses of the test join the selection; the commonality finder lists what the wider cluster shares"}},
			Run: (*App).cmdWizardWiden, Jump: true,
		},
		{
			ID: "wizard.loosen", Title: "Wizard: leave out the conditions that hold the rule to one build (imphash and the like)",
			Bindings: []Binding{{Keys: []string{"w l"}, Short: "Leave out the build conditions"}},
			Run:      (*App).cmdWizardLoosen,
		},
	}
}

// wizOverfit is the open tab's test read as an overfit (nil: nothing to
// say), with the active variant's report.
func (a *App) wizOverfit() (*wizard.Overfit, *ruletest.RuleReport) {
	t := a.sampleTab
	if t == nil || t.wiz.draft == nil || t.wiz.rver == 0 {
		return nil, nil
	}
	w := &t.wiz
	return wizview.Overfit(wizview.State{Draft: w.draft, R: w.r, Test: a.wizTestState(t), Variants: w.viewVariants(), Active: w.active})
}

func wizOverfitHere(a *App, _ layout.ID) bool {
	o, _ := a.wizOverfit()
	return o != nil
}

func wizBuildHere(a *App, _ layout.ID) bool {
	o, _ := a.wizOverfit()
	return o != nil && len(o.Build) > 0
}

func (a *App) cmdWizardWiden(args Args) tea.Cmd {
	_, tg, ok := a.wizTarget(args)
	if !ok || args.Point && tg.Chip != views.ZoneWizWiden {
		return nil
	}
	o, rr := a.wizOverfit()
	if o == nil {
		a.status = noOverfit
		return nil
	}
	t := a.sampleTab
	// The report keeps the closest near-misses, closest first; the
	// selection takes what it has room for.
	var ids []evidence.BufferID
	for _, nm := range rr.NearMisses {
		if nm.Target.Phase == scan.PhaseMal && !t.isPicked(nm.Target.SHA256) {
			ids = append(ids, nm.Target.SHA256)
		}
	}
	room := finderMax - len(t.members())
	if len(ids) == 0 {
		a.status = "the near-misses the report lists are in the selection already (g M lists what they share)"
		return a.cmdFinder(Args{})
	}
	if room <= 0 {
		a.status = fmt.Sprintf("the selection is full (%d samples): take some out before widening it", finderMax)
		return nil
	}
	added := ids[:min(len(ids), room)]
	for _, id := range added {
		t.setPick(id, true)
	}
	cmd := a.cmdFinder(Args{})
	what := "1 near-miss"
	if len(added) > 1 {
		what = fmt.Sprintf("%d near-misses", len(added))
	}
	if len(added) < o.Near {
		what = "the closest " + what + fmt.Sprintf(" of %d", o.Near)
	}
	// The finder's own status line replaces this one when its run lands.
	a.status = fmt.Sprintf("%s joined the selection (%s): c on the rows they share retunes the rule", what, t.selectionText())
	return cmd
}

func (a *App) cmdWizardLoosen(args Args) tea.Cmd {
	w, tg, ok := a.wizTarget(args)
	if !ok || args.Point && tg.Chip != views.ZoneWizLoosen {
		return nil
	}
	o, _ := a.wizOverfit()
	switch {
	case o == nil:
		a.status = noOverfit
		return nil
	case len(o.Build) == 0:
		a.status = "the rule takes no finder row as a condition"
		return nil
	}
	for _, e := range o.Build {
		if err := w.draft.SetSlot(e.Item.ID, wizard.SlotOff); err != nil {
			a.status = err.Error()
			return nil
		}
	}
	w.changed()
	a.status = fmt.Sprintf("%s left out of the rule (] c on the item brings it back): T tests it again", o.BuildNames())
	return nil
}
