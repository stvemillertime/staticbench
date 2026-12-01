package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/ruletest"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
)

// A/B variants of the wizard's rule.
// Each variant is a draft of its own: w v
// forks the active one, ] a / [ a or a click on a variant's chip switch the
// editor to another, and every editor key acts on the active variant.
// With more than one variant, T tests them all in one pass
// (abdiff.Run: one compiled set, one read of the corpora) and the test
// half shows one column per variant, then each variant's delta against A
// with the files it gains and loses. w p keeps the active variant: the
// others are recorded as a decision, noted in the rule's meta and written
// to <rule>.history.toml beside the draft on the next save. w d drops the
// active variant.

// maxVariants bounds the variants of one rule (the columns must fit).
const maxVariants = 8

// wizVariant is one A/B variant.
type wizVariant struct {
	label string
	from  string // "draft", "fork of A"
	draft *wizard.Draft
	text  string // its last render
}

// newVariants starts a tab's variants with its first draft.
func (w *wizState) newVariants(d *wizard.Draft) {
	w.variants = []*wizVariant{{label: abdiff.Label(0), from: "draft", draft: d}}
	w.active, w.nextLabel = 0, 1
	w.draft = d
}

// variantsKey names the variants and their texts: a report is stale when
// it differs from the key its run started with.
func (w *wizState) variantsKey() string {
	var b strings.Builder
	for i, v := range w.variants {
		text := v.text
		if i == w.active {
			text = w.r.Text
		}
		b.WriteString(v.label)
		b.WriteByte(0)
		b.WriteString(text)
		b.WriteByte(1)
	}
	return b.String()
}

func (w *wizState) selectVariant(i int) {
	w.active = i
	w.draft = w.variants[i].draft
	w.changed()
}

// viewVariants is the variants as the view shows them.
func (w *wizState) viewVariants() []wizview.Variant {
	out := make([]wizview.Variant, len(w.variants))
	for i, v := range w.variants {
		out[i] = wizview.Variant{Label: v.label, From: v.from, Tested: w.variants[i].draft.Name + abdiff.Suffix + v.label}
	}
	return out
}

// wizIsHand refuses the cart-built tuning on a rule typed by hand.
func (a *App) wizIsHand(w *wizState) bool {
	if w.draft.Hand == "" {
		return false
	}
	a.status = "the rule text is edited by hand: w e edits it, w E goes back to the generated rule"
	return true
}

func (a *App) cmdWizardFork(args Args) tea.Cmd {
	var w *wizState
	var ok bool
	if a.onCart(args) {
		w, _, ok = a.ruleItem(args)
	} else {
		w, _, ok = a.wizTarget(args)
	}
	if !ok {
		return nil
	}
	if len(w.variants) >= maxVariants {
		a.status = fmt.Sprintf("at most %d variants: w p keeps one, w d drops one", maxVariants)
		return nil
	}
	cur := w.variants[w.active]
	d, from := w.draft.Clone(), "fork of "+cur.label
	label := abdiff.Label(w.nextLabel)
	w.nextLabel++
	w.variants = append(w.variants, &wizVariant{label: label, from: from, draft: d})
	w.selectVariant(len(w.variants) - 1)
	a.status = fmt.Sprintf("variant %s: %s · ] a / [ a switch · T tests all %d in one pass · w p keeps the active one",
		label, from, len(w.variants))
	return nil
}

func (a *App) cmdWizardVariant(args Args) tea.Cmd {
	w, t, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	n := len(w.variants)
	i := ((w.active+cmpStep(args.Step))%n + n) % n
	if args.Point {
		if t.Chip != views.ZoneWizVariant || t.Variant >= n {
			return nil
		}
		i = t.Variant
	}
	if n == 1 {
		a.status = "one variant: w v forks the rule for an A/B diff"
		return nil
	}
	if i != w.active {
		w.selectVariant(i)
	}
	v := w.variants[i]
	a.status = fmt.Sprintf("editing variant %s (%s) · %d of %d", v.label, v.from, i+1, n)
	return nil
}

func (a *App) cmdWizardDrop(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	switch {
	case len(w.variants) == 1:
		a.status = "the only variant cannot be dropped"
		return nil
	case w.test != nil:
		a.status = "a test is running: T cancels it first"
		return nil
	}
	gone := w.variants[w.active]
	w.variants = append(w.variants[:w.active:w.active], w.variants[w.active+1:]...)
	w.selectVariant(max(w.active-1, 0))
	a.status = fmt.Sprintf("dropped variant %s · editing %s", gone.label, w.variants[w.active].label)
	return nil
}

// cmdWizardPick keeps the active variant: the
// others are recorded as one decision, noted in meta (decision) and
// written to the rule's history file with the next save.
func (a *App) cmdWizardPick(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	switch {
	case len(w.variants) == 1:
		a.status = "one variant: nothing to pick from (w v forks one)"
		return nil
	case w.test != nil:
		a.status = "a test is running: T cancels it first"
		return nil
	}
	win := w.variants[w.active]
	dec := abdiff.Decision{Date: a.today(), Kept: win.label, KeptFrom: win.from, Summary: a.pickSummary(w)}
	for i, v := range w.variants {
		if i == w.active {
			continue
		}
		text := v.text
		if text == "" {
			text = v.draft.Clone().Sync().Text
		}
		dec.Dropped = append(dec.Dropped, abdiff.Dropped{Label: v.label, From: v.from, Text: text})
	}
	w.decisions = append(w.decisions, dec)
	win.draft.Meta.Note("decision", dec.Meta())
	w.newVariants(win.draft)
	w.variants[0].from = "kept " + win.label + " (" + win.from + ")"
	w.changed()
	a.status = fmt.Sprintf("kept %s; %d other variant(s) go to %s%s with the next save (S)",
		win.label, len(dec.Dropped), win.draft.Name, abdiff.HistorySuffix)
	return nil
}

// pickSummary is the last A/B run's verdicts and deltas when it is for
// the variants as they are, else "not tested".
func (a *App) pickSummary(w *wizState) string {
	if w.diff == nil || w.diff.Test == nil || w.reportKey != w.variantsKey() || len(w.diff.Variants) != len(w.variants) {
		return "not tested as they are"
	}
	var parts []string
	for i, v := range w.diff.Variants {
		if rr := w.diff.Rule(i); rr != nil {
			parts = append(parts, v.Label+" "+string(rr.Verdict))
		}
	}
	s := strings.Join(parts, ", ")
	for _, d := range w.diff.Diffs {
		s += "; " + d.Label + "−" + d.Base + ": " + d.Summary()
	}
	return s
}

// startDiff tests every variant in one pass (abdiff.Run) as a bus job,
// with the probes held, like startTest.
func (a *App) startDiff(t *sampleTab) {
	w := &t.wiz
	id := ruletest.NewID()
	ctx, cancel := context.WithCancel(ctxOf(t))
	release := a.HoldProbes()
	w.held = a.probes.svc != nil
	req := abdiff.Request{ID: id, Prelude: w.setup.Prelude, Spec: w.spec.Clone(),
		Sample: t.testSample()}
	for i, v := range w.variants {
		text := v.text
		if i == w.active {
			text = w.r.Text
		}
		req.Variants = append(req.Variants, abdiff.Variant{Label: v.label, From: v.from, Text: text})
	}
	w.test = &testRun{id: id, cancel: cancel, release: release, ver: w.ver, specVer: w.specVer, key: w.variantsKey(), diff: true, started: a.now()}
	w.testErr = ""
	w.viewVer++
	tester := a.wizTester
	if tester == nil {
		tester = abdiff.NewTester(&ruletest.Tester{})
	}
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "abdiff", func(bctx context.Context, publish func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			_, err := tester.Diff(jctx, req, publish)
			return err
		})
		return
	}
	a.queued = append(a.queued, func() tea.Msg {
		var b ruleTestBatch
		_, _ = tester.Diff(ctx, req, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	})
}

func (a *App) applyDiffDone(m abdiff.Done) {
	t := a.testTab(m.ID)
	if t == nil {
		return
	}
	var rep *ruletest.Report
	if m.Report != nil {
		rep = m.Report.Test
	}
	a.finishTest(t, rep, m.Err)
	t.wiz.diff = m.Report
	if t != a.wizTab() {
		return
	}
	a.status = diffSummary(m.Report, t.wiz.testErr)
}

// diffSummary is the status line after an A/B run.
func diffSummary(r *abdiff.Report, errText string) string {
	if r == nil || r.Test == nil {
		return "A/B: " + orElse(errText, "no result")
	}
	var parts []string
	for i, v := range r.Variants {
		if rr := r.Rule(i); rr != nil {
			parts = append(parts, v.Label+" "+strings.ToUpper(string(rr.Verdict)))
		}
	}
	s := "A/B: " + strings.Join(parts, " · ")
	for _, d := range r.Diffs {
		s += " · " + d.Label + "−" + d.Base + ": " + d.Summary()
	}
	if errText != "" {
		s += " · " + errText
	}
	return s + fmt.Sprintf(" · %s", r.Test.Elapsed.Round(100*time.Millisecond))
}

// wizMulti: the wizard here has more than one variant.
func wizMulti(a *App, id layout.ID) bool {
	_, ok := a.wizAt(id)
	return ok && len(a.wizTab().wiz.variants) > 1
}

// Variants are the active tab's variant labels and the active one
// (tests).
func (a *App) Variants() ([]string, int) {
	var out []string
	for _, v := range a.wizTab().wiz.variants {
		out = append(out, v.label)
	}
	return out, a.wizTab().wiz.active
}

// DiffReport is the active tab's last A/B report (tests).
func (a *App) DiffReport() *abdiff.Report { return a.wizTab().wiz.diff }

// Decisions are the active tab's picks not yet written (tests).
func (a *App) Decisions() []abdiff.Decision { return a.wizTab().wiz.decisions }
