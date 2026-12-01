package tui

import (
	"fmt"
	"path/filepath"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	rulesview "staticbench/internal/tui/views/rules"
	wizview "staticbench/internal/tui/views/wizard"
)

// The rules in progress. A rule is written in the
// rule wizard, which is the drawer of the Rules page (rulespage.go):
// whichever tab is active, it shows the rule under the cursor of the
// list's IN PROGRESS group. The rules are:
//
//   - a sample tab's draft, built from its cart (W): one per tab, the
//     tab's wizState, following the tab's cart;
//   - a rule with no sample (New rule, the Library's "open in wizard",
//     a mutation's Make rule, the agent's rules): a host, a sample tab
//     over an empty buffer (sampleTab.scratch) that is never in the tab
//     strip. Its wizard, test, A/B diff and publish are the ones every
//     tab has, under the host's own context.
//
// A sample tab closed with a draft hands the rule to a host: the text as
// it was, its test, and no sample. Closing a rule (w q) takes it out of
// the list; ctrl+z puts it back.

// ruleList is the rules in progress.
type ruleList struct {
	hosts []*sampleTab // the rules with no sample, in the order begun
	shown *sampleTab   // the tab whose rule the Wizard shows; nil: the active tab's
	view  *wizview.View
	// The Wizard view is over one rule at a time: ver bumps when it is
	// over another (last).
	last *sampleTab
	ver  uint64
	// pick is the rule the Rules page's cursor is asked to go to
	// (rulespage.go), and rows the IN PROGRESS rows as last listed.
	pick *sampleTab
	rows []libview.Progress
}

// stamp is the list's version for the view over t's rule.
func (w *ruleList) stamp(t *sampleTab) uint64 {
	if t != w.last {
		w.last = t
		w.ver++
	}
	return w.ver
}

// hasRule reports whether t has a rule in progress (or one starting).
func hasRule(t *sampleTab) bool { return t != nil && (t.wiz.draft != nil || t.wiz.loading) }

// ruleTabs are the tabs with a rule in progress, as the RULES row lists
// them: the sample tabs in tab order, then the hosts.
func (a *App) ruleTabs() []*sampleTab {
	out := make([]*sampleTab, 0, len(a.samples)+len(a.wip.hosts))
	for _, t := range a.samples {
		if hasRule(t) {
			out = append(out, t)
		}
	}
	return append(out, a.wip.hosts...)
}

// wizTab is the tab whose rule the Wizard shows and its commands act on:
// the one picked in the RULES row while it is still in progress, the
// active tab otherwise.
func (a *App) wizTab() *sampleTab {
	if s := a.wip.shown; hasRule(s) && (slices.Contains(a.samples, s) || slices.Contains(a.wip.hosts, s)) {
		return s
	}
	return a.sampleTab
}

// ruleFrom is where t's rule came from, as its chip says it.
func (a *App) ruleFrom(t *sampleTab) string {
	switch {
	case t.scratch:
		return orElse(t.ruleFrom, "blank")
	case t.path != "" && !t.isDerived():
		return filepath.Base(t.path) // the chip escapes it
	}
	return a.tabName(t)
}

// showRule makes t's rule the one worked on: the Rules page with the
// list's cursor on it and the keys in its drawer.
func (a *App) showRule(t *sampleTab) {
	a.wip.shown, a.wip.pick = t, t
	a.showRules(rulesview.Rule)
	a.focus = PanelCenter
	a.syncDrawer()
}

func ruleCommands() []Command {
	return []Command{
		{
			ID: "wizard.rule", Title: "Wizard: next rule in progress (a click: that rule)",
			Bindings: []Binding{
				{Keys: []string{"] R"}, Args: Args{Step: 1}, Short: "Next rule in progress"},
				{Keys: []string{"[ R"}, Args: Args{Step: -1}, Title: "Wizard: previous rule in progress"},
			},
			Run: (*App).cmdWizardRule,
		},
		{
			ID: "wizard.close", Title: "Wizard: close this rule, unsaved (ctrl+z undoes it)",
			Bindings: []Binding{{Keys: []string{"w q"}, Short: "Close this rule"}},
			Run:      (*App).cmdWizardClose,
		},
	}
}

// rulesHere: there is a rule in progress to step to or close (the
// palette greys the commands otherwise).
func rulesHere(a *App, _ layout.ID) bool { return len(a.ruleTabs()) > 0 }

const noRules = "no rule in progress (W begins one from the cart, ctrl+n a blank one)"

// canWizardOpen: W begins a rule from the sample's cart, or with no
// sample shows the rules in progress.
func canWizardOpen(a *App, args Args) (bool, string) {
	if a.buf == nil && rulesHere(a, "") {
		return true, ""
	}
	return canCase(a, args)
}

func (a *App) cmdWizardRule(args Args) tea.Cmd {
	tabs := a.ruleTabs()
	if len(tabs) == 0 {
		a.status = "no rule in progress: W starts one from the cart, ctrl+n a blank one"
		return nil
	}
	cur := slices.Index(tabs, a.wizTab())
	i := 0
	switch {
	case cur < 0 || a.lib.dr.prog == nil && a.rulesView != nil:
		// The cursor is on no rule in progress: the first, or the last.
		i = 0
		if args.Step < 0 {
			i = len(tabs) - 1
		}
	default:
		n := len(tabs)
		i = ((cur+cmpStep(args.Step))%n + n) % n
	}
	t := tabs[i]
	if a.textEdit != nil && a.textEdit.tab != nil && a.textEdit.tab != t {
		a.endTextEdit() // the text typed is the rule's already
	}
	a.wizEdit = nil
	// The cursor moves; the keys stay in the part they are in.
	part := rulesview.List
	if rv, ok := a.rulesPage(); ok {
		part = rv.Focus()
	}
	a.wip.shown, a.wip.pick = t, t
	a.showRules(part)
	a.focus = PanelCenter
	a.syncDrawer()
	name := t.scratchName
	if t.wiz.draft != nil {
		name = t.wiz.draft.Name
	}
	a.status = fmt.Sprintf("rule %d of %d: %s (%s) · ] R / [ R the next and previous · w q closes it", i+1, len(tabs), name, a.ruleFrom(t))
	return nil
}

// closedRule is a closed rule, kept for ctrl+z: the tab it was the rule
// of and its wizard as it was.
type closedRule struct {
	tab  *sampleTab
	host bool
	wiz  wizState
}

func (a *App) cmdWizardClose(args Args) tea.Cmd {
	if lv, ok := a.panels[a.target(args)].view().(*libview.View); ok && args.Point {
		// A row's [× close]: that row's rule.
		lv.MoveTo(views.Point{X: args.X, Y: args.Y})
		a.syncDrawer()
	}
	t := a.wizTab()
	if !hasRule(t) {
		a.status = "no rule in progress here: W starts one from the cart, ctrl+n a blank one"
		return nil
	}
	if !a.ruleOnScreen(t) {
		a.status = noRuleHere
		return nil
	}
	w := &t.wiz
	switch {
	case w.loading:
		a.status = "the rule is still starting: close it in a moment"
		return nil
	case w.test != nil:
		a.status = "a test is running on this rule: T cancels it first"
		return nil
	case w.pub != nil:
		a.status = "this rule is being published: P cancels it first"
		return nil
	case w.saving:
		a.status = "this rule is being saved: close it in a moment"
		return nil
	}
	if te := a.textEdit; te != nil && te.tab == t {
		a.endTextEdit()
	}
	a.wizEdit = nil
	name := w.draft.Name
	c := &closedRule{tab: t, host: t.scratch, wiz: *w}
	tabs := a.ruleTabs()
	at := slices.Index(tabs, t)
	if t.scratch {
		a.wip.hosts = slices.DeleteFunc(a.wip.hosts, func(h *sampleTab) bool { return h == t })
	} else {
		releaseHolds(t)
		*w = wizState{}
	}
	// The next rule, or the one before it, is shown in its place.
	a.wip.shown = nil
	if left := a.ruleTabs(); len(left) > 0 {
		a.wip.shown = left[min(max(at, 0), len(left)-1)]
		a.wip.pick = a.wip.shown
	}
	a.status = "closed rule " + name + ": what it had not saved (S) is dropped"
	a.pushUndo(a.sampleTab, undoEntry{kind: undoRule, label: "close rule " + name, rule: c})
	return nil
}

// reopenRule puts a closed rule back (undo).
func (a *App) reopenRule(c *closedRule) {
	t := c.tab
	switch {
	case c.host:
		if !slices.Contains(a.wip.hosts, t) {
			a.wip.hosts = append(a.wip.hosts, t)
		}
	case !slices.Contains(a.samples, t):
		a.status = "undo: the rule's sample tab was closed since"
		return
	case hasRule(t):
		a.status = "undo: the tab has a rule in progress again (w q closes it first)"
		return
	default:
		t.wiz = c.wiz
	}
	t.wiz.changed()
	t.wiz.viewVer++
	a.showRule(t)
	a.status = "rule " + c.wiz.draft.Name + " back (undo)"
}

// keepRule hands the rule of a sample tab being closed to a host: the
// text as it is, its test, no sample. Its variants other than the one
// shown are not kept.
func (a *App) keepRule(t *sampleTab) {
	w := &t.wiz
	if w.draft == nil || t.scratch {
		return
	}
	text := w.r.Text
	if w.ed != nil {
		text = w.ed.Value()
	}
	// The test keeps its references, the closed sample among them: the
	// test reads them from the sample store, not from the tab.
	spec := w.spec.Clone()
	shown := a.wizTab() == t
	h := a.newRuleHost(ruleStart{name: w.draft.Name, text: text, spec: &spec, from: a.tabName(t) + " (closed)",
		note: "kept " + w.draft.Name + " from the closed tab: the rule as it was, with no sample"}, false)
	if shown {
		a.wip.shown, a.wip.pick = h, h // the list's cursor stays on the rule
	}
}
