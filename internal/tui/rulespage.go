package tui

import (
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	cartview "staticbench/internal/tui/views/cart"
	libview "staticbench/internal/tui/views/library"
	rulesview "staticbench/internal/tui/views/rules"
	"staticbench/internal/tui/views/sidepane"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
)

// The Rules page: Cart, Wizard and Library were three
// pages and are one. The cart of the sample on screen is the Evidence
// panel beside the page (cartpane.go). From the top: the
// list of rules (IN PROGRESS first, then the library's), and the drawer
// with the rule under the list's cursor. A rule in progress is a row of
// the list; its drawer is the rule wizard.
//
// The three views are the page's parts and one of them has the keys
// (Panel.view is that part), so a cart key acts on the cart, a list key
// as it did in the Library, and a wizard key on the rule in progress. L,
// C and W show the page with the keys in the list, the cart and the rule
// in progress; a click gives them to the part clicked, and Tab to the
// next part.
//
// The list's cursor and the rule the wizard works on (ruleList.shown)
// are one thing: syncDrawer makes shown the rule under the cursor, and
// showRule asks for the cursor on a rule (ruleList.pick).

// rulesPage is the Rules page when the center panel shows it.
func (a *App) rulesPage() (*rulesview.View, bool) {
	p := a.panels[PanelCenter]
	if p == nil || a.rulesView == nil || p.page() != views.View(a.rulesView) {
		return nil, false
	}
	return a.rulesView, true
}

// onRules: panel id shows the Rules page.
func onRules(a *App, id layout.ID) bool {
	_, ok := a.rulesPage()
	return ok && (id == PanelCenter || onCartPane(a, id))
}

// showRules shows the Rules page in the active tab with the keys in
// part.
func (a *App) showRules(part rulesview.Part) bool {
	t := a.sampleTab
	if t == nil {
		return false
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return false
	}
	if a.libView == nil {
		a.libView = libview.New(a.libState)
		a.libView.SetDrawerRows(a.set.ui.LibraryDrawer)
	}
	if a.wip.view == nil {
		a.wip.view = wizview.New(func() wizview.State { return a.wizViewState(a.wizTab()) }, a.wizOpts)
	}
	if a.rulesView == nil {
		a.rulesView = rulesview.New(a.ruleParts)
	}
	first := p.page() != views.View(a.rulesView)
	p.show(a.rulesView)
	if part == rulesview.Cart {
		// The cart is the Evidence panel's: the keys go there, and the
		// page keeps the part it had.
		a.fitFolds()
		a.focusCart()
		part = a.rulesView.Focus()
	}
	a.setPart(part) // typing in another part ends
	a.rulesView.SetFocus(part)
	if first {
		a.loadLibrary() // the list is read again each time the page is come to
	}
	return true
}

// ruleParts are the page's views now: the list, and the wizard when the
// list's cursor is on a rule in progress. The cart is the Evidence
// panel's (cartpane.go).
func (a *App) ruleParts() rulesview.Parts {
	ps := rulesview.Parts{Lib: a.libView}
	if a.lib.dr.prog != nil {
		ps.Wizard = a.wip.view
	}
	return ps
}

// focusPart gives the keys to the part of the Rules page a point of
// panel id's content is on.
func (a *App) focusPart(id layout.ID, pt views.Point) {
	if rv, ok := a.rulesPage(); ok && id == PanelCenter {
		part, _, _ := rv.At(pt)
		a.setPart(part)
	}
	// The Inspector pane: the inspector, or the pivot list under it.
	if p := a.panels[id]; p != nil {
		if sp, ok := p.page().(*sidepane.View); ok {
			sp.SetFocus(sp.PartAt(pt))
		}
	}
}

func notSidePane(a *App, id layout.ID) bool { return !onSidePane(a, id) }

// onSidePane: the panel that has the focus shows the Inspector pane.
func onSidePane(a *App, _ layout.ID) bool {
	p := a.panels[a.focus]
	if p == nil {
		return false
	}
	_, ok := p.page().(*sidepane.View)
	return ok
}

// setPart gives a part of the Rules page the keys. Text being typed in
// another part is kept and its typing ends.
func (a *App) setPart(part rulesview.Part) {
	rv := a.rulesView
	if rv == nil {
		return
	}
	if rv.Focus() == part {
		rv.SetFocus(part) // the part asked for before may be gone: this is the one now
		return
	}
	if te := a.textEdit; te != nil && te.prompt == "" && (part == rulesview.Cart || (te.tab == nil) != (part == rulesview.List)) {
		a.endTextEdit()
	}
	rv.SetFocus(part)
	a.lib.ver++ // the drawer's rule line says which part has the keys
}

// partPoint is a point of panel id's content as a point of the view
// that has the keys: on the Rules page, of that part.
func (a *App) partPoint(id layout.ID, pt views.Point) views.Point {
	if rv, ok := a.rulesPage(); ok && id == PanelCenter {
		pt.Y -= rv.Top(rv.Focus())
	}
	if p := a.panels[id]; p != nil {
		if sp, ok := p.page().(*sidepane.View); ok {
			pt.Y -= sp.Top(sp.Focus()) // the Inspector pane: in its pivot list
		}
	}
	return pt
}

// ruleOnScreen reports whether t's rule is the one a wizard command acts
// on: off the Rules page any rule in progress is (the palette, a key in
// another page), on it the one under the list's cursor.
func (a *App) ruleOnScreen(t *sampleTab) bool {
	if _, ok := a.rulesPage(); !ok {
		return true
	}
	return a.lib.dr.prog == t || a.wip.pick == t
}

const noRuleHere = "the cursor is on no rule in progress: put it on one under IN PROGRESS (] R steps through them)"

// wizAt is the wizard view a command aimed at panel id works with: the
// part with the keys, or, with the keys in the list, the wizard of the
// rule in progress under its cursor.
func (a *App) wizAt(id layout.ID) (*wizview.View, bool) {
	p := a.panels[id]
	if p == nil {
		return nil, false
	}
	switch v := p.view().(type) {
	case *wizview.View:
		return v, true
	case *libview.View:
		if a.lib.dr.prog != nil && a.wip.view != nil {
			return a.wip.view, true
		}
	}
	return nil, false
}

// ruleKey names t's rule in progress for the list's cursor.
func ruleKey(t *sampleTab) string { return fmt.Sprintf("%p", t) }

// progressRows are the rules in progress as the list shows them. The
// list is drawn again (lib.ver) when a row changed.
func (a *App) progressRows() []libview.Progress {
	tabs := a.ruleTabs()
	if len(tabs) == 0 && len(a.wip.rows) == 0 {
		return nil
	}
	rows := make([]libview.Progress, 0, len(tabs))
	for _, t := range tabs {
		w := &t.wiz
		p := libview.Progress{Key: ruleKey(t), Name: orElse(t.scratchName, "…"), From: a.ruleFrom(t)}
		if w.draft == nil {
			p.State, p.Busy = "starting…", true
			rows = append(rows, p)
			continue
		}
		p.Name = w.draft.Name
		if w.inDrafts {
			p.SavedAs = w.savedAs
		}
		switch {
		case w.published != "" && w.pubVer == w.ver:
			p.State = w.published
		case w.saving:
			p.State = "saving…"
		case w.saved != "" && !w.saveErr:
			p.State = "saved"
		case w.draft.Hand != "":
			p.State = "by hand"
		}
		warns := len(w.lint.Findings) - w.lint.Errors()
		switch {
		case w.linting || !w.linted || w.lintVer != w.ver:
			p.Lint, p.LintRole = "checking…", theme.Dim
		case !w.lint.Compiles || w.lint.Errors() > 0:
			p.Lint, p.LintRole = fmt.Sprintf("lint ✗ %d", max(w.lint.Errors(), 1)), theme.LintError
		case warns > 0:
			p.Lint, p.LintRole = fmt.Sprintf("lint ✓ %d to look at", warns), theme.Text
		default:
			p.Lint, p.LintRole = "lint ✓", theme.Text
		}
		switch {
		case w.pub != nil:
			p.Test, p.TestRole = "publishing…", theme.Uncommon
		case w.test != nil:
			p.Test, p.TestRole = "testing…", theme.Uncommon
		case w.testErr != "":
			p.Test, p.TestRole = "test failed to run", theme.LintError
		case w.report != nil && len(w.report.Rules) > 0:
			p.Test, p.TestRole = "test "+string(w.report.Rules[0].Verdict), theme.Text
			if w.report.Rules[0].Verdict != "pass" {
				p.TestRole = theme.LintWarning
			}
		default:
			p.Test, p.TestRole = "not tested", theme.Dim
		}
		p.Busy = w.loading || w.test != nil || w.pub != nil || w.saving
		rows = append(rows, p)
	}
	if !slices.Equal(rows, a.wip.rows) {
		a.wip.rows = rows
		a.lib.ver++
	}
	return a.wip.rows
}

// ruleOfKey is the tab whose rule in progress the list names key.
func (a *App) ruleOfKey(key string) *sampleTab {
	for _, t := range a.ruleTabs() {
		if ruleKey(t) == key {
			return t
		}
	}
	return nil
}

// syncRules runs after every Update, before the drawer is synced: the
// cursor goes to the rule showRule asked for, and the rule under the
// cursor is the one the wizard works on.
func (a *App) syncRules() {
	dr := &a.lib.dr
	if _, ok := a.rulesPage(); !ok || a.libView == nil {
		return
	}
	a.progressRows()
	if t := a.wip.pick; t != nil {
		switch {
		case hasRule(t):
			a.wip.pick = nil
			if !a.libView.SelectProgress(ruleKey(t)) && a.libView.Filter() != "" {
				// The filter hides the rule asked for.
				a.libView.SetFilter("", false)
				a.libView.SelectProgress(ruleKey(t))
			}
		case !slices.Contains(a.wip.hosts, t):
			a.wip.pick = nil // no rule was begun for it
		}
		// A rule with no sample that is about to start keeps the ask.
	}
	var prog *sampleTab
	if key, ok := a.libView.CursorProgress(); ok {
		prog = a.ruleOfKey(key)
	}
	// Typing goes into the rule on screen only: the text typed into
	// another is that rule's already.
	if te := a.textEdit; te != nil && te.tab != nil && te.tab != prog {
		a.endTextEdit()
	}
	if prog != dr.prog {
		a.wizEdit = nil
		dr.prog = prog
		a.lib.ver++
	}
	if prog != nil && a.wip.shown != prog {
		a.wip.shown = prog
		a.lib.ver++
	}
}

// progressDrawer is the drawer over the rule in progress t: its rule
// line, and the wizard as the rows under it.
func (a *App) progressDrawer(t *sampleTab) *libview.Drawer {
	w := &t.wiz
	d := &libview.Drawer{Rule: orElse(t.scratchName, "…"), Body: a.wip.view, State: "in progress · " + a.ruleFrom(t)}
	if w.draft != nil {
		d.Rule = w.draft.Name
		switch {
		case w.published != "" && w.pubVer == w.ver:
			d.State += " · " + w.published
		case w.draft.Hand != "":
			d.State += " · by hand"
		}
	}
	if rv := a.rulesView; rv != nil {
		d.BodyFocused = rv.Focus() == rulesview.Rule
		if !d.BodyFocused {
			d.State += " · W or a click works in it"
		}
	}
	return d
}

// cartRule is how the rule in progress under the list's cursor uses the
// cart's items, when that rule is t's own: the cart draws each item's
// clause and string modifiers, and is where they are changed
// (the wizard lists no items).
func (a *App) cartRule(t *sampleTab) (map[evidence.CartID]cartview.Use, uint64) {
	w := &t.wiz
	if a.lib.dr.prog != t || w.draft == nil || t.scratch {
		t.cart.used = nil
		return nil, 0
	}
	if t.cart.used == nil || t.cart.usedVer != w.rver {
		t.cart.used = map[evidence.CartID]cartview.Use{}
		clauses := w.draft.Hand == ""
		for _, e := range w.r.Entries {
			u := cartview.Use{In: e.Used()}
			if clauses && e.Why == "" {
				u.Clause = e.Slot.String()
				if e.Tunable {
					tn := w.draft.TuneOf(e.Item)
					for _, m := range wizard.Modifiers {
						on := map[wizard.Modifier]bool{wizard.ModASCIIWide: tn.ASCIIWide, wizard.ModNocase: tn.Nocase, wizard.ModXor: tn.Xor, wizard.ModBase64: tn.B64}[m]
						u.Mods = append(u.Mods, cartview.Mod{Name: string(m), Label: modLabel(m), On: on})
					}
				}
			}
			t.cart.used[e.Item.ID] = u
		}
		t.cart.usedVer = w.rver
	}
	return t.cart.used, t.cart.usedVer + 1
}

// modLabel is a string modifier as its chip says it.
func modLabel(m wizard.Modifier) string {
	if m == wizard.ModASCIIWide {
		return "ascii+wide"
	}
	return string(m)
}

// onCart: the command is aimed at the Cart pane.
func (a *App) onCart(args Args) bool {
	p := a.panels[a.target(args)]
	if p == nil {
		return false
	}
	_, ok := p.view().(*cartview.View)
	return ok
}

// ruleItemAt is the cart item an item command works on (its clause, a
// string modifier, off, only) and the rule
// in progress it is an item of, or why there is none. The items are the
// Cart's: the wizard lists none, so the item is
// the one under the Cart's cursor, wherever the keys are, or the one
// under the mouse there (move: the cursor goes to it).
func (a *App) ruleItemAt(args Args, move bool) (*wizState, evidence.CartID, string) {
	t := a.wizTab()
	if _, page := a.rulesPage(); !page || t == nil || t.wiz.draft == nil || !a.ruleOnScreen(t) {
		return nil, 0, noWizard
	}
	cv := a.cartOf(t)
	switch {
	case t.scratch || cv == nil:
		return nil, 0, "this rule has no sample, so no cart items"
	case t != a.sampleTab:
		return nil, 0, "the cart on screen is another sample's: this rule's items are changed with its own sample's tab on screen"
	}
	if move && args.Point && a.onCart(args) {
		cv.MoveTo(views.Point{X: args.X, Y: args.Y})
	}
	it, ok := cv.CursorItem()
	if !ok {
		return nil, 0, "put the Cart's cursor on an item (C goes to the Cart)"
	}
	return &t.wiz, it.ID, ""
}

// ruleItem is ruleItemAt for a command that runs: the reason goes to
// the status line.
func (a *App) ruleItem(args Args) (*wizState, evidence.CartID, bool) {
	w, f, why := a.ruleItemAt(args, true)
	if why != "" {
		a.status = why
		return nil, 0, false
	}
	return w, f, true
}

// ruleEntry is the entry of the item an item command works on, in a
// rule that gives its items clauses (not typed by hand, not a copy).
func (a *App) ruleEntry(args Args) (wizard.Entry, string) {
	w, f, why := a.ruleItemAt(args, false)
	switch {
	case why != "":
		return wizard.Entry{}, why
	case w.draft.Hand != "":
		return wizard.Entry{}, "the rule text is hand-edited (w E goes back to the generated rule)"
	}
	for _, e := range w.r.Entries {
		if e.Item.ID == f {
			return e, ""
		}
	}
	return wizard.Entry{}, "the rule does not have this item yet"
}

func rulesPageCommands() []Command {
	return []Command{{
		// On the Rules page Tab and shift+Tab, which step through
		// matches in the sample's views, run it too (cmdMatch).
		ID: "rules.focus", Title: "Next part (Rules: cart, list, rule in progress; Inspector: detail, pivot list)",
		Bindings: []Binding{
			{Keys: []string{"] j"}, Args: Args{Step: 1}, Short: "Next part of Rules"},
			{Keys: []string{"[ j"}, Args: Args{Step: -1}, Title: "Rules: previous part"},
		},
		Run: (*App).cmdRulesFocus,
	}}
}

const noRulesPage = "the Rules page is not showing (L shows it)"

// cmdRulesFocus is rules.focus (] j and [ j, Tab and shift+Tab on the
// Rules page, a click on a part, its menu, the palette): the next part
// gets the keys.
func (a *App) cmdRulesFocus(args Args) tea.Cmd {
	// The Inspector pane has two parts: the inspector and the pivot list.
	if p := a.panels[a.focus]; p != nil {
		if sp, ok := p.page().(*sidepane.View); ok {
			sp.SetFocus(sp.Next())
			a.status = "keys: the Inspector's " + sp.Focus().String()
			return nil
		}
	}
	rv, ok := a.rulesPage()
	if !ok {
		a.status = noRulesPage
		return nil
	}
	part := rv.Next(args.Step)
	_, paneVis := a.layout.Rect(PanelEvidence)
	if paneVis {
		// The ring is cart, list, rule in progress, and the cart is the
		// Evidence panel (cartpane.go).
		ring := append([]rulesview.Part{rulesview.Cart}, rv.Order()...)
		cur := 0
		if a.focus != PanelEvidence {
			cur = slices.Index(ring, rv.Focus())
		}
		n := len(ring)
		part = ring[((cur+cmpStep(args.Step))%n+n)%n]
	}
	if part == rulesview.Cart {
		a.focusCart()
	} else {
		a.setPart(part)
		a.focus = PanelCenter
	}
	switch part {
	case rulesview.Cart:
		a.status = "rules: the cart has the keys · ] c an item's clause in the rule · w o leaves it out · c takes it out of the cart · W a rule from it · Tab the list"
	case rulesview.Rule:
		a.status = "rules: the rule in progress has the keys · i types in it · T tests · S saves · P publishes · Tab the cart"
	default:
		a.status = "rules: the list has the keys · j/k move · / filters · Enter or i types in the rule under the cursor · Tab the next part"
	}
	return nil
}
