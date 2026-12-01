package tui

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/abdiff"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/probe"
	"staticbench/internal/publish"
	"staticbench/internal/ruletest"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	rulesview "staticbench/internal/tui/views/rules"
	"staticbench/internal/tui/views/ruletext"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// The rule wizard.
// W opens it over the active tab's cart. The draft
// (internal/wizard) follows the cart: items added or taken out join or
// leave it, and the analyst's per-item tuning is kept by cart item. Three
// things run off the UI goroutine and come back as messages: the setup
// (prelude, schema.toml; once per
// tab), the lint of each new version of the rule (one in flight per tab;
// the newest version wins) and the save.
//
// Keys act on the wizard view's cursor (mouse: on the chip clicked):
// ] t / [ t template, ] c / [ c an item's clause, w w / w n / w x / w b a
// string's ascii+wide, nocase, xor and base64, ] g guard, ] f filesize,
// ] n / [ n the N of "N of", w c code-pattern's "in code", i edits the
// name, a metadata value or the condition, S saves the draft. y copies
// the item's YARA-X, or the whole rule elsewhere in the wizard.

// WizardHome is the wizard's I/O (*wizhome.Home). Its methods are called
// off the UI goroutine.
type WizardHome interface {
	Setup(ctx context.Context, sha evidence.BufferID) (wizard.Setup, error)
	// SaveAs writes the draft to drafts, over its earlier save under
	// the name was when it was renamed since ("" or its own name: not
	// renamed). A rename is never a second draft.
	SaveAs(d *wizard.Draft, was, today, prelude string) (wizhome.Saved, error)
}

// Messages of the wizard.
type (
	wizSetupMsg struct {
		Buffer evidence.BufferID
		Setup  wizard.Setup
		Err    error
	}
	wizLintMsg struct {
		Buffer evidence.BufferID
		Ver    uint64
		Res    wizard.LintResult
	}
	// wizClusterMsg is the cart probes' malware hits for the guard,
	// for the probe states named by Key.
	wizClusterMsg struct {
		Buffer  evidence.BufferID
		Key     string
		Cluster *wizard.Cluster
		Err     error
	}
	wizSavedMsg struct {
		Buffer evidence.BufferID
		Saved  wizhome.Saved
		Err    error
		Test   savedTest // the test file and the reference
		// History is the A/B decisions written beside the draft.
		History savedHistory
	}
)

// wizState is a tab's wizard.
type wizState struct {
	draft    *wizard.Draft
	setup    *wizard.Setup
	setupErr string
	loading  bool
	cartVer  uint64 // the cart's stateVer the draft's items are from
	ver      uint64 // bumps on every change of the draft
	rver     uint64 // the version r and problems are for
	r        wizard.Rendered
	problems []wizard.Problem
	lint     wizard.LintResult
	lintVer  uint64 // the version lint is for
	linted   bool
	linting  bool
	saving   bool
	saved    string
	// savedAs is the name the rule has in drafts (its last save's, or
	// the library rule it was started from): a save under another name
	// renames that draft.
	savedAs string
	// inDrafts: the rule has a file in drafts (it was saved, or it is a
	// copy of a rule that has a draft). The list then shows it where
	// that draft is, not under IN PROGRESS (rulespage.go).
	inDrafts bool
	saveErr  bool
	viewVer  uint64
	// published is "published v1" once P promoted the draft, for the
	// draft's version pubVer: the title says it until the
	// rule is changed again.
	published string
	pubVer    uint64
	// pubConfirm is ver+1 once P was pressed on a rule whose test found
	// no corpus malware: the next P, for the same version, publishes.
	pubConfirm uint64
	// ed is the rule text while it is typed into (textedit.go): the
	// view draws its lines in place of the rendered ones.
	ed     *ruletext.Editor
	edBase *wizard.Draft // the draft as it was when the typing started
	// saveAfterLint: ctrl+s while typing; the draft is saved when the
	// lint of the typed text is in.
	saveAfterLint bool

	// finderStale: the case's finder cluster changed since the drafts took
	// it (finder.go).
	finderStale bool

	// The cluster the automatic guard comes from:
	// clusterKey names the probe states the drafts' Cluster is for,
	// clusterAsk the ones being read.
	clusterKey, clusterAsk string

	// The one-function hint (hoods.go), for the rendering and
	// neighborhoods it was computed from.
	hoodFor  hoodHintKey
	hoodHint string
	hoodWeak bool
	// hoodShown is the hint the view last got.
	hoodShown     string
	hoodShownWeak bool

	// The test half (ruletest.go).
	spec          ruletest.Spec
	specVer       uint64 // bumps on every change of spec
	test          *testRun
	report        *ruletest.Report
	reportUnits   bool   // report is a save's unit test
	reportKey     string // the variants and texts report is for (variantsKey)
	reportSpecVer uint64
	testErr       string
	held          bool // the probes are held for the running test

	// A/B variants (abdiff.go). draft is variants[active]'s.
	variants  []*wizVariant
	active    int
	nextLabel int
	diff      *abdiff.Report    // the last A/B run (report is its Test)
	decisions []abdiff.Decision // picks not yet written to the history

	// Publishing (publish.go).
	publishAfterSave bool
	pub              *pubRun
	pubResult        *publish.Result
	pubErr           string
}

func (w *wizState) changed() { w.ver++ }

// wizSample is what the wizard knows of t's sample.
func wizSample(t *sampleTab) wizard.Sample {
	if t.scratch {
		return wizard.Sample{None: true}
	}
	s := wizard.Sample{SHA256: t.buf.ID, Size: t.buf.Size, Format: t.buf.Format.Format}
	if d := t.buf.Data; s.Format == "pe" && len(d) >= 0x40 {
		// IMAGE_FILE_DLL in the COFF header's Characteristics.
		if off := int(binary.LittleEndian.Uint32(d[0x3c:])); off > 0 && off+24 <= len(d) {
			s.DLL = binary.LittleEndian.Uint16(d[off+22:])&0x2000 != 0
		}
	}
	if t.isDerived() && len(t.der.lineage) > 0 {
		// The config-blob template notes this in meta.
		recipes := make([]string, len(t.der.lineage))
		for i, d := range t.der.lineage {
			recipes[i] = d.Recipe
		}
		s.Transform = "from " + t.der.lineage[0].Parent.BufferID.String() + ": " + strings.Join(recipes, "; ")
	}
	return s
}

// showWizard shows the Rules page with the keys in the rule in
// progress (rulespage.go).
func (a *App) showWizard() { a.showRules(rulesview.Rule) }

// wizStart begins the tab's draft: the setup is read first.
func (a *App) wizStart(t *sampleTab) {
	w := &t.wiz
	if w.draft != nil || w.loading {
		return
	}
	if a.wizHome == nil {
		s := wizard.DefaultSetup(wizard.LoginName())
		a.wizSetup(t, s, nil)
		return
	}
	w.loading = true
	w.viewVer++
	home, id, ctx := a.wizHome, t.buf.ID, a.ctx
	a.queued = append(a.queued, func() tea.Msg {
		s, err := home.Setup(ctx, id)
		return wizSetupMsg{Buffer: id, Setup: s, Err: err}
	})
}

func (a *App) applyWizSetup(m wizSetupMsg) {
	t := a.tabWith(m.Buffer)
	if t == nil {
		return
	}
	a.wizSetup(t, m.Setup, m.Err)
}

func (a *App) wizSetup(t *sampleTab, s wizard.Setup, err error) {
	w := &t.wiz
	w.loading = false
	if err != nil {
		w.setupErr = err.Error()
	}
	if s.Prelude == "" {
		s = wizard.DefaultSetup(s.Author)
	}
	w.setup = &s
	w.newVariants(wizard.New(a.cartItems(t), wizSample(t), s, a.today()))
	applyHint(w.draft, t.csig.hint)         // g L's name suffix and description
	w.draft.SetFinder(wizFinder(t.cs.kase)) // the commonality finder's cluster
	w.finderStale = false
	w.spec = defaultSpec(t.buf.ID)
	if t.scratch {
		// A rule from an idea: no reference to match, and the text is
		// the analyst's from the start.
		w.spec = ruletest.Spec{Goals: []string{"fp_files == 0"}}
		if s := t.scratchSpec; s != nil && !s.Empty() {
			// A rule from the Library: its own references and goals,
			// not the default.
			w.spec = s.Clone()
		}
		text := wizard.BlankRule(t.scratchName)
		if t.scratchText != "" {
			text = t.scratchText
		}
		if err := w.draft.SetHand(text); err != nil {
			w.setupErr = err.Error()
		}
		if t.ruleFrom == "library" {
			// A copy of a saved rule: its draft, if it has one, is what
			// a save replaces, under whatever name the copy has by then.
			w.savedAs, w.inDrafts = t.scratchName, t.scratchDraft
		}
	}
	t.applyPins() // the true positives the commonality finder pinned
	w.cartVer = t.cart.stateVer
	w.changed()
	a.applyOnly(t)
	switch {
	case !t.scratch || t != a.wizTab() || w.draft.Hand == "" || !a.ruleOnScreen(t):
	case t.scratchNote != "":
		a.status = t.scratchNote + a.set.failNote // a ui.toml write that failed before the rule was read
		a.set.failNote = ""
	case t.scratchText != "":
		a.status = w.draft.Name + " from the Library" + specWords(t.scratchSpec, t.scratchSpecErr) + ": i types in it · T tests it and lists the files it hits · S saves it as a draft"
	default:
		a.editWizText(t, 0, nil) // straight to writing it
		a.status = "new rule: type it here · Esc when done · then T tests it over the corpora, S saves it as a draft"
	}
}

func (a *App) today() string { return a.now().Format(time.DateOnly) }

// wantWizard runs after every Update: each rule in progress follows its
// tab's cart (a rule with no sample has an empty one),
// is rendered once per version, and the newest version is linted.
func (a *App) wantWizard() {
	for _, t := range a.ruleTabs() {
		w := &t.wiz
		if w.draft == nil {
			continue
		}
		items := a.cartItems(t)
		a.wizCluster(t)
		if t.cart.stateVer != w.cartVer || w.finderStale {
			// The finder's cluster follows the cart: its rows choose the
			// cluster template until the analyst picks one.
			fnd := wizFinder(t.cs.kase)
			w.finderStale = false
			for i, v := range w.variants {
				v.draft.SetItems(items)
				v.draft.SetFinder(fnd)
				if i != w.active {
					v.text = v.draft.Sync().Text
				}
			}
			w.cartVer = t.cart.stateVer
			w.changed()
			a.applyOnly(t)
		}
		if w.rver != w.ver {
			w.r = w.draft.Sync()
			w.variants[w.active].text = w.r.Text
			w.problems = w.draft.Problems()
			w.rver = w.ver
			w.viewVer++
		}
		if !w.linting && (!w.linted || w.lintVer != w.ver) {
			w.linting = true
			w.viewVer++
			r, ver, id := w.r, w.ver, t.buf.ID
			prelude, imports := w.setup.Prelude, w.setup.Imports
			a.queued = append(a.queued, func() tea.Msg {
				return wizLintMsg{Buffer: id, Ver: ver, Res: wizhome.Lint(r, prelude, imports)}
			})
		}
	}
}

// proberMembers is the probes' malware hits (*probe.Manager has it).
type proberMembers interface {
	MalwareMembers(ctx context.Context, hashes [][32]byte) ([]index.ProbeMember, error)
}

// wizCluster keeps the drafts' Cluster in step with the cart's probes: a
// finished probe's malware hits are read off the UI goroutine, once per
// set of probe states. Without probes the guard stays the sample's.
func (a *App) wizCluster(t *sampleTab) {
	w := &t.wiz
	pm, ok := a.probes.svc.(proberMembers)
	if !ok || len(t.cart.probeHash) == 0 {
		return
	}
	ids := slices.Sorted(maps.Keys(t.cart.probeHash))
	c := &wizard.Cluster{Probed: map[evidence.CartID]bool{}, Waiting: map[evidence.CartID]bool{}}
	var hashes [][32]byte
	byHash := map[[32]byte][]evidence.CartID{}
	var key strings.Builder
	for _, f := range ids {
		h := t.cart.probeHash[f]
		st, have := a.probes.stat[h]
		switch {
		case have && st.State == probe.Done:
			c.Probed[f] = true
			if _, dup := byHash[h]; !dup {
				hashes = append(hashes, h)
			}
			byHash[h] = append(byHash[h], f)
			fmt.Fprintf(&key, "%v=%x ", f, h[:6])
		case !have || !st.State.Finished():
			c.Waiting[f] = true
			fmt.Fprintf(&key, "%v? ", f)
		}
	}
	k := key.String()
	if k == w.clusterKey || k == w.clusterAsk {
		return
	}
	if len(hashes) == 0 {
		w.clusterKey = k
		a.setWizCluster(t, c)
		return
	}
	w.clusterAsk = k
	id, ctx := t.buf.ID, a.ctx
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		ms, err := pm.MalwareMembers(ctx, hashes)
		for _, m := range ms {
			var fs []evidence.CartID
			for _, i := range m.Probes {
				if i >= 0 && i < len(hashes) {
					fs = append(fs, byHash[hashes[i]]...)
				}
			}
			c.Members = append(c.Members, wizard.Member{SHA256: m.SHA256, Format: m.Format, Size: m.Size, Items: fs})
		}
		return wizClusterMsg{Buffer: id, Key: k, Cluster: c, Err: err}
	})
}

func (a *App) applyWizCluster(m wizClusterMsg) {
	t := a.tabWith(m.Buffer)
	if t == nil || t.wiz.draft == nil {
		return
	}
	w := &t.wiz
	if w.clusterAsk == m.Key {
		w.clusterAsk = ""
	}
	w.clusterKey = m.Key
	if m.Err != nil {
		a.status = "guard hint: reading the probes' malware hits: " + m.Err.Error()
		return
	}
	a.setWizCluster(t, m.Cluster)
}

func (a *App) setWizCluster(t *sampleTab, c *wizard.Cluster) {
	w := &t.wiz
	for _, v := range w.variants {
		v.draft.Cluster = c
		v.text = v.draft.Sync().Text
	}
	w.changed()
}

func (a *App) applyWizLint(m wizLintMsg) {
	t := a.tabWith(m.Buffer)
	if t == nil || t.wiz.draft == nil {
		return
	}
	w := &t.wiz
	w.linting, w.linted = false, true
	w.lint, w.lintVer = m.Res, m.Ver
	w.viewVer++
	if w.saveAfterLint && w.lintVer == w.ver {
		w.saveAfterLint = false
		if t == a.wizTab() {
			a.queued = append(a.queued, a.Run("wizard.save", Args{Panel: PanelCenter}))
		}
	}
}

func (a *App) applyWizSaved(m wizSavedMsg) {
	t := a.tabWith(m.Buffer)
	if t == nil || t.wiz.draft == nil {
		return
	}
	w := &t.wiz
	w.saving = false
	publishNow := w.publishAfterSave && m.Err == nil
	w.publishAfterSave = false
	if m.Err != nil {
		w.saved, w.saveErr = "not saved: "+m.Err.Error(), true
		a.status = "draft " + w.saved
		w.viewVer++
		return
	}
	w.saved, w.saveErr = "saved drafts/"+m.Saved.Rel, false
	w.savedAs, w.inDrafts = m.Saved.Rule, true
	if m.Saved.Was != "" {
		w.saved = "renamed " + m.Saved.Was + " → " + m.Saved.Rule + " · " + w.saved
	}
	a.loadLibrary() // the draft is one of the library's rules now: the list shows it
	if m.Saved.Replaced {
		w.saved += " (replaced the earlier save)"
	}
	if m.Saved.Note != "" {
		w.saved += " · " + m.Saved.Note
	}
	if m.Test.Err != nil {
		w.saved += " · test file not written: " + m.Test.Err.Error()
	} else {
		w.saved += " · " + m.Test.Rel
		w.spec = m.Test.Spec
		w.specVer++
	}
	switch {
	case m.Test.RefErr != nil:
		w.saved += " · reference not stored: " + m.Test.RefErr.Error()
	case m.Test.RefAdded:
		w.saved += " · this sample joined the references corpus"
	}
	switch h := m.History; {
	case h.Err != nil:
		w.saved += " · A/B history not written: " + h.Err.Error()
	case h.Written > 0:
		w.saved += fmt.Sprintf(" · %s (%d decision(s))", h.Rel, h.Written)
		w.decisions = w.decisions[h.Written:]
	}
	if len(w.variants) > 1 {
		w.saved += fmt.Sprintf(" · saved variant %s (w p keeps one)", w.variants[w.active].label)
	}
	a.status = w.saved
	switch {
	case publishNow:
		a.startPublish(t) // its gating test re-runs the unit test, then the goals
		a.status = "publishing " + w.draft.Name + ": the test, then the commit to prod and the index (P cancels during the test)"
	case w.test == nil:
		a.startTest(t, true) // tests run on every save
	}
	w.draft.Meta.Set("date", m.Saved.Date)
	if m.Saved.Modified != "" {
		w.draft.Meta.Set("modified", m.Saved.Modified)
	}
	w.changed()
}

// wizViewState is the Wizard view's state for t.
func (a *App) wizViewState(t *sampleTab) wizview.State {
	w := &t.wiz
	if h, weak := a.hoodHint(t); h != w.hoodShown || weak != w.hoodShownWeak {
		w.hoodShown, w.hoodShownWeak = h, weak
		w.viewVer++
	}
	st := wizview.State{Ver: w.viewVer, Version: yarax.Version, Publish: a.pubViewState(t), Hood: w.hoodShown, HoodWeak: w.hoodShownWeak}
	// The one view is over each rule in turn: its state's version is
	// the rule's and the list's (rules.go).
	st.Ver += a.wip.stamp(t) << 32
	switch {
	case t.buf == nil:
		st.Note = "no sample open, so no cart: ctrl+n begins a rule with no sample · ] R steps through the rules in progress"
	case t.provisional:
		st.Note = "hashing… the wizard waits for the sha256"
	case !t.cs.ready || t.cs.kase == nil:
		st.Note = "loading case…"
	case w.loading:
		st.Note = "reading the prelude and schema.toml…"
	case w.draft == nil:
		st.Note = "W opens the wizard over the cart"
	}
	if w.draft == nil || w.rver == 0 {
		return st
	}
	if w.setupErr != "" {
		st.Note = "setup: " + w.setupErr
	}
	st.Draft, st.R, st.Problems = w.draft, w.r, w.problems
	if w.published != "" && w.pubVer == w.ver {
		st.Published = w.published
	}
	if te := a.textEdit; te != nil && te.tab == t {
		st.Edit = w.ed
	}
	if t == a.wizTab() && a.wizInline() {
		st.Input = &wizview.Input{Field: a.wizEdit.field, Value: a.wizEdit.value}
	}
	st.Lint, st.Linting = w.lint, w.linting || w.lintVer != w.ver
	st.Schema, st.SchemaErr = w.setup.Schema.Source, w.setup.SchemaErr
	st.Saved, st.SaveErr = w.saved, w.saveErr
	st.Test = a.wizTestState(t)
	st.Variants, st.Active = w.viewVariants(), w.active
	if w.saving {
		st.Saved, st.SaveErr = "saving…", false
	}
	return st
}

// --- commands ---

// wizTarget is the wizard view in the target panel, its draft and the
// object under the cursor (or under the mouse, which moves the cursor).
func (a *App) wizTarget(args Args) (*wizState, wizview.Target, bool) {
	v, ok := a.wizAt(a.target(args))
	if !ok {
		a.status = "no rule in progress has the keys here (W opens it: a rule from the cart; ctrl+n begins a blank one)"
		return nil, wizview.Target{}, false
	}
	if _, body := a.panels[a.target(args)].view().(*wizview.View); !body {
		args.Point = false // a point of the list is no point of the wizard
	}
	w := &a.wizTab().wiz
	if w.draft == nil {
		a.status = "the wizard is still loading"
		return nil, wizview.Target{}, false
	}
	if args.Point {
		t, ok := v.TargetAt(views.Point{X: args.X, Y: args.Y})
		return w, t, ok
	}
	return w, v.CursorTarget(), true
}

func (a *App) cmdWizardOpen(Args) tea.Cmd {
	// With no cart to begin a rule from, the Wizard shows the rules in
	// progress (rules.go): a rule is begun from the cart only when there
	// is one, or when there is no other rule to show.
	if t := a.sampleTab; !hasRule(t) && len(a.ruleTabs()) > 0 && (t.buf == nil || t.scratch || t.cartCount() == 0) {
		if !hasRule(a.wip.shown) {
			a.wip.shown = a.ruleTabs()[0]
		}
		a.showRule(a.wip.shown)
		a.status = "rules: this sample's cart is empty · ] R / [ R step through the rules in progress · ctrl+n a new one"
		if t.buf == nil {
			a.status = "rules: no sample open, so no cart · ] R / [ R step through the rules in progress · ctrl+n a new one"
		}
		return nil
	}
	if !a.caseReady() {
		return nil
	}
	a.wip.shown = a.sampleTab // the rule the setup lands in is the one shown
	a.wizStart(a.sampleTab)
	a.showRule(a.sampleTab)
	n := a.cartCount()
	if n == 0 {
		a.status = "rule wizard: the cart is empty (c adds what is under the cursor)"
		return nil
	}
	a.status = fmt.Sprintf("rule wizard: %d cart items · in the Cart (C): ] c an item's clause, w o leaves it out, w O only it · ] t template · i edits · T tests · S saves", n)
	return nil
}

func (a *App) cmdWizardTemplate(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	w.draft.CycleTemplate(cmpStep(args.Step))
	w.changed()
	a.status = fmt.Sprintf("template %s: %s", w.draft.Template, w.draft.Template.About())
	return nil
}

// cmpStep is +1 or -1 from a binding's step (a click is +1).
func cmpStep(s int) int {
	if s < 0 {
		return -1
	}
	return 1
}

func (a *App) cmdWizardSlot(args Args) tea.Cmd {
	w, f, ok := a.ruleItem(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	s, err := w.draft.CycleSlot(f, cmpStep(args.Step))
	if err != nil {
		a.status = err.Error()
		return nil
	}
	w.changed()
	a.status = fmt.Sprintf("%v: %s", f, slotHelp(s))
	return nil
}

func slotHelp(s wizard.Slot) string {
	switch s {
	case wizard.SlotCounted:
		return "counted in the N of"
	case wizard.SlotRequired:
		return "must match (and $x)"
	case wizard.SlotCondition:
		return "a condition, ANDed in"
	}
	return "left out of the rule"
}

func (a *App) cmdWizardMod(args Args) tea.Cmd {
	w, f, ok := a.ruleItem(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	m := wizard.Modifier(args.Name)
	if args.Point {
		// A click: the chip under it, in the Cart.
		name, chip := "", false
		if cv := a.cartOf(a.sampleTab); cv != nil && a.onCart(args) {
			name, chip = cv.ModAt(views.Point{X: args.X, Y: args.Y})
		}
		if !chip {
			return nil
		}
		m = wizard.Modifier(name)
	}
	got, err := w.draft.Toggle(f, m)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	w.changed()
	a.status = fmt.Sprintf("%v: %s", f, orElse(got, "no modifiers"))
	return nil
}

// orElse is s, or def when s is empty.
func orElse(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (a *App) cmdWizardGuard(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	g := w.draft.CycleGuard(cmpStep(args.Step))
	w.changed()
	a.status = "guard: " + orElse(g, "none (every file is scanned)")
	return nil
}

func (a *App) cmdWizardSize(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	s := w.draft.CycleSize(cmpStep(args.Step))
	w.changed()
	a.status = "filesize < " + wizard.SizeLabel(s)
	return nil
}

func (a *App) cmdWizardN(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	step := cmpStep(args.Step)
	if args.Point { // a click counts up and wraps
		r := w.draft.Render()
		if r.Counted > 0 && r.N >= r.Counted {
			step = 1 - r.N
		}
	}
	n, m := w.draft.StepN(step)
	if m == 0 {
		a.status = "no string is counted in an N of"
		return nil
	}
	w.changed()
	a.status = fmt.Sprintf("%d of %d strings must match", n, m)
	return nil
}

func (a *App) cmdWizardInCode(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok || a.wizIsHand(w) {
		return nil
	}
	if w.draft.Template != wizard.CodePattern {
		a.status = "in code is code-pattern's (] t picks the template)"
		return nil
	}
	w.draft.InCode = !w.draft.InCode
	w.changed()
	switch {
	case w.draft.InCodeNow():
		a.status = "hex patterns must be in an executable PE section"
	case w.draft.InCode:
		a.status = "in code needs a PE guard (] g)"
	default:
		a.status = "hex patterns match anywhere"
	}
	return nil
}

func (a *App) cmdWizardEdit(args Args) tea.Cmd {
	if a.inLibrary(args) {
		return a.cmdLibraryEdit(args)
	}
	w, t, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	field := t.Field
	if t.Row == wizview.RowTitle {
		field = "name"
	}
	if args.Name != "" {
		field = args.Name
	}
	if field == "" && (t.Row == wizview.RowTest || t.Row == wizview.RowStat || t.Row == wizview.RowHit) {
		field = "goals"
	}
	// The name, the metadata and the condition are in the rule's text and
	// are typed there; the test's goals are not in
	// the rule, and are typed on their own row.
	switch field {
	case "goals":
		a.openWizEdit("goals", "goals · ; between · e.g. fp_files == 0; tp_files >= 3", strings.Join(w.spec.Goals, "; "))
		a.status = "goals: type them on the row, ; between · Enter keeps them · Esc cancels"
	default:
		return a.cmdWizardText(args)
	}
	w.viewVer++
	return nil
}

func (a *App) cmdWizardSave(args Args) tea.Cmd {
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	switch {
	case w.saving:
		a.status = "saving…"
		return nil
	case w.linting || w.lintVer != w.ver || !w.linted:
		a.status = "lint is still checking this version: save again in a moment"
		return nil
	case w.lint.Errors() > 0:
		a.status = fmt.Sprintf("blocked: %d lint error(s) (✗ in LINT)", w.lint.Errors())
		return nil
	case len(w.problems) > 0:
		a.status = fmt.Sprintf("blocked: metadata %s %s", w.problems[0].Field, w.problems[0].Text)
		if v, ok := a.wizAt(a.target(args)); ok {
			v.SelectField(w.problems[0].Field)
		}
		return nil
	case a.wizHome == nil:
		a.status = "no staticbench home: drafts cannot be saved"
		return nil
	}
	w.saving = true
	w.viewVer++
	t := a.wizTab()
	home, d, today, prelude, id := a.wizHome, w.draft.Clone(), a.today(), w.setup.Prelude, t.buf.ID
	was := w.savedAs
	tester, spec, data, format, ctx := a.wizTester, w.spec.Clone(), t.buf.Data, t.buf.Format.Format, a.ctx
	if t.scratch {
		tester = nil // no sample to register as a reference
	}
	decisions := append([]abdiff.Decision(nil), w.decisions...)
	return func() tea.Msg {
		s, err := home.SaveAs(d, was, today, prelude)
		m := wizSavedMsg{Buffer: id, Saved: s, Err: err}
		if err == nil {
			m.Test = saveTest(ctx, tester, s.Path, d.Name, spec, id, data, format)
			m.History = saveHistory(s.Path, d.Name, decisions)
		}
		return m
	}
}

// --- the field editor ---

// wizEditor is a one-line text field over the wizard: the rule name, a
// metadata value or the condition. Enter (or [enter]) applies, Esc (or
// [esc], or a click outside) cancels.
type wizEditor struct {
	field, label, value string
	rect                layout.Rect
	hits                []editorHit
}

const maxWizValue = 4096

func (a *App) openWizEdit(field, label, value string) {
	a.keys.Reset()
	a.menu, a.palette = nil, nil
	a.wizEdit = &wizEditor{field: field, label: label, value: value}
}

func (a *App) applyWizEdit() {
	e := a.wizEdit
	a.wizEdit = nil
	if e.field == settingsFolderField { // the Settings screen's "add a folder"
		a.queued = append(a.queued, a.addFolder(e.value))
		return
	}
	if e.field == libImportField { // the Rules page's [+ import…]
		a.queued = append(a.queued, a.importRules(strings.TrimSpace(e.value)))
		return
	}
	if a.applyLLMEdit(e.field, e.value) { // Settings' agent model, timeout or budget
		return
	}
	if a.applyFLOSSEdit(e.field, e.value) { // Settings → FLOSS: an install's path or name, the timeout
		return
	}
	if a.applyAskEdit(e.field, e.value) { // the agent's question, challenge or follow-up
		return
	}
	w := &a.wizTab().wiz
	if w.draft == nil {
		return
	}
	v := strings.TrimSpace(e.value)
	d := w.draft
	switch e.field {
	case "name":
		d.Name, d.NameSet = v, v != ""
		if v == "" {
			d.Name = d.AutoName()
		}
		a.status = "name: " + d.Name
	case "condition":
		d.Cond = v
		a.status = "condition: " + orElse(ansi.Truncate(v, 60, "…"), "generated")
	case "goals":
		a.applySpecEdit(v)
		return
	default:
		d.Meta.Set(e.field, v)
		a.status = e.field + ": " + ansi.Truncate(orElse(v, "—"), 60, "…")
	}
	w.changed()
}

// wizInline reports a value typed on its own row of the wizard, with no
// box over the screen: the test's goals.
func (a *App) wizInline() bool {
	e := a.wizEdit
	return e != nil && e.field == "goals" && wizardPanel(a) != ""
}

func (a *App) wizEditKey(m tea.KeyPressMsg) tea.Cmd {
	e := a.wizEdit
	a.wizTab().wiz.viewVer++ // a value typed on its row is drawn by the view
	switch m.String() {
	case "esc":
		a.wizEdit = nil
		a.status = "edit cancelled"
	case "enter":
		a.applyWizEdit()
	case "backspace":
		if e.value != "" {
			_, n := utf8.DecodeLastRuneInString(e.value)
			e.value = e.value[:len(e.value)-n]
		}
	case "ctrl+u":
		e.value = ""
	case "space":
		if len(e.value) < maxWizValue {
			e.value += " "
		}
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 && len(e.value)+len(m.Text) <= maxWizValue {
			e.value += m.Text
		}
	}
	return nil
}

func (a *App) wizEditPress(m tea.Mouse) tea.Cmd {
	e := a.wizEdit
	if !e.rect.Contains(m.X, m.Y) {
		a.wizEdit = nil
		a.status = "edit cancelled"
		return nil
	}
	for _, h := range e.hits {
		if m.Y == h.y && m.X >= h.x0 && m.X < h.x1 {
			if h.field == -1 {
				a.applyWizEdit()
			} else {
				a.wizEdit = nil
				a.status = "edit cancelled"
			}
		}
	}
	return nil
}

// wizEditLayer draws the field editor near the top, like the note editor.
func (a *App) wizEditLayer() *layer {
	e := a.wizEdit
	tk := a.tk
	w := min(72, a.w-2)
	inner := max(w-2, 4)
	x, y := (a.w-w)/2, a.headRows()+1
	const h = 4
	e.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	e.hits = e.hits[:0]
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	var b strings.Builder
	title := ansi.Truncate(" "+e.label+" ", max(inner-1, 0), "…")
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, title) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐"))
	val := " " + e.value + "▏"
	if ansi.StringWidth(val) > inner {
		val = "…" + ansi.TruncateLeft(val, ansi.StringWidth(val)-inner+1, "")
	}
	b.WriteString("\n" + border("│") + tk.Render(theme.Text, val+strings.Repeat(" ", max(inner-ansi.StringWidth(val), 0))) + border("│"))
	save, cancel := "[enter] apply", "[esc] cancel"
	col := 2
	e.hits = append(e.hits, editorHit{y: y + 2, x0: x + 1 + col, x1: x + 1 + col + len(save), field: -1})
	col += len(save) + 2
	e.hits = append(e.hits, editorHit{y: y + 2, x0: x + 1 + col, x1: x + 1 + col + len(cancel), field: -2})
	hint := "  ctrl+u clears"
	line := "  " + tk.Render(theme.StatusKey, save) + "  " + tk.Render(theme.StatusKey, cancel) + tk.Render(theme.Dim, ansi.Truncate(hint, max(inner-col-len(cancel), 0), ""))
	used := col + len(cancel) + min(len(hint), max(inner-col-len(cancel), 0))
	b.WriteString("\n" + border("│") + line + tk.Render(theme.Text, strings.Repeat(" ", max(inner-used, 0))) + border("│"))
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(30).ID("wizard-editor")
}

// WizEditOpen reports the field being edited, if any (tests).
func (a *App) WizEditOpen() (string, bool) {
	if a.wizEdit == nil {
		return "", false
	}
	return a.wizEdit.field, true
}

// --- menus ---

func wizTunableHere(a *App, id layout.ID) bool {
	e, why := a.ruleEntry(Args{Panel: id})
	return why == "" && e.Tunable
}

func wizCodePattern(a *App, _ layout.ID) bool {
	return a.wizTab().wiz.draft != nil && a.wizTab().wiz.draft.Template == wizard.CodePattern
}

// Wizard reports the active tab's draft and its latest render and lint
// (tests).
func (a *App) Wizard() (*wizard.Draft, wizard.Rendered, wizard.LintResult) {
	return a.wizTab().wiz.draft, a.wizTab().wiz.r, a.wizTab().wiz.lint
}

// WizardView is the Wizard view, nil until it is first shown (tests).
func (a *App) WizardView() *wizview.View { return a.wip.view }

// specWords says what a rule opened from the Library brought as its test
// (", with its test (2 references, 1 goal)"), or that it has none.
func specWords(s *ruletest.Spec, why string) string {
	if why != "" {
		why = "; its saved test could not be read (" + why + ")"
	}
	if s == nil || s.Empty() {
		if why != "" {
			return why + ", the default goal is used"
		}
		return ", which has no saved test (the default goal is used)"
	}
	n, g := len(s.Match)+len(s.NoMatch), len(s.Goals)
	word := func(n int, one string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, one)
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	return ", with its test (" + word(n, "reference") + ", " + word(g, "goal") + ")" + why
}
