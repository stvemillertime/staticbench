package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/publish"
	"staticbench/internal/ruleprof"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	rulesview "staticbench/internal/tui/views/rules"
	wizview "staticbench/internal/tui/views/wizard"
)

// Publishing and the detection library.
//
// P in the wizard saves the draft and promotes it: the gating test (the
// unit test and goals over the sample, its references and both corpora,
// shown live in the wizard's TEST rows), then the write, the commit to
// prod's git repo and the index of the rule. It is a bus job with the
// probes held; P again cancels it while it is still testing (after that
// it is writing prod and is left to finish).
//
// L (or ":library" in the palette) opens the Library view: the published
// rules grouped by rule set or TTP (] l / [ l or a click on the
// grouping chip). Enter opens an entry's reference binary in place, O or
// [open] in a new tab, with the rule selected so its matches are
// highlighted. R tests every published rule in one pass (rule test
// --all), recording each verdict, which the library shows as a badge.
// U unpublishes the rule under the cursor after a second U. Reading the
// library, testing and unpublishing all run off the UI goroutine.

// Publisher promotes, unpublishes, lists and tests published rules
// (*publish.Home over the home's rule sets, index and store). Its methods
// are called off the UI goroutine.
type Publisher interface {
	Promote(ctx context.Context, req publish.Request, publish func(tea.Msg)) (*publish.Result, error)
	Unpublish(ctx context.Context, rule string) (*publish.UnpublishResult, error)
	// Disable and Enable switch a published rule off and on in place;
	// DiscardDraft deletes a draft's files.
	Disable(ctx context.Context, rule string) (*publish.SwitchResult, error)
	Enable(ctx context.Context, rule string, id uint64, publish func(tea.Msg)) (*publish.SwitchResult, error)
	DiscardDraft(rule string) (*publish.Discarded, error)
	// RestoreDraft writes a discarded draft back exactly.
	RestoreDraft(d *publish.Discarded) error
	// The drawer's: write text as the rule's draft, test text as it is,
	// and the prelude text is checked against.
	// Save decides which it is: an edit of the rule's name, tags, meta
	// section or comments is written in place (a rename moves the rule),
	// an edit of what it matches becomes its draft.
	Save(ctx context.Context, req publish.SaveRequest) (*publish.SavedVersion, error)
	TestText(ctx context.Context, text string, id uint64, publish func(tea.Msg)) (*ruletest.Report, error)
	// RuleSpec is the rule's saved test (the draft's, else the
	// published rule's): what "open in wizard" starts from.
	RuleSpec(rule string) (ruletest.Spec, error)
	Prelude() string
	Library(ctx context.Context) (*publish.Library, error)
	TestAll(ctx context.Context, req publish.TestAllRequest, publish func(tea.Msg)) (*ruletest.Report, error)
	// Profile times every published rule alone over the profile slice
	// and records the times (ruleprofile.go).
	Profile(ctx context.Context, req publish.ProfileRequest, publish func(tea.Msg)) (*ruleprof.Report, error)
	// Import copies the rules of a file or folder into prod, one rule
	// per file (ruleimport.go).
	Import(ctx context.Context, req publish.ImportRequest) (*publish.ImportReport, error)
}

// pubRun is a promotion in flight.
type pubRun struct {
	id      uint64
	cancel  context.CancelFunc
	release func()
	stage   publish.Stage
	scan    *scan.Progress
	rule    string
}

// libState is the library's data, shared by every tab's Library view.
type libState struct {
	// tests are the drawer's tests of saved rules, by rule: each rule's
	// running or last one (libdrawer.go).
	tests map[string]*libRuleTest
	// follow: a rule that was just renamed, by its new name. The cursor
	// goes to it when the library has been read again.
	follow string
	// importing is an import in flight; imported is the last import's
	// report as the page's notes (ruleimport.go).
	importing bool
	imported  []string
	data      *publish.Library
	loading   bool
	err       string
	loaded    bool
	ver       uint64
	group     libview.Grouping
	test      *libTest
	prof      *libProf // a profile in flight (ruleprofile.go)
	confirm   string
	busy      map[string]string
	dr        libDrawer // the drawer: the rule under the cursor (libdrawer.go)
}

// libTest is a test of every published rule in flight.
type libTest struct {
	id      uint64
	cancel  context.CancelFunc
	release func()
	line    string
}

// Messages.
type (
	libLoadedMsg struct {
		Lib *publish.Library
		Err error
	}
	unpublishedMsg struct {
		Rule string
		Res  *publish.UnpublishResult
		Err  error
	}
	// libActMsg ends a disable, an enable or a discard: Text is what the
	// status line says.
	libActMsg struct {
		Rule, Text string
		Err        error
		// Drawer: the drawer's action (its status line says the outcome).
		// Saved: the rule's files changed, so the drawer's text is no
		// longer unsaved. Bad: the outcome is a failure that is not an
		// error. NoReload: nothing on disk changed. Release frees the
		// probes a test held.
		// Rescan: prod changed (a rule switched on or off, or published
		// from the drawer), so the open files are scanned again with it.
		// Hit is the rule a publish looks for in the file
		// on screen, and Corpus the corpus files it matches (-1: not
		// known).
		Drawer, Saved, Bad, NoReload, Rescan bool
		Hit                                  string
		Corpus                               int
		Release                              func()
		// Renamed: the action gave the rule this name. The list's cursor
		// follows it once the library is read.
		Renamed string
		// Discarded is a discard's files, which undoTab's undo puts back;
		// undoAgain is an undo that failed, kept on undoTab's stack.
		Discarded *publish.Discarded
		undoTab   *sampleTab
		undoAgain *undoEntry
	}
	// libWizardMsg opens the drawer's rule in a rule tab once its saved
	// test has been read.
	libWizardMsg struct {
		Rule, Text string
		Spec       ruletest.Spec
		Err        error
		// Draft: the rule has a draft in drafts, which the copy's save
		// replaces: the copy is listed where that draft is.
		Draft bool
	}
	// pubBatch carries a run's messages when there is no bus (tests).
	pubBatch struct{ msgs []tea.Msg }
)

// --- the wizard's publish ---

// inLibrary reports a command aimed at the Library: i, T and P there are
// the drawer's (libdrawer.go).
func (a *App) inLibrary(args Args) bool {
	_, ok := a.panels[a.target(args)].view().(*libview.View)
	return ok && a.lib.dr.prog == nil // on a rule in progress they are the wizard's
}

func (a *App) cmdWizardPublish(args Args) tea.Cmd {
	if a.inLibrary(args) {
		return a.cmdLibraryPublish(args)
	}
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	switch {
	case w.pub != nil && w.pub.stage == publish.StageTest || w.pub != nil && w.pub.stage == publish.StageRead:
		w.pub.cancel()
		a.status = "cancelling the promotion…"
		return nil
	case w.pub != nil:
		a.status = "publishing: " + string(w.pub.stage) + " cannot be cancelled; it finishes in a moment"
		return nil
	case a.publisher == nil:
		a.status = "no staticbench home: rules cannot be published"
		return nil
	case len(w.variants) > 1:
		a.status = "keep one A/B variant first (w p): publishing takes one rule"
		return nil
	case w.test != nil:
		a.status = "a test is running: T cancels it, then P publishes"
		return nil
	}
	// A rule whose test found no corpus malware is published on a second
	// P, as g U moves a rule back on its second press.
	if t := a.wizTab(); t != nil {
		if shape, _, _ := wizview.Story(a.wizViewState(t)); shape == wizview.StoryOnlyItself && w.pubConfirm != w.ver+1 {
			w.pubConfirm = w.ver + 1
			a.status = "the test found no corpus malware for " + w.draft.Name + ": it finds only its reference. P again publishes it anyway"
			return nil
		}
	}
	w.pubConfirm = 0
	w.publishAfterSave = true
	cmd := a.cmdWizardSave(args)
	if !w.saving {
		w.publishAfterSave = false // the save was refused; the status says why
		return nil
	}
	a.status = "saving " + w.draft.Name + ", then publishing it…"
	return cmd
}

// startPublish promotes t's saved draft.
func (a *App) startPublish(t *sampleTab) {
	w := &t.wiz
	id := publish.NewID()
	ctx, cancel := context.WithCancel(context.Background())
	release := a.HoldProbes()
	w.held = a.probes.svc != nil
	req := publish.Request{ID: id, Rule: w.draft.Name,
		Sample: t.testSample()}
	w.pub = &pubRun{id: id, cancel: cancel, release: release, stage: publish.StageRead, rule: req.Rule}
	w.pubResult, w.pubErr = nil, ""
	w.viewVer++
	pub := a.publisher
	if a.bus != nil {
		a.bus.Go(a.jobCtx(), "publish", func(bctx context.Context, send func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			_, err := pub.Promote(jctx, req, send)
			if errors.Is(err, publish.ErrBlocked) {
				return nil // the wizard shows why
			}
			return err
		})
		return
	}
	a.queued = append(a.queued, func() tea.Msg {
		var b pubBatch
		_, _ = pub.Promote(ctx, req, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	})
}

func (a *App) pubTab(id uint64) *sampleTab {
	for _, t := range a.allTabs() {
		if t.wiz.pub != nil && t.wiz.pub.id == id {
			return t
		}
	}
	return nil
}

func (a *App) applyPublishProgress(m publish.Progress) {
	t := a.pubTab(m.ID)
	if t == nil {
		return
	}
	w := &t.wiz
	w.pub.stage = m.Stage
	if m.Test != nil {
		w.report, w.reportUnits = m.Test, false
	}
	if m.Scan != nil {
		w.pub.scan = m.Scan
	}
	w.viewVer++
}

func (a *App) applyPublishDone(m publish.Done) {
	t := a.pubTab(m.ID)
	if t == nil {
		return
	}
	w := &t.wiz
	run := w.pub
	w.pub, w.held = nil, false
	run.release()
	run.cancel()
	w.pubResult, w.pubErr = m.Result, ""
	switch {
	case errors.Is(m.Err, context.Canceled):
		w.pubErr = "cancelled: nothing was published"
	case m.Err != nil && !errors.Is(m.Err, publish.ErrBlocked):
		w.pubErr = m.Err.Error()
	}
	if r := m.Result; r != nil && r.Test != nil {
		w.report, w.reportUnits = r.Test, false
		w.reportKey, w.reportSpecVer = w.variantsKey(), w.specVer
	}
	w.viewVer++
	if r := m.Result; r != nil && r.Published {
		w.saved, w.saveErr = "published: the draft moved to prod/"+r.Prod, false
		a.wizPublished(w, r)
		a.lib.loaded = false // the library reloads when shown
		if a.libShown() {
			a.loadLibrary()
		}
	}
	if t == a.sampleTab {
		a.status = publishSummary(m.Result, w.pubErr)
	}
	if r := m.Result; r != nil && r.Published {
		corpus := -1
		if r.Index != nil {
			corpus = r.Index.Prev.MalFiles + r.Index.Prev.GoodFiles
		}
		a.rescanRules(r.Rule, corpus) // the publish moment
	}
}

// wizPublished shows the rule as prod has it now: its meta
// says status "published" and the version publish gave it, and the
// title "published vN". The test stays the published rule's: only the
// meta changed.
func (a *App) wizPublished(w *wizState, r *publish.Result) {
	d := w.draft
	if d == nil {
		return
	}
	if d.Hand == "" && d.Meta.Values != nil {
		d.Meta.Values["status"] = "published"
		if r.Version > 0 {
			d.Meta.Values["version"] = strconv.Itoa(r.Version)
		}
		fresh := w.reportKey == w.variantsKey()
		w.changed()
		w.r = d.Sync()
		if w.active < len(w.variants) {
			w.variants[w.active].text = w.r.Text
		}
		w.problems = d.Problems()
		w.rver = w.ver
		if fresh {
			w.reportKey = w.variantsKey()
		}
	}
	w.published, w.pubVer = fmt.Sprintf("published v%d", max(r.Version, 1)), w.ver
	w.inDrafts = false // the draft moved to prod
	w.viewVer++
}

// publishSummary is the status line after a promotion.
func publishSummary(r *publish.Result, errText string) string {
	switch {
	case errText != "":
		return "publish: " + errText
	case r == nil:
		return "publish: no result"
	case !r.Published:
		s := "publish: BLOCKED · " + r.Rule + " stays a draft"
		if len(r.Blocked) > 0 {
			s += " · " + r.Blocked[0]
		}
		return s
	}
	s := fmt.Sprintf("published %s v%d → prod/%s · commit %s", r.Rule, r.Version, r.Prod, r.Commit)
	if ix := r.Index; ix != nil {
		s += fmt.Sprintf(" · mal %d good %d", ix.Prev.MalFiles, ix.Prev.GoodFiles)
		if r.Reuse.Reused {
			s += " (from the test's hits)"
		}
	}
	if r.IndexErr != "" {
		s += " · index: " + r.IndexErr
	}
	return s
}

// pubViewState is the wizard's PUBLISH line.
func (a *App) pubViewState(t *sampleTab) wizview.PublishState {
	w := &t.wiz
	if p := w.pub; p != nil {
		line := "publishing " + p.rule + " · " + string(p.stage)
		switch {
		case p.stage == publish.StageTest && w.report != nil:
			done, total := 0, 0
			for _, ph := range w.report.Phases {
				done += ph.Done
				total += ph.Planned
			}
			if total > 0 {
				line += fmt.Sprintf(" %d%%", done*100/total)
			}
			line += " (P cancels)"
		case p.stage == publish.StageIndex && p.scan != nil:
			done, total := 0, 0
			for _, ph := range p.scan.Phases {
				done += ph.Done
				total += ph.Planned
			}
			line += fmt.Sprintf(" · rescanning %d/%d files", done, total)
		}
		return wizview.PublishState{Running: true, Line: line}
	}
	if w.pubErr != "" {
		return wizview.PublishState{Line: "✗ " + w.pubErr, Bad: true}
	}
	r := w.pubResult
	if r == nil {
		return wizview.PublishState{}
	}
	if !r.Published {
		return wizview.PublishState{Line: "✗ blocked: " + r.Rule + " stays a draft (verdict " + string(r.Verdict) + ")", Bad: true, Why: r.Blocked}
	}
	line := fmt.Sprintf("✓ published v%d → prod/%s · commit %s", r.Version, r.Prod, r.Commit)
	var why []string
	if r.History > 0 {
		why = append(why, fmt.Sprintf("%d A/B decision(s) carried into prod's history", r.History))
	}
	if ix := r.Index; ix != nil {
		how := fmt.Sprintf("scanned %d", ix.Scanned)
		if r.Reuse.Reused {
			how = "the test's hits reused"
		}
		why = append(why, fmt.Sprintf("indexed (%s): mal %d · good %d", how, ix.Prev.MalFiles, ix.Prev.GoodFiles))
		why = append(why, ix.Notes...)
	} else if r.Reuse.Why != "" {
		why = append(why, r.Reuse.Why)
	}
	if r.IndexErr != "" {
		why = append(why, "index: "+r.IndexErr)
	}
	return wizview.PublishState{Line: line, OK: true, Why: why}
}

// --- the library ---

// libShown reports whether the active tab shows its Library view.
func (a *App) libShown() bool {
	t := a.sampleTab
	if t == nil || a.libView == nil {
		return false
	}
	p := t.panels[PanelCenter]
	return p != nil && a.rulesView != nil && p.page() == views.View(a.rulesView)
}

func (a *App) loadLibrary() {
	if a.publisher == nil || a.lib.loading {
		return
	}
	a.lib.loading, a.lib.err = true, ""
	a.lib.ver++
	pub, ctx := a.publisher, a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	a.queued = append(a.queued, func() tea.Msg {
		lib, err := pub.Library(ctx)
		return libLoadedMsg{Lib: lib, Err: err}
	})
}

func (a *App) applyLibLoaded(m libLoadedMsg) {
	a.lib.loading, a.lib.loaded = false, true
	if m.Err != nil {
		a.lib.err = m.Err.Error()
	} else {
		a.lib.data = m.Lib
	}
	a.lib.ver++
	if a.lib.dr.fresh {
		a.lib.dr.fresh, a.lib.dr.rule = false, ""
	}
	if name := a.lib.follow; name != "" {
		a.lib.follow = ""
		if a.libView != nil {
			a.libFollowed(name, a.libView.SelectRule(name))
		}
	}
}

func (a *App) libState() libview.State {
	rows := a.progressRows() // bumps lib.ver when a row changed
	st := libview.State{Ver: a.lib.ver, Group: a.lib.group, Confirm: a.lib.confirm, Busy: a.lib.busy, Drawer: a.drawerState(), InProgress: rows}
	switch {
	case a.publisher == nil:
		st.Note = "no staticbench home: there is no prod rule set"
	case a.lib.err != "":
		st.Note = "library: " + a.lib.err
	case a.lib.loading && a.lib.data == nil:
		st.Note = "loading…"
	}
	if d := a.lib.data; d != nil {
		st.Entries, st.Notes = d.Entries, d.Notes
	}
	if len(a.lib.imported) > 0 { // the last import's report, above the library's own notes
		st.Notes = append(slices.Clone(a.lib.imported), st.Notes...)
	}
	st.Importing = a.lib.importing
	if a.lib.test != nil {
		st.Running = a.lib.test.line
	}
	if a.lib.prof != nil {
		st.Profiling = a.lib.prof.line
	}
	return st
}

// showLibrary shows the Rules page with the keys in the list
// (rulespage.go).
func (a *App) showLibrary() bool { return a.showRules(rulesview.List) }

func (a *App) cmdLibraryOpen(args Args) tea.Cmd {
	if !a.showLibrary() {
		a.status = "no sample tab to show the rules in"
		return nil
	}
	a.focus = PanelCenter
	a.lib.confirm = ""
	if args.Name != "" { // a rule picked in the jump prompt, or g G on a match: the cursor on it
		a.libSelect(args.Name)
		a.loadLibrary()
		return nil
	}
	a.loadLibrary()
	a.status = "rules: the ones in progress, then every rule you have, published, off or draft · U disables or enables · O opens a rule's sample · R tests all"
	return nil
}

// libSelect puts the Rules list's cursor on rule. A filter that hides it
// is cleared. A library that has not been read yet (the page's first
// showing) gets the cursor when it has been: lib.follow.
func (a *App) libSelect(rule string) {
	ok := a.libView.SelectRule(rule)
	if !ok && a.libView.Filter() != "" {
		a.libView.SetFilter("", false)
		ok = a.libView.SelectRule(rule)
	}
	if !ok {
		a.lib.follow = rule
		a.status = "rules: reading the rules for " + termsafe.Line(rule) + "…"
		return
	}
	a.syncDrawer()
	a.status = "rules: " + termsafe.Line(rule) + " · Enter types in its text · O opens its sample"
}

// libFollowed says how a cursor that waited for the library landed
// (libSelect), in place of its "reading the rules" line. A rename's own
// status line stays.
func (a *App) libFollowed(rule string, ok bool) {
	switch {
	case !ok:
		a.status = "rules: no rule " + termsafe.Line(rule) + " now (it went away)"
	case strings.HasPrefix(a.status, "rules: reading the rules for "):
		a.status = "rules: " + termsafe.Line(rule) + " · Enter types in its text · O opens its sample"
	}
}

// ruleShowKey is the YARA-X rule match a "show in Rules" acts on: the
// evidence under the target panel's cursor, or the selected one.
func (a *App) ruleShowKey(args Args) (evidence.Key, bool) {
	if a.sampleTab == nil {
		return evidence.Key{}, false
	}
	key := args.Key
	if key == "" {
		a.followCursor(a.target(args))
		key = a.sel.key
	}
	k, err := evidence.ParseKey(key)
	return k, key != "" && err == nil && k.Kind == evidence.KindYaraRule
}

const noYaraHere = "this is not a YARA-X rule's match: put the cursor on one in Evidence"

func canRuleShow(a *App, args Args) (bool, string) {
	_, ok := a.ruleShowKey(args)
	return ok, noYaraHere
}

// yaraRowHere shows a menu item on a YARA-X rule's row only.
func yaraRowHere(a *App, id layout.ID) bool {
	_, ok := a.ruleShowKey(Args{Panel: id})
	return ok
}

// cmdRuleShow (g G) shows the rule of the selected YARA-X match on the
// Rules page: the list's cursor on it, its text in the drawer.
func (a *App) cmdRuleShow(args Args) tea.Cmd {
	k, ok := a.ruleShowKey(args)
	if !ok {
		a.status = noYaraHere
		return nil
	}
	return a.cmdLibraryOpen(Args{Name: k.Name})
}

// libTarget is the Library view a command acts on.
func (a *App) libTarget(args Args) (*libview.View, bool) {
	v, ok := a.panels[a.target(args)].view().(*libview.View)
	if !ok {
		a.status = "the library is not open here (L opens it)"
		return nil, false
	}
	if args.Point {
		v.MoveTo(views.Point{X: args.X, Y: args.Y})
	}
	return v, true
}

func (a *App) cmdLibraryGroup(args Args) tea.Cmd {
	if _, ok := a.libTarget(args); !ok {
		return nil
	}
	step := args.Step
	if step == 0 {
		step = 1
	}
	a.lib.group = a.lib.group.Step(step)
	a.lib.ver++
	a.status = "library grouped by " + a.lib.group.String()
	return nil
}

func (a *App) cmdLibraryTest(args Args) tea.Cmd {
	if _, ok := a.libTarget(args); !ok {
		return nil
	}
	if a.lib.test != nil {
		a.lib.test.cancel()
		a.status = "cancelling the test of every rule…"
		return nil
	}
	if a.publisher == nil {
		a.status = "no staticbench home: there is no prod rule set to test"
		return nil
	}
	id := ruletest.NewID()
	ctx, cancel := context.WithCancel(context.Background())
	a.lib.test = &libTest{id: id, cancel: cancel, release: a.HoldProbes(), line: "testing every published rule…"}
	a.lib.confirm = ""
	a.lib.ver++
	pub := a.publisher
	req := publish.TestAllRequest{ID: id}
	a.status = "testing every published rule: references, then malware and goodware (R cancels)"
	if a.bus != nil {
		a.bus.Go(a.jobCtx(), "rule test --all", func(bctx context.Context, send func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			_, err := pub.TestAll(jctx, req, send)
			if err != nil && !errors.Is(err, context.Canceled) {
				send(ruletest.Done{ID: id, Err: err})
			}
			return err
		})
		return nil
	}
	return func() tea.Msg {
		var b pubBatch
		_, err := pub.TestAll(ctx, req, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		if err != nil && len(b.msgs) == 0 {
			b.msgs = append(b.msgs, ruletest.Done{ID: id, Err: err})
		}
		return b
	}
}

// libTestMsg reports whether a ruletest message belongs to the library's
// test of every rule, and applies it.
func (a *App) libTestMsg(msg tea.Msg) bool {
	lt := a.lib.test
	if lt == nil {
		return false
	}
	switch m := msg.(type) {
	case ruletest.Progress:
		if m.ID != lt.id {
			return false
		}
		done, total := 0, 0
		for _, ph := range m.Report.Phases {
			done += ph.Done
			total += ph.Planned
		}
		lt.line = "testing: " + string(m.Report.Stage)
		if total > 0 {
			lt.line += fmt.Sprintf(" %d%%", done*100/total)
		}
		a.lib.ver++
		return true
	case ruletest.Done:
		if m.ID != lt.id {
			return false
		}
		a.lib.test = nil
		lt.release()
		lt.cancel()
		a.lib.ver++
		switch {
		case errors.Is(m.Err, context.Canceled):
			a.status = "test of every rule cancelled: the badges are unchanged"
		case m.Err != nil:
			a.status = "test of every rule: " + m.Err.Error()
		case m.Report != nil:
			pass, fail, untested := 0, 0, 0
			for _, r := range m.Report.Rules {
				switch r.Verdict {
				case ruletest.Pass:
					pass++
				case ruletest.Untested:
					untested++
				default:
					fail++
				}
			}
			a.status = fmt.Sprintf("tested %d published rules: %d pass · %d untested · %d fail or undecided", len(m.Report.Rules), pass, untested, fail)
		}
		a.lib.loaded = false
		a.loadLibrary()
		return true
	}
	return false
}

// libRule is the rule a Library command acts on, when nothing else is
// being done to it.
func (a *App) libRule(args Args) (publish.Entry, bool) {
	v, ok := a.libTarget(args)
	if !ok {
		return publish.Entry{}, false
	}
	e, ok := v.CursorEntry()
	switch {
	case !ok:
		a.status = "no rule under the cursor"
	case a.publisher == nil:
		a.status = "no staticbench home"
	case a.lib.busy[e.Rule] != "":
		a.status = e.Rule + ": " + a.lib.busy[e.Rule]
	default:
		return e, true
	}
	return e, false
}

// libBusy marks rule as being worked on, with what the row says.
func (a *App) libBusy(rule, what string) context.Context {
	a.lib.confirm = ""
	if a.lib.busy == nil {
		a.lib.busy = map[string]string{}
	}
	a.lib.busy[rule] = what
	a.lib.ver++
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// cmdLibraryToggle is library.toggle (U, [disable], [enable]): a
// published rule is switched off where it is, a switched-off one on
// again. One press: nothing is lost either way.
func (a *App) cmdLibraryToggle(args Args) tea.Cmd {
	e, ok := a.libRule(args)
	if !ok {
		return nil
	}
	pub, rule := a.publisher, e.Rule
	switch libview.WhereOf(e) {
	case publish.Draft:
		a.status = rule + " is a draft: it matches nothing until it is published, so there is nothing to disable"
		return nil
	case publish.Off:
		ctx := a.libBusy(rule, "enabling: indexing…")
		a.status = "enabling " + rule + ": it is indexed across the corpora…"
		return func() tea.Msg {
			res, err := pub.Enable(ctx, rule, 0, nil)
			text := "enabled " + rule + ": it matches again"
			if err == nil && res != nil {
				if res.Index != nil {
					text += fmt.Sprintf(", on %d files", res.Index.Matched)
				}
				if res.IndexErr != "" {
					text += " · not indexed: " + strings.TrimPrefix(res.IndexErr, "index: ")
				}
			}
			return libActMsg{Rule: rule, Text: text + " · U disables", Err: err, Rescan: true}
		}
	}
	ctx := a.libBusy(rule, "disabling…")
	a.status = "disabling " + rule + "…"
	return func() tea.Msg {
		res, err := pub.Disable(ctx, rule)
		text := "disabled " + rule + ": still saved here, matching nothing · U enables it again"
		if err == nil && res != nil && res.IndexErr != "" {
			text += " · not indexed: " + strings.TrimPrefix(res.IndexErr, "index: ")
		}
		return libActMsg{Rule: rule, Text: text, Err: err, Rescan: true}
	}
}

// cmdLibraryDiscard is library.discard (g D twice): the draft's files
// are deleted. Only a draft: a published rule is disabled, not deleted.
func (a *App) cmdLibraryDiscard(args Args) tea.Cmd {
	e, ok := a.libRule(args)
	if !ok {
		return nil
	}
	rule := e.Rule
	what := "the draft " + rule
	switch {
	case libview.WhereOf(e) != publish.Draft && e.Pending == nil:
		a.status = rule + " is published: U disables it (it stays saved); only a draft is discarded"
		return nil
	case e.Pending != nil:
		what = "the draft of " + rule + "'s next version (the published rule stays)"
	}
	if a.lib.confirm != "discard:"+rule {
		a.lib.confirm = "discard:" + rule
		a.lib.ver++
		a.status = "g D again deletes " + what + " (ctrl+z puts it back)"
		return nil
	}
	pub, t := a.publisher, a.sampleTab
	a.libBusy(rule, "discarding the draft…")
	return func() tea.Msg {
		d, err := pub.DiscardDraft(rule)
		m := libActMsg{Rule: rule, Err: err, Discarded: d, undoTab: t}
		if d != nil {
			m.Text = "discarded drafts/" + d.Rel
		}
		return m
	}
}

func (a *App) applyLibAct(m libActMsg) {
	delete(a.lib.busy, m.Rule)
	a.lib.ver++
	if m.Release != nil {
		m.Release()
	}
	a.status = m.Text
	if m.Err != nil {
		a.status = m.Rule + ": " + m.Err.Error()
	}
	switch { // undo.go
	case m.undoAgain != nil:
		m.undoTab.undo = append(m.undoTab.undo, *m.undoAgain)
	case m.Err == nil && m.Discarded != nil && len(m.Discarded.Files) > 0:
		a.pushUndo(m.undoTab, undoEntry{kind: undoDraft, label: "discard of the draft " + m.Rule, draft: m.Discarded})
	}
	// The drawer's last line says what was last done to its rule.
	dr := &a.lib.dr
	dr.note, dr.noteRule, dr.noteBad = m.Text, m.Rule, m.Bad
	if m.Err != nil {
		dr.note, dr.noteBad = m.Err.Error(), true
	}
	if m.Renamed != "" && m.Err == nil {
		dr.noteRule, a.lib.follow = m.Renamed, m.Renamed
		if lt, ok := a.lib.tests[m.Rule]; ok { // its test is the renamed rule's
			a.lib.tests[m.Renamed] = lt
			delete(a.lib.tests, m.Rule)
		}
	}
	if m.Drawer {
		if m.Saved {
			// The text is on disk now: nothing of it is unsaved, and the
			// version to show is chosen again once the library is read.
			delete(dr.kept, drawerKey(m.Rule, false))
			delete(dr.kept, drawerKey(m.Rule, true))
			if dr.rule == m.Rule && dr.ed != nil {
				dr.ed.Saved()
			}
			dr.fresh = true
		}
	}
	if m.Rescan && m.Err == nil {
		corpus := -1
		if m.Hit != "" {
			corpus = m.Corpus
		}
		a.rescanRules(m.Hit, corpus)
	}
	if m.NoReload {
		return
	}
	a.lib.loaded = false
	a.loadLibrary()
}

func (a *App) cmdLibraryUnpublish(args Args) tea.Cmd {
	e, ok := a.libRule(args)
	if !ok {
		return nil
	}
	switch {
	case libview.WhereOf(e) != publish.Published:
		a.status = e.Rule + " is not a published rule that is on: only those move back to drafts"
		return nil
	case e.Pending != nil:
		a.status = e.Rule + " has a draft of its next version in drafts: publish or discard that first (U disables the published rule where it is)"
		return nil
	case a.lib.confirm != e.Rule:
		a.lib.confirm = e.Rule
		a.lib.ver++
		a.status = "g U again moves " + e.Rule + " back to drafts with a commit: it stays here as a draft and matches nothing"
		return nil
	}
	a.libBusy(e.Rule, "moving to drafts…")
	pub, rule := a.publisher, e.Rule
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	a.status = "moving " + rule + " back to drafts…"
	return func() tea.Msg {
		res, err := pub.Unpublish(ctx, rule)
		return unpublishedMsg{Rule: rule, Res: res, Err: err}
	}
}

func (a *App) applyUnpublished(m unpublishedMsg) {
	delete(a.lib.busy, m.Rule)
	a.lib.ver++
	if m.Err != nil {
		a.status = "unpublish " + m.Rule + ": " + m.Err.Error()
		return
	}
	a.status = fmt.Sprintf("%s is a draft again: drafts/%s (commit %s) · it is still listed here", m.Rule, m.Res.Draft, m.Res.Commit)
	if m.Res.IndexErr != "" {
		a.status += " · index: " + m.Res.IndexErr
	}
	a.lib.loaded = false
	a.loadLibrary()
	a.rescanRules("", -1) // prod lost the rule: the open files lose its hit
}

// --- opening a sample with a key selected ---

// openSampleKey opens id like openSample and selects key in its tab once
// it is open (the library: the rule's matches).
func (a *App) openSampleKey(id evidence.BufferID, newTab bool, key string) tea.Cmd {
	if key == "" {
		return a.openSample(id, newTab)
	}
	if a.openKeys == nil {
		a.openKeys = map[evidence.BufferID]string{}
	}
	a.openKeys[id] = key
	cmd := a.openSample(id, newTab)
	if a.buf != nil && a.buf.ID == id {
		a.applyOpenKey(a.sampleTab) // already open or brought back
	}
	return cmd
}

// applyOpenKey selects the key waiting for t's sample.
func (a *App) applyOpenKey(t *sampleTab) {
	if t == nil || t.buf == nil {
		return
	}
	if k, ok := a.openKeys[t.buf.ID]; ok {
		delete(a.openKeys, t.buf.ID)
		t.selectKey(k)
	}
}

// --- menus ---

// libEntryHere: a published rule is under the cursor.
func libEntryHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*libview.View)
	if !ok {
		return false
	}
	_, ok = v.CursorEntry()
	return ok
}

// libWhere: the rule under the cursor is in that place.
func libWhere(w publish.Where) func(*App, layout.ID) bool {
	return func(a *App, id layout.ID) bool {
		v, ok := a.panels[id].view().(*libview.View)
		if !ok {
			return false
		}
		e, ok := v.CursorEntry()
		return ok && libview.WhereOf(e) == w
	}
}

// libDraftHere: the rule under the cursor is a draft or has one waiting.
func libDraftHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*libview.View)
	if !ok {
		return false
	}
	e, ok := v.CursorEntry()
	return ok && (libview.WhereOf(e) == publish.Draft || e.Pending != nil)
}

// libNotDraft: the rule under the cursor is published (on or off).
func libNotDraft(a *App, id layout.ID) bool {
	return libWhere(publish.Published)(a, id) || libWhere(publish.Off)(a, id)
}

// libPendingHere: the rule under the cursor has a draft of its next version.
func libPendingHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*libview.View)
	if !ok {
		return false
	}
	e, ok := v.CursorEntry()
	return ok && e.Pending != nil
}

// libRefHere: the rule under the cursor has a reference binary to open.
func libRefHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*libview.View)
	if !ok {
		return false
	}
	_, ok = v.CursorSample()
	return ok
}

// LibraryView is the Library view (one for every tab), nil until L opens it
// (tests).
func (a *App) LibraryView() *libview.View { return a.libView }

// PublishResult is the active tab's last promotion (tests).
func (a *App) PublishResult() *publish.Result { return a.wizTab().wiz.pubResult }
