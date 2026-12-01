package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/publish"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	rulesview "staticbench/internal/tui/views/rules"
	"staticbench/internal/tui/views/ruletext"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// The Library's drawer. The analyst: "there should be a
// 'drawer' on the bottom that lets me see and edit rule content. I should
// be able to edit it and save a new 'version' of it that I can test. or I
// should be able to update the current version."
//
// The drawer shows the rule under the Library's cursor and follows it. i,
// Enter or a click on its text types there (textedit.go). A published
// rule has one text; with a draft of its next version waiting it has
// two, and the chips on the drawer's first row choose which is shown.
//
//   - save as vN (g w, ctrl+s while typing) writes the text as the rule's
//     draft, one version on: the published rule keeps matching.
//   - update vN (g W) puts the text in the published rule's place under
//     the same number. The rule's test gates it as it gates any
//     promotion; a text that fails stays the draft.
//   - T tests the text as it is, saved or not; P publishes the draft.
//   - open in wizard (g e) opens the rule in a rule tab, where the hit
//     lists and the A/B diff are.
//
// Text typed and not saved stays with its rule while the cursor is
// elsewhere (kept), and the drawer says it is not saved.

type libDrawer struct {
	rule  string
	sig   string // the entry's place and versions, as last drawn
	entry publish.Entry
	draft bool // the pending draft's text is shown, not the published rule's
	ed    *ruletext.Editor
	src   string // the text ed was loaded from
	kept  map[string]*ruletext.Editor

	lint    wizard.LintResult
	lintKey string // the text the lint is for
	// same: the text of lintKey matches what the saved text matches, so
	// saving it is a details edit: in place, with no test.
	same    bool
	lintAsk string // the text being linted

	note, noteRule string
	noteBad        bool
	// fresh: an action changed the rule's files; the drawer picks the
	// version to show again when the library has been read.
	fresh bool
	// prog is the rule in progress under the list's cursor
	// (rulespage.go): the drawer is then the rule wizard over it, and
	// the fields above are empty.
	prog *sampleTab
}

type libLintMsg struct {
	Key string
	Res wizard.LintResult
	// Same: the text matches what the saved text matches (only the
	// rule's name, tags, meta section or comments differ, if anything).
	Same bool
	// Stale: the text no longer matches what the rule's last drawer
	// test tested (Tested, of Rule).
	Rule, Tested string
	Stale        bool
}

func drawerKey(rule string, draft bool) string { return fmt.Sprintf("%s\x00%v", rule, draft) }

// syncDrawer runs after every Update: the drawer shows the rule under the
// Library's cursor, and its text is linted when it changed.
func (a *App) syncDrawer() {
	t := a.sampleTab
	if t == nil || a.libView == nil || !a.libShown() {
		return
	}
	dr := &a.lib.dr
	a.syncRules()
	e, ok := a.libView.CursorEntry()
	if !ok {
		if dr.ed != nil {
			if a.textEdit != nil && a.textEdit.tab == nil && a.textEdit.prompt == "" {
				a.endTextEdit()
			}
			a.parkDrawer()
			dr.rule, dr.ed = "", nil
			a.lib.ver++
		}
		return
	}
	// The view's entry is the one it last drew; the library may have
	// been read since (a disable, a save): the rule's entry as it is now.
	if d := a.lib.data; d != nil {
		for i := range d.Entries {
			if d.Entries[i].Rule == e.Rule {
				e = d.Entries[i]
				break
			}
		}
	}
	if e.Rule != dr.rule {
		if a.textEdit != nil && a.textEdit.tab == nil && a.textEdit.prompt == "" {
			a.endTextEdit()
		}
		a.parkDrawer()
		dr.rule, dr.draft, dr.ed = e.Rule, e.Pending != nil, nil // the newest text first
	}
	if dr.draft && e.Pending == nil {
		dr.draft, dr.ed = false, nil
	}
	// The view drew the drawer from the entry as it was: draw it again
	// when the rule's place or versions changed.
	if sig := fmt.Sprint(e.Where, e.Version, e.File, e.Pending != nil); sig != dr.sig {
		dr.sig = sig
		a.lib.ver++
	}
	dr.entry = e
	text := e.Text
	if dr.draft {
		text = e.Pending.Text
	}
	switch {
	case dr.ed == nil:
		key := drawerKey(dr.rule, dr.draft)
		if k := dr.kept[key]; k != nil {
			dr.ed = k
			delete(dr.kept, key)
		} else {
			dr.ed = ruletext.New(text)
		}
		dr.src = text
		a.lib.ver++
	case text != dr.src: // the library was read again
		if !dr.ed.Dirty() {
			dr.ed.Set(text)
		}
		dr.src = text
		a.lib.ver++
	}
	if a.publisher == nil {
		return
	}
	if cur := dr.ed.Value(); cur != dr.lintKey && dr.lintAsk == "" {
		dr.lintAsk = cur
		pub, src := a.publisher, dr.src
		rule, tested := dr.rule, ""
		if lt := a.lib.tests[dr.rule]; lt != nil {
			tested = lt.text
		}
		a.queued = append(a.queued, func() tea.Msg {
			prelude := pub.Prelude()
			imports, _ := rulesets.PreludeImports(prelude)
			d := &wizard.Draft{}
			d.SetHandText(cur) // its name, for the lint
			return libLintMsg{Key: cur, Res: wizhome.Lint(d.Render(), prelude, imports), Same: publish.SameLogic(cur, src),
				Rule: rule, Tested: tested, Stale: tested != "" && !publish.SameLogic(cur, tested)}
		})
	}
}

// parkDrawer keeps the drawer's text when it was typed into and not saved.
func (a *App) parkDrawer() {
	dr := &a.lib.dr
	if dr.ed == nil || !dr.ed.Dirty() {
		return
	}
	if dr.kept == nil {
		dr.kept = map[string]*ruletext.Editor{}
	}
	dr.kept[drawerKey(dr.rule, dr.draft)] = dr.ed
}

func (a *App) applyLibLint(m libLintMsg) {
	dr := &a.lib.dr
	dr.lint, dr.lintKey, dr.lintAsk, dr.same = m.Res, m.Key, "", m.Same
	if lt := a.lib.tests[m.Rule]; lt != nil && lt.text == m.Tested {
		lt.stale = m.Stale
	}
	a.lib.ver++
}

// drawerState is the drawer as the view draws it.
func (a *App) drawerState() *libview.Drawer {
	dr := &a.lib.dr
	if dr.prog != nil {
		return a.progressDrawer(dr.prog)
	}
	if dr.ed == nil {
		return nil
	}
	e := dr.entry
	d := &libview.Drawer{Rule: dr.rule, Ed: dr.ed, Editing: a.textEdit != nil && a.textEdit.tab == nil && a.textEdit.prompt == "" && a.textEdit.ed == dr.ed}
	ver := func(v string) string {
		if v == "" {
			return "v?"
		}
		return "v" + v
	}
	where := libview.WhereOf(e)
	word := map[publish.Where]string{publish.Published: "published", publish.Off: "off", publish.Draft: "draft"}[where]
	d.Versions = append(d.Versions, libview.DrawerChip{Label: ver(e.Version) + " " + word, Zone: views.ZoneLibVersion, Active: !dr.draft})
	if e.Pending != nil {
		d.Versions = append(d.Versions, libview.DrawerChip{Label: ver(e.Pending.Version) + " draft", Zone: views.ZoneLibVersion, Active: dr.draft, Index: 1})
	}
	if strings.TrimSpace(dr.src) == "" && !dr.ed.Dirty() {
		// Nothing to show or to act on.
		d.Ed = nil
		d.Status = []libview.DrawerText{{Text: " the rule's text could not be read from " + e.File, Role: theme.LintWarning}}
		return d
	}
	d.Test = a.drawerTest(dr.rule)
	testing := false
	if lt := a.lib.tests[dr.rule]; lt != nil {
		testing = lt.cancel != nil
	}
	act := func(label string, z views.Zone) {
		if z == views.ZoneLibRuleTest && testing {
			label = "T cancel"
		}
		d.Actions = append(d.Actions, libview.DrawerChip{Label: label, Zone: z})
	}
	busy := a.lib.busy[dr.rule]
	isDraft := dr.draft || where == publish.Draft
	switch {
	case busy != "":
	case d.Editing:
		act("ctrl+s save", views.ZoneLibSave)
		act("esc done typing", views.ZoneNone)
	case isDraft:
		act("i edit", views.ZoneLibText)
		act("save draft", views.ZoneLibSave)
		act("T test", views.ZoneLibRuleTest)
		act("P publish", views.ZoneLibPublish)
		act("work on a copy", views.ZoneLibWizard)
	case dr.ed.Dirty() && dr.same && dr.lintKey == dr.ed.Value():
		// Only its name, tags, meta section or comments were edited:
		// one save, in place, and nothing to test or publish.
		act("i edit", views.ZoneLibText)
		act("save details", views.ZoneLibSave)
		act("T test", views.ZoneLibRuleTest)
		act("work on a copy", views.ZoneLibWizard)
	default:
		act("i edit", views.ZoneLibText)
		act("save as "+ver(nextVersion(e.Version)), views.ZoneLibSave)
		act("update "+ver(e.Version), views.ZoneLibUpdate)
		act("T test", views.ZoneLibRuleTest)
		if where == publish.Off {
			act("enable", views.ZoneLibToggle)
		} else {
			act("disable", views.ZoneLibToggle)
		}
		act("work on a copy", views.ZoneLibWizard)
	}
	// The status line: the lint, then what was last done to this rule.
	st := func(text string, role theme.Role) {
		d.Status = append(d.Status, libview.DrawerText{Text: text, Role: role})
	}
	d.Marks = map[int]theme.Role{}
	switch {
	case busy != "":
		st(" "+busy, theme.Uncommon)
	case a.publisher == nil:
	case dr.lintKey != dr.ed.Value():
		st(" checking…", theme.Dim)
	default:
		errs, warns := 0, 0
		first := ""
		for _, f := range dr.lint.Findings {
			role := theme.LintWarning
			if f.Sev == wizard.SevError {
				role = theme.LintError
				errs++
				if first == "" {
					first = f.String()
				}
			} else {
				warns++
			}
			if old, ok := d.Marks[f.Line]; f.Line > 0 && (!ok || old != theme.LintError) {
				d.Marks[f.Line] = role
			}
		}
		switch {
		case !dr.lint.Compiles || errs > 0:
			st(" ✗ "+first, theme.LintError)
		case warns > 0:
			st(fmt.Sprintf(" ✓ compiles · %d to look at (work on a copy lists them)", warns), theme.Text)
		default:
			st(" ✓ compiles", theme.Text)
		}
	}
	if dr.note != "" && dr.noteRule == dr.rule && busy == "" {
		role := theme.Dim
		if dr.noteBad {
			role = theme.LintError
		}
		st(" · "+dr.note, role)
	}
	return d
}

// nextVersion is the version after v ("2" → "3"); "" when v is no number.
func nextVersion(v string) string {
	n := 0
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		return ""
	}
	return fmt.Sprint(n + 1)
}

// drawerTarget is the Library view of a drawer command, with the text.
func (a *App) drawerTarget(args Args) (*libview.View, *libDrawer, bool) {
	v, ok := a.panels[a.target(args)].view().(*libview.View)
	if !ok {
		a.status = "the list of rules does not have the keys (L gives them to it)"
		return nil, nil, false
	}
	dr := &a.lib.dr
	switch {
	case dr.prog != nil:
		a.status = "this rule is in progress, not in the library yet: S saves it as a draft, P publishes it"
	case dr.ed == nil:
		a.status = "no rule under the cursor"
	case a.publisher == nil:
		a.status = "no staticbench home"
	case a.lib.busy[dr.rule] != "":
		a.status = dr.rule + ": " + a.lib.busy[dr.rule]
	default:
		return v, dr, true
	}
	return v, dr, false
}

// cmdLibraryEdit starts typing in the drawer (i, Enter, a click on the
// text, which also places the cursor).
func (a *App) cmdLibraryEdit(args Args) tea.Cmd {
	v, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	if v.DrawerRows() == 0 {
		a.status = "the panel is too short for the drawer: make it taller (z zooms it), or work on a copy of the rule (g e)"
		return nil
	}
	if p := (views.Point{X: args.X, Y: args.Y}); args.Point && v.InDrawer(p) {
		dr.ed.Click(v.DrawerText(p))
	}
	a.keys.Reset()
	if a.rulesView != nil {
		a.rulesView.SetFocus(rulesview.List)
	}
	a.textEdit = &textEdit{panel: a.target(args), ed: dr.ed, ver: dr.ed.Ver()}
	a.focus = a.target(args)
	a.lib.ver++
	a.status = "typing in " + dr.rule + " · Esc when done · ctrl+s saves it as a draft (the published rule is not changed)"
	return nil
}

// cmdLibraryVersion shows the rule's other text (g k), or the one whose
// chip was clicked.
func (a *App) cmdLibraryVersion(args Args) tea.Cmd {
	v, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	if dr.entry.Pending == nil {
		a.status = dr.rule + " has one version: save as a new version (g w) starts the next"
		return nil
	}
	want := !dr.draft
	if args.Point {
		_, i := v.DrawerHit(views.Point{X: args.X, Y: args.Y})
		want = i == 1
	}
	if want == dr.draft {
		return nil
	}
	a.endTextEdit()
	a.parkDrawer()
	dr.draft, dr.ed = want, nil
	a.lib.ver++
	a.status = "showing the published rule"
	if want {
		a.status = "showing the draft of the next version"
	}
	return nil
}

// drawerRun starts a drawer action off the UI goroutine.
func (a *App) drawerRun(dr *libDrawer, what string, job func(ctx context.Context, pub Publisher, text string) libActMsg) tea.Cmd {
	rule, text, pub := dr.rule, dr.ed.Value(), a.publisher
	ctx := a.libBusy(rule, what)
	a.status = rule + ": " + what
	return func() tea.Msg {
		m := job(ctx, pub, text)
		m.Rule, m.Drawer = rule, true
		return m
	}
}

// cmdLibrarySave is library.save (g w, ctrl+s while typing, the button).
// An edit of the rule's name, tags, meta section or comments is saved
// where the rule is, with nothing to test or publish; an edit of what it
// matches becomes the rule's draft, one version on (publish.Home.Save).
func (a *App) cmdLibrarySave(args Args) tea.Cmd {
	_, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	req := dr.saveRequest(false)
	return a.drawerRun(dr, "saving…", func(ctx context.Context, pub Publisher, text string) libActMsg {
		req.Text = text
		sv, err := pub.Save(ctx, req)
		if err != nil {
			return libActMsg{Err: err}
		}
		return savedMsg(sv)
	})
}

// saveRequest is the drawer's save of its rule.
func (dr *libDrawer) saveRequest(keep bool) publish.SaveRequest {
	return publish.SaveRequest{Was: dr.rule, Keep: keep, Draft: dr.draft || libview.WhereOf(dr.entry) == publish.Draft}
}

// savedMsg says what a save did.
func savedMsg(sv *publish.SavedVersion) libActMsg {
	m := libActMsg{Saved: true, Renamed: sv.Rule}
	if sv.Was == "" {
		m.Renamed = ""
	}
	renamed := ""
	if sv.Was != "" {
		renamed = "renamed " + sv.Was + " → " + sv.Rule + " · "
	}
	switch {
	case sv.Details && sv.Unchanged && sv.Was == "":
		m.Text = "nothing to save: the text is what is saved"
	case sv.Details && sv.Unchanged:
		m.Text = strings.TrimSuffix(renamed, " · ") + ": the same rule, no test needed"
	case sv.Details && sv.Prod:
		m.Text = fmt.Sprintf("%ssaved in place (prod/%s, still v%d): what it matches did not change, so no test and no publish", renamed, sv.Rel, sv.Version)
	case sv.Details:
		m.Text = fmt.Sprintf("%ssaved the draft in place (drafts/%s)", renamed, sv.Rel)
	default:
		m.Text = fmt.Sprintf("%ssaved as v%d, a draft (drafts/%s): T tests it, P publishes it; what is published is not changed", renamed, sv.Version, sv.Rel)
	}
	if sv.IndexErr != "" {
		m.Text += " · the index did not follow (" + sv.IndexErr + "): corpus reindex puts it right"
	}
	// Prod changed: the open files show the rule under its name and meta.
	m.Rescan = sv.Prod && !sv.Unchanged || sv.Was != ""
	return m
}

// cmdLibraryUpdate is library.update (g W, the button): the text takes
// the published rule's place under the same version number, if its test
// passes.
func (a *App) cmdLibraryUpdate(args Args) tea.Cmd {
	_, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	switch {
	case libview.WhereOf(dr.entry) == publish.Draft:
		a.status = dr.rule + " is a draft: P publishes it"
		return nil
	case dr.entry.Pending != nil:
		// An update is written through the rule's draft, and the draft
		// of the next version is there.
		a.status = dr.rule + " has a draft of its next version: publish it (P) or discard it (g D) first"
		return nil
	}
	req := dr.saveRequest(true)
	return a.drawerRun(dr, "updating: testing, then publishing…", func(ctx context.Context, pub Publisher, text string) libActMsg {
		req.Text = text
		sv, err := pub.Save(ctx, req)
		if err != nil {
			return libActMsg{Err: err}
		}
		if sv.Details {
			return savedMsg(sv) // nothing it matches changed: saved in place
		}
		m := promoted(pub.Promote(ctx, publish.Request{Rule: sv.Rule, KeepVersion: true}, func(tea.Msg) {}))
		if sv.Was != "" {
			m.Renamed = sv.Rule
		}
		return m
	})
}

// cmdLibraryPublish is P in the Library: the draft shown is tested and
// published (text typed and not saved is saved first).
func (a *App) cmdLibraryPublish(args Args) tea.Cmd {
	_, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	if !dr.draft && libview.WhereOf(dr.entry) != publish.Draft {
		a.status = dr.rule + " is published already: update (g W) replaces it under the same version, save as (g w) starts the next"
		return nil
	}
	dirty := dr.ed.Dirty()
	req := dr.saveRequest(false)
	return a.drawerRun(dr, "publishing: testing, then indexing…", func(ctx context.Context, pub Publisher, text string) libActMsg {
		rule, err := ruleName(text)
		if err != nil {
			return libActMsg{Err: err}
		}
		renamed := false
		if dirty {
			req.Text = text
			sv, err := pub.Save(ctx, req)
			if err != nil {
				return libActMsg{Err: err}
			}
			renamed = sv.Was != ""
		}
		m := promoted(pub.Promote(ctx, publish.Request{Rule: rule}, func(tea.Msg) {}))
		if renamed {
			m.Renamed = rule
		}
		return m
	})
}

func ruleName(text string) (string, error) {
	names, err := rulesets.RuleNames(text)
	if err != nil {
		return "", err
	}
	if len(names) != 1 {
		return "", fmt.Errorf("the text holds %d rules: one rule is edited at a time", len(names))
	}
	return names[0], nil
}

// promoted is a promotion's outcome as the drawer says it.
func promoted(res *publish.Result, err error) libActMsg {
	switch {
	case errors.Is(err, publish.ErrBlocked) && res != nil:
		return libActMsg{Saved: true, Bad: true, Text: "not published: " + strings.Join(res.Blocked, "; ") + " · the text is kept as the draft"}
	case err != nil:
		return libActMsg{Saved: true, Err: err}
	}
	word := "published"
	if res.Updated {
		word = "updated"
	}
	text := fmt.Sprintf("%s v%d (commit %s)", word, res.Version, res.Commit)
	if res.IndexErr != "" {
		text += " · not indexed: " + strings.TrimPrefix(res.IndexErr, "index: ")
	}
	// Prod holds the rule now, so the open files are scanned again and
	// the one on screen says whether it matches.
	corpus := -1
	if res.Index != nil {
		corpus = res.Index.Prev.MalFiles + res.Index.Prev.GoodFiles
	}
	return libActMsg{Saved: true, Text: text, Rescan: true, Hit: res.Rule, Corpus: corpus}
}

// libRuleTest is the test of one saved rule's text, from the drawer: the
// one running, or the last one. It is what the drawer's TEST area draws.
type libRuleTest struct {
	id      uint64
	cancel  context.CancelFunc // nil when it is over
	release func()
	// text is the text that was tested; stale says the drawer's text no
	// longer matches the same (libLintMsg).
	text  string
	stale bool
	spec  ruletest.Spec
	held  bool
	rep   *ruletest.Report
	err   string
}

// libRuleTestMsg carries a drawer test's saved test (Spec, first) and
// its end (Done), which the job sends itself: the fake publishers of the
// tests, and a job the tray cancelled, publish no ruletest.Done.
type libRuleTestMsg struct {
	ID     uint64
	Spec   *ruletest.Spec
	Done   bool
	Report *ruletest.Report
	Err    error
}

// ruleTestOf is the drawer test with run id.
func (a *App) ruleTestOf(id uint64) (string, *libRuleTest) {
	for rule, lt := range a.lib.tests {
		if lt.id == id {
			return rule, lt
		}
	}
	return "", nil
}

// cmdLibraryRuleTest is T in the Library: the drawer's text against the
// rule's test and the corpora, saved or not. It is a job, as the
// wizard's test is: the drawer's TEST area shows where it is and what
// it found, the jobs tray lists it, and T again cancels it.
func (a *App) cmdLibraryRuleTest(args Args) tea.Cmd {
	_, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	if lt := a.lib.tests[dr.rule]; lt != nil && lt.cancel != nil {
		lt.cancel()
		a.status = "cancelling the test…"
		return nil
	}
	rule, text, pub := dr.rule, dr.ed.Value(), a.publisher
	id := ruletest.NewID()
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if a.lib.tests == nil {
		a.lib.tests = map[string]*libRuleTest{}
	}
	a.lib.tests[rule] = &libRuleTest{id: id, cancel: cancel, release: a.HoldProbes(), text: text, held: a.probes.svc != nil}
	a.lib.confirm = ""
	a.lib.ver++
	a.status = rule + ": testing this text over the references, then malware and goodware (T cancels)"
	run := func(ctx context.Context, publish func(tea.Msg)) error {
		if spec, err := pub.RuleSpec(rule); err == nil {
			publish(libRuleTestMsg{ID: id, Spec: &spec})
		}
		rep, err := pub.TestText(ctx, text, id, publish)
		publish(libRuleTestMsg{ID: id, Done: true, Report: rep, Err: err})
		return err
	}
	if a.bus != nil {
		a.bus.Go(parent, "ruletest", func(bctx context.Context, publish func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			return run(jctx, publish)
		})
		return nil
	}
	return func() tea.Msg {
		var b ruleTestBatch
		_ = run(ctx, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	}
}

// applyLibRuleTest takes a drawer test's messages. It reports whether m
// was one.
func (a *App) applyLibRuleTest(m tea.Msg) bool {
	switch m := m.(type) {
	case ruletest.Progress:
		_, lt := a.ruleTestOf(m.ID)
		if lt == nil {
			return false
		}
		if lt.cancel != nil {
			lt.rep = m.Report
			a.lib.ver++
		}
		return true
	case ruletest.Done:
		_, lt := a.ruleTestOf(m.ID)
		return lt != nil // its end is the job's own message, below
	case libRuleTestMsg:
		rule, lt := a.ruleTestOf(m.ID)
		if lt == nil {
			return true
		}
		a.lib.ver++
		if !m.Done {
			if m.Spec != nil {
				lt.spec = *m.Spec
			}
			return true
		}
		if lt.cancel == nil {
			return true
		}
		lt.cancel()
		lt.release()
		lt.cancel, lt.held = nil, false
		if m.Report != nil {
			lt.rep = m.Report
		}
		switch {
		case errors.Is(m.Err, context.Canceled):
			lt.err = "cancelled: the results are partial"
		case m.Err != nil:
			lt.err = m.Err.Error()
		}
		sum := testSummary(lt.rep, false, lt.err)
		bad := m.Err != nil || lt.rep == nil || len(lt.rep.Rules) == 0 || lt.rep.Rules[0].Verdict != ruletest.Pass
		dr := &a.lib.dr
		dr.note, dr.noteRule, dr.noteBad = sum, rule, bad
		a.status = rule + " · " + sum
		// A finished test of a published rule's own text is that rule's
		// test status: the list's badge is read again.
		if m.Err == nil {
			a.lib.loaded = false
			a.loadLibrary()
		}
		return true
	}
	return false
}

// drawerTest is the drawer's TEST area for rule.
func (a *App) drawerTest(rule string) [][]wizview.TestSeg {
	lt := a.lib.tests[rule]
	if lt == nil {
		// Not tested yet: the TEST row with its button and what T does,
		// where the wizard has them.
		lines := wizview.TestLines(wizview.TestState{})
		return [][]wizview.TestSeg{lines[0], lines[len(lines)-1]}
	}
	return wizview.TestLines(wizview.TestState{Spec: lt.spec, Running: lt.cancel != nil, Report: lt.rep, Err: lt.err,
		Stale: lt.stale && lt.cancel == nil, Held: lt.held, NoCorpus: lt.cancel == nil && lt.rep != nil && !lt.rep.Corpus})
}

// cmdLibraryWizard is library.wizard (g e): the drawer's text in a rule
// tab, where the wizard's test lists the files hit and A/B compares. The
// tab's test is the rule's saved one (its references and goals), read off the UI goroutine before the tab opens.
func (a *App) cmdLibraryWizard(args Args) tea.Cmd {
	_, dr, ok := a.drawerTarget(args)
	if !ok {
		return nil
	}
	a.endTextEdit()
	rule, text, pub := dr.rule, dr.ed.Value(), a.publisher
	draft := libview.WhereOf(dr.entry) == publish.Draft || dr.entry.Pending != nil
	a.status = rule + ": reading its test…"
	return func() tea.Msg {
		spec, err := pub.RuleSpec(rule)
		return libWizardMsg{Rule: rule, Text: text, Spec: spec, Err: err, Draft: draft}
	}
}

func (a *App) applyLibWizard(m libWizardMsg) tea.Cmd {
	return a.newRule(ruleStart{name: m.Rule, text: m.Text, spec: &m.Spec, specErr: m.Err, from: "library", draft: m.Draft})
}

// cmdLibraryDrawer is library.drawer: { and } make
// the drawer two rows taller or shorter, g } puts the default back, and a
// drag of its top line sets the height (Args.Size). Keys write ui.toml at
// once; a drag writes it once, when it is let go.
// cmdLibraryText scrolls the rule text in the drawer while it is only
// read (> and <, the menu, the wheel): a rule with more strings than the
// drawer has rows is read to its end without the mouse and without
// typing in it.
func (a *App) cmdLibraryText(args Args) tea.Cmd {
	v, dr := a.libView, &a.lib.dr
	switch {
	case v == nil || dr.ed == nil || dr.prog != nil:
		a.status = "no rule text in the drawer"
		return nil
	case v.DrawerRows() == 0:
		a.status = "the panel is too short for the drawer: make it taller (z zooms it)"
		return nil
	}
	d := args.Rows
	if d == 0 {
		d = 3
	}
	if !dr.ed.Scroll(d, v.DrawerRows()) {
		a.status = "the rule's text ends here"
		if d < 0 {
			a.status = "the rule's text starts here"
		}
		return nil
	}
	a.lib.ver++
	a.status = fmt.Sprintf("rule text: rows %d–%d of %d · > down · < up", dr.ed.Top()+1, min(dr.ed.Top()+v.DrawerRows(), dr.ed.Rows()), dr.ed.Rows())
	return nil
}

// libTextLong: the drawer's rule text has more rows than the drawer.
func libTextLong(a *App, _ layout.ID) bool {
	return a.libView != nil && a.lib.dr.ed != nil && a.lib.dr.prog == nil && a.lib.dr.ed.Rows() > a.libView.DrawerRows()
}

func (a *App) cmdLibraryDrawer(args Args) tea.Cmd {
	// The drawer is the page's, whichever of its parts has the keys.
	v := a.libView
	if !onRules(a, a.target(args)) || v == nil {
		a.status = noRulesPage
		return nil
	}
	want := 0
	switch {
	case args.Size != 0:
		want = max(args.Size, libview.DrawerMin)
	case args.Step != 0:
		cur := v.DrawerHeight()
		if cur == 0 {
			cur = v.DrawerWant()
		}
		want = max(cur+args.Step, libview.DrawerMin)
	}
	if want == v.DrawerWant() && args.Size != 0 {
		return nil // a drag that has not moved a row
	}
	v.SetDrawerRows(want)
	a.lib.ver++
	if want == 0 {
		a.status = "drawer: back to its default height"
	} else {
		a.status = fmt.Sprintf("drawer: %d rows · g } puts the default back", want)
	}
	if a.set.ui.LibraryDrawer != want {
		a.set.ui.LibraryDrawer = want
		a.drawerDirty = true
	}
	if a.drawerDrag == nil {
		a.flushDrawer()
	}
	return nil
}

// flushDrawer writes ui.toml when the drawer's height changed since it
// was written.
func (a *App) flushDrawer() {
	if !a.drawerDirty {
		return
	}
	a.drawerDirty = false
	a.saveUI()
}

// libDrawerResized: the drawer has a height of the analyst's own.
func libDrawerResized(a *App, _ layout.ID) bool {
	return a.libView != nil && a.libView.DrawerWant() != 0
}
