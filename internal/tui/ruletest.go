package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/evidence"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	wizview "staticbench/internal/tui/views/wizard"
)

// The rule wizard's test half.
// T tests the draft: the current sample and the references first, then
// malware, then goodware, through internal/scan, with the background
// probes held for the test's duration (App.HoldProbes). The run is a bus
// job; its progress snapshots and final report arrive as ruletest
// messages, so nothing is scanned on the UI goroutine. T again cancels.
//
// The test spec (goals, the references) lives with the
// draft: i edits the goals on their row, w r adds the TP file
// or near-miss under the cursor as a reference (a goodware FP as a
// no_match; on a reference it removes it), w m adds any of them as a
// no_match. Enter opens a row's sample in place, O (or [open]) in a new
// tab. Saving the draft writes <rule>.test.toml beside it, puts the
// current sample into the references corpus when no corpus holds it, and
// runs the unit test (the sample and the references, no corpora).

// RuleTester runs the wizard's tests (*ruletest.Tester over the home's
// index and store). Its methods are called off the UI goroutine.
type RuleTester interface {
	Run(ctx context.Context, req ruletest.Request, publish func(tea.Msg)) (*ruletest.Report, error)
	// Diff tests A/B variants in one pass.
	Diff(ctx context.Context, req abdiff.Request, publish func(tea.Msg)) (*abdiff.Report, error)
	AddReference(ctx context.Context, sha evidence.BufferID, data []byte, src, format string) (bool, error)
}

// testRun is a test in flight.
type testRun struct {
	id        uint64
	cancel    context.CancelFunc
	release   func() // the probes' hold
	ver       uint64 // the draft version tested
	specVer   uint64
	unitsOnly bool
	started   time.Time
	key       string // the variants and texts tested (variantsKey)
	diff      bool   // an A/B run (abdiff.go)
}

// ruleTestBatch carries a run's messages when there is no bus (an App
// driven by tests): the run happens in a tea.Cmd.
type ruleTestBatch struct{ msgs []tea.Msg }

// defaultSpec is a new draft's test: no FP, and the sample it was written
// from must match.
func defaultSpec(sha evidence.BufferID) ruletest.Spec {
	return ruletest.Spec{Goals: []string{"fp_files == 0"},
		Match: []ruletest.Ref{{SHA256: sha.String(), Note: "the sample the rule was written from"}}}
}

func (a *App) cmdWizardTest(args Args) tea.Cmd {
	if a.inLibrary(args) {
		return a.cmdLibraryRuleTest(args)
	}
	w, _, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	if w.test != nil {
		w.test.cancel()
		a.status = "cancelling the test…"
		return nil
	}
	switch {
	case w.draft.HandErr != "":
		a.status = "the rule text does not read yet: " + w.draft.HandErr
		return nil
	case w.linting || w.lintVer != w.ver || !w.linted:
		a.status = "lint is still checking this version: T again in a moment"
		return nil
	case w.lint.Errors() > 0:
		a.status = fmt.Sprintf("cannot test: %d lint error(s) (✗ in LINT)", w.lint.Errors())
		return nil
	}
	a.startTest(a.wizTab(), false)
	if a.wizTester == nil {
		a.status = "testing this sample only (no index or store)"
	} else {
		a.status = "testing: this sample, the references, then malware and goodware (T cancels)"
	}
	return nil
}

// startTest runs the tab's draft through the test; unitsOnly skips the
// corpora (a save's unit test).
func (a *App) startTest(t *sampleTab, unitsOnly bool) {
	w := &t.wiz
	if len(w.variants) > 1 && !unitsOnly {
		a.startDiff(t)
		return
	}
	id := ruletest.NewID()
	ctx, cancel := context.WithCancel(ctxOf(t))
	release := func() {}
	if !unitsOnly {
		release = a.HoldProbes()
		w.held = a.probes.svc != nil
	}
	name := w.r.Name
	req := ruletest.Request{ID: id, Prelude: w.setup.Prelude, Source: w.r.Text, Rules: []string{name},
		Specs:  map[string]ruletest.Spec{name: w.spec.Clone()},
		Sample: t.testSample(), NoCorpus: unitsOnly}
	w.test = &testRun{id: id, cancel: cancel, release: release, ver: w.ver, specVer: w.specVer, unitsOnly: unitsOnly, started: a.now(), key: w.variantsKey()}
	w.testErr = ""
	w.viewVer++
	var tester RuleTester = abdiff.NewTester(&ruletest.Tester{})
	if a.wizTester != nil {
		tester = a.wizTester
	}
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "ruletest", func(bctx context.Context, publish func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			_, err := tester.Run(jctx, req, publish)
			return err
		})
		return
	}
	a.queued = append(a.queued, func() tea.Msg {
		var b ruleTestBatch
		_, _ = tester.Run(ctx, req, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	})
}

// testTab is the tab whose test is run id.
func (a *App) testTab(id uint64) *sampleTab {
	for _, t := range a.allTabs() {
		if t.wiz.test != nil && t.wiz.test.id == id {
			return t
		}
	}
	return nil
}

func (a *App) applyTestProgress(m ruletest.Progress) {
	t := a.testTab(m.ID)
	if t == nil {
		return
	}
	t.wiz.report = m.Report
	t.wiz.reportUnits = t.wiz.test.unitsOnly
	t.wiz.viewVer++
}

func (a *App) applyTestDone(m ruletest.Done) {
	t := a.testTab(m.ID)
	if t == nil {
		return
	}
	run := a.finishTest(t, m.Report, m.Err)
	t.wiz.diff = nil
	if t != a.wizTab() {
		return
	}
	a.status = testSummary(m.Report, run.unitsOnly, t.wiz.testErr)
}

// finishTest ends t's run with its report: the probes' hold is released.
func (a *App) finishTest(t *sampleTab, rep *ruletest.Report, err error) *testRun {
	w := &t.wiz
	run := w.test
	w.test, w.held = nil, false
	run.release()
	run.cancel()
	w.report, w.reportUnits = rep, run.unitsOnly
	w.reportKey, w.reportSpecVer = run.key, run.specVer
	w.testErr = ""
	switch {
	case errors.Is(err, context.Canceled):
		w.testErr = "cancelled: the results are partial"
	case err != nil:
		w.testErr = err.Error()
	}
	w.viewVer++
	return run
}

// testSummary is the status line after a run.
func testSummary(r *ruletest.Report, unitsOnly bool, errText string) string {
	if r == nil || len(r.Rules) == 0 {
		return "test: " + orElse(errText, "no result")
	}
	rr := r.Rules[0]
	what := "test"
	if unitsOnly {
		what = "unit test"
	}
	s := fmt.Sprintf("%s: %s", what, strings.ToUpper(string(rr.Verdict)))
	if r.Corpus {
		m := rr.Metrics
		s += fmt.Sprintf(" · TP %d · FP %d · near-miss %d", m.TPFiles, m.FPFiles, m.NearMisses[scan.PhaseMal])
		if r.Stage == ruletest.StageDone && m.TPFiles == 0 && m.FPFiles == 0 && !unitsOnly {
			s += " · matches no corpus malware: it finds only its reference"
		}
	}
	if errText != "" {
		s += " · " + errText
	} else if len(rr.Why) > 0 {
		s += " · " + rr.Why[0]
	}
	return s + fmt.Sprintf(" · %s", r.Elapsed.Round(100*time.Millisecond))
}

// wizTestState is the view's test state for t.
func (a *App) wizTestState(t *sampleTab) wizview.TestState {
	w := &t.wiz
	ts := wizview.TestState{Spec: w.spec, Running: w.test != nil, Report: w.report, Err: w.testErr,
		UnitsOnly: w.reportUnits, Held: w.held, NoCorpus: a.wizTester == nil}
	if t.buf != nil {
		ts.Sample = t.buf.ID
	}
	ts.Stale = w.report != nil && w.test == nil && (w.reportKey != w.variantsKey() || w.reportSpecVer != w.specVer)
	ts.Diff = w.diff
	return ts
}

func (a *App) cmdWizardRef(args Args) tea.Cmd {
	w, t, ok := a.wizTarget(args)
	if !ok {
		return nil
	}
	if t.Row != wizview.RowHit {
		a.status = "w r adds the TP file or near-miss under the cursor as a reference (run T first)"
		return nil
	}
	if args.Point && t.Chip != views.ZoneWizRef {
		return nil
	}
	action := args.Name
	if action == "" {
		switch t.Hit {
		case wizview.HitRef:
			action = "remove"
		case wizview.HitFP:
			action = "no_match"
		default:
			action = "match"
		}
	}
	short := t.SHA.String()[:12]
	switch action {
	case "remove":
		if !w.spec.RemoveRef(t.SHA) {
			a.status = short + " is not a reference"
			return nil
		}
		a.status = short + " is no longer a reference"
	case "match", "no_match":
		note := map[string]string{wizview.HitTP: "TP in the corpus test", wizview.HitFP: "goodware FP in the corpus test",
			wizview.HitNear: "near-miss in the corpus test", wizview.HitRef: ""}[t.Hit]
		if t.Note != "" {
			note = t.Note
		}
		if !w.spec.AddRef(t.SHA, action == "match", note) {
			a.status = short + " is already a " + action + " reference"
			return nil
		}
		if action == "match" {
			a.status = short + " must match (saved to the test file with the draft)"
		} else {
			a.status = short + " must never match (saved to the test file with the draft)"
		}
	}
	w.specVer++
	w.viewVer++
	return nil
}

// applySpecEdit applies the goals editor.
func (a *App) applySpecEdit(v string) {
	w := &a.wizTab().wiz
	gs, err := ruletest.SplitGoals(v)
	if err != nil {
		a.status = err.Error()
		return
	}
	w.spec.Goals = gs
	a.status = "goals: " + orElse(strings.Join(gs, "; "), "none")
	w.specVer++
	w.viewVer++
}

// wizHitHere: the wizard's cursor is on a sample row.
func wizHitHere(a *App, id layout.ID) bool {
	v, ok := a.wizAt(id)
	return ok && v.CursorTarget().Row == wizview.RowHit
}

// wizRefHere: the wizard's cursor is on a reference.
func wizRefHere(a *App, id layout.ID) bool {
	v, ok := a.wizAt(id)
	return ok && v.CursorTarget().Row == wizview.RowHit && v.CursorTarget().Hit == wizview.HitRef
}

// wizAddableHere: the cursor is on a TP file, FP file or near-miss.
func wizAddableHere(a *App, id layout.ID) bool {
	v, ok := a.wizAt(id)
	return ok && v.CursorTarget().Row == wizview.RowHit && v.CursorTarget().Hit != wizview.HitRef
}

// TestReport is the active tab's last test report, and whether a test is
// running (tests).
func (a *App) TestReport() (*ruletest.Report, bool) {
	return a.wizTab().wiz.report, a.wizTab().wiz.test != nil
}

// TestSpec is the active tab's test spec (tests).
func (a *App) TestSpec() ruletest.Spec { return a.wizTab().wiz.spec }

// savedHistory is what a save did with the A/B decisions.
type savedHistory struct {
	Rel     string // the history file's name beside the rule
	Written int    // decisions written (the rest were there already)
	Err     error
}

// saveHistory appends the picks to the rule's history file beside the
// saved draft (off the UI goroutine).
func saveHistory(rulePath, rule string, ds []abdiff.Decision) savedHistory {
	if len(ds) == 0 {
		return savedHistory{}
	}
	path := abdiff.HistoryPath(rulePath, rule)
	h := savedHistory{Rel: filepath.Base(path)}
	if _, h.Err = abdiff.SaveHistory(path, rule, ds); h.Err == nil {
		h.Written = len(ds) // already-present ones count as written
	}
	return h
}

// savedTest is what a save did with the test spec.
type savedTest struct {
	Rel      string        // the test file's name beside the rule
	Spec     ruletest.Spec // as written (the file's references merged in)
	Err      error
	RefAdded bool // the current sample joined the references corpus
	RefErr   error
}

// saveTest writes the draft's test file beside the saved rule and, when
// the current sample is a match reference, makes it findable by sha256
// (the store and the references corpus, unless a corpus holds it). It
// runs off the UI goroutine.
func saveTest(ctx context.Context, tester RuleTester, rulePath, rule string, spec ruletest.Spec, sha evidence.BufferID, data []byte, format string) savedTest {
	path := ruletest.TestPath(rulePath, rule)
	st := savedTest{Rel: filepath.Base(path)}
	st.Spec, st.Err = ruletest.SaveSpec(path, rule, spec)
	if found, match := spec.Has(sha); found && match && tester != nil {
		st.RefAdded, st.RefErr = tester.AddReference(ctx, sha, data, "", format)
	}
	return st
}
