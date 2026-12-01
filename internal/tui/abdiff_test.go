package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// Diff answers an A/B run with canned reports: A matches one TP and one
// FP and fails fp_files == 0; every other variant matches two TPs (it
// gains the near-miss sample) and no FP (it loses the FP), and passes.
func (f *fakeTester) Diff(ctx context.Context, req abdiff.Request, publish func(tea.Msg)) (*abdiff.Report, error) {
	f.mu.Lock()
	f.diffs = append(f.diffs, req)
	if f.fp != nil {
		f.fp.mu.Lock()
		f.holds = append(f.holds, f.fp.holds)
		f.fp.mu.Unlock()
	}
	f.mu.Unlock()
	r := &abdiff.Report{ID: req.ID}
	vs, _, err := abdiff.Build(req.Variants)
	if err != nil {
		publish(abdiff.Done{ID: req.ID, Report: r, Err: err})
		return r, err
	}
	r.Variants = vs
	tg := func(sha evidence.BufferID, id int64, ph scan.Phase) scan.Target {
		return scan.Target{ScanTarget: index.ScanTarget{ID: id, SHA256: sha, Format: "pe", Mal: ph == scan.PhaseMal, Good: ph == scan.PhaseGood}, Phase: ph}
	}
	rep := &ruletest.Report{ID: req.ID, Stage: ruletest.StageDone, Corpus: true}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 10, Done: 10, Scanned: 10}
	rep.Phases[scan.PhaseGood] = scan.PhaseStats{Planned: 5, Done: 5, Scanned: 5}
	for i, v := range vs {
		rr := &ruletest.RuleReport{Rule: v.Tested, Sample: &ruletest.SampleResult{Matched: true},
			Metrics: ruletest.Metrics{TPFiles: 1, FPFiles: 1},
			TP:      []scan.Target{tg(shaTP, 1, scan.PhaseMal)}, FP: []scan.Target{tg(shaFP, 2, scan.PhaseGood)},
			Goals: []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalFail, Have: "1"}}, Verdict: ruletest.Fail,
			Why: []string{"goal fp_files == 0 failed (1)"}}
		if i > 0 {
			rr.Metrics.TPFiles, rr.Metrics.FPFiles, rr.FP, rr.Verdict, rr.Why = 2, 0, nil, ruletest.Pass, nil
			rr.TP = append(rr.TP, tg(shaNear, 3, scan.PhaseMal))
			rr.Goals = []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalPass, Have: "0"}}
		}
		rep.Rules = append(rep.Rules, rr)
	}
	r.Test = rep
	r.Cost = &abdiff.Cost{Files: 3, Bytes: 3 << 10}
	for i := range vs {
		r.Cost.Times = append(r.Cost.Times, time.Duration(i+1)*time.Millisecond)
	}
	for _, v := range vs[1:] {
		d := &abdiff.Diff{Base: vs[0].Label, Label: v.Label, TP: abdiff.IntDelta{A: 1, B: 2, D: 1}, FP: abdiff.IntDelta{A: 1, B: 0, D: -1},
			VerdictA: ruletest.Fail, VerdictB: ruletest.Pass, GoalsChanged: []string{"fp_files == 0: fail → pass"}}
		d.Gained[abdiff.Mal] = abdiff.FileSet{Count: 1, Files: []scan.Target{tg(shaNear, 3, scan.PhaseMal)}}
		d.Lost[abdiff.Good] = abdiff.FileSet{Count: 1, Files: []scan.Target{tg(shaFP, 2, scan.PhaseGood)}}
		r.Diffs = append(r.Diffs, d)
	}
	publish(ruletest.Progress{ID: req.ID, Report: rep})
	if err := ctx.Err(); err != nil {
		publish(abdiff.Done{ID: req.ID, Report: r, Err: err})
		return r, err
	}
	publish(abdiff.Done{ID: req.ID, Report: r})
	return r, nil
}

// abCart is the wizard cart: a string, a selection and the imphash.
func abCart(t *testing.T, a *App) {
	t.Helper()
	press(a, "2", "j", "j", "j")
	pressDrain(a, "c")
	press(a, "1", "v")
	a.Run("jump.to", Args{Offset: 0x408, Length: 8, HasOffset: true})
	pressDrain(a, "c")
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, "feature:pe.imphash=") {
			a.Run("jump.to", Args{Key: e.Key})
			drain(a, a.Run("cart.toggle", Args{Panel: PanelInspector}))
		}
	}
	if n := len(a.CartItems()); n != 3 || itemOf(t, a, 1).Kind != cart.KindString {
		t.Fatalf("cart %d items: %+v", n, a.CartItems())
	}
}

// TestWizardAB: w v forks the draft into B and, from the Cart, A again
// into C; ] a / [ a and a click on a chip switch the
// editor; T tests the three in one
// run with the probes held; the view shows a column per variant, the
// delta block and the gained and lost files (w r makes one a reference);
// an edit marks the run stale; w d drops a variant; w p keeps B, records
// A and C, notes the decision in meta and writes the history with the
// next save. The menu and the palette reach the same commands.
func TestWizardAB(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	home := t.TempDir()
	a.wizHome = &wizhome.Home{Rulesets: home, Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	ft := &fakeTester{fp: fp}
	a.wizTester = ft
	abCart(t, a)
	pressDrain(a, "W")
	v := a.WizardView()
	// One variant: no row of variants, and the fork is a button of the first row.
	if hasLine(plain(a), "VARIANTS") || !hasLine(plain(a), "[T test] [S save] [P publish] [+ A/B]") {
		t.Fatalf("variants row:\n%s", strings.Join(plain(a), "\n"))
	}

	// w v forks A into B; B is edited apart from A.
	cartItem(a, 1)
	pressDrain(a, "w", "v")
	if ls, act := a.Variants(); !slices.Equal(ls, []string{"A", "B"}) || act != 1 || !strings.HasPrefix(a.status, "variant B: fork of A") {
		t.Fatalf("fork: %v %d %q", ls, act, a.status)
	}
	pressDrain(a, "]", "g")
	_, rB, _ := a.Wizard()
	pressDrain(a, "[", "a")
	_, rA, _ := a.Wizard()
	if _, act := a.Variants(); act != 0 || rA.Text == rB.Text {
		t.Fatalf("[ a: active %d, texts equal %v", act, rA.Text == rB.Text)
	}
	x, y := chipAt(t, a, "VARIANTS", "[B]")
	clickDrain(a, x, y, tea.MouseLeft)
	if _, act := a.Variants(); act != 1 {
		t.Fatalf("click on [B]: %q", a.status)
	}

	// From the Cart, w v forks the active variant too: C from A.
	pressDrain(a, "[", "a")
	cartItem(a, 1)
	pressDrain(a, "C")
	pressDrain(a, "w", "v")
	forked := a.status
	pressDrain(a, "W")
	if ls, act := a.Variants(); len(ls) != 3 || act != 2 || !strings.HasPrefix(forked, "variant C: fork of A") {
		t.Fatalf("the Cart's fork: %v %d %q", ls, act, forked)
	}

	// T tests all three in one run.
	pressDrain(a, "T")
	if len(ft.diffs) != 1 || len(ft.reqs) != 0 || ft.holds[0] != 1 || fp.holds != 0 {
		t.Fatalf("diff runs %d, single runs %d, holds %v / %d (%q)", len(ft.diffs), len(ft.reqs), ft.holds, fp.holds, a.status)
	}
	req := ft.diffs[0]
	if len(req.Variants) != 3 || req.Variants[0].Text != rA.Text || req.Variants[1].Label != "B" || req.Variants[2].From != "fork of A" ||
		req.Sample.SHA256 != a.buf.ID || req.Spec.Goals[0] != "fp_files == 0" {
		t.Fatalf("request %+v", req)
	}
	if !strings.HasPrefix(a.status, "A/B: A FAIL · B PASS · C PASS · B−A: TP +1 · FP −1") {
		t.Errorf("status %q", a.status)
	}
	v.SelectHit(wizview.HitTP)
	lines := plain(a)
	for _, want := range []string{"A/B · 3 variants in one pass", "A draft", "B fork of A", "C fork of A", "verdict   FAIL",
		"PASS", "goals     0/1 pass", "cost      1ms", "+100%", "DELTA B−A · TP +1", "goal fp_files == 0: fail → pass",
		"GAINED by B · malware 1", "malw cc03", "A: goal fp_files == 0 failed (1)"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	v.SelectHit(wizview.HitFP)
	for _, want := range []string{"LOST by B · goodware 1", "good bb02", "[+no_match]"} {
		if !hasLine(plain(a), want) {
			t.Errorf("no %q in\n%s", want, strings.Join(plain(a), "\n"))
		}
	}
	v.SelectHit(wizview.HitTP)
	// w r on the gained file: a match reference with the A/B note.
	pressDrain(a, "w", "r")
	if found, match := a.TestSpec().Has(shaNear); !found || !match {
		t.Fatalf("w r on a gained file: %q", a.status)
	}
	if i := slices.IndexFunc(a.TestSpec().Match, func(r ruletest.Ref) bool { return r.SHA256 == shaNear.String() }); a.TestSpec().Match[i].Note != "gained by B (A/B diff)" {
		t.Errorf("note %q", a.TestSpec().Match[i].Note)
	}

	// The menu on the VARIANTS row.
	v.SelectRow(wizview.RowVariant)
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "VARIANTS [A]") })
	cr, _ := a.layout.Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: cr.X + 2, Y: row, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	if !open || len(items) < 6 || !slices.Equal(items[:6], []string{"Fork an A/B variant", "Next variant", "Previous variant", "Test every variant in one pass",
		"Keep this variant (pick winner)", "Drop this variant"}) {
		t.Fatalf("menu %v %v", open, items)
	}
	press(a, "esc")

	// w d drops C; an edit marks the run stale.
	pressDrain(a, "w", "d")
	if ls, act := a.Variants(); !slices.Equal(ls, []string{"A", "B"}) || act != 1 {
		t.Fatalf("drop: %v %d", ls, act)
	}
	if !hasLine(plain(a), "the rule changed since this run") {
		t.Error("dropping a variant does not mark the run stale")
	}

	// The palette: keep B.
	press(a, "ctrl+p")
	typeText(a, "keep the active A/B variant")
	pressDrain(a, "enter")
	ds := a.Decisions()
	if ls, _ := a.Variants(); !slices.Equal(ls, []string{"A"}) || len(ds) != 1 || ds[0].Kept != "B" || len(ds[0].Dropped) != 1 ||
		ds[0].Dropped[0].Label != "A" || ds[0].Dropped[0].Text != rA.Text || ds[0].Summary != "not tested as they are" {
		t.Fatalf("pick: %v %+v (%q)", ls, ds, a.status)
	}
	d, r, _ := a.Wizard()
	if !strings.Contains(r.Text, `decision = "B kept over A on `) || !hasLine(plain(a), "A: kept B (fork of A)") {
		t.Fatalf("meta:\n%s", r.Text)
	}

	// Save writes the draft and the history beside it.
	d.Meta.Set("description", "an A/B test rule for the wizard")
	a.wiz.changed()
	pressDrain(a, "esc", "S")
	if !strings.Contains(a.wiz.saved, abdiff.HistorySuffix+" (1 decision(s))") || len(a.Decisions()) != 0 {
		t.Fatalf("save: %q", a.wiz.saved)
	}
	hist, err := abdiff.LoadHistory(filepath.Join(home, "drafts", d.Name+abdiff.HistorySuffix))
	if err != nil || len(hist) != 1 || hist[0].Kept != "B" {
		t.Fatalf("history %v %+v", err, hist)
	}
	if b, err := os.ReadFile(filepath.Join(home, "drafts", d.Name+".yar")); err != nil || !strings.Contains(string(b), "decision = ") {
		t.Fatalf("draft: %v\n%s", err, b)
	}

	// With one variant, T is a single test again.
	pressDrain(a, "T")
	if len(ft.diffs) != 1 || len(ft.reqs) == 0 {
		t.Errorf("T with one variant: %d diffs, %d runs", len(ft.diffs), len(ft.reqs))
	}
}

// TestWizardABKeysOutside: the A/B keys outside the wizard say so, and
// with one variant they explain themselves.
func TestWizardABKeysOutside(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Author: "sm"}
	wizardCart(t, a)
	pressDrain(a, "]", "a")
	if !strings.Contains(a.status, "W opens it") {
		t.Errorf("] a outside: %q", a.status)
	}
	pressDrain(a, "W", "]", "a")
	if !strings.Contains(a.status, "one variant") {
		t.Errorf("] a with one variant: %q", a.status)
	}
	for _, k := range [][]string{{"w", "p"}, {"w", "d"}} {
		pressDrain(a, k...)
		if !strings.Contains(a.status, "one variant") && !strings.Contains(a.status, "only variant") {
			t.Errorf("%v with one variant: %q", k, a.status)
		}
	}
}

// TestWizardABSession runs a real A/B diff of the sample alone (no index
// or store) through the default tester: both variants match the sample,
// and the cost probe times each.
func TestWizardABSession(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 50, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Author: "sm"}
	wizardCart(t, a)
	pressDrain(a, "W", "w", "v", "T")
	rep := a.DiffReport()
	if rep == nil || len(rep.Variants) != 2 || rep.Test == nil || a.wiz.testErr != "" {
		t.Fatalf("report %+v (%q)", rep, a.status)
	}
	if rep.Rule(0) == nil || rep.Rule(1) == nil || !rep.Rule(0).Sample.Matched || !rep.Rule(1).Sample.Matched ||
		rep.Cost == nil || len(rep.Cost.Times) != 2 || rep.Diffs[0].Sample != "" {
		t.Fatalf("variants %+v %+v cost %+v", rep.Rule(0), rep.Rule(1), rep.Cost)
	}
	a.WizardView().Bottom()
	a.Render()
	if !hasLine(plain(a), "A/B · 2 variants in one pass") {
		t.Errorf("view:\n%s", strings.Join(plain(a), "\n"))
	}
}

func TestGoldenWizardAB(t *testing.T) {
	goldenEvidence(t, "wizardab", func(a *App) {
		a.wizOpts = wizview.Options{} // drawn as the wizard opens: the cart is one row
		withCases(t, a)
		a.wizHome = &wizhome.Home{Author: "sm"}
		a.wizTester = &fakeTester{}
		wizardCart(t, a)
		pressDrain(a, "W", "w", "v", "]", "g", "T")
		a.WizardView().SelectHit(wizview.HitTP)
		a.Render()
	})
}
