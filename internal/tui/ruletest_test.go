package tui

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/theme"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

var (
	shaTP   = evidence.BufferID{0xaa, 1}
	shaFP   = evidence.BufferID{0xbb, 2}
	shaNear = evidence.BufferID{0xcc, 3}
)

// fakeTester answers every run with a canned report: one TP, one FP
// (win11), one malware near-miss missing $h1, the fp_files goal failing.
type fakeTester struct {
	mu       sync.Mutex
	reqs     []ruletest.Request
	diffs    []abdiff.Request
	holds    []int // the prober's holds while each run ran
	fp       *fakeProber
	refAdded []evidence.BufferID
	tp       evidence.BufferID // the TP file's sha256 (shaTP when zero)
	// shape is the report's verdict shape (wizview.Story*): "" is a rule
	// with one TP and one FP (the goodware shape).
	shape string
}

func (f *fakeTester) Run(ctx context.Context, req ruletest.Request, publish func(tea.Msg)) (*ruletest.Report, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	if f.fp != nil {
		f.fp.mu.Lock()
		f.holds = append(f.holds, f.fp.holds)
		f.fp.mu.Unlock()
	}
	f.mu.Unlock()
	name := req.Rules[0]
	tpSHA := shaTP
	if f.tp != (evidence.BufferID{}) {
		tpSHA = f.tp
	}
	tg := func(sha evidence.BufferID, id int64, ph scan.Phase) scan.Target {
		return scan.Target{ScanTarget: index.ScanTarget{ID: id, SHA256: sha, Format: "pe", Mal: ph == scan.PhaseMal, Good: ph == scan.PhaseGood}, Phase: ph}
	}
	rr := &ruletest.RuleReport{Rule: name, Patterns: []string{"$s1", "$h1"}, Shadow: true,
		Metrics: ruletest.Metrics{TPFiles: 1, FPFiles: 1, FPByCategory: map[string]int{"win11": 1}, NearMisses: [3]int{1, 0, 0}},
		TP:      []scan.Target{tg(tpSHA, 1, scan.PhaseMal)}, FP: []scan.Target{tg(shaFP, 2, scan.PhaseGood)},
		NearMisses: []ruletest.NearMiss{{Target: tg(shaNear, 3, scan.PhaseMal), SHA256: shaNear.String(), Phase: "malware", Hit: []string{"$s1"}, Missing: []string{"$h1"}}},
		FPCats:     map[int64]string{2: "win11"},
		Atoms:      []ruletest.AtomNote{{Pattern: "$s1", Sev: "ok"}, {Pattern: "$h1", Sev: "warning", Code: "common_atom", Text: "$h1: best atom 00000000 is common"}},
		Overlaps:   []ruletest.Overlap{{Rule: "yara:prod/Old", Shared: 1, Overlap: 1, Redundant: true}},
		Goals:      []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalFail, Have: "1"}},
		Verdict:    ruletest.Fail, Why: []string{"goal fp_files == 0 failed (1)"},
	}
	switch f.shape {
	case wizview.StoryOnlyItself: // matches its sample and nothing in the corpora
		rr.Metrics = ruletest.Metrics{NearMisses: [3]int{2, 0, 0}}
		rr.TP, rr.FP, rr.FPCats = nil, nil, nil
		rr.Goals = []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalPass, Have: "0"}}
		rr.Verdict, rr.Why = ruletest.Pass, nil
	case wizview.StoryCorpus: // corpus malware, and no goodware
		rr.Metrics = ruletest.Metrics{TPFiles: 3}
		rr.FP, rr.FPCats = nil, nil
		rr.Goals = []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalPass, Have: "0"}}
		rr.Verdict, rr.Why = ruletest.Pass, nil
	}
	if req.Sample != nil { // a rule tab's test has no sample
		rr.Sample = &ruletest.SampleResult{SHA256: req.Sample.SHA256.String(), Matched: true, Patterns: []ruletest.PatternHits{{ID: "$s1", Count: 1, Offsets: []int64{0x1a40}}}}
	}
	for _, r := range req.Specs[name].Match {
		rr.Units = append(rr.Units, ruletest.UnitResult{Ref: r, Match: true, Matched: true, Pass: true, Phase: "store"})
	}
	rep := &ruletest.Report{ID: req.ID, Stage: ruletest.StageCorpus, Corpus: !req.NoCorpus, Rules: []*ruletest.RuleReport{rr}}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 10, Done: 4, Scanned: 4}
	publish(ruletest.Progress{ID: req.ID, Report: rep})
	if err := ctx.Err(); err != nil {
		publish(ruletest.Done{ID: req.ID, Report: rep, Err: err})
		return rep, err
	}
	done := *rep
	done.Stage = ruletest.StageDone
	done.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 10, Done: 10, Scanned: 10}
	done.Phases[scan.PhaseGood] = scan.PhaseStats{Planned: 5, Done: 5, Scanned: 5}
	publish(ruletest.Done{ID: req.ID, Report: &done})
	return &done, nil
}

func (f *fakeTester) AddReference(_ context.Context, sha evidence.BufferID, _ []byte, _, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refAdded = append(f.refAdded, sha)
	return true, nil
}

// TestWizardRuleTest: T runs the test with the probes held, its progress
// and report reach the view (sample, metrics, atoms, overlap, goals,
// verdict, TP/FP/near-miss rows); w r / w m and the [+ref] chip edit the
// references, i edits the goals, the context menu offers the
// same, T while running cancels, and a changed rule marks the report
// stale.
func TestWizardRuleTest(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	fp := &fakeProber{}
	a.probes.init(fp)
	ft := &fakeTester{fp: fp}
	a.wizTester = ft
	wizardCart(t, a)
	pressDrain(a, "W")
	v := a.WizardView()
	if !hasLine(plain(a), "TEST · [T run test]") || !hasLine(plain(a), "match    "+a.buf.ID.String()[:12]+"… (this sample)") {
		t.Fatalf("test rows:\n%s", strings.Join(plain(a), "\n"))
	}

	pressDrain(a, "T")
	if len(ft.reqs) != 1 || ft.holds[0] != 1 || fp.holds != 0 {
		t.Fatalf("runs %d, holds during %v, after %d", len(ft.reqs), ft.holds, fp.holds)
	}
	req := ft.reqs[0]
	_, r, _ := a.Wizard()
	if req.Source != r.Text || req.Rules[0] != r.Name || len(req.Sample.Data) == 0 || req.Sample.SHA256 != a.buf.ID ||
		req.NoCorpus || req.Specs[r.Name].Goals[0] != "fp_files == 0" {
		t.Fatalf("request %+v", req)
	}
	if !strings.HasPrefix(a.status, "test: FAIL · TP 1 · FP 1 · near-miss 1") {
		t.Errorf("status %q", a.status)
	}
	v.SelectHit(wizview.HitTP)
	lines := plain(a)
	for _, want := range []string{"sample    ✓ hit · $s1@0x1a40", "mal       1 / 10 scanned", "good      1 / 5 scanned", "by folder win11 1",
		"atoms     ⚠ $h1: best atom 00000000 is common (common_atom)", "overlap   1.00 w/ prod/Old", "redundant",
		"goal      ✗ fp_files == 0 (1)", "verdict   FAIL", "TP FILES · 1", "malw aa01", "[+ref] [open]"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	v.SelectHit(wizview.HitNear)
	lines = plain(a)
	for _, want := range []string{"FP FILES · 1", "good bb02", "win11", "[+no_match]", "NEAR-MISSES · 1", "hit $s1 · missing $h1"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}

	// References: w r on the near-miss and the TP adds them, on the FP
	// adds a no_match, w m adds a no_match; w r on a reference removes it.
	v.SelectHit(wizview.HitNear)
	pressDrain(a, "w", "r")
	if found, match := a.TestSpec().Has(shaNear); !found || !match {
		t.Fatalf("w r on the near-miss: %q %+v", a.status, a.TestSpec())
	}
	v.SelectHit(wizview.HitFP)
	pressDrain(a, "w", "r")
	if found, match := a.TestSpec().Has(shaFP); !found || match {
		t.Fatalf("w r on the FP: %q", a.status)
	}
	if !hasLine(plain(a), "the rule changed since this run") {
		t.Error("a changed spec does not mark the report stale")
	}
	v.SelectHit(wizview.HitTP)
	pressDrain(a, "w", "m")
	if found, match := a.TestSpec().Has(shaTP); !found || match {
		t.Fatalf("w m on the TP: %q", a.status)
	}
	v.SelectHit(wizview.HitRef) // the current sample
	pressDrain(a, "w", "r")
	if found, _ := a.TestSpec().Has(a.buf.ID); found {
		t.Fatalf("w r on a reference did not remove it: %q", a.status)
	}
	// The [+ref] chip on the TP row moves it back to must-match.
	x, y := chipAt(t, a, "malw aa01", "[+ref]")
	clickDrain(a, x, y, tea.MouseLeft)
	if found, match := a.TestSpec().Has(shaTP); !found || !match {
		t.Fatalf("[+ref] click: %q", a.status)
	}
	// [open] and Enter open the sample (no store here: the shell says so).
	x, y = chipAt(t, a, "malw aa01", "[open]")
	clickDrain(a, x, y, tea.MouseLeft)
	if a.status != "no corpus store to open samples from" {
		t.Errorf("[open]: %q", a.status)
	}

	// Goals.
	v.SelectRow(wizview.RowSpec)
	pressDrain(a, "i")
	if f, ok := a.WizEditOpen(); !ok || f != "goals" {
		t.Fatalf("i on goals: %q %v", f, ok)
	}
	press(a, "ctrl+u")
	typeText(a, "tp_files >= 1; near_misses <= 2")
	pressDrain(a, "enter")
	if g := a.TestSpec().Goals; !slices.Equal(g, []string{"tp_files >= 1", "near_misses <= 2"}) {
		t.Fatalf("goals %v (%q)", g, a.status)
	}
	drain(a, a.Run("wizard.edit", Args{Name: "goals"}))
	press(a, "ctrl+u")
	typeText(a, "nonsense")
	pressDrain(a, "enter")
	if len(a.TestSpec().Goals) != 2 || !strings.Contains(a.status, "want <metric> <op> <number>") {
		t.Errorf("bad goal: %q %v", a.status, a.TestSpec().Goals)
	}
	// A goal on a metric staticbench no longer measures is refused as
	// any unknown metric is.
	drain(a, a.Run("wizard.edit", Args{Name: "goals"}))
	press(a, "ctrl+u")
	typeText(a, "recall(alpha) >= 0.5")
	pressDrain(a, "enter")
	if len(a.TestSpec().Goals) != 2 || !strings.Contains(a.status, "want <metric> <op> <number>") {
		t.Errorf("a recall goal: %q %v", a.status, a.TestSpec().Goals)
	}

	// Right-click on the near-miss: the test row menu.
	v.SelectHit(wizview.HitNear)
	// The row is in the test's column, beside the rule.
	x, row := chipAt(t, a, "hit $s1 · missing $h1", "hit $s1")
	a.Update(tea.MouseClickMsg{X: x, Y: row, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	if !open || !slices.Equal(items[:6], []string{"Run or cancel the test", "Open the sample", "Open the sample in a new tab",
		"Add as reference (must match)", "Add as must-not-match", "Edit the goals…"}) {
		t.Fatalf("menu %v %v", open, items)
	}
	press(a, "esc")

	// The next run carries the new spec; T while it runs cancels it.
	_, c := a.Update(keyMsg("T"))
	if _, running := a.TestReport(); !running {
		t.Fatal("T did not start a run")
	}
	pressDrain(a, "T")
	if !strings.Contains(a.status, "cancelling") {
		t.Errorf("T while running: %q", a.status)
	}
	drain(a, c)
	if rep, running := a.TestReport(); running || rep == nil || a.wiz.testErr != "cancelled: the results are partial" || fp.holds != 0 {
		t.Fatalf("cancel: running %v err %q holds %d", running, a.wiz.testErr, fp.holds)
	}
	last := ft.reqs[len(ft.reqs)-1]
	if sp := last.Specs[last.Rules[0]]; len(sp.Goals) != 2 || len(sp.Match) != 2 || len(sp.NoMatch) != 1 {
		t.Errorf("spec sent %+v", sp)
	}
	// A change to the rule marks the report stale.
	pressDrain(a, "T")
	v.Top()
	pressDrain(a, "]", "t")
	v.SelectRow(wizview.RowTest)
	if !hasLine(plain(a), "the rule changed since this run") {
		t.Error("a changed rule does not mark the report stale")
	}
}

// TestWizardRuleTestKeysOutside: test keys outside the wizard say how to
// open it.
func TestWizardRuleTestKeysOutside(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	withCases(t, a)
	pressDrain(a, "T")
	if !strings.Contains(a.status, "W opens it") {
		t.Errorf("T outside: %q", a.status)
	}
	pressDrain(a, "w", "r")
	if !strings.Contains(a.status, "W opens it") {
		t.Errorf("w r outside: %q", a.status)
	}
}

// TestWizardRuleTestSession runs the real tester (no index: the current
// sample and its reference) as a bus job of a Session: the probes are held
// from T until the report lands, and nothing runs on the UI goroutine.
func TestWizardRuleTestSession(t *testing.T) {
	data := fixtureSample()
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	id := evidence.BufferID(sha256.Sum256(data))
	st := cases.Open(filepath.Join(t.TempDir(), "cases"))
	now := time.Unix(1_700_000_000, 0)
	kase := cases.New(id, now)
	kase.Add(evidence.CartItem{Key: evidence.StringValueKey(evidence.EncASCII, "krnl32.dll").String()}, now)
	if err := st.Save(kase, 1); err != nil {
		t.Fatal(err)
	}
	fp := &fakeProber{}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme(), Cases: st, Probes: fp, RuleTest: abdiff.NewTester(&ruletest.Tester{})})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	run := func(c tea.Cmd) {
		var walk func(tea.Cmd)
		walk = func(c tea.Cmd) {
			if c == nil {
				return
			}
			go func() {
				switch m := c().(type) {
				case nil:
				case tea.BatchMsg:
					for _, cc := range m {
						walk(cc)
					}
				default:
					ch <- m
				}
			}()
		}
		walk(c)
	}
	pump := func(what string, done func() bool) {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for !done() {
			select {
			case m := <-ch:
				_, c := a.Update(m)
				run(c)
				_ = a.View()
			case <-deadline:
				t.Fatalf("timed out waiting for %s (status %q)", what, a.status)
			}
		}
	}
	key := func(k string) {
		_, c := a.Update(keyMsg(k))
		run(c)
		_ = a.View()
	}
	_, c := a.Update(tea.WindowSizeMsg{Width: 160, Height: 40})
	run(c)
	pump("the cart", func() bool { return a.Settled() && len(a.CartItems()) == 1 && a.CartItems()[0].Pending == "" })
	key("W")
	pump("the lint", func() bool { _, _, l := a.Wizard(); return a.wiz.linted && a.wiz.lintVer == a.wiz.ver && l.Compiles })
	key("T")
	if fp.holds != 1 {
		t.Fatalf("T did not hold the probes: %d", fp.holds)
	}
	pump("the report", func() bool { rep, running := a.TestReport(); return !running && rep != nil })
	rep, _ := a.TestReport()
	rr := rep.Rules[0]
	if fp.holds != 0 || rr.Sample == nil || !rr.Sample.Matched || len(rr.Units) != 1 || !rr.Units[0].Pass || rep.Corpus {
		t.Fatalf("holds %d report %+v %+v", fp.holds, rep, rr)
	}
	if !strings.Contains(a.status, "test: INCOMPLETE") { // fp_files == 0 needs the corpora
		t.Errorf("status %q", a.status)
	}
}

// TestGoldenWizardTest: the wizard with a finished test's report, the
// cursor on the TP file.
func TestGoldenWizardTest(t *testing.T) {
	goldenEvidence(t, "wizardtest", func(a *App) {
		a.wizOpts = wizview.Options{} // drawn as the wizard opens: the cart is one row
		withCases(t, a)
		a.wizHome = &wizhome.Home{Author: "sm"}
		a.wizTester = &fakeTester{}
		wizardCart(t, a)
		pressDrain(a, "W", "T")
		a.WizardView().SelectHit(wizview.HitTP)
		a.Render()
	})
}

// TestGoldenWizardVerdicts: the verdict's sentence in its three shapes
// (card C-4): a rule that finds only its sample, one that finds
// corpus malware, one that hits goodware. Each is drawn scrolled to the verdict.
func TestGoldenWizardVerdicts(t *testing.T) {
	for _, shape := range []string{wizview.StoryOnlyItself, wizview.StoryCorpus, wizview.StoryGoodware} {
		goldenEvidence(t, "wizard_verdict_"+shape, func(a *App) {
			a.wizOpts = wizview.Options{}
			withCases(t, a)
			a.wizHome = &wizhome.Home{Author: "sm"}
			a.wizTester = &fakeTester{shape: shape}
			wizardCart(t, a)
			pressDrain(a, "W", "T")
			a.WizardView().Bottom()
			wizScrollTo(a, "verdict   ")
			if got, _, _ := wizview.Story(a.wizViewState(a.sampleTab)); got != shape {
				t.Errorf("%s: Story says %q", shape, got)
			}
		})
	}
}

// TestWizardScanRowsFit: in the narrow (98-column) layout the scan rows,
// one a phase, are drawn whole: no "…" and no summed YARA-X time.
// The wizard is TestGoldenWizardTest's, scrolled up to
// the scan rows.
func TestWizardScanRowsFit(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	a.wizOpts = wizview.Options{}
	withCases(t, a)
	a.wizHome = &wizhome.Home{Author: "sm"}
	a.wizTester = &fakeTester{}
	wizardCart(t, a)
	pressDrain(a, "W", "T")
	a.WizardView().SelectHit(wizview.HitTP)
	frame := wizScrollTo(a, "scan      mal")
	for _, want := range []string{"scan      mal 10 files · 0 B · 0s", "          good 5 files · 0 B · 0s"} {
		i := strings.Index(frame, want)
		if i < 0 {
			t.Fatalf("no %q in the frame:\n%s", want, frame)
		}
		line, _, _ := strings.Cut(frame[i:], "│")
		if strings.Contains(line, "…") {
			t.Errorf("cut: %q", line)
		}
	}
	if strings.Contains(frame, "YARA-X 0s") || strings.Contains(frame, "(YARA-X") {
		t.Error("the summed YARA-X time is still drawn")
	}
}

// wizScrollTo moves the wizard's cursor up until want is drawn, and
// returns the frame.
func wizScrollTo(a *App, want string) string {
	frame := strings.Join(plain(a), "\n")
	for range 80 {
		if strings.Contains(frame, want) {
			break
		}
		pressDrain(a, "k")
		frame = strings.Join(plain(a), "\n")
	}
	return frame
}
