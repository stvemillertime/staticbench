package bench

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui"
	wizview "staticbench/internal/tui/views/wizard"
)

// The rule test budgets. The wizard test is the corpus scan of
// TestBudgetWizardScan plus a near-miss shadow per tested rule (same
// strings, the rule's guard terms, any of them), the current sample and
// references first, and the redundancy check after: its CPU side is
// projected to the reference corpus like the scan's and must fit the same
// 4 min less the disk. The test's results in the wizard (1,200 TP, FP and
// near-miss rows) keep keystrokes and a landing progress message inside
// 16 ms.

// testIndex registers the targets of a synthetic store in a fresh
// index.db as one malware and one goodware corpus.
func testIndex(tb testing.TB, ts []index.ScanTarget) *index.DB {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(tb.TempDir(), "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	err = db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m"})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g"})
		if err != nil {
			return err
		}
		g, _, err := tx.BeginGeneration(ctx, "bench", time.Unix(0, 0))
		if err != nil {
			return err
		}
		for i, t := range ts {
			id, _, err := tx.InsertSample(ctx, index.Sample{SHA256: t.SHA256, Size: t.Size, Format: t.Format, IngestedGen: g})
			if err != nil {
				return err
			}
			c := good
			if t.Mal {
				c = mal
			}
			if err := tx.AddMember(ctx, c, id, fmt.Sprint(i), "win11"); err != nil {
				return err
			}
		}
		return tx.FinishGeneration(ctx, g, time.Unix(0, 0))
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db
}

// TestBudgetWizardRuleTest: the whole test of the budget draft (sample,
// corpus with its shadow, redundancy check) over 96 generated 1 MiB PEs
// and 2,000 small unknown-format files, projected to 250 GB / 400,000
// files as TestBudgetWizardScan does; it also reports the shadow's cost
// against the rule alone.
func TestBudgetWizardRuleTest(t *testing.T) {
	budgetTest(t)
	const n, size, m = 96, 1 << 20, 2000
	st, ts := wizardCorpus(t, n, size, m)
	ctx := context.Background()
	envPE := ruletest.Env{DB: testIndex(t, ts[:n]), Store: st}
	envSmall := ruletest.Env{DB: testIndex(t, ts[n:]), Store: st}
	cur := ts[0]
	data, closeFn, err := mapStore(st, cur.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()
	req := ruletest.Request{Prelude: rulesets.DefaultPrelude, Source: wizardRule,
		Specs:  map[string]ruletest.Spec{"Draft_Wizard_Budget": {Goals: []string{"tp_files >= 1"}, Match: []ruletest.Ref{{SHA256: cur.SHA256.String()}}}},
		Sample: &ruletest.Sample{SHA256: cur.SHA256, Data: data, Format: "pe"}}
	run := func(env ruletest.Env) *ruletest.Report {
		rep, err := ruletest.Run(ctx, env, req, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	run(envPE) // warm the page cache
	var best time.Duration
	var rep *ruletest.Report
	for range 3 {
		start := time.Now()
		rep = run(envPE)
		if d := time.Since(start); best == 0 || d < best {
			best = d
		}
	}
	rr := rep.Rules[0]
	if rr.Metrics.TPFiles != n/4 || rr.Metrics.FPFiles != n/4 || !rr.Shadow || !rr.Sample.Matched || rr.Verdict != ruletest.Pass {
		t.Fatalf("report: %+v %s %v", rr.Metrics, rr.Verdict, rr.Why)
	}
	rate := float64(n*size) / best.Seconds()
	run(envSmall)
	start := time.Now()
	srep := run(envSmall)
	perFile := time.Since(start) / time.Duration(m)
	if ps := srep.Phases[scan.PhaseMal]; ps.Scanned != 0 || ps.DataSkipped != m/2 {
		t.Fatalf("small files: %+v", ps)
	}
	// The rule alone, for the shadow's share.
	rs := wizardSet(t, rulesets.PoolOptions{})
	plan := scan.NewPlan(ts[:n], rs.Guard)
	var alone time.Duration
	for range 3 {
		res, err := scan.Run(ctx, rs, plan, scan.Options{Store: st}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if alone == 0 || res.Elapsed < alone {
			alone = res.Elapsed
		}
	}
	projected := time.Duration(float64(refCorpusBytes)/rate*float64(time.Second)) + time.Duration(refCorpusFiles)*perFile
	t.Logf("test rate %.2f GB/s (warm, %d workers; the rule alone scans in %v, the whole test takes %v, x%.2f), %v per unknown-format file; projected %v",
		rate/1e9, runtime.GOMAXPROCS(0), alone, best, float64(best)/float64(alone), perFile, projected.Round(time.Second))
	assertBudget(t, "wizard rule test projection (CPU side, warm cache)", projected, 4*time.Minute-85*time.Second)
}

// mapStore maps a stored sample read-only.
func mapStore(st *corpus.Store, sha evidence.BufferID) ([]byte, func() error, error) {
	return buffer.Map(st.Path(sha))
}

// benchTester holds a run open until released, so the bench can land
// progress messages on a running test.
type benchTester struct {
	ids     chan uint64
	release chan struct{}
}

func (b *benchTester) Run(ctx context.Context, req ruletest.Request, _ func(tea.Msg)) (*ruletest.Report, error) {
	b.ids <- req.ID
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return nil, nil
}

func (b *benchTester) AddReference(context.Context, evidence.BufferID, []byte, string, string) (bool, error) {
	return false, nil
}

// bigReport is a finished test with 500 TP, 500 FP and 200 near-miss rows.
func bigReport(id uint64, rule string) *ruletest.Report {
	rr := &ruletest.RuleReport{Rule: rule, Patterns: []string{"$s1", "$h1"}, Shadow: true, Verdict: ruletest.Fail,
		Metrics: ruletest.Metrics{TPFiles: 5000, FPFiles: 900, FPByCategory: map[string]int{"win11": 900}, NearMisses: [3]int{300, 20, 0}},
		FPCats:  map[int64]string{}}
	tg := func(i int, ph scan.Phase) scan.Target {
		sha := evidence.BufferID(sha256.Sum256([]byte(fmt.Sprint(ph, i))))
		return scan.Target{ScanTarget: index.ScanTarget{ID: int64(i + 1), SHA256: sha, Format: "pe", Mal: ph == scan.PhaseMal, Good: ph == scan.PhaseGood}, Phase: ph}
	}
	for i := range ruletest.MaxListed {
		rr.TP = append(rr.TP, tg(i, scan.PhaseMal))
		rr.FP = append(rr.FP, tg(i, scan.PhaseGood))
		rr.FPCats[int64(i+1)] = "win11"
	}
	for i := range ruletest.MaxNearMisses {
		t := tg(10_000+i, scan.PhaseMal)
		rr.NearMisses = append(rr.NearMisses, ruletest.NearMiss{Target: t, SHA256: t.SHA256.String(), Phase: "malware", Hit: []string{"$s1"}, Missing: []string{"$h1"}})
	}
	rr.Goals = []ruletest.GoalResult{{Goal: "fp_files == 0", State: ruletest.GoalFail, Have: "900"}}
	rep := &ruletest.Report{ID: id, Stage: ruletest.StageDone, Corpus: true, Rules: []*ruletest.RuleReport{rr}}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 100_000, Done: 100_000, Scanned: 100_000}
	return rep
}

// drainCmd runs a command tree synchronously, feeding its messages back.
func drainCmd(s *tui.Session, c tea.Cmd) {
	queue := []tea.Cmd{c}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch m := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, m...)
		default:
			_, next := s.App.Update(m)
			queue = append(queue, next)
		}
	}
}

var (
	keyShiftT = key('T', "T", 0)
	keyR      = key('r', "r", 0)
	keyM      = key('m', "m", 0)
)

func TestBudgetWizardTestKeystrokes(t *testing.T) {
	budgetTest(t)
	p := pePath(t)
	db, keys := prevalenceIndex(t)
	bt := &benchTester{ids: make(chan uint64, 1), release: make(chan struct{})}
	s := openedAppsAt(t, []string{p}, tui.Options{Engines: &tui.Engines{Router: denseRouter(t, keys), Lookup: db},
		Cases: cartCase(t, p, keys), RuleTest: bt})
	defer close(bt.release)
	_, c := s.App.Update(keyShiftW)
	drainCmd(s, c)
	_, c = s.App.Update(keyShiftT)
	drainCmd(s, c)
	var id uint64
	select {
	case id = <-bt.ids:
	case <-time.After(10 * time.Second):
		t.Fatalf("T did not start a test")
	}
	_, r, _ := s.App.Wizard()
	big := bigReport(id, r.Name)
	snap := *big
	snap.Stage = ruletest.StageCorpus
	// A progress snapshot landing on a running test: the TEST header and
	// counts rebuild, then the frame.
	got := p95(t, 300, func() error {
		s.App.Update(ruletest.Progress{ID: id, Report: &snap})
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "WizardTestProgress", got, keystrokeBudget)
	s.App.Update(ruletest.Done{ID: id, Report: big})
	_ = s.App.View()
	v := s.App.WizardView()
	if !v.SelectHit(wizview.HitTP) {
		t.Fatal("no TP rows")
	}
	got = p95(t, 500, func() error { s.App.Update(keyDown); _ = s.App.View(); return nil })
	assertBudget(t, "KeystrokeWizardTestRows", got, keystrokeBudget)
	// w r / w m on a TP file: the spec changes, 1,200 result rows rebuild.
	v.SelectHit(wizview.HitTP)
	flip := false
	got = p95(t, 300, func() error {
		k := keyR
		if flip {
			k = keyM
		}
		flip = !flip
		s.App.Update(keyW)
		s.App.Update(k)
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "KeystrokeWizardTestRef", got, keystrokeBudget)
	s.App.Update(keyOne)
}
