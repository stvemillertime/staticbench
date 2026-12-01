package bench

import (
	"context"
	"crypto/sha256"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui"
	wizview "staticbench/internal/tui/views/wizard"
)

// The A/B diff budgets. An A/B run compiles every variant (and its
// shadow) into one set, so one read of the corpora serves them all:
// its CPU side is projected to the reference corpus
// like the single test's and must fit the same 4 min less the disk, and it
// must cost clearly less than testing the variants one after another.
// The A/B results in the wizard (four columns, three deltas with 500
// gained and lost files per corpus) keep keystrokes inside 16 ms.

// abVariants are the budget draft and n−1 variants of it: B drops the hex
// pattern, C needs 3 of them, D adds a fourth string.
func abVariants(n int) []abdiff.Variant {
	all := []string{
		wizardRule,
		strings.Replace(wizardRule, "    $h1 = { 8B 45 ?? 89 45 FC 33 C0 B9 00 01 }\n", "", 1),
		strings.Replace(wizardRule, "2 of them", "3 of them", 1),
		strings.Replace(wizardRule, `    $s3 = "sbgen-bench-marker"`, "    $s3 = \"sbgen-bench-marker\"\n    $s4 = \"sbgen-bench-other\" wide", 1),
	}
	var vs []abdiff.Variant
	for i := range n {
		vs = append(vs, abdiff.Variant{Text: all[i]})
	}
	return vs
}

// TestBudgetABDiff: four variants of the budget draft in one A/B run over
// 96 generated 1 MiB PEs and 2,000 unknown-format files, projected to
// 250 GB / 400,000 files; against the same four tested one by one.
func TestBudgetABDiff(t *testing.T) {
	budgetTest(t)
	const n, size, m, nv = 96, 1 << 20, 2000, 4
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
	sample := &ruletest.Sample{SHA256: cur.SHA256, Data: data, Format: "pe"}
	spec := ruletest.Spec{Goals: []string{"tp_files >= 1"}, Match: []ruletest.Ref{{SHA256: cur.SHA256.String()}}}
	req := abdiff.Request{Prelude: rulesets.DefaultPrelude, Variants: abVariants(nv), Spec: spec, Sample: sample, NoCost: true}
	diff := func(env ruletest.Env, r abdiff.Request) (*abdiff.Report, time.Duration) {
		start := time.Now()
		rep, err := abdiff.Run(ctx, env, r, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rep, time.Since(start)
	}
	best3 := func(f func() time.Duration) time.Duration {
		var best time.Duration
		for range 3 {
			if d := f(); best == 0 || d < best {
				best = d
			}
		}
		return best
	}
	diff(envPE, req) // warm the page cache
	var rep *abdiff.Report
	best := best3(func() time.Duration {
		var d time.Duration
		rep, d = diff(envPE, req)
		return d
	})
	if s := rep.Test.Phases[scan.PhaseMal].Scanned + rep.Test.Phases[scan.PhaseGood].Scanned; s != n || len(rep.Diffs) != nv-1 {
		t.Fatalf("scanned %d of %d files, %d diffs", s, n, len(rep.Diffs))
	}
	if a := rep.Rule(0); a.Metrics.TPFiles != n/4 || !a.Sample.Matched {
		t.Fatalf("A %+v", a.Metrics)
	}
	// The cost probe is a fixed cost (DefaultCostBytes per variant), not
	// per corpus byte: measured on its own and added.
	withCost := req
	withCost.NoCost = false
	var crep *abdiff.Report
	costed := best3(func() time.Duration {
		var d time.Duration
		crep, d = diff(envPE, withCost)
		return d
	})
	if crep.Cost == nil || len(crep.Cost.Times) != nv || crep.Cost.Files == 0 {
		t.Fatalf("cost %+v", crep.Cost)
	}
	probe := max(costed-best, 0)
	// The same variants tested one after another.
	sep := best3(func() time.Duration {
		var sum time.Duration
		for _, v := range abVariants(nv) {
			ps, _ := rulesets.ParseRules(v.Text)
			start := time.Now()
			if _, err := ruletest.Run(ctx, envPE, ruletest.Request{Prelude: rulesets.DefaultPrelude, Source: v.Text,
				Specs: map[string]ruletest.Spec{ps[0].Name: spec}, Sample: sample}, nil); err != nil {
				t.Fatal(err)
			}
			sum += time.Since(start)
		}
		return sum
	})
	rate := float64(n*size) / best.Seconds()
	diff(envSmall, req)
	_, small := diff(envSmall, req)
	perFile := small / time.Duration(m)
	projected := time.Duration(float64(refCorpusBytes)/rate*float64(time.Second)) + time.Duration(refCorpusFiles)*perFile + probe
	t.Logf("A/B of %d variants: %v (%.2f GB/s warm, %d workers); one by one %v (x%.2f); cost probe %v (%d files, %s; A %v); %v per unknown-format file; projected %v",
		nv, best, rate/1e9, runtime.GOMAXPROCS(0), sep, float64(sep)/float64(best), probe, crep.Cost.Files, humanMiB(crep.Cost.Bytes), crep.Cost.Times[0], perFile, projected.Round(time.Second))
	assertBudget(t, "A/B diff projection (CPU side, warm cache)", projected, 4*time.Minute-85*time.Second)
	// One read for every variant: clearly cheaper than testing them one
	// by one, even on a warm cache (the disk-bound real pass saves far
	// more: one read instead of four).
	if float64(best) > 0.8*float64(sep) {
		t.Errorf("A/B run %v is not clearly cheaper than %d separate tests %v", best, nv, sep)
	}
}

func humanMiB(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

// Diff holds an A/B run open until released, like Run.
func (b *benchTester) Diff(ctx context.Context, req abdiff.Request, _ func(tea.Msg)) (*abdiff.Report, error) {
	b.ids <- req.ID
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return nil, nil
}

// bigDiff is a finished A/B run over the wizard's variants: each a big
// report, each diff with 500 gained and lost files per corpus.
func bigDiff(id uint64, vs []abdiff.Variant) *abdiff.Report {
	built, _, _ := abdiff.Build(vs)
	rep := &ruletest.Report{ID: id, Stage: ruletest.StageDone, Corpus: true}
	rep.Phases[scan.PhaseMal] = scan.PhaseStats{Planned: 100_000, Done: 100_000, Scanned: 100_000}
	for _, v := range built {
		rep.Rules = append(rep.Rules, bigReport(id, v.Tested).Rules[0])
	}
	r := &abdiff.Report{ID: id, Variants: built, Test: rep, Cost: &abdiff.Cost{Files: 256, Bytes: 64 << 20}}
	for range built {
		r.Cost.Times = append(r.Cost.Times, 12*time.Millisecond)
	}
	tg := func(i int, ph scan.Phase) scan.Target {
		sha := evidence.BufferID(sha256.Sum256([]byte(fmt.Sprint("ab", ph, i))))
		return scan.Target{ScanTarget: index.ScanTarget{ID: int64(i + 1), SHA256: sha, Format: "pe", Mal: ph == scan.PhaseMal, Good: ph == scan.PhaseGood}, Phase: ph}
	}
	for _, v := range built[1:] {
		d := &abdiff.Diff{Base: built[0].Label, Label: v.Label, TP: abdiff.IntDelta{A: 5000, B: 5600, D: 600}}
		for _, k := range []int{abdiff.Mal, abdiff.Good} {
			for i := range abdiff.MaxListed {
				d.Gained[k].Files = append(d.Gained[k].Files, tg(i, scan.Phase(k)))
				d.Lost[k].Files = append(d.Lost[k].Files, tg(5000+i, scan.Phase(k)))
			}
			d.Gained[k].Count, d.Lost[k].Count = 4000, 3000
		}
		r.Diffs = append(r.Diffs, d)
	}
	return r
}

var keyA = key('a', "a", 0)

// TestBudgetWizardABKeystrokes: the 200-item cart's draft forked into four
// variants, an A/B report with 1,200 rows per variant and 3,000 gained or
// lost rows: a progress snapshot landing, j in the results, ] a (switch
// variant: render, lint queued, every row rebuilt) and w v.
func TestBudgetWizardABKeystrokes(t *testing.T) {
	budgetTest(t)
	p := pePath(t)
	db, keys := prevalenceIndex(t)
	bt := &benchTester{ids: make(chan uint64, 1), release: make(chan struct{})}
	s := openedAppsAt(t, []string{p}, tui.Options{Engines: &tui.Engines{Router: denseRouter(t, keys), Lookup: db},
		Cases: cartCase(t, p, keys), RuleTest: bt})
	defer close(bt.release)
	_, c := s.App.Update(keyShiftW)
	drainCmd(s, c)
	for range 3 {
		s.App.Update(keyW)
		_, c = s.App.Update(key('v', "v", 0))
		drainCmd(s, c)
	}
	if ls, _ := s.App.Variants(); len(ls) != 4 {
		t.Fatalf("variants %v", ls)
	}
	_, c = s.App.Update(keyShiftT)
	drainCmd(s, c)
	var id uint64
	select {
	case id = <-bt.ids:
	case <-time.After(10 * time.Second):
		t.Fatalf("T did not start an A/B run")
	}
	_, r, _ := s.App.Wizard()
	var vs []abdiff.Variant
	for _, l := range []string{"A", "B", "C", "D"} {
		vs = append(vs, abdiff.Variant{Label: l, Text: r.Text})
	}
	big := bigDiff(id, vs)
	snap := *big.Test
	snap.Stage = ruletest.StageCorpus
	got := p95(t, 300, func() error {
		s.App.Update(ruletest.Progress{ID: id, Report: &snap})
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "WizardABProgress", got, keystrokeBudget)
	s.App.Update(abdiff.Done{ID: id, Report: big})
	_ = s.App.View()
	v := s.App.WizardView()
	if !v.SelectHit(wizview.HitTP) {
		t.Fatal("no gained rows")
	}
	got = p95(t, 500, func() error { s.App.Update(keyDown); _ = s.App.View(); return nil })
	assertBudget(t, "KeystrokeWizardABRows", got, keystrokeBudget)
	keyClose, keyOpen := key(']', "]", 0), key('[', "[", 0)
	flip := false
	got = p95(t, 200, func() error {
		k := keyClose
		if flip {
			k = keyOpen
		}
		flip = !flip
		s.App.Update(k)
		s.App.Update(keyA)
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "KeystrokeWizardABSwitch", got, keystrokeBudget)
	s.App.Update(keyOne)
}
