package bench

import (
	"context"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/bus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/rulesets"
	"staticbench/internal/session"
)

// budgetRuleSets serves the 10,000-rule budget set through engine.RuleSets
// (in memory after the first load, as in the TUI). The first load runs
// EnsureProd on the set's directory, so git gets an empty config.
func budgetRuleSets(tb testing.TB) *engine.RuleSets {
	tb.Helper()
	compiledBudgetSet(tb)
	empty := filepath.Join(tb.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		tb.Fatal(err)
	}
	tb.Setenv("GIT_CONFIG_GLOBAL", empty)
	tb.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	rs := engine.NewRuleSets(filepath.Join(scanSet.dir, "rulesets"), filepath.Join(scanSet.dir, "cache", "rules"), 0, 0)
	tb.Cleanup(rs.Close)
	return rs
}

// moduleOutput is yr dump (or the capi fork when built in); nil when
// neither is available, and the features adapter runs the parsers alone.
func moduleOutput(tb testing.TB) yarax.ModuleOutput {
	tb.Helper()
	if _, err := exec.LookPath("yr"); err != nil {
		tb.Log("yr not on PATH: features from the native parsers only")
		return nil
	}
	mo, err := yarax.New()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Logf("module output: %s", mo.Name())
	return mo
}

func memBuf(data []byte) *evidence.Buffer {
	b := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	b.Format = format.Sniff(data)
	return b
}

// TestBudgetYARAXAdapter is "YARA-X scan, 10,000 compiled rules, 2 MB:
// 500 ms" through the rules adapter: scan, match conversion to Evidence
// with pattern children and spans, and the engine.Run plumbing, with the
// set already in memory.
func TestBudgetYARAXAdapter(t *testing.T) {
	budgetTest(t)
	rs := budgetRuleSets(t)
	a := adapters.NewRules(rs)
	buf := memBuf(parsePE())
	ctx := context.Background()
	if _, err := rs.Get(ctx, rulesets.ProdName); err != nil {
		t.Fatal(err)
	}
	var res engine.Result
	d := p95(t, 30, func() (err error) {
		res, err = engine.Run(ctx, a, nil, buf, engine.Hints{Format: buf.Format}, nil)
		return err
	})
	if len(res.Evidence) != budgetRules/50 {
		t.Errorf("%d rule evidence, want %d", len(res.Evidence), budgetRules/50)
	}
	assertBudget(t, "YARA-X adapter, 10,000 rules, 2 MB PE", d, 500*time.Millisecond)
}

func BenchmarkYARAXAdapter10kRules2MB(b *testing.B) {
	rs := budgetRuleSets(b)
	a := adapters.NewRules(rs)
	buf := memBuf(parsePE())
	ctx := context.Background()
	if _, err := rs.Get(ctx, rulesets.ProdName); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(buf.Size)
	for b.Loop() {
		if _, err := engine.Run(ctx, a, nil, buf, engine.Hints{Format: buf.Format}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFeaturesAdapter2MB(b *testing.B) {
	f := adapters.NewFeatures(moduleOutput(b))
	data := parsePE()
	path := filepath.Join(b.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.Fatal(err)
	}
	buf := memBuf(data)
	ctx := context.Background()
	b.SetBytes(buf.Size)
	for b.Loop() {
		if _, err := engine.Run(ctx, f, nil, buf, engine.Hints{Format: buf.Format, Path: path}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// realPipeline is the TUI's engine pool on the budget rule set and the
// prevalence fixture's index: adapters.Default, a scheduler, a resolver
// and a uiLoop standing in for Update.
func realPipeline(t *testing.T, cache *engine.ResultCache) (*engine.Scheduler, *engine.Pipeline, *uiLoop, *session.Resolver) {
	t.Helper()
	return realPipelineWith(t, cache, nil)
}

// realPipelineWith is realPipeline with fl in the strings slot (nil:
// strx for every buffer).
func realPipelineWith(t *testing.T, cache *engine.ResultCache, fl *adapters.FLOSS) (*engine.Scheduler, *engine.Pipeline, *uiLoop, *session.Resolver) {
	t.Helper()
	db, _ := prevalenceIndex(t)
	return realPipelineOn(t, cache, fl, db)
}

// realPipelineOn is realPipelineWith over the index db.
func realPipelineOn(t *testing.T, cache *engine.ResultCache, fl *adapters.FLOSS, db session.Lookup) (*engine.Scheduler, *engine.Pipeline, *uiLoop, *session.Resolver) {
	t.Helper()
	router, err := adapters.Default(budgetRuleSets(t), moduleOutput(t), fl)
	if err != nil {
		t.Fatal(err)
	}
	return pipelineOn(t, router, cache, db)
}

// pipelineOn is a scheduler, resolver and uiLoop over router and db: a
// new session of the same process, its rule sets already loaded.
func pipelineOn(t *testing.T, router *engine.Router, cache *engine.ResultCache, db session.Lookup) (*engine.Scheduler, *engine.Pipeline, *uiLoop, *session.Resolver) {
	t.Helper()
	ctx := context.Background()
	b := bus.New(ctx)
	resolver := session.NewResolver(ctx, db, session.DefaultWindow, b.Publish)
	sched := engine.NewScheduler(ctx, 0, b)
	ui := &uiLoop{resolver: resolver, slots: 4}
	b.Attach(ui)
	t.Cleanup(func() { sched.Close(); resolver.Close(); b.Close() })
	return sched, &engine.Pipeline{Router: router, Sched: sched, Cache: cache, Pub: b}, ui, resolver
}

func samplePath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, parsePE(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func checkOpenStore(t *testing.T, st *session.Store, cached bool) {
	t.Helper()
	if n := len(st.Kind(evidence.KindYaraRule)); n != budgetRules/50 {
		t.Errorf("%d YARA-X rules in the store, want %d", n, budgetRules/50)
	}
	if len(st.Kind(evidence.KindFeature)) == 0 || len(st.Kind(evidence.KindRegion)) == 0 {
		t.Error("no features or regions")
	}
	for _, e := range st.Kind(evidence.KindFeature) {
		if !e.Resolved {
			t.Fatalf("%s has no prevalence", e.Key)
		}
	}
	for _, s := range st.Statuses() {
		if s.Err != nil {
			t.Errorf("%s failed: %v", s.Slot, s.Err)
		}
		if s.Slot != adapters.SlotCapa && s.Cached != cached {
			t.Errorf("%s cached %v, want %v", s.Slot, s.Cached, cached)
		}
	}
}

// TestBudgetOpenEngines is the headline budget, "open → YARA-X matches,
// features and prevalence within 1 s" on the 2 MB PE with 10,000 prod
// rules and no result cache: both adapters run, the store fills, and every
// indexed key is resolved through the coalescer. The first open of the
// process also loads the rule set from the compiled cache (~0.35 s) and
// is checked against the same budget; the p95 runs with it in memory.
func TestBudgetOpenEngines(t *testing.T) {
	budgetTest(t)
	sched, p, ui, _ := realPipeline(t, nil)
	path := samplePath(t)
	start := time.Now()
	st, err := analyzeOpen(sched, p, ui, path)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	t.Logf("first open (rule set loaded from the compiled cache): %v", first)
	assertBudget(t, "OpenEngines, first in process", first, time.Second)
	checkOpenStore(t, st, false)
	d := p95(t, 20, func() (err error) {
		st, err = analyzeOpen(sched, p, ui, path)
		return err
	})
	t.Logf("store: %d keys, %d spans", st.Len(), st.Spans())
	checkOpenStore(t, st, false)
	assertBudget(t, "OpenEngines", d, time.Second)
}

// TestBudgetReopenRealAdapters is "Reopen a previously analyzed sample:
// 300 ms" with the real adapters on the cached path.
func TestBudgetReopenRealAdapters(t *testing.T) {
	budgetTest(t)
	sched, p, ui, _ := realPipeline(t, engine.NewResultCache(filepath.Join(t.TempDir(), "cache")))
	path := samplePath(t)
	st, err := analyzeOpen(sched, p, ui, path)
	if err != nil {
		t.Fatal(err)
	}
	checkOpenStore(t, st, false)
	d := p95(t, 30, func() (err error) {
		st, err = analyzeOpen(sched, p, ui, path)
		return err
	})
	checkOpenStore(t, st, true)
	assertBudget(t, "ReopenRealAdapters", d, 300*time.Millisecond)
}
