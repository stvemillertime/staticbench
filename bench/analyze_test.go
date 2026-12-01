package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

// analyzeBudget is "Ingest throughput: 20+ samples/s excluding
// capa", applied to the analyze pass (ingest steps 3-4): YARA-X with the
// 10,000-rule budget set plus module features, posting, and the recompute
// that ends the generation. Nothing is executed; yr only parses.
//
// A pass runs analyze.DefaultWorkers() workers: one for each performance
// core since Nov 30 2026 (it was 4; the numbers are at DefaultWorkers).
// On the build machine (12 performance cores of 16 CPUs) the budget
// tests then ran 96 samples/s on the mixed corpus and 67 on the 2 MB PEs
// in-process, 68 and 44 in workers; with 4 workers they were 95 and 48,
// 67 and 36. The other pools of bench/ are sized by GOMAXPROCS: run with
// GOMAXPROCS=12, the benchmarks' geometric mean was 1.005 of the run
// with all 16 and none was faster by a tenth, so those sizes stay.
const analyzeBudget = 20.0

// analyzeCorpus is a corpus root holding the synthetic samples to analyze.
type analyzeCorpus struct {
	root string
}

// mixedCorpus is gen.Corpus's malware and goodware (PE, ELF, Mach-O, fat,
// a zip), as one malware corpus.
func mixedCorpus(tb testing.TB) analyzeCorpus {
	tb.Helper()
	m, err := gen.Corpus(filepath.Join(tb.TempDir(), "corpus"), 1)
	if err != nil {
		tb.Fatal(err)
	}
	return analyzeCorpus{root: m.Dir}
}

// sizedCorpus is n distinct 2 MB PEs (the parse-budget shape), closer to a
// real malware file than gen.Corpus's few-KB samples.
func sizedCorpus(tb testing.TB, n int) analyzeCorpus {
	tb.Helper()
	dir := filepath.Join(tb.TempDir(), "sized")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	for i := range n {
		data := gen.SizedPE(2<<20, uint64(100+i),
			gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess", "GetProcAddress", "LoadLibraryA"),
			gen.Overlay(4096))
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("pe-%03d.exe", i)), data, 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	return analyzeCorpus{root: dir}
}

// analyzeOnce ingests c into a fresh home (not timed) and times one
// analyze pass over it with both engines and the result cache on.
// With pool, the samples are sniffed and scanned in its scan workers,
// as `corpus analyze` runs them.
func analyzeOnce(tb testing.TB, c analyzeCorpus, rs *engine.RuleSets, mo yarax.ModuleOutput, pool ...*worker.Pool) (time.Duration, analyze.Stats) {
	tb.Helper()
	home, err := os.MkdirTemp(tb.TempDir(), "home")
	if err != nil {
		tb.Fatal(err)
	}
	paths := config.PathsFor(home)
	if err := paths.Ensure(); err != nil {
		tb.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := corpus.Add(ctx, db, paths, "malware", index.Mal, c.root, time.Now()); err != nil {
		tb.Fatal(err)
	}
	in, err := corpus.Ingest(ctx, db, paths, "malware", corpus.Options{})
	if err != nil {
		tb.Fatal(err)
	}
	specs, err := analyze.Engines(nil, rs, mo)
	if err != nil {
		tb.Fatal(err)
	}
	o := analyze.Options{Engines: specs, RuleSets: rs, Cache: engine.NewResultCache(paths.Cache)}
	if len(pool) > 0 {
		o.Pool = pool[0]
	}
	start := time.Now()
	st, err := analyze.Run(ctx, db, paths, o)
	d := time.Since(start)
	if err != nil {
		tb.Fatal(err)
	}
	if st.Analyzed != in.New || st.Runs[analyze.SlotYara].Errors != 0 || st.Runs["features"].Errors != 0 {
		tb.Fatalf("analyzed %d of %d: %+v %+v", st.Analyzed, in.New, *st.Runs[analyze.SlotYara], *st.Runs["features"])
	}
	return d, st
}

func analyzeBudgetRun(t *testing.T, name string, c analyzeCorpus, inWorkers bool) {
	t.Helper()
	rs := budgetRuleSets(t)
	mo := moduleOutput(t)
	if _, err := rs.Get(context.Background(), rulesets.ProdName); err != nil {
		t.Fatal(err)
	}
	var pools []*worker.Pool
	if inWorkers {
		// The pass's workers, as corpus analyze sizes them. Each loads the
		// 10,000-rule set once (about 0.35 s), inside the timed pass: a
		// pass starts its workers anew.
		pools = []*worker.Pool{nil}
	}
	pass := func() (time.Duration, analyze.Stats) {
		if !inWorkers {
			return analyzeOnce(t, c, rs, mo)
		}
		cfg := workertest.Config()
		cfg.Size = analyze.DefaultWorkers()
		pools[0] = worker.New(cfg)
		defer pools[0].Close()
		return analyzeOnce(t, c, rs, mo, pools...)
	}
	pass() // warm-up: page cache, yr start-up
	ds := make([]time.Duration, 3)
	var st analyze.Stats
	for i := range ds {
		ds[i], st = pass()
	}
	slices.Sort(ds)
	got := ds[len(ds)-1]
	n := st.Analyzed
	t.Logf("%s: %d samples (%.1f MB), %d postings, %d keys recomputed; p95 %.0f samples/s",
		name, n, float64(st.Bytes)/1e6, st.Runs[analyze.SlotYara].Posted+st.Runs["features"].Posted,
		st.Recomputed, float64(n)/got.Seconds())
	// The floor is a rate; as a duration it is n samples at 20/s.
	assertBudget(t, name, got, time.Duration(float64(n)/analyzeBudget*float64(time.Second)))
}

// TestBudgetAnalyze: the mixed synthetic corpus (~90 samples, every format).
func TestBudgetAnalyze(t *testing.T) {
	budgetTest(t)
	analyzeBudgetRun(t, "Analyze (mixed corpus)", mixedCorpus(t), false)
}

// TestBudgetAnalyze2MB: 2 MB PEs, where the scan and parse dominate.
func TestBudgetAnalyze2MB(t *testing.T) {
	budgetTest(t)
	analyzeBudgetRun(t, "Analyze (2 MB PEs)", sizedCorpus(t, 64), false)
}

// TestBudgetAnalyzeInWorkers and TestBudgetAnalyze2MBInWorkers are the
// same passes in scan workers, as corpus analyze runs them:
// the same budget, with the workers' start, their
// rule loads and the round trips inside it.
func TestBudgetAnalyzeInWorkers(t *testing.T) {
	budgetTest(t)
	analyzeBudgetRun(t, "Analyze in workers (mixed corpus)", mixedCorpus(t), true)
}

func TestBudgetAnalyze2MBInWorkers(t *testing.T) {
	budgetTest(t)
	analyzeBudgetRun(t, "Analyze in workers (2 MB PEs)", sizedCorpus(t, 64), true)
}

func BenchmarkAnalyze(b *testing.B) {
	c := mixedCorpus(b)
	rs := budgetRuleSets(b)
	mo := moduleOutput(b)
	var total time.Duration
	n := 0
	for b.Loop() {
		d, st := analyzeOnce(b, c, rs, mo)
		total += d
		n += st.Analyzed
	}
	b.ReportMetric(float64(n)/total.Seconds(), "samples/s")
}
