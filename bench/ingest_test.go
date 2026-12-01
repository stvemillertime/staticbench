package bench

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/testdata/gen"
)

// ingestBudget is the ingest floor: at least 20 samples
// per second, end to end (walk, hash, store, register, finish).
const ingestBudget = 20.0

// ingestFixture generates the synthetic corpus once per test binary run.
func ingestFixture(tb testing.TB) (string, int) {
	tb.Helper()
	m, err := gen.Corpus(filepath.Join(tb.TempDir(), "corpus"), 1)
	if err != nil {
		tb.Fatal(err)
	}
	n := 0
	for _, f := range m.Files {
		if f.Corpus == "mal" && f.Size > 0 {
			n++
		}
	}
	return filepath.Join(m.Dir, "mal"), n
}

// ingestOnce ingests root into a fresh home and returns the registered count.
func ingestOnce(tb testing.TB, root string) int {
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
	if _, err := corpus.Add(ctx, db, paths, "malware", index.Mal, root, time.Now()); err != nil {
		tb.Fatal(err)
	}
	st, err := corpus.Ingest(ctx, db, paths, "malware", corpus.Options{})
	if err != nil {
		tb.Fatal(err)
	}
	return st.New + st.Known + st.Dup
}

func BenchmarkIngest(b *testing.B) {
	root, n := ingestFixture(b)
	b.ResetTimer()
	for b.Loop() {
		if got := ingestOnce(b, root); got != n {
			b.Fatalf("registered %d, want %d", got, n)
		}
	}
	b.ReportMetric(float64(n*b.N)/b.Elapsed().Seconds(), "samples/s")
}

func TestBudgetIngest(t *testing.T) {
	budgetTest(t)
	root, n := ingestFixture(t)
	got := p95(t, 5, func() error { ingestOnce(t, root); return nil })
	// The floor is a rate; as a p95 duration it is n samples at 20/s.
	budget := time.Duration(float64(n) / ingestBudget * float64(time.Second))
	t.Logf("ingest: %d samples, p95 %.0f samples/s", n, float64(n)/got.Seconds())
	assertBudget(t, "Ingest", got, budget)
}
