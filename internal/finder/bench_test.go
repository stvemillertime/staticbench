package finder

import (
	"context"
	"sync"
	"testing"
	"time"

	"staticbench/testdata/gen"
)

// TestScale is a quick look at a run over 20 builds of 2 MB (a megabyte
// of code each); the budget itself is bench.TestBudgetFinder20.
func TestScale(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	c := gen.Cluster(20, 1<<20, 1<<20, 11)
	ms := make([]Member, len(c.Members))
	start := time.Now()
	var wg sync.WaitGroup
	for i, d := range c.Members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms[i] = member(t, d)
		}()
	}
	wg.Wait()
	extract := time.Since(start)
	start = time.Now()
	res, err := Run(context.Background(), ms, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("extract %v (parallel), run %v: %d strings, %d n-grams shared, %d rows; member 0: %d strings, %d n-grams, %d code bytes",
		extract, time.Since(start), res.Strings, res.Grams, len(res.Rows()), ms[0].X.Strings, ms[0].X.Grams, ms[0].X.CodeBytes)
}

// TestScaleIdentical: the worst case for the counting, 20 builds whose
// megabyte of code is the same, so every window is shared by all.
func TestScaleIdentical(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	text := gen.CodeX64(1<<20, 5)
	ms := make([]Member, 20)
	var wg sync.WaitGroup
	for i := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms[i] = member(t, gen.PE(gen.PE64, gen.Section(".text", text), gen.Section(".data", gen.Random(1<<20, uint64(i)))))
		}()
	}
	wg.Wait()
	start := time.Now()
	res, err := Run(context.Background(), ms, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	grams := 0
	for _, it := range res.Items {
		if it.Kind == KindGram {
			grams++
		}
	}
	t.Logf("run %v: %d n-grams shared by all (%d per member), %d n-gram rows kept, %d collapsed", took, res.Grams, ms[0].X.Grams, grams, res.Dropped.Overlap)
	if res.Grams != ms[0].X.Grams || grams == 0 {
		t.Errorf("%d of %d n-grams shared", res.Grams, ms[0].X.Grams)
	}
	if took > time.Second {
		t.Errorf("a run over 20 builds with all their code in common took %v", took)
	}
}
