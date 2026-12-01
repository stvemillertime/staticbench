package bench

import (
	"runtime"
	"slices"
	"testing"
	"time"

	"staticbench/internal/racebuild"
)

// p95 runs fn n times (after one warm-up) and returns the 95th percentile.
func p95(t *testing.T, n int, fn func() error) time.Duration {
	t.Helper()
	if err := fn(); err != nil {
		t.Fatal(err)
	}
	ds := make([]time.Duration, n)
	for i := range ds {
		start := time.Now()
		if err := fn(); err != nil {
			t.Fatal(err)
		}
		ds[i] = time.Since(start)
	}
	slices.Sort(ds)
	return ds[(len(ds)*95+99)/100-1]
}

// assertBudget fails when p95 exceeds budget, naming the machine (M0
// decision N: local runs read optimistic against the 8-core reference).
func assertBudget(t *testing.T, name string, got, budget time.Duration) {
	t.Helper()
	t.Logf("%s: p95 %v (budget %v) on %s/%s, %d CPUs", name, got, budget, runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	if got > budget {
		t.Errorf("%s: p95 %v exceeds budget %v", name, got, budget)
	}
}

// budgetTest skips a budget test under -short, under the race
// detector, whose slowdown and shadow memory make a time or memory
// budget meaningless, and where STATICBENCH_BUDGETS=off says the
// machine is not one to time on (racebuild.SkipBudget). It comes first, before the test
// builds its fixture, so a race run does not pay for what it will not
// measure.
func budgetTest(t testing.TB) {
	t.Helper()
	if why := racebuild.SkipBudget(); why != "" {
		t.Skip(why)
	}
	if testing.Short() {
		t.Skip("budget test")
	}
}
