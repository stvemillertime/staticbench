package bench

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"staticbench/internal/worker/workertest"
	"sync"
	"testing"
	"time"

	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

const budgetRules = 10_000

var scanSet struct {
	once sync.Once
	c    *rulesets.Compiled
	yrx  []byte // c.Yara serialized: each pool reads its own Rules from it
	err  error
	dir  string
}

// budgetPool pools scanners over a copy of the budget set's Rules. A
// pool owns and destroys its Rules on Close, so the shared
// c.Yara is never given to one: the first benchmark's Close destroyed it
// under the next one, whose yrx_scanner_create then failed.
func budgetPool(tb testing.TB, size int, timeout time.Duration) *rulesets.Pool {
	tb.Helper()
	compiledBudgetSet(tb)
	rules, err := rulesets.ReadRules(bytes.NewReader(scanSet.yrx))
	if err != nil {
		tb.Fatal(err)
	}
	p := rulesets.NewPool(rules, size, timeout)
	tb.Cleanup(p.Close)
	return p
}

// compiledBudgetSet writes 10,000 generated rules into a temporary prod
// rule set, compiles it once (fresh), then loads it back from the compiled
// cache, which is the path the budget is about ("rules compiled once and
// cached by compiled_hash"). The set is shared by the test and the
// benchmarks of one run.
func compiledBudgetSet(tb testing.TB) *rulesets.Compiled {
	tb.Helper()
	scanSet.once.Do(func() {
		dir, err := os.MkdirTemp("", "sb-bench-rulesets-")
		if err != nil {
			scanSet.err = err
			return
		}
		scanSet.dir = dir
		prod := filepath.Join(dir, "rulesets", rulesets.ProdName)
		if err := os.MkdirAll(filepath.Join(prod, "_global"), 0o700); err != nil {
			scanSet.err = err
			return
		}
		// The prelude is written directly: the budget is about scanning,
		// and the bench should not depend on git.
		if err := os.WriteFile(filepath.Join(prod, rulesets.PreludeRel), []byte(rulesets.DefaultPrelude), 0o600); err != nil {
			scanSet.err = err
			return
		}
		for _, f := range gen.Rules(budgetRules, 250, 11) {
			p := filepath.Join(prod, filepath.FromSlash(f.Name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				scanSet.err = err
				return
			}
			if err := os.WriteFile(p, []byte(f.Src), 0o600); err != nil {
				scanSet.err = err
				return
			}
		}
		set, _ := rulesets.SetFor(filepath.Join(dir, "rulesets"), rulesets.ProdName)
		cache := filepath.Join(dir, "cache", "rules")
		var fresh *rulesets.Compiled
		for range 2 {
			src, err := rulesets.Load(set, filepath.Join(prod, rulesets.PreludeRel))
			if err != nil {
				scanSet.err = err
				return
			}
			c, err := rulesets.Compile(src, cache)
			if err != nil {
				scanSet.err = err
				return
			}
			if fresh == nil {
				fresh = c
				tb.Logf("compile %d rules: %v (fresh), %d warnings", budgetRules, c.Elapsed, len(c.Warnings))
				continue
			}
			tb.Logf("load %d rules from the compiled cache: %v (cached %v)", budgetRules, c.Elapsed, c.Cached)
			var buf bytes.Buffer
			if _, err := c.Yara.WriteTo(&buf); err != nil {
				scanSet.err = err
				return
			}
			scanSet.c, scanSet.yrx = c, buf.Bytes()
		}
	})
	if scanSet.err != nil {
		tb.Fatal(scanSet.err)
	}
	return scanSet.c
}

// TestBudgetYARAXScan: "YARA-X scan, 10,000 compiled rules, 2 MB" is
// 500 ms p95. The rules are gen.Rules
// (synthetic) and the file is the 2 MB parse-budget PE.
func TestBudgetYARAXScan(t *testing.T) {
	budgetTest(t)
	c := compiledBudgetSet(t)
	if len(c.Rules) != budgetRules {
		t.Fatalf("%d rules, want %d", len(c.Rules), budgetRules)
	}
	pool := budgetPool(t, 1, 0)
	data := parsePE()
	ctx := context.Background()
	var matched int
	got := p95(t, 30, func() error {
		m, err := pool.Scan(ctx, data)
		matched = len(m)
		return err
	})
	if matched != budgetRules/50 { // every 50th rule targets kernel32.dll!VirtualAlloc
		t.Errorf("%d matches, want %d", matched, budgetRules/50)
	}
	assertBudget(t, "YARA-X scan, 10,000 rules, 2 MB PE", got, 500*time.Millisecond)
}

func BenchmarkYARAXScan10kRules2MB(b *testing.B) {
	pool := budgetPool(b, 0, 0)
	data := parsePE()
	ctx := context.Background()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for b.Loop() {
		if _, err := pool.Scan(ctx, data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYARAXScanParallel is the corpus-pass shape: every core scanning
// with its own pooled scanner over the shared Rules.
func BenchmarkYARAXScanParallel(b *testing.B) {
	pool := budgetPool(b, 0, 0)
	data := parsePE()
	ctx := context.Background()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := pool.Scan(ctx, data); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func TestMain(m *testing.M) {
	workertest.Main() // the analyze budget's scan workers are this binary
	code := m.Run()
	if scanSet.dir != "" {
		_ = os.RemoveAll(scanSet.dir)
	}
	os.Exit(code)
}
