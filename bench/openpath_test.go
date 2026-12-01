package bench

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/engine/adapters"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// openMargin is the open path's margin check:
// first paint with the engines running at or under 100 ms
// p95 on the development machine. openBudget (150 ms) stays the budget.
const openMargin = 100 * time.Millisecond

// openPathPE is parsePE's 2 MB PE with the hostile resource tree of the
// M1 gate sample (1,500 named entries, 200 name offsets, 8 Ki-unit names,
// every leaf past EOF) in place of its resources: the shape that made the
// structure parse allocate about 290 MB per open.
func openPathPE(tb testing.TB) string {
	tb.Helper()
	data := gen.SizedPE(2<<20, 1,
		gen.Rich(gen.RichTool{ID: 0x104, Build: 30729, Count: 12}, gen.RichTool{ID: 0xff, Build: 33145, Count: 1}),
		gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess", "GetProcAddress", "LoadLibraryA"),
		gen.Imports("ws2_32.dll", "connect", "send", "recv"),
		gen.Exports("bench.dll", "Run", "Stop"),
		gen.HostileResources(1500, 200, 0x2000),
		gen.Overlay(4096))
	p := filepath.Join(tb.TempDir(), "openpath.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		tb.Fatal(err)
	}
	return p
}

// realEngines is the TUI's engine pool as `staticbench open` builds it,
// minus the result cache (so every engine runs on every open): the 10,000
// rule budget set as prod, module features (yr dump when installed, else
// native), strx in the strings slot, capa not enabled, and the prevalence
// fixture's index.
func realEngines(t *testing.T) *tui.Engines {
	t.Helper()
	db, _ := prevalenceIndex(t)
	router, err := adapters.Default(budgetRuleSets(t), moduleOutput(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &tui.Engines{Router: router, Lookup: db}
}

// firstPaintP95 opens path n times (after a warm-up, which also loads the
// rule set) and returns the p95 from OpenSample to the first frame with
// hex and string rows.
func firstPaintP95(t *testing.T, n int, path string, opts func() tui.Options) time.Duration {
	t.Helper()
	ctx := context.Background()
	return p95(t, n, func() error {
		s, err := openToFirstPaintWith(ctx, path, opts())
		if err != nil {
			return err
		}
		return s.Close()
	})
}

// assertMargin is assertBudget for the margin: it fails above margin and
// names the budget it protects.
func assertMargin(t *testing.T, name string, got, margin, budget time.Duration) {
	t.Helper()
	assertBudget(t, name, got, budget)
	if got > margin {
		t.Errorf("%s: p95 %v exceeds the %v margin (budget %v)", name, got, margin, budget)
	}
}

// TestBudgetOpenFirstPaintEngines is the margin check: open → first paint
// at 98×22 with YARA-X (10,000 rules), features and prevalence running
// and no result cache, on the hostile-resource 2 MB PE.
func TestBudgetOpenFirstPaintEngines(t *testing.T) {
	budgetTest(t)
	path := openPathPE(t)
	eng := realEngines(t)
	got := firstPaintP95(t, 40, path, func() tui.Options { return tui.Options{Engines: eng} })
	assertMargin(t, "OpenFirstPaintEngines", got, openMargin, openBudget)
}

// TestBudgetOpenFirstPaintHostile is TestBudgetOpen2MBPE (no engines) on
// the hostile-resource PE.
func TestBudgetOpenFirstPaintHostile(t *testing.T) {
	budgetTest(t)
	got := firstPaintP95(t, 40, openPathPE(t), func() tui.Options { return tui.Options{} })
	assertMargin(t, "OpenFirstPaintHostile", got, openMargin, openBudget)
}

// TestGateOpenEngines is the margin check on the real gate PE with the
// real home's engines (prod rules, module features, FLOSS or strx, the
// corpus index, the chaff build with STATICBENCH_GATE_CHAFF=1) and no
// result cache. It runs only under `make gate`.
func TestGateOpenEngines(t *testing.T) {
	g := realGate(t)
	eng, _, done := g.engines(t, false)
	defer done()
	got := firstPaintP95(t, 40, g.file, func() tui.Options { return g.options(t, eng) })
	t.Logf("GATE open→first paint, engines running: p95 %v", got)
	assertMargin(t, "GateOpenEngines", got, openMargin, openBudget)
}
