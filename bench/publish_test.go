package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/publish"
	"staticbench/internal/ruleprof"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// The publish budgets. Promotion step 4 indexes the new rule across
// both corpora. Without the incremental pass that is `corpus reindex prod`: adding a
// rule changes the set's compiled hash, so every sample is scanned again
// with every prod rule. IndexRule posts the gating test's hits and moves
// the runs to the new config without a scan, so it must
// cost a small fraction of a reindex and stay small projected to the
// reference corpus (400,000 samples). The fallback (the rule scanned on
// its own) is measured beside it. The library's load (off the UI
// goroutine) and its keystrokes (16 ms) are budgeted over large prod sets.

// publishLibraryBudget is the library's load: 1,000 published rules with
// their test files, read and git-logged off the UI goroutine.
const publishLibraryBudget = 1 * time.Second

// publishIndexBudget is the index step of a promotion from the gating
// test's hits, projected to 400,000 samples.
const publishIndexBudget = 10 * time.Second

const benchMarkerRule = `rule Bench_Published {
  strings:
    $m = "sbgen-bench-marker"
  condition:
    is_pe and $m
}
`

// publishHome is an ingested, analyzed home over n 1 MiB PEs (half with
// the marker) and m small unknown files, with one published rule.
func publishHome(t *testing.T, n, m int) (config.Paths, *index.DB, *corpus.Store, *engine.RuleSets) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	src := t.TempDir()
	for _, d := range []string{"mal", "good"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(i int, data []byte, mal bool) {
		d := "good"
		if mal {
			d = "mal"
		}
		if err := os.WriteFile(filepath.Join(src, d, fmt.Sprintf("f%05d", i)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		var opts []gen.Option
		if i%2 == 0 {
			opts = append(opts, gen.Section(".rdata", []byte("sbgen-bench-marker\x00")))
		}
		write(i, gen.SizedPE(1<<20, uint64(i+1), opts...), i < n/2)
	}
	for i := range m {
		write(n+i, gen.Random(4096, uint64(2_000_000+i)), i%2 == 0)
	}
	for _, c := range []struct {
		name string
		pol  index.Polarity
		dir  string
	}{{"malware", index.Mal, "mal"}, {"goodware", index.Good, "good"}} {
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(src, c.dir), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "old.yar"), []byte("rule Old_One { strings: $a = \"krnl32.dll\" condition: $a }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(rs.Close)
	if _, err := reindex(t, db, paths, rs); err != nil {
		t.Fatal(err)
	}
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	return paths, db, st, rs
}

func reindex(t *testing.T, db *index.DB, paths config.Paths, rs *engine.RuleSets) (analyze.Stats, error) {
	t.Helper()
	specs, err := analyze.Engines([]string{analyze.SlotYara}, rs, nil)
	if err != nil {
		return analyze.Stats{}, err
	}
	return analyze.Run(context.Background(), db, paths, analyze.Options{Engines: specs, RuleSets: rs})
}

// TestBudgetPublishIndex: indexing a published rule from the gating
// test's hits, against scanning it again on its own and against a full
// reindex, over 96 generated 1 MiB PEs and 2,000 small files.
func TestBudgetPublishIndex(t *testing.T) {
	budgetTest(t)
	const n, m = 96, 2000
	paths, db, st, rs := publishHome(t, n, m)
	ctx := context.Background()
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if err := os.WriteFile(filepath.Join(prod, "bench.yar"), []byte(benchMarkerRule), 0o600); err != nil {
		t.Fatal(err)
	}
	// The gating test's hits: the rule over both corpora (not timed; the
	// test is TestBudgetWizardRuleTest's).
	c, err := rulesets.CompileText(rulesets.DraftsName, rulesets.DefaultPrelude, benchMarkerRule)
	if err != nil {
		t.Fatal(err)
	}
	set := scan.FromCompiled(c, rulesets.PoolOptions{})
	plan, err := scan.PlanCorpora(ctx, db, set.Guard, scan.PlanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(ctx, set, plan, scan.Options{Store: st}, nil)
	set.Pool.Close() // destroys c's rules
	if err != nil {
		t.Fatal(err)
	}
	rr := res.Rule("Bench_Published")
	hits := append(append([]int64{}, rr.Mal...), rr.Good...)
	ts, err := db.ScanTargets(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	covered := map[int64]bool{}
	for _, tg := range ts {
		covered[tg.ID] = true
	}

	start := time.Now()
	ix, err := analyze.IndexRule(ctx, db, analyze.RuleIndexOptions{RuleSets: rs, Store: st, Rule: "Bench_Published", Covered: covered, Hits: hits})
	reuse := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if ix.Scanned != 0 || ix.Posted != n/2 || !ix.Indexed || ix.Relabeled != n+m {
		t.Fatalf("reuse: %+v", ix)
	}
	start = time.Now()
	ix, err = analyze.IndexRule(ctx, db, analyze.RuleIndexOptions{RuleSets: rs, Store: st, Rule: "Bench_Published"})
	rescan := time.Since(start)
	if err != nil || ix.Scanned != n+m || ix.Matched != n/2 {
		t.Fatalf("rescan: %v %+v", err, ix)
	}
	// What publishing cost before: a full reindex after the set changed.
	if err := os.WriteFile(filepath.Join(prod, "zz.yar"), []byte("rule Z_Other { condition: false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	ast, err := reindex(t, db, paths, rs)
	full := time.Since(start)
	if err != nil || ast.Runs[analyze.SlotYara].Pending != n+m {
		t.Fatalf("reindex: %v pending %d", err, ast.Runs[analyze.SlotYara].Pending)
	}
	files := n + m
	proj := time.Duration(float64(reuse) * 400_000 / float64(files))
	t.Logf("index on publish over %d files: reused hits %v, rescan alone %v, full reindex %v (x%.0f); reuse projected to 400,000 samples: %v",
		files, reuse.Round(time.Microsecond), rescan.Round(time.Microsecond), full.Round(time.Millisecond), float64(full)/float64(reuse), proj.Round(time.Millisecond))
	assertBudget(t, "PublishIndexProjected", proj, publishIndexBudget)
	if full < 5*reuse {
		t.Errorf("reusing the test's hits (%v) is not 5x cheaper than a reindex (%v)", reuse, full)
	}
}

// TestBudgetLibraryLoad: the library over 1,000 published rules with test
// files, all committed.
func TestBudgetLibraryLoad(t *testing.T) {
	budgetTest(t)
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	ctx := context.Background()
	dir := t.TempDir()
	prod := filepath.Join(dir, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	const rules = 1000
	var files []string
	for i := range rules {
		sub := fmt.Sprintf("grp%02d", i%40)
		name := fmt.Sprintf("MAL_Bench_%04d", i)
		body := fmt.Sprintf("rule %s {\n  meta:\n    version = 1\n    ttp = \"T%04d\"\n  strings:\n    $a = \"bench-%04d-marker\"\n  condition:\n    is_pe and $a\n}\n", name, 1000+i%30, i)
		rel := sub + "/" + name
		if err := os.MkdirAll(filepath.Join(prod, sub), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prod, rel+".yar"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		spec := ruletest.Spec{Goals: []string{"fp_files == 0"}, Match: []ruletest.Ref{{SHA256: strings.Repeat("ab", 32)}}}
		b, _ := spec.Encode(name)
		if err := os.WriteFile(filepath.Join(prod, rel+ruletest.TestSuffix), b, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, rel+".yar", rel+ruletest.TestSuffix)
	}
	if _, err := rulesets.Commit(ctx, prod, "bench: 1,000 rules", files...); err != nil {
		t.Fatal(err)
	}
	h := &publish.Home{Rulesets: dir, Cache: t.TempDir()}
	got := p95(t, 10, func() error {
		lib, err := h.Library(ctx)
		if err == nil && len(lib.Entries) != rules {
			err = fmt.Errorf("%d entries", len(lib.Entries))
		}
		return err
	})
	assertBudget(t, "LibraryLoad1000", got, publishLibraryBudget)
}

// benchPublisher serves a large library to the TUI.
type benchPublisher struct{ lib *publish.Library }

func (b *benchPublisher) Promote(context.Context, publish.Request, func(tea.Msg)) (*publish.Result, error) {
	return nil, publish.ErrBlocked
}
func (b *benchPublisher) Disable(context.Context, string) (*publish.SwitchResult, error) {
	return &publish.SwitchResult{}, nil
}

func (b *benchPublisher) Enable(context.Context, string, uint64, func(tea.Msg)) (*publish.SwitchResult, error) {
	return &publish.SwitchResult{}, nil
}

func (b *benchPublisher) DiscardDraft(string) (*publish.Discarded, error) { return nil, nil }
func (b *benchPublisher) RestoreDraft(*publish.Discarded) error           { return nil }

func (b *benchPublisher) Prelude() string { return rulesets.DefaultPrelude }
func (b *benchPublisher) Import(context.Context, publish.ImportRequest) (*publish.ImportReport, error) {
	return &publish.ImportReport{}, nil
}

func (b *benchPublisher) Save(context.Context, publish.SaveRequest) (*publish.SavedVersion, error) {
	return &publish.SavedVersion{}, nil
}

func (b *benchPublisher) TestText(context.Context, string, uint64, func(tea.Msg)) (*ruletest.Report, error) {
	return &ruletest.Report{}, nil
}

func (b *benchPublisher) RuleSpec(string) (ruletest.Spec, error) { return ruletest.Spec{}, nil }

func (b *benchPublisher) Unpublish(context.Context, string) (*publish.UnpublishResult, error) {
	return &publish.UnpublishResult{}, nil
}
func (b *benchPublisher) Library(context.Context) (*publish.Library, error) { return b.lib, nil }
func (b *benchPublisher) TestAll(context.Context, publish.TestAllRequest, func(tea.Msg)) (*ruletest.Report, error) {
	return &ruletest.Report{}, nil
}

func (b *benchPublisher) Profile(context.Context, publish.ProfileRequest, func(tea.Msg)) (*ruleprof.Report, error) {
	return &ruleprof.Report{}, nil
}

var (
	keyShiftL = key('L', "L", 0)
	keyLowerL = key('l', "l", 0)
)

// TestBudgetLibraryKeystrokes: the Library view over 2,000 published
// rules: j, ] l (every row regrouped) and a reload landing (L).
func TestBudgetLibraryKeystrokes(t *testing.T) {
	budgetTest(t)
	lib := &publish.Library{}
	for i := range 2000 {
		lib.Entries = append(lib.Entries, publish.Entry{Rule: fmt.Sprintf("MAL_Bench_%04d", i),
			TTP: []string{fmt.Sprintf("T%04d", 1000+i%30), "T1027"}, Version: "1",
			Key: fmt.Sprintf("yara:prod/MAL_Bench_%04d", i), State: publish.StatePass, HasPrev: true,
			Prev: evidence.Prevalence{MalFiles: i}, Match: []ruletest.Ref{{SHA256: strings.Repeat("ab", 32)}}})
	}
	s := openedAppsAt(t, []string{pePath(t)}, tui.Options{Publish: &benchPublisher{lib: lib}})
	_, c := s.App.Update(keyShiftL)
	drainCmd(s, c)
	_ = s.App.View()
	if v := s.App.LibraryView(); v == nil || v.Rows() < 2000 {
		t.Fatal("the library did not open")
	}
	got := p95(t, 500, func() error { s.App.Update(keyDown); _ = s.App.View(); return nil })
	assertBudget(t, "KeystrokeLibraryScroll", got, keystrokeBudget)
	got = p95(t, 200, func() error { s.App.Update(keyRB); s.App.Update(keyLowerL); _ = s.App.View(); return nil })
	assertBudget(t, "KeystrokeLibraryGroup", got, keystrokeBudget)
	got = p95(t, 100, func() error {
		_, c := s.App.Update(keyShiftL)
		drainCmd(s, c)
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "LibraryReloadLanding", got, keystrokeBudget)
}
