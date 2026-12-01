package bench

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// gateIndexEnv names a copy of a real index.db (never the live home's).
// Unset, the real-index tests skip, so `make check`
// never reads one.
const gateIndexEnv = "STATICBENCH_GATE_INDEX"

// TestRVSTOR009PrevalenceColdRealIndex is "Prevalence for 2,000 evidence
// keys: 50 ms" on a real index whose pages are not in memory, as on the
// first open after a reboot or once the OS has dropped the file's pages.
// Each run clones the copy (APFS clonefile: a new file has no cached
// pages) and asks prevalence for 20 real samples' own keys, the first
// time. On the R2 copy (7.8 GiB, 18.2 M keys) one serial query takes
// p95 270 ms and at most 437 ms; split into 16 concurrent chunks it takes
// 42 ms. The synthetic budget test
// (TestBudgetPrevalence2000Keys) is 10,000 samples and always warm.
func TestRVSTOR009PrevalenceColdRealIndex(t *testing.T) {
	budgetTest(t)
	src := os.Getenv(gateIndexEnv)
	if src == "" {
		t.Skip("set " + gateIndexEnv + " to a copy of a real index.db")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the cold clone is APFS clonefile")
	}
	home, _ := os.UserHomeDir()
	if abs, _ := filepath.Abs(src); filepath.Dir(abs) == filepath.Join(home, ".staticbench") {
		t.Fatalf("%s is the live home's index: use a copy", src)
	}
	// The clone has to be on the copy's volume.
	dst := filepath.Join(filepath.Dir(src), "rv-stor-009-cold.db")
	_ = os.Remove(dst)
	if err := clonefile(src, dst, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(dst + s)
		}
	})
	sets := gatePicks(t, src).Prevalence
	ctx := context.Background()
	db, err := index.Open(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ds := make([]time.Duration, 0, len(sets))
	for _, keys := range sets {
		s := time.Now()
		if _, err := db.Prevalence(ctx, keys); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(s))
	}
	assertBudget(t, "PrevalenceColdRealIndex", percentile95(ds), 50*time.Millisecond)
}

// percentile95 is the 95th percentile of ds, as p95 takes it.
func percentile95(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[(len(s)*95+99)/100-1]
}

// realKeySets reads n samples' own keys (at most 2,000 each, samples
// with at least 500) from a copy of a real index, read only.
func realKeySets(t *testing.T, path string, n int) [][]string {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var maxID int64
	if err := db.QueryRow(`SELECT max(id) FROM sample`).Scan(&maxID); err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for i := 0; len(out) < n && i < 50*n; i++ {
		sid := 1 + (maxID*int64(i*7919+13))/int64(50*n)%maxID
		rows, err := db.Query(`SELECT ek.key FROM posting p JOIN evidence_key ek ON ek.id = p.key_id WHERE p.sample_id = ? LIMIT 2000`, sid)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		_ = rows.Close()
		if len(keys) >= 500 {
			out = append(out, keys)
		}
	}
	return out
}

// gateKeysEnv names a picks file (tools/storeproto pick's JSON) made from
// a copy of the index before migration 0007: in the lean schema a key one
// sample carries is a hash (a lone row), so a sample's own keys can no
// longer be read back from the index, and an open asks for all of them.
// Unset, the keys are read from the copy itself (its keys only).
const gateKeysEnv = "STATICBENCH_GATE_KEYS"

// keyPicks is tools/storeproto's picks.json.
type keyPicks struct {
	Prevalence [][]string `json:"prevalence"`
	Pivot500   []string   `json:"pivot500"`
	PivotHuge  []string   `json:"pivot_huge"`
}

func gatePicks(t *testing.T, src string) keyPicks {
	t.Helper()
	if p := os.Getenv(gateKeysEnv); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var k keyPicks
		if err := json.Unmarshal(b, &k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	k := keyPicks{Prevalence: realKeySets(t, src, 20)}
	db, err := sql.Open("sqlite3", "file:"+src+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	q := func(query string) []string {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	k.Pivot500 = q(`SELECT ek.key FROM prevalence pr JOIN evidence_key ek ON ek.id = pr.key_id
		WHERE pr.mal_files + pr.good_files BETWEEN 480 AND 520 ORDER BY pr.key_id % 9973, pr.key_id LIMIT 20`)
	k.PivotHuge = q(`SELECT ek.key FROM prevalence pr JOIN evidence_key ek ON ek.id = pr.key_id
		ORDER BY pr.mal_files + pr.good_files DESC LIMIT 20`)
	return k
}

// coldIndex clones the gate copy (APFS clonefile: the new file has no
// pages in memory) and opens the clone, which the test removes.
func coldIndex(t *testing.T, name string) (*index.DB, string) {
	t.Helper()
	budgetTest(t)
	src := os.Getenv(gateIndexEnv)
	if src == "" {
		t.Skip("set " + gateIndexEnv + " to a copy of a real index.db")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the cold clone is APFS clonefile")
	}
	home, _ := os.UserHomeDir()
	if abs, _ := filepath.Abs(src); filepath.Dir(abs) == filepath.Join(home, ".staticbench") {
		t.Fatalf("%s is the live home's index: use a copy", src)
	}
	dst := filepath.Join(filepath.Dir(src), name+".db")
	for _, s := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(dst + s)
	}
	if err := clonefile(src, dst, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(src + "-wal"); err == nil {
		if err := clonefile(src+"-wal", dst+"-wal", 0); err != nil {
			t.Fatal(err)
		}
	}
	db, err := index.Open(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		for _, s := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(dst + s)
		}
	})
	return db, src
}

// TestRVTEST006PivotColdRealIndex is "Pivot list of 500 samples: 100 ms"
// on a real index whose pages are not in memory: 20 keys carried by
// about 500 samples and the 20 carried by the most, each the first pivot
// on a fresh clone (R2 measured p95 77 ms
// and 50 ms on today's schema).
func TestRVTEST006PivotColdRealIndex(t *testing.T) {
	budgetTest(t)
	_, src := coldIndex(t, "rv-test-006-probe")
	picks := gatePicks(t, src)
	ctx := context.Background()
	for name, keys := range map[string][]string{"PivotColdRealIndex500": picks.Pivot500, "PivotColdRealIndexLargest": picks.PivotHuge} {
		if len(keys) == 0 {
			t.Fatalf("%s: no keys picked", name)
		}
		var ds []time.Duration
		for i, k := range keys {
			db, _ := coldIndex(t, fmt.Sprintf("rv-test-006-pivot-%d", i))
			s := time.Now()
			res, err := db.Pivot(ctx, k, index.PivotOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(s))
			if res.Total == 0 {
				t.Errorf("%s: %s has no samples", name, k)
			}
		}
		assertBudget(t, name, percentile95(ds), 100*time.Millisecond)
	}
}

// TestRVTEST006ReopenColdRealIndex is "Reopen a previously analyzed
// sample: 300 ms" with the real adapters, the result cache warm and the
// real index cold: what a reopen pays once the OS has dropped the
// index's pages (after a reboot, the first open also loads the rule set,
// which "Open 2 MB PE" budgets): the cache replay and every indexed key's
// prevalence (it took 270–440 ms on
// main before the fix). The sample is STATICBENCH_GATE_FILE (mapped
// read-only where it lies, never run), or the bench's generated PE.
func TestRVTEST006ReopenColdRealIndex(t *testing.T) {
	budgetTest(t)
	_, _ = coldIndex(t, "rv-test-006-probe")
	path := os.Getenv(gateFileEnv)
	if path == "" {
		path = samplePath(t)
	}
	router, err := adapters.Default(budgetRuleSets(t), moduleOutput(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	cache := engine.NewResultCache(filepath.Join(t.TempDir(), "cache"))
	warm, _ := coldIndex(t, "rv-test-006-warm")
	sched, p, ui, _ := pipelineOn(t, router, cache, warm)
	if _, err := analyzeOpen(sched, p, ui, path); err != nil {
		t.Fatal(err)
	}
	var ds []time.Duration
	keys := 0
	for i := range 10 {
		db, _ := coldIndex(t, fmt.Sprintf("rv-test-006-reopen-%d", i))
		sched, p, ui, _ := pipelineOn(t, router, cache, db)
		s := time.Now()
		st, err := analyzeOpen(sched, p, ui, path)
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(s))
		for _, s := range st.Statuses() {
			if s.Slot != adapters.SlotCapa && !s.Cached && s.Err == nil {
				t.Errorf("%s was not replayed from the cache", s.Slot)
			}
		}
		keys = 0
		for _, e := range st.Kind(evidence.KindFeature) {
			keys++
			if !e.Resolved {
				t.Fatalf("%s has no prevalence", e.Key)
			}
		}
	}
	t.Logf("%d feature keys resolved per reopen", keys)
	assertBudget(t, "ReopenColdRealIndex", percentile95(ds), 300*time.Millisecond)
}
