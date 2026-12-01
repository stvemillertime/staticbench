package bench

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/index"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// finderBudget: the finder re-runs as
// samples are added or removed in under 2 s for N ≤ 20 across the
// ~100,000 files in both corpora. It is held for a run that reads every
// sample for the first time, which is the slowest one: a re-run has the
// extracts of the samples it kept.
const finderBudget = 2 * time.Second

const (
	fndSamples = 100_000 // files in both corpora
	fndMembers = 20
	fndCode    = 1 << 20 // generated code in each member
	fndData    = 1 << 20 // and data: 2 MB files
	fndShared  = 300     // keys every member carries
	fndOwn     = 600     // and keys of its own
	fndCommon  = 20_000  // corpus files carrying each of the common keys
)

// finderWorld is an index of 100,000 samples (80% malware, 20%
// goodware) with a cluster of 20 builds of 2 MB among the malware, their
// bytes in a store directory. Each build carries 900 keys: 600 of its
// own and 300 the cluster shares, of which 50 are also on 20,000 goodware
// files and 50 on 20,000 other malware files.
func finderWorld(tb testing.TB) (*index.DB, func(evidence.BufferID) string, []evidence.BufferID, gen.ClusterInfo) {
	tb.Helper()
	ctx := context.Background()
	dir := tb.TempDir()
	db, err := index.Open(ctx, filepath.Join(dir, "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	c := gen.Cluster(fndMembers, fndCode, fndData, 31)
	path := func(id evidence.BufferID) string { return filepath.Join(dir, "store", id.String()) }
	if err := os.MkdirAll(filepath.Join(dir, "store"), 0o700); err != nil {
		tb.Fatal(err)
	}
	ids := make([]evidence.BufferID, fndMembers)
	for i, d := range c.Members {
		ids[i] = sha256.Sum256(d)
		if err := os.WriteFile(path(ids[i]), d, 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		eng, err := tx.EnsureEngine(ctx, "bench", "1")
		if err != nil {
			return err
		}
		key := func(kind string, i int) (int64, error) {
			k, err := evidence.FeatureKey("sb.pe.sections.sha256", fmt.Sprintf("%s%060x", kind, i))
			if err != nil {
				return 0, err
			}
			return tx.EnsureKey(ctx, k, "bench", eng)
		}
		shared := make([]int64, fndShared)
		for i := range shared {
			if shared[i], err = key("5a4d", i); err != nil {
				return err
			}
		}
		for i := range fndSamples - fndMembers {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(i)) //nolint:gosec // i ≥ 0
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256(b[:]), Size: 4096, Format: "pe", IngestedGen: 1})
			if err != nil {
				return err
			}
			cid := mal
			if i%5 == 0 {
				cid = good
			}
			if err := tx.AddMember(ctx, cid, sid, "", ""); err != nil {
				return err
			}
			// The first 50 shared keys sit on 20,000 goodware files, the
			// next 50 on 20,000 other malware files.
			if i%5 == 0 || i%4 == 1 {
				lo := 0
				if cid == mal {
					lo = 50
				}
				if cid == good || i/4 < fndCommon {
					for _, k := range shared[lo : lo+50] {
						if err := tx.Post(ctx, k, sid); err != nil {
							return err
						}
					}
				}
			}
		}
		for m, id := range ids {
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: id, Size: int64(len(c.Members[m])), Format: "pe", IngestedGen: 1})
			if err != nil {
				return err
			}
			if err := tx.AddMember(ctx, mal, sid, "", ""); err != nil {
				return err
			}
			for _, k := range shared {
				if err := tx.Post(ctx, k, sid); err != nil {
					return err
				}
			}
			for j := range fndOwn {
				k, err := key("0b0b", m<<16|j)
				if err != nil {
					return err
				}
				if err := tx.Post(ctx, k, sid); err != nil {
					return err
				}
			}
		}
		return tx.RecomputeAll(ctx, 1)
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db, path, ids, c
}

// TestBudgetFinder20: a commonality run over 20 builds of 2 MB against
// an index of 100,000 samples, as the Common view's tea.Cmd makes it:
// reading every sample for the first time, and again after one sample
// left and came back.
func TestBudgetFinder20(t *testing.T) {
	budgetTest(t)
	ctx := context.Background()
	db, path, ids, c := finderWorld(t)

	// The first run of a selection: every sample mapped, parsed,
	// normalized and hashed.
	var res *finder.Result
	cold := p95(t, 10, func() error {
		var cache tui.ExtractCache
		r, missing, err := tui.FinderRun(ctx, db, path, &cache, ids, nil)
		if err == nil && missing != 0 {
			err = fmt.Errorf("%d samples could not be read", missing)
		}
		res = r
		return err
	})
	if res.N != fndMembers || res.Keys != fndShared {
		t.Fatalf("run: %d members, %d keys in common", res.N, res.Keys)
	}
	rows := res.Rows()
	if len(rows) == 0 || rows[0].Kind != finder.KindString || rows[0].Cover != fndMembers {
		t.Fatalf("%d rows; the first is %+v", len(rows), rows[0])
	}
	// What the index knows: the 50 keys goodware carries are dropped, and
	// the keys only the cluster has rank above the 50 that 20,000 other
	// malware files carry.
	if res.Dropped.Goodware != 50 {
		t.Errorf("%d keys dropped for goodware, want 50", res.Dropped.Goodware)
	}
	own, generic := 0.0, 0.0
	for i := range res.Items {
		it := &res.Items[i]
		if it.Kind != finder.KindFeature {
			continue
		}
		if it.Good != 0 {
			t.Errorf("key row %s has %d goodware files", it.Key, it.Good)
		}
		if it.Mal == fndMembers {
			own = it.Score
		} else {
			generic = max(generic, it.Score)
		}
	}
	if own == 0 || generic >= own {
		t.Errorf("the cluster's own keys score %.2f, a key 20,000 other malware files carry %.2f", own, generic)
	}
	found := false
	for i := range rows {
		found = found || rows[i].Kind == finder.KindString && rows[i].Text == c.String
	}
	if !found {
		t.Errorf("the planted string is not among the %d rows", len(rows))
	}
	t.Logf("%d strings, %d n-grams and %d keys in common; %d rows", res.Strings, res.Grams, res.Keys, len(rows))
	assertBudget(t, "Commonality finder, 20 samples of 2 MB, first run (every sample read)", cold, finderBudget)

	// A re-run as the selection changes: one sample out, then back in,
	// with the extracts kept.
	var cache tui.ExtractCache
	if _, _, err := tui.FinderRun(ctx, db, path, &cache, ids, nil); err != nil {
		t.Fatal(err)
	}
	i := 0
	warm := p95(t, 40, func() error {
		i++
		sel := ids
		if i%2 == 0 {
			sel = ids[:fndMembers-1]
		}
		_, _, err := tui.FinderRun(ctx, db, path, &cache, sel, nil)
		return err
	})
	assertBudget(t, "Commonality finder, 20 samples of 2 MB, re-run after the selection changed", warm, finderBudget)
}
