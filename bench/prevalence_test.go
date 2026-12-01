package bench

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// Prevalence fixture size: enough rows that every lookup goes through real
// B-tree depth, small enough to build in about a second.
const (
	prevSamples   = 10_000
	prevKeys      = 20_000
	prevPerSample = 10
	prevLookup    = 2_000
)

// prevalenceIndex builds a synthetic index (80% malware, 20%
// goodware), posts random keys, recomputes, and returns 2,000 lookup keys of
// which 10% are not indexed.
func prevalenceIndex(tb testing.TB) (*index.DB, []string) {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(tb.TempDir(), "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	rng := rand.New(rand.NewPCG(1, 2))
	keys := make([]string, prevKeys)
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
		kids := make([]int64, prevKeys)
		for i := range kids {
			k, err := evidence.FeatureKey("pe.imphash", fmt.Sprintf("%032x", i))
			if err != nil {
				return err
			}
			keys[i] = k.String()
			if kids[i], err = tx.EnsureKey(ctx, k, "bench", eng); err != nil {
				return err
			}
		}
		for i := range prevSamples {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(i))
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256(b[:]), Size: 1, IngestedGen: 1})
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
			for range prevPerSample {
				if err := tx.Post(ctx, kids[rng.IntN(prevKeys)], sid); err != nil {
					return err
				}
			}
		}
		return tx.RecomputeAll(ctx, 1)
	})
	if err != nil {
		tb.Fatal(err)
	}
	lookup := make([]string, prevLookup)
	for i := range lookup {
		if i%10 == 0 {
			lookup[i] = fmt.Sprintf("feature:pe.imphash=missing%d", i)
		} else {
			lookup[i] = keys[rng.IntN(prevKeys)]
		}
	}
	return db, lookup
}

// BenchmarkPrevalence2000Keys is the "Prevalence for 2,000 evidence keys"
// budget: one batched query, 50 ms p95.
func BenchmarkPrevalence2000Keys(b *testing.B) {
	db, lookup := prevalenceIndex(b)
	ctx := context.Background()
	for b.Loop() {
		if _, err := db.Prevalence(ctx, lookup); err != nil {
			b.Fatal(err)
		}
	}
}

func TestBudgetPrevalence2000Keys(t *testing.T) {
	budgetTest(t)
	db, lookup := prevalenceIndex(t)
	ctx := context.Background()
	got, err := db.Prevalence(ctx, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < prevLookup/2 {
		t.Fatalf("only %d of %d keys have prevalence", len(got), prevLookup)
	}
	d := p95(t, 50, func() error {
		_, err := db.Prevalence(ctx, lookup)
		return err
	})
	assertBudget(t, "Prevalence2000Keys", d, 50*time.Millisecond)
}

// BenchmarkRecomputeAll20kKeys guards the recompute query plan: an earlier
// correlated-subquery form took 45 s on this fixture.
func BenchmarkRecomputeAll20kKeys(b *testing.B) {
	db, _ := prevalenceIndex(b)
	ctx := context.Background()
	for b.Loop() {
		if err := db.Write(ctx, func(tx *index.Tx) error { return tx.RecomputeAll(ctx, 2) }); err != nil {
			b.Fatal(err)
		}
	}
}
