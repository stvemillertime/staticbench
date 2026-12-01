package bench

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/index"
)

// Corpus-remove fixture: a large corpus and a small one,
// half of whose samples the large one also holds, with a source_file row
// for every membership. The gate removed 2,044 samples from an index of
// about 830,000 such rows; this is about half that scale.
const (
	rmBig    = 200_000
	rmSmall  = 2_000
	rmShared = 1_000
)

func removeIndex(tb testing.TB) *index.DB {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(tb.TempDir(), "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	sha := func(i int) [32]byte {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(i)) //nolint:gosec // i ≥ 0
		return sha256.Sum256(b[:])
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		big, err := tx.AddCorpus(ctx, index.Corpus{Name: "big", Polarity: index.Good, Root: "/g", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		small, err := tx.AddCorpus(ctx, index.Corpus{Name: "small", Polarity: index.Mal, Root: "/m", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		member := func(cid int64, i int) error {
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha(i), Size: 1, IngestedGen: 1})
			if err != nil {
				return err
			}
			if err := tx.AddMember(ctx, cid, sid, "", ""); err != nil {
				return err
			}
			return tx.UpsertSourceFile(ctx, index.SourceFile{CorpusID: cid, Path: fmt.Sprintf("d/%08d.bin", i), Size: 1, SampleID: sid, Status: index.StatusOK})
		}
		for i := range rmBig {
			if err := member(big, i); err != nil {
				return err
			}
		}
		// The small corpus: rmShared samples the big one also holds, the
		// rest its own.
		for i := range rmSmall {
			j := i
			if i >= rmShared {
				j = rmBig + i
			}
			if err := member(small, j); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db
}

var errRollback = errors.New("rollback")

// removeSmall removes the small corpus in a transaction that is rolled
// back, so it can repeat.
func removeSmall(db *index.DB) (index.RemoveStats, error) {
	ctx := context.Background()
	var st index.RemoveStats
	err := db.Write(ctx, func(tx *index.Tx) error {
		c, err := tx.CorpusByName(ctx, "small")
		if err != nil {
			return err
		}
		gen, _, err := tx.BeginGeneration(ctx, "corpus remove small", time.Unix(0, 0))
		if err != nil {
			return err
		}
		if st, _, err = tx.RemoveCorpus(ctx, c, gen); err != nil {
			return err
		}
		return errRollback
	})
	if errors.Is(err, errRollback) {
		err = nil
	}
	return st, err
}

// BenchmarkCorpusRemove removes a 2,000-sample corpus from an index of
// about 400,000 membership and source_file rows.
func BenchmarkCorpusRemove(b *testing.B) {
	db := removeIndex(b)
	for b.Loop() {
		if _, err := removeSmall(db); err != nil {
			b.Fatal(err)
		}
	}
}

// TestBudgetCorpusRemove: without indexes on sample_id, each orphan's
// foreign-key checks scanned corpus_member and source_file, and the gate's
// 2,044-sample removal took 2 minutes.
func TestBudgetCorpusRemove(t *testing.T) {
	budgetTest(t)
	db := removeIndex(t)
	st, err := removeSmall(db)
	if err != nil {
		t.Fatal(err)
	}
	if st.Members != rmSmall || st.Orphans != rmSmall-rmShared || st.Shared != rmShared || st.SourceFiles != rmSmall {
		t.Fatalf("remove stats %+v", st)
	}
	d := p95(t, 5, func() error { _, err := removeSmall(db); return err })
	assertBudget(t, "CorpusRemove", d, time.Second)
}
