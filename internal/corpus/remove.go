package corpus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/index"
)

// maxProblems bounds how many store errors a removal reports.
const maxProblems = 20

// RemoveOptions configure Remove.
type RemoveOptions struct {
	DryRun    bool // count only: the transaction is rolled back and no file is touched
	KeepStore bool // leave the orphans' store files in place
	Now       func() time.Time
}

// RemoveStats summarise a corpus removal.
type RemoveStats struct {
	Corpus   string         `json:"corpus"`
	Polarity index.Polarity `json:"polarity"`
	Root     string         `json:"root"`
	DryRun   bool           `json:"dry_run"`
	Gen      int64          `json:"gen,omitempty"`
	index.RemoveStats
	StoreDeleted int      `json:"store_deleted"` // orphan store files removed
	StoreMissing int      `json:"store_missing"` // orphans with no store file
	StoreKept    bool     `json:"store_kept"`
	StoreErrors  []string `json:"store_errors,omitempty"`
}

var errDryRun = errors.New("corpus: dry run")

// Remove unregisters a corpus: its
// memberships and walked paths go, samples no other corpus holds are
// deleted with their store files, and prevalence is recomputed. Nothing
// under the corpus root is read or touched. The index changes commit
// before any store file is deleted, so a crash leaves at worst unreferenced
// store files, never index rows without bytes.
func Remove(ctx context.Context, db *index.DB, paths config.Paths, name string, opts RemoveOptions) (RemoveStats, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	st := RemoveStats{Corpus: name, DryRun: opts.DryRun, StoreKept: opts.KeepStore}
	var orphans []string
	err := db.Write(ctx, func(tx *index.Tx) error {
		c, err := tx.CorpusByName(ctx, name)
		if err != nil {
			return err
		}
		st.Polarity, st.Root = c.Polarity, c.Root
		gen, _, err := tx.BeginGeneration(ctx, "corpus remove "+name, opts.Now())
		if err != nil {
			return err
		}
		rs, shas, err := tx.RemoveCorpus(ctx, c, gen)
		if err != nil {
			return err
		}
		st.RemoveStats = rs
		if opts.DryRun {
			return errDryRun
		}
		st.Gen = gen
		orphans = make([]string, len(shas))
		store := Store{root: paths.Store}
		for i, sha := range shas {
			orphans[i] = store.Path(sha)
		}
		return tx.FinishGeneration(ctx, gen, opts.Now())
	})
	if errors.Is(err, errDryRun) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if opts.KeepStore {
		return st, nil
	}
	for _, p := range orphans {
		if err := ctx.Err(); err != nil {
			return st, fmt.Errorf("corpus: remove %s: store cleanup interrupted after %d files: %w", name, st.StoreDeleted, err)
		}
		switch err := os.Remove(p); {
		case err == nil:
			st.StoreDeleted++
		case errors.Is(err, fs.ErrNotExist):
			st.StoreMissing++
		default:
			if len(st.StoreErrors) < maxProblems {
				st.StoreErrors = append(st.StoreErrors, err.Error())
			}
		}
	}
	return st, nil
}
