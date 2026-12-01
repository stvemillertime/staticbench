package corpus

import (
	"context"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"staticbench/internal/index"
)

// HealthReport is the health of every corpus: the
// index's counts (index.DB.CorpusHealth) with the store checked, so a
// sample whose bytes are gone is counted. Nothing is written anywhere.
type HealthReport struct {
	Corpora []index.CorpusHealth `json:"corpora"`
	Samples int                  `json:"samples"` // distinct samples the corpora hold
	// Multi are the samples more than one corpus holds.
	Multi int `json:"multi_corpus"`
	// Missing are the samples whose bytes the store lacks (or holds at
	// another size than the index says).
	Missing int           `json:"missing"`
	Elapsed time.Duration `json:"elapsed_ns"`
}

// HealthOptions tunes Health.
type HealthOptions struct {
	// Slots are the engine slots a sample must have a finished run of to
	// count as analyzed (analyze.EngineNames).
	Slots []string
	// Workers stat the store at once (default: one per CPU, at most 4).
	Workers int
}

// Health counts the health of every corpus. It reads the index and stats
// one store file per sample: seconds on a large home, so it runs off the
// UI goroutine (a job in the app). ctx cancels it.
func Health(ctx context.Context, db *index.DB, store *Store, opts HealthOptions) (HealthReport, error) {
	start := time.Now()
	var r HealthReport
	cs, err := db.CorpusHealth(ctx, opts.Slots)
	if err != nil {
		return r, err
	}
	r.Corpora = cs
	if r.Multi, err = db.MultiCorpus(ctx); err != nil {
		return r, err
	}
	blobs, err := db.SampleBlobs(ctx)
	if err != nil {
		return r, err
	}
	r.Samples = len(blobs)
	missing, err := missingBlobs(ctx, store, blobs, opts.Workers)
	if err != nil {
		return r, err
	}
	r.Missing = len(missing)
	if len(missing) > 0 {
		per, err := db.CorporaOf(ctx, missing)
		if err != nil {
			return r, err
		}
		for i := range r.Corpora {
			r.Corpora[i].Missing = per[r.Corpora[i].ID]
		}
	}
	r.Elapsed = time.Since(start)
	return r, nil
}

// missingBlobs stats each sample's store file and returns the ids of
// those that are not there, are not regular files, or are not the size
// the index has.
func missingBlobs(ctx context.Context, store *Store, blobs []index.SampleBlob, workers int) (map[int64]bool, error) {
	if workers <= 0 {
		workers = min(runtime.NumCPU(), 4) // more contend in the kernel: 3.4 s at 4, 4.8 s at 16 over 588k files
	}
	var next atomic.Int64
	var mu sync.Mutex
	out := map[int64]bool{}
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				i := int(next.Add(1) - 1)
				if i >= len(blobs) || ctx.Err() != nil {
					return
				}
				b := blobs[i]
				if fi, err := os.Lstat(store.Path(b.SHA256)); err != nil || !fi.Mode().IsRegular() || fi.Size() != b.Size {
					mu.Lock()
					out[b.ID] = true
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return out, ctx.Err()
}
