package corpus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/guard"
	"staticbench/internal/index"
	"staticbench/internal/inflight"
	"staticbench/internal/memgate"
)

// Defaults for Options.
const (
	DefaultBatchSize  = 5000 // samples per write transaction
	DefaultFlushEvery = 10 * time.Second
)

// ErrInterrupted: the run was cancelled. Everything up to the last committed
// batch is recorded and the generation is left open, so rerunning resumes.
var ErrInterrupted = errors.New("corpus: ingest interrupted; rerun to resume")

// Options tunes Ingest. The zero value is the production configuration.
type Options struct {
	Workers int // hash workers; default runtime.NumCPU()
	// BatchSize is how many results one write transaction commits.
	BatchSize int
	// FlushEvery commits a partial batch after this long, so a slow corpus
	// loses at most this much work to a crash.
	FlushEvery time.Duration
	// DryRun walks only: it counts what a real run would hash and skip,
	// without hashing, storing or writing anything.
	DryRun bool
	Now    func() time.Time
	Warn   func(string)
	// Progress is called on the writer goroutine after each commit.
	Progress func(Stats)
	// Dirs, when set, is the corpus's DirMemo from earlier walks: a
	// directory unchanged since is trusted without a stat of each of its
	// files (the watched-folder sweep). nil walks and stats everything.
	Dirs *DirMemo
	// Pool sniffs each file's format in a supervised scan worker
	// (a *worker.Pool): a file that crashes or hangs
	// it is that file's error, and the run goes on. nil sniffs here.
	Pool Sniffer
}

// Sniffer sniffs a file's format somewhere other than this process
// (internal/worker's Pool; an interface, so corpus need not import the
// engines).
type Sniffer interface {
	Sniff(ctx context.Context, path string) (evidence.FormatInfo, error)
	// Check fails when no worker can be started, before any file is
	// recorded as failing.
	Check(ctx context.Context) error
}

func (o *Options) defaults() {
	if o.Workers <= 0 {
		// Every CPU, the efficiency cores too: hashing 2,342 files
		// (692 MB) ran 379 to 400 samples/s with 12 workers (the build
		// machine's performance cores) and 431 to 440 with all 16
		// (macOS 27.2.1, Nov 30 2026).
		o.Workers = runtime.NumCPU()
	}
	if o.BatchSize <= 0 {
		o.BatchSize = DefaultBatchSize
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = DefaultFlushEvery
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Warn == nil {
		o.Warn = func(string) {}
	}
}

// Stats summarise an ingest run.
type Stats struct {
	Corpus    string         `json:"corpus"`
	Gen       int64          `json:"gen,omitempty"`
	Resumed   bool           `json:"resumed,omitempty"`
	DryRun    bool           `json:"dry_run,omitempty"`
	Finished  bool           `json:"finished"`
	Walked    int            `json:"walked"`    // files, symlinks and specials seen
	Unchanged int            `json:"unchanged"` // skipped by size+mtime from an earlier run
	ToHash    int            `json:"to_hash"`   // dry run: files a real run would hash
	New       int            `json:"new"`       // bytes never seen in any corpus
	Known     int            `json:"known"`     // bytes already registered by another corpus
	Dup       int            `json:"dup"`       // bytes already in this corpus at another path
	Skipped   int            `json:"skipped"`
	Errors    int            `json:"errors"`
	Cloned    int            `json:"cloned"`
	Copied    int            `json:"copied"`
	Bytes     int64          `json:"bytes"`  // hashed
	PerOS     map[string]int `json:"per_os"` // goodware memberships added per OS dir
	// Deleted counts known paths the walk no longer found; a dry run only
	// counts them. Pruned is what the removal pass dropped for deleted and
	// changed files (memberships, orphan samples and their store files).
	Deleted      int              `json:"deleted"`
	Pruned       index.PruneStats `json:"pruned"`
	StoreDeleted int              `json:"store_deleted,omitempty"`
	Warnings     int              `json:"warnings"`
	// Reformatted counts known samples whose row this ingest's sniff
	// corrected (format, arch or bits).
	Reformatted int           `json:"reformatted,omitempty"`
	Elapsed     time.Duration `json:"elapsed_ns"`
}

// Rate is registered samples (new, known and dup) per second.
func (s Stats) Rate() float64 {
	if s.Elapsed <= 0 {
		return 0
	}
	return float64(s.New+s.Known+s.Dup) / s.Elapsed.Seconds()
}

// result is one item's outcome, sent from a worker to the writer.
type result struct {
	item
	sample index.Sample
	put    PutResult
}

// Ingest walks corpus name, hashes and stores new files, and registers them
// in db under one generation.
// Cancelling ctx stops after the batch being written and returns
// ErrInterrupted with the stats so far.
func Ingest(ctx context.Context, db *index.DB, paths config.Paths, name string, opts Options) (st Stats, err error) {
	opts.defaults()
	start := opts.Now()
	st = Stats{Corpus: name, DryRun: opts.DryRun, PerOS: map[string]int{}}
	var warnings atomic.Int64 // the walker warns while the writer owns st
	warn := func(s string) { warnings.Add(1); opts.Warn(s) }
	defer func() { st.Warnings = int(warnings.Load()) }()

	if name == OpenedName {
		return st, fmt.Errorf("corpus: %q holds files opened one at a time and has no folder to walk", name)
	}
	c, err := db.Corpus(ctx, name)
	if err != nil {
		return st, err
	}
	if opts.DryRun {
		ws, err := walk(ctx, db, c, opts.Dirs, warn, nil)
		st.Walked, st.Unchanged, st.ToHash = ws.walked, ws.unchanged, ws.toHash
		st.Skipped = ws.walked - ws.unchanged - ws.toHash
		st.PerOS = ws.osDirs
		if err == nil {
			st.Deleted = len(ws.deleted)
		}
		st.Elapsed = opts.Now().Sub(start)
		return st, wrapCancel(ctx, err)
	}
	store, err := OpenStore(paths.Store)
	if err != nil {
		return st, err
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		st.Gen, st.Resumed, err = tx.BeginGeneration(ctx, "ingest "+name, opts.Now())
		return err
	})
	if err != nil {
		return st, err
	}

	if opts.Pool != nil && !opts.DryRun {
		if err := opts.Pool.Check(ctx); err != nil {
			return st, err // the worker's trouble, not every file's
		}
	}
	// A file an earlier ingest died on (its in-flight marker) is recorded
	// skipped as crashed before the walk, which then passes it by while
	// its size and mtime stay the same.
	if err := recordCrashed(ctx, db, paths.Cache, c, warn); err != nil {
		return st, err
	}
	marks, err := inflight.Open(paths.Cache, inflightCmd)
	if err != nil {
		return st, err
	}

	// The pipeline runs under its own context so a write error can stop it.
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	items := make(chan item, 4*opts.Workers)
	results := make(chan result, 4*opts.Workers)
	var ws walkStats
	var walkErr error
	go func() {
		defer close(items)
		ws, walkErr = walk(pctx, db, c, opts.Dirs, warn, items)
	}()
	var wg sync.WaitGroup
	// The memory gate: hashing and storing a file maps it
	// and keeps little heap, so a file weighs the gate's base alone and it
	// is the heap's growth that holds a worker back when something else
	// (a parse, a fault) has used the room.
	gate := memgate.New(0, nil)
	for w := range opts.Workers {
		wg.Go(func() {
			for it := range items {
				if !gate.Acquire(pctx, memgate.Estimate(0)) {
					continue // cancelled: the path is left for the next run
				}
				if it.status == "" {
					if err := marks.Set(w, c.Name, it.rel, strconv.FormatInt(it.size, 10), strconv.FormatInt(it.mtimeNS, 10)); err != nil {
						warn("ingest: in-flight marker: " + err.Error())
					}
				}
				r, ok := guardedProcess(pctx, store, opts.Pool, it)
				marks.Clear(w)
				gate.Release(memgate.Estimate(0))
				if ok {
					results <- r
				}
			}
		})
	}
	go func() { wg.Wait(); close(results) }()

	writeErr := writeResults(ctx, db, c, st.Gen, opts, results, &st)
	if writeErr != nil {
		stop()
		for range results { //nolint:revive // drain so workers exit
		}
	}
	st.Walked, st.Unchanged = ws.walked, ws.unchanged
	st.Elapsed = opts.Now().Sub(start)
	if writeErr != nil {
		return st, writeErr
	}
	if err := wrapCancel(ctx, walkErr); err != nil {
		return st, err
	}
	// The walk completed, so a known path it did not see was deleted. The
	// removal pass drops memberships no path explains any more (deleted
	// files, and files that now hold other bytes), and the recompute covers
	// the keys their postings carried along with any a cancelled analyze
	// left queued.
	deleted := ws.deleted
	st.Deleted = len(deleted)
	var orphans []evidence.BufferID
	err = db.Write(ctx, func(tx *index.Tx) error {
		var err error
		st.Pruned, orphans, err = tx.PruneCorpus(ctx, c, deleted)
		if err != nil {
			return err
		}
		if _, err := tx.RecomputeDirty(ctx, st.Gen); err != nil {
			return err
		}
		return tx.FinishGeneration(ctx, st.Gen, opts.Now())
	})
	if err != nil {
		return st, wrapCancel(ctx, err)
	}
	// Index rows are committed first, so a crash here leaves unreferenced
	// store files (reused by Put if the bytes come back), never rows
	// without bytes. A failed delete is a warning.
	for _, sha := range orphans {
		switch err := os.Remove(store.Path(sha)); {
		case err == nil:
			st.StoreDeleted++
		case !errors.Is(err, fs.ErrNotExist):
			warn(err.Error())
		}
		h := sha.String()
		_ = os.RemoveAll(filepath.Join(paths.Cache, h[:2], h))
	}
	st.Finished = true
	st.Elapsed = opts.Now().Sub(start)
	return st, nil
}

func wrapCancel(ctx context.Context, err error) error {
	if ctx.Err() != nil && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return ErrInterrupted
	}
	return err
}

// guardedProcess is process whose panic on the file's bytes is the
// file's error, retried by the next ingest.
func guardedProcess(ctx context.Context, store *Store, pool Sniffer, it item) (r result, ok bool) {
	err := guard.Call("ingest", func() error {
		if processHook != nil {
			processHook(it.rel)
		}
		r, ok = process(ctx, store, pool, it)
		return nil
	})
	if err != nil {
		return result{item: item{rel: it.rel, abs: it.abs, size: it.size, mtimeNS: it.mtimeNS, os: it.os, status: index.StatusError, detail: err.Error()}}, true
	}
	return r, ok
}

// processHook, when set by a test, runs inside guardedProcess's guard.
var processHook func(rel string)

// process hashes, sniffs and stores one file. ok is false when the work was
// cancelled part-way, so the path is left for the next run.
func process(ctx context.Context, store *Store, pool Sniffer, it item) (result, bool) {
	r := result{item: it}
	if it.status != "" {
		return r, true
	}
	if ctx.Err() != nil {
		return r, false
	}
	fail := func(status, detail string) (result, bool) {
		r.status, r.detail = status, detail
		return r, true
	}
	data, closeFn, err := buffer.Map(it.abs)
	switch {
	case errors.Is(err, buffer.ErrSymlink):
		return fail(index.StatusSkipped, SkipSymlink)
	case errors.Is(err, buffer.ErrNotRegular):
		return fail(index.StatusSkipped, SkipNotRegular)
	case err != nil:
		return fail(index.StatusError, err.Error())
	}
	defer func() { _ = closeFn() }()
	if len(data) == 0 {
		return fail(index.StatusSkipped, SkipEmpty)
	}
	d, err := buffer.ComputeDigests(ctx, data, true)
	if ctx.Err() != nil {
		return r, false
	}
	if err != nil {
		return fail(index.StatusError, err.Error())
	}
	var fi evidence.FormatInfo
	if pool != nil {
		// The worker opens the file again: the check below holds it to
		// the bytes hashed here.
		if fi, err = pool.Sniff(ctx, it.abs); err != nil {
			if ctx.Err() != nil {
				return r, false
			}
			return fail(index.StatusError, err.Error())
		}
	} else if err := buffer.Guard(func() { fi = format.Sniff(data) }); err != nil {
		return fail(index.StatusError, err.Error())
	}
	// The bytes must be the ones the walker saw, or the source_file row would
	// describe a different file than the sample it points at.
	if now, err := os.Lstat(it.abs); err != nil || now.Size() != int64(len(data)) ||
		now.Size() != it.size || now.ModTime().UnixNano() != it.mtimeNS {
		return fail(index.StatusError, "changed during ingest")
	}
	put, err := store.Put(it.abs, data, d.SHA256)
	if err != nil {
		return fail(index.StatusError, err.Error())
	}
	r.status, r.put = index.StatusOK, put
	r.sample = index.Sample{
		SHA256: d.SHA256, MD5: d.MD5[:], SHA1: d.SHA1[:], TLSH: d.TLSH,
		Size: int64(len(data)), Format: fi.Format, Arch: fi.Arch, Bits: fi.Bits,
		FirstSeen: time.Unix(0, it.mtimeNS).Unix(),
	}
	return r, true
}

// writeResults is the single writer: it commits results in batches of
// opts.BatchSize, or whatever has arrived after opts.FlushEvery. Batches
// commit even after ctx is cancelled, so an interrupted run keeps all the
// work its workers finished.
func writeResults(ctx context.Context, db *index.DB, c index.Corpus, gen int64, opts Options, results <-chan result, st *Stats) error {
	wctx := context.WithoutCancel(ctx)
	var batch []result // grown as results come: an unchanged corpus sends none
	tick := time.NewTicker(opts.FlushEvery)
	defer tick.Stop()
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		next := *st
		next.PerOS = clonePerOS(st.PerOS)
		err := db.Write(wctx, func(tx *index.Tx) error {
			for i := range batch {
				if err := writeOne(wctx, tx, c, gen, &batch[i], &next); err != nil {
					return fmt.Errorf("corpus: recording %s: %w", batch[i].rel, err)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		*st = next
		batch = batch[:0]
		if opts.Progress != nil {
			opts.Progress(*st)
		}
		return nil
	}
	for {
		select {
		case r, ok := <-results:
			if !ok {
				return flush()
			}
			batch = append(batch, r)
			if len(batch) >= opts.BatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-tick.C:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

func clonePerOS(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func writeOne(ctx context.Context, tx *index.Tx, c index.Corpus, gen int64, r *result, st *Stats) error {
	sf := index.SourceFile{CorpusID: c.ID, Path: r.rel, Size: r.size, MtimeNS: r.mtimeNS, Status: r.status, Detail: r.detail}
	switch r.status {
	case index.StatusOK:
		r.sample.IngestedGen = gen
		id, inserted, err := tx.InsertSample(ctx, r.sample)
		if err != nil {
			return err
		}
		if !inserted {
			// Bytes known already: this sniff may know their format
			// better than the one that made the row (index.SetSampleFormat).
			changed, err := tx.SetSampleFormat(ctx, id, evidence.FormatInfo{Format: r.sample.Format, Arch: r.sample.Arch, Bits: r.sample.Bits})
			if err != nil {
				return err
			}
			if changed {
				st.Reformatted++
			}
		}
		added, err := tx.AddMembership(ctx, c.ID, id, r.rel, r.os)
		if err != nil {
			return err
		}
		switch {
		case inserted:
			st.New++
		case added:
			st.Known++
		default:
			st.Dup++
		}
		if added && r.os != "" {
			st.PerOS[r.os]++
		}
		switch r.put {
		case Cloned:
			st.Cloned++
		case Copied:
			st.Copied++
		}
		st.Bytes += r.sample.Size
		sf.SampleID = id
	case index.StatusSkipped:
		st.Skipped++
	default:
		st.Errors++
	}
	return tx.UpsertSourceFile(ctx, sf)
}
