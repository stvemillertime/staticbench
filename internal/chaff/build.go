package chaff

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/strx"
)

// Source is one goodware file for the build.
type Source struct {
	SHA256 evidence.BufferID
	Path   string   // where its bytes are (the store copy)
	OS     []string // OS directories it was found under; may be empty
}

// Sources lists the goodware samples in the index with their store paths:
// those of the named goodware corpora, or of every goodware corpus.
func Sources(ctx context.Context, db *index.DB, store *corpus.Store, corpora ...string) ([]Source, error) {
	good, err := db.GoodSamples(ctx, corpora...)
	if err != nil {
		return nil, err
	}
	out := make([]Source, len(good))
	for i, g := range good {
		out[i] = Source{SHA256: g.SHA256, Path: store.Path(g.SHA256), OS: g.OS}
	}
	return out, nil
}

// Options tune BuildExact. Zero values are the defaults.
type Options struct {
	// MemBudget bounds the build's buffers: the counters before they
	// spill and the workers' per-file key sets (default 1 GiB). Run the
	// build under MemoryLimit(MemBudget).
	MemBudget int64
	// Workers extract strings in parallel (default GOMAXPROCS).
	Workers int
	// MinLen is the minimum string length (default strx.DefaultMinLen).
	MinLen int
	// Progress, if set, is called after each file from the build goroutine.
	Progress func(done, total int)

	fileKeys int // tests: per-file key buffer, to force spilling
}

// SourceError is a goodware file the build could not read. The build goes
// on without it.
type SourceError struct {
	Source Source
	Err    error
}

// Stats describe a finished build.
type Stats struct {
	Files    int    // goodware files read
	Bytes    int64  // bytes scanned
	Strings  uint64 // strings extracted, before per-file deduplication
	Keys     uint64 // distinct keys written (raw and normalized)
	Runs     int    // run files spilled
	OS       []string
	Overflow []string // OS directories folded into OtherOS
	Failed   []SourceError
	// ExactSplits projects the exact tier split
	// at several min-df values, from the exact keys' df histogram.
	// It is set once the exact merge is done, even when the build then
	// fails its budget.
	ExactSplits []ExactSplit
}

// DefaultMemBudget is Options.MemBudget's default.
const DefaultMemBudget = 1 << 30

// osBits assigns each OS directory a mask bit, in name order. Past MaxOS,
// the first MaxOS-1 keep their own bits and the rest share the last bit,
// named OtherOS.
func osBits(sources []Source) (names []string, bit map[string]uint64, overflow []string) {
	for _, s := range sources {
		names = append(names, s.OS...)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > MaxOS {
		overflow = slices.Clone(names[MaxOS-1:])
		names = append(names[:MaxOS-1:MaxOS-1], OtherOS)
	}
	bit = map[string]uint64{}
	for i, n := range names {
		bit[n] = 1 << uint(i)
	}
	for _, n := range overflow {
		bit[n] = 1 << (MaxOS - 1)
	}
	return names, bit, overflow
}

// fileMsg is what a worker sends the counting goroutine: chunks of one
// file's distinct keys, then a final message with its totals.
type fileMsg struct {
	src          int
	exact, ngram []uint64 // distinct keys (a chunk, for a file that spilled)
	done         bool     // the file's last message
	ngramCounted bool     // done: the file's windows were counted
	strings      uint64
	bytes        int64
	err          error // done: the file could not be read; nothing was sent
	fatal        error // the worker failed writing its runs: abort the build
}

// worker extracts strings and deduplicates keys, one file at a time.
type worker struct {
	minLen       int
	exact, ngram *fileSet
	keys, wins   []uint64 // per-string scratch
}

func newWorker(dir string, minLen, exactKeys, ngramKeys int) (*worker, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	return &worker{minLen: minLen, exact: newFileSet(dir, "x", exactKeys), ngram: newFileSet(dir, "g", ngramKeys)}, nil
}

// file reads one file and sends its distinct exact keys and, with n > 0,
// its distinct window keys. send reports false when the build is stopping.
func (w *worker) file(ctx context.Context, i int, path string, n int, send func(fileMsg) bool) {
	w.exact.reset()
	w.ngram.reset()
	done := fileMsg{src: i, done: true, ngramCounted: n > 0}
	data, closeFn, err := buffer.Map(path)
	if err != nil {
		done.err = err
		send(done)
		return
	}
	defer func() { _ = closeFn() }()
	done.bytes = int64(len(data))
	var addErr error
	err = strx.Extract(ctx, data, strx.Options{MinLen: w.minLen, Unicode: true}, func(b strx.Batch) error {
		for j := range b.Strings {
			v := b.Strings[j].Value
			w.keys = Keys(v, w.keys[:0])
			for _, k := range w.keys {
				if addErr = w.exact.add(k); addErr != nil {
					return addErr
				}
			}
			if n > 0 {
				w.wins = ngramKeys(v, n, w.wins[:0])
				for _, k := range w.wins {
					if addErr = w.ngram.add(k); addErr != nil {
						return addErr
					}
				}
			}
		}
		done.strings += uint64(len(b.Strings))
		return nil
	})
	switch {
	case addErr != nil:
		send(fileMsg{src: i, fatal: addErr})
		return
	case err != nil:
		done.err = err
		send(done)
		return
	}
	if !w.exact.spilled() && !w.ngram.spilled() {
		done.exact, done.ngram = w.exact.take(), w.ngram.take()
		send(done)
		return
	}
	stopped := errors.New("stopped")
	stream := func(fs *fileSet, ngram bool) error {
		if !fs.spilled() {
			m := fileMsg{src: i}
			if ngram {
				m.ngram = fs.take()
			} else {
				m.exact = fs.take()
			}
			if !send(m) {
				return stopped
			}
			return nil
		}
		return fs.emit(func(chunk []uint64) error {
			m := fileMsg{src: i}
			if ngram {
				m.ngram = chunk
			} else {
				m.exact = chunk
			}
			if !send(m) {
				return stopped
			}
			return nil
		})
	}
	if err := stream(w.exact, false); err != nil {
		if err != stopped { //nolint:errorlint // our own sentinel
			send(fileMsg{src: i, fatal: err})
		}
		return
	}
	if err := stream(w.ngram, true); err != nil {
		if err != stopped { //nolint:errorlint // our own sentinel
			send(fileMsg{src: i, fatal: err})
		}
		return
	}
	send(done)
}

// passResult is the goodware pass's counters, ready to merge.
type passResult struct {
	exact, ngram *counter // ngram is nil without an n-gram tier
	osNames      []string
	ngramFiles   int // files whose windows were counted
}

// memSplit divides MemBudget. Three quarters
// go to buffers; the last quarter is headroom for the runtime, strx's
// per-batch strings and the per-shard fuse construction (the large
// TestBudgetChaffMem profile measured about 180 MiB of it at 1 GiB). Of the
// buffers, half go to the counters (with an n-gram tier, a quarter of that
// to exact keys, since windows outnumber strings by about the mean string
// length) and half to the workers' per-file key sets (a quarter of a
// worker's share to exact keys, three quarters to windows). A worker's keys
// can be held twice, by its current file and by a message in flight, so a
// set of b bytes buffers b/16 8-byte keys.
func memSplit(mem int64, workers int, ngram bool) (exactCounter, ngramCounter int64, exactKeys, ngramKeys int) {
	buffers := mem / 4 * 3
	counters := buffers / 2
	perWorker := (buffers - counters) / int64(workers)
	if !ngram {
		return counters, 0, int(perWorker / 16), 0
	}
	exactCounter = counters / 4
	return exactCounter, counters - exactCounter, int(perWorker / 4 / 16), int(perWorker * 3 / 4 / 16)
}

// pass reads every source once, counting exact keys and, with n > 0,
// n-gram windows (sources in excluded OS directories only are left out of
// the windows). Run files go under tmp.
func pass(ctx context.Context, sources []Source, opts Options, n int, excluded func(Source) bool, tmp string, st *Stats) (*passResult, error) {
	if opts.MemBudget <= 0 {
		opts.MemBudget = DefaultMemBudget
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
	}
	if opts.MinLen <= 0 {
		opts.MinLen = strx.DefaultMinLen
	}
	names, bit, overflow := osBits(sources)
	st.OS, st.Overflow = names, overflow
	pr := &passResult{osNames: names}
	exMem, ngMem, exKeys, ngKeys := memSplit(opts.MemBudget, opts.Workers, n > 0)
	if opts.fileKeys > 0 {
		exKeys, ngKeys = opts.fileKeys, opts.fileKeys
	}
	for _, d := range []string{"exact", "ngram", "workers"} {
		if err := os.Mkdir(filepath.Join(tmp, d), 0o700); err != nil {
			return nil, err
		}
	}
	pr.exact = newCounter(filepath.Join(tmp, "exact"), exMem)
	if n > 0 {
		pr.ngram = newCounter(filepath.Join(tmp, "ngram"), ngMem)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int)
	results := make(chan fileMsg, opts.Workers)
	send := func(m fileMsg) bool {
		select {
		case results <- m:
			return true
		case <-ctx.Done():
			return false
		}
	}
	workers := make([]*worker, opts.Workers)
	for i := range workers {
		w, err := newWorker(filepath.Join(tmp, "workers", fmt.Sprintf("w%03d", i)), opts.MinLen, exKeys, ngKeys)
		if err != nil {
			return nil, err
		}
		workers[i] = w
	}
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Go(func() {
			for i := range jobs {
				fn := n
				if n > 0 && excluded(sources[i]) {
					fn = 0
				}
				w.file(ctx, i, sources[i].Path, fn, send)
			}
		})
	}
	go func() {
		defer close(jobs)
		for i := range sources {
			select {
			case jobs <- i:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	var buildErr error
	done := 0
	for m := range results {
		if buildErr != nil {
			continue // drain
		}
		src := sources[m.src]
		var mask uint64
		for _, o := range src.OS {
			mask |= bit[o]
		}
		switch {
		case m.fatal != nil:
			buildErr = m.fatal
		case !m.done || m.err == nil:
			if len(m.exact) > 0 {
				buildErr = pr.exact.add(m.exact, mask)
			}
			if buildErr == nil && len(m.ngram) > 0 {
				buildErr = pr.ngram.add(m.ngram, 0)
			}
		}
		if buildErr == nil && m.done {
			done++
			switch {
			case m.err != nil && ctx.Err() != nil:
				buildErr = ctx.Err()
			case m.err != nil:
				st.Failed = append(st.Failed, SourceError{Source: src, Err: m.err})
			default:
				st.Files++
				st.Bytes += m.bytes
				st.Strings += m.strings
				if m.ngramCounted {
					pr.ngramFiles++
				}
			}
			if opts.Progress != nil {
				opts.Progress(done, len(sources))
			}
		}
		if buildErr != nil {
			cancel()
		}
	}
	if buildErr == nil {
		buildErr = ctx.Err()
	}
	if buildErr != nil {
		return nil, buildErr
	}
	st.Runs = pr.exact.nruns()
	if pr.ngram != nil {
		st.Runs += pr.ngram.nruns()
	}
	return pr, nil
}

// mergeExact merges the exact counter into a keep file of records at path
// and returns the df histogram and the key count.
func mergeExact(c *counter, path string) (dfHist, uint64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, 0, err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	var hist dfHist
	var n uint64
	var b [recSize]byte
	err = c.finish(func(r rec) error {
		hist.add(r.n)
		n++
		putRec(&b, r)
		_, err := w.Write(b[:])
		return err
	})
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return hist, n, err
}

// splitOut is what writeSplit wrote.
type splitOut struct {
	Common, Rare      uint64
	SSTSize, RareSize int64 // RareSize 0 when no rare.fuse was written
}

// writeSplit streams the keep file's records into a strings.sst at sst
// (df ≥ T, with counts and OS bits) and, when T ≥ 2, a rare.fuse at rare
// (df < T, keys only). common and rareKeys are the expected counts, which
// size the fuse shards.
func writeSplit(keep string, t int, sst, rare string, common, rareKeys uint64, files uint64, osNames []string) (out splitOut, err error) {
	w, err := newSSTWriter(sst, common)
	if err != nil {
		return out, err
	}
	var rw *fuseFileWriter
	if t >= 2 {
		if rw, err = newFuseFileWriter(rare, rareMagic, rareVersion, rareKeys); err != nil {
			w.abort()
			return out, err
		}
	}
	err = readRecs(keep, func(r rec) error {
		if int(r.n) >= t {
			w.add(r.key, r.mask, r.n)
			return w.err
		}
		if rw == nil {
			return fmt.Errorf("chaff: key with df %d below T %d and no rare tier", r.n, t)
		}
		rw.add(r.key)
		return rw.fw.err
	})
	if err != nil {
		w.abort()
		if rw != nil {
			rw.abort()
		}
		return out, err
	}
	out.Common = w.n
	if err := w.finish(files, osNames); err != nil {
		if rw != nil {
			rw.abort()
		}
		return out, err
	}
	if out.SSTSize, err = fileSize(sst); err != nil {
		return out, err
	}
	if rw != nil {
		if out.RareSize, out.Rare, err = rw.finish(0, uint32(t), files); err != nil { //nolint:gosec // t ≤ max df + 1
			return out, err
		}
	}
	return out, nil
}

// mergeExactPass merges the exact counter into a keep file under tmp and
// records the key count and the split projections in st.
func mergeExactPass(pr *passResult, tmp string, st *Stats) (keep string, hist dfHist, err error) {
	keep = filepath.Join(tmp, "exact.keep")
	hist, nkeys, err := mergeExact(pr.exact, keep)
	if err != nil {
		return "", nil, err
	}
	st.Keys = nkeys
	st.ExactSplits = exactSplits(hist, pr.osNames)
	return keep, hist, nil
}

// BuildExact runs the goodware string pass and writes the whole exact tier,
// unsplit, to out (strings.sst): every string strx finds (Unicode on) of MinLen+ characters,
// raw and normalized, with the number of goodware files holding it and the
// OS directories they came from. Run files go to a temporary directory
// beside out and are removed. A file that cannot be read is reported in
// Stats.Failed and skipped; cancellation and write errors abort the build
// and leave no output.
func BuildExact(ctx context.Context, sources []Source, out string, opts Options) (st Stats, err error) {
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".chaff-runs-*")
	if err != nil {
		return st, err
	}
	defer func() {
		if rerr := os.RemoveAll(tmp); rerr != nil && err == nil {
			err = rerr
		}
	}()
	pr, err := pass(ctx, sources, opts, 0, nil, tmp, &st)
	if err != nil {
		return st, err
	}
	keep, _, err := mergeExactPass(pr, tmp, &st)
	if err != nil {
		return st, err
	}
	_, err = writeSplit(keep, 1, out, "", st.Keys, 0, uint64(st.Files), pr.osNames) //nolint:gosec // a count
	return st, err
}

// MemoryLimit is the Go runtime memory limit (debug.SetMemoryLimit) for a
// build with MemBudget mem. The build's buffers take three quarters of mem
// (memSplit), so the limit only makes the GC collect before garbage takes
// the heap past the budget; without it the heap grows to twice the live
// data.
func MemoryLimit(mem int64) int64 {
	if mem <= 0 {
		mem = DefaultMemBudget
	}
	return mem + 32<<20
}
