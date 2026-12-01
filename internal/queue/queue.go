// Package queue triages a folder's files in the background
// (the Queue page and `staticbench queue`): it walks the folder, opens
// each file read-only (mmap) and runs it through the screenless triage
// (internal/triage) with a few files at a time, and sends one row per
// file as it finishes: its format, its top prod hits, its rarest
// evidence and whether the index already has its bytes.
//
// The queue only reads. Nothing is ingested, added to a corpus, stored,
// carted or put in the recent files: a row is a file of the folder,
// and opening one is the ordinary open. The engines' per-sample result
// cache is written as an open writes it, so a row opened later is quick.
//
// A file that cannot be triaged is a row with the reason, never a hang:
// an empty file, a file over MaxSize, a named pipe, a socket or a
// device (never opened), a link (never followed, as buffer.Open never
// follows one), a broken link, a file that cannot be read.
package queue

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/guard"
	"staticbench/internal/index"
	"staticbench/internal/memgate"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/session"
	"staticbench/internal/triage"
	"staticbench/internal/worker"
)

// Index is the index's lookup of known samples (*index.DB).
type Index interface {
	KnownSamples(ctx context.Context, shas []evidence.BufferID) (map[evidence.BufferID]index.KnownSample, error)
}

// Defaults of Options.
const (
	// DefaultMaxFiles caps the files one queue lists: the walk stops
	// there and says so.
	DefaultMaxFiles = 50000
	// DefaultMaxSize is the largest file triaged: buffer's provisional
	// threshold, past which even an open hashes in the background.
	DefaultMaxSize = buffer.ProvisionalThreshold
	// DefaultEvery is how often rows are sent.
	DefaultEvery = 100 * time.Millisecond
	// batchMax sends a batch early when it is this long.
	batchMax = 256
)

// DefaultWorkers is how many files are triaged at once: half the CPUs,
// 1 to 6, so the open tabs and the screen keep the rest.
func DefaultWorkers() int { return min(max(runtime.NumCPU()/2, 1), 6) }

// Options narrow a run.
type Options struct {
	Workers  int   // files at once; 0: DefaultWorkers
	MaxFiles int   // 0: DefaultMaxFiles
	MaxSize  int64 // 0: DefaultMaxSize
	// MemBudget is what the files triaged at once may cost, by their
	// estimate and by the heap's growth (internal/memgate); 0:
	// DefaultMemBudget.
	MemBudget int64
	Every     time.Duration
	// Triage narrows each file's run (the slots, the code steps).
	Triage triage.Options
	// Chaff says a chaff filter is loaded, so Row.Kept is a count.
	Chaff bool
	// HitSet is the rule set whose matches are the hits ("prod").
	HitSet string
}

// DefaultMemBudget is Options.MemBudget's default.
const DefaultMemBudget = memgate.DefaultBudget

// Batch is rows that finished, sent together.
type Batch struct {
	Rows []qrow.Row
	// Found is the files the walk has found so far, Sent the rows sent
	// so far with these.
	Found, Sent int
	// Walked says the walk is over, so Found is the total; Truncated
	// that it stopped at MaxFiles.
	Walked, Truncated bool
}

type job struct {
	seq       int
	path, rel string
	d         fs.DirEntry
	row       *qrow.Row // made by the walk: no file to open
}

// Run walks root and triages its files with r, in name order, and calls
// emit with the rows as they finish, from one goroutine, the last batch
// with Walked set. It returns once every row is sent, or ctx is done
// (then without the rows in flight). idx may be nil: no row is known.
// Run only fails when root is not a folder it can read.
func Run(ctx context.Context, r *triage.Runner, idx Index, root string, opt Options, emit func(Batch)) error {
	if opt.Workers <= 0 {
		opt.Workers = DefaultWorkers()
	}
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = DefaultMaxFiles
	}
	if opt.MaxSize <= 0 {
		opt.MaxSize = DefaultMaxSize
	}
	if opt.Every <= 0 {
		opt.Every = DefaultEvery
	}
	if opt.HitSet == "" {
		opt.HitSet = "prod"
	}
	if opt.MemBudget <= 0 {
		opt.MemBudget = DefaultMemBudget
	}
	abs, err := Root(root)
	if err != nil {
		return err
	}

	jobs := make(chan job, opt.Workers*4) // the walk waits for the workers: memory stays flat
	rows := make(chan qrow.Row, opt.Workers*4)
	var found atomic.Int64
	var truncated atomic.Bool
	wctx, stopWalk := context.WithCancel(ctx)
	defer stopWalk()
	go func() {
		defer close(jobs)
		walk(wctx, abs, opt.MaxFiles, &found, &truncated, jobs)
	}()
	gate := memgate.New(opt.MemBudget, nil)
	var wg sync.WaitGroup
	for range opt.Workers {
		wg.Go(func() {
			for j := range jobs {
				row, ok := guardedTriage(wctx, r, gate, j, opt)
				if !ok {
					continue // cancelled
				}
				select {
				case rows <- row:
				case <-wctx.Done():
				}
			}
		})
	}
	go func() { wg.Wait(); close(rows) }()

	tick := time.NewTicker(opt.Every)
	defer tick.Stop()
	var pend []qrow.Row
	sent := 0
	flush := func(last bool) {
		if len(pend) == 0 && !last {
			return
		}
		known(ctx, idx, pend)
		sent += len(pend)
		emit(Batch{Rows: pend, Found: int(found.Load()), Sent: sent, Walked: last, Truncated: last && truncated.Load()})
		pend = nil
	}
	for {
		select {
		case row, ok := <-rows:
			if !ok {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				flush(true)
				return nil
			}
			pend = append(pend, row)
			if len(pend) >= batchMax {
				flush(false)
			}
		case <-tick.C:
			flush(false)
		case <-ctx.Done():
			stopWalk()
			for range rows { // the workers end at their next check
			}
			return ctx.Err()
		}
	}
}

// Root is root as the queue walks it: absolute, a link to a folder
// resolved. It fails when root is not a folder.
func Root(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs) // a link to a folder is the folder
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a folder", root)
	}
	return abs, nil
}

// walk sends every entry under root that is not a folder, in name order,
// up to max of them. A folder it cannot read is a row of its own.
func walk(ctx context.Context, root string, max int, found *atomic.Int64, truncated *atomic.Bool, jobs chan<- job) {
	seq := 0
	send := func(j job) bool {
		j.seq = seq
		seq++
		found.Add(1)
		select {
		case jobs <- j:
			return true
		case <-ctx.Done():
			return false
		}
	}
	stop := errors.New("stop")
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return stop
		}
		rel := relOf(root, p)
		if err != nil {
			if p == root {
				return stop
			}
			// A folder that cannot be listed (permissions): a row says so.
			r := &qrow.Row{Path: p, Rel: rel + "/", Mode: "folder", State: qrow.Failed, Reason: "folder not readable: " + errText(err)}
			if !send(job{path: p, rel: rel, row: r}) {
				return stop
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if seq >= max {
			truncated.Store(true)
			return stop
		}
		if !send(job{path: p, rel: rel, d: d}) {
			return stop
		}
		return nil
	})
}

func relOf(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(rel)
}

// errText is an error without the path os puts in front of it (the row
// shows the path).
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + pe.Err.Error()
	}
	return err.Error()
}

// modeName names a file type that is not a regular file.
func modeName(m fs.FileMode) string {
	switch {
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m&fs.ModeSocket != 0:
		return "socket"
	case m&fs.ModeDevice != 0:
		return "device"
	case m&fs.ModeIrregular != 0:
		return "irregular file"
	}
	return "special file"
}

// guardedTriage is triageOne whose panic outside the triage itself (a
// stat, an open) is the row's failure, not the worker's end.
func guardedTriage(ctx context.Context, r *triage.Runner, gate *memgate.Gate, j job, opt Options) (row qrow.Row, ok bool) {
	err := guard.Call("queue", func() error {
		row, ok = triageOne(ctx, r, gate, j, opt)
		return nil
	})
	if err != nil {
		return qrow.Row{Seq: j.seq, Path: j.path, Rel: j.rel, Kept: -1, State: qrow.Failed, Reason: err.Error()}, true
	}
	return row, ok
}

// triageOne makes j's row. ok is false when ctx ended first.
func triageOne(ctx context.Context, r *triage.Runner, gate *memgate.Gate, j job, opt Options) (row qrow.Row, ok bool) {
	if j.row != nil {
		row = *j.row
		row.Seq = j.seq
		return row, true
	}
	row = qrow.Row{Seq: j.seq, Path: j.path, Rel: j.rel, Kept: -1}
	fi, err := j.d.Info()
	if err != nil {
		row.State, row.Reason = qrow.Failed, errText(err)
		return row, true
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		row.Mode = "link"
		t, err := os.Stat(j.path)
		switch {
		case err != nil:
			row.State, row.Reason = qrow.Failed, "broken link: "+errText(err)
			return row, true
		case t.IsDir():
			row.Mode, row.State, row.Reason = "folder link", qrow.Skipped, "a link to a folder: not followed"
			return row, true
		}
		// staticbench never opens through a link (buffer.ErrSymlink): a
		// planted one could point anywhere on the analyst's disk.
		row.Size, row.State, row.Reason = t.Size(), qrow.Skipped, "a link to a file: not followed (links are never opened; open the file itself)"
		return row, true
	}
	row.Size = fi.Size()
	switch {
	case !fi.Mode().IsRegular():
		// Never opened: opening a named pipe waits for a writer.
		row.Mode, row.State, row.Reason = modeName(fi.Mode()), qrow.Skipped, "not a regular file ("+modeName(fi.Mode())+"): not opened"
		return row, true
	case fi.Size() == 0:
		row.State, row.Reason = qrow.Skipped, "empty file"
		return row, true
	case fi.Size() > opt.MaxSize:
		row.State, row.Reason = qrow.Skipped, fmt.Sprintf("over %d MB: not queued (open it on its own)", opt.MaxSize>>20)
		return row, true
	}
	w := memgate.Estimate(fi.Size())
	if !gate.Acquire(ctx, w) {
		return row, false
	}
	defer gate.Release(w)
	start := time.Now()
	buf, err := buffer.Open(j.path)
	if err != nil {
		row.State, row.Reason = qrow.Failed, errText(err)
		return row, true
	}
	defer func() { _ = buf.Close() }()
	// A panic on the file's bytes is the row's failure; the other workers
	// and the rest of the folder go on.
	err = guard.Call("triage", func() error {
		if triageHook != nil {
			triageHook(j.path)
		}
		res, err := r.Run(ctx, buf, j.path, opt.Triage)
		if err != nil || ctx.Err() != nil {
			return err
		}
		// A scan worker that died on the file is the
		// row's failure, not one slot's gap in an otherwise done row.
		for _, es := range res.Store.Statuses() {
			if worker.IsFault(es.Err) {
				return fmt.Errorf("%s: %w", es.Slot, es.Err)
			}
		}
		Summarize(res.Store, opt.HitSet, opt.Chaff, &row)
		return nil
	})
	if ctx.Err() != nil {
		return row, false
	}
	if err != nil {
		row.Hits, row.HitCount, row.Rare, row.RareShared, row.Kept = nil, 0, nil, nil, -1
		row.State, row.Reason = qrow.Failed, err.Error()
		return row, true
	}
	row.SHA256, row.Format = buf.ID, buf.Format
	row.Took = time.Since(start)
	return row, true
}

// triageHook, when set by a test, runs inside triageOne's guard.
var triageHook func(path string)

// Summarize fills row's hits, rarest evidence and kept strings from a
// triaged store. The rarest evidence is the indexed key no goodware file
// has that the fewest other malware files have: a key on no file at all
// (the sample's own checksum) links it to nothing and is left out, and
// so is one only the sample itself has once known says the index holds
// it (RareShared). A slot that failed is not an error of the row: its
// evidence is only missing, as it is on the Evidence panel.
func Summarize(st *session.Store, hitSet string, chaffOn bool, row *qrow.Row) {
	prefix := evidence.KindYaraRule.KeyPrefix() + hitSet + "/"
	var hits []qrow.Hit
	var rare, shared *qrow.Rare
	kept := 0
	var sc session.Scratch
	st.Each(&sc, func(e *session.Entry) bool {
		switch e.Kind {
		case evidence.KindString:
			if e.Chaff != nil && !e.Noise() && !e.Chaff.Unknown {
				kept++
			}
			return true
		case evidence.KindRegion:
			return true
		}
		if name, ok := strings.CutPrefix(e.Key, prefix); ok {
			h := qrow.Hit{Rule: name}
			if e.Prevalence != nil {
				p := *e.Prevalence
				h.Prev = &p
			}
			hits = append(hits, h)
		}
		if p := e.Prevalence; p != nil && !p.Common && p.GoodFiles == 0 && p.MalFiles > 0 {
			c := qrow.Rare{Key: e.Key, Kind: e.Kind, Label: strings.TrimPrefix(e.Key, e.Kind.KeyPrefix()), Prev: *p}
			if rare == nil || rarer(&c, rare) {
				rare = &c
			}
			if p.MalFiles > 1 && (shared == nil || rarer(&c, shared)) {
				c := c
				shared = &c
			}
		}
		return true
	})
	slices.SortFunc(hits, func(a, b qrow.Hit) int {
		ga, ma, oka := hitCounts(a)
		gb, mb, okb := hitCounts(b)
		if oka != okb { // an indexed rule first: its counts say how specific it is
			if oka {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(ga, gb), cmp.Compare(ma, mb), cmp.Compare(a.Rule, b.Rule))
	})
	row.HitCount = len(hits)
	row.Hits = hits[:min(len(hits), qrow.MaxHits)]
	row.Rare, row.RareShared = rare, shared
	row.Kept = -1
	if chaffOn {
		row.Kept = kept
	}
}

func hitCounts(h qrow.Hit) (good, mal int, ok bool) {
	if h.Prev == nil {
		return 0, 0, false
	}
	return h.Prev.GoodFiles, h.Prev.MalFiles, true
}

// kindRank orders a tie of rarity: a rule match says more than a feature.
func kindRank(k evidence.Kind) int {
	switch k {
	case evidence.KindYaraRule:
		return 0
	case evidence.KindCapaRule:
		return 1
	}
	return 2
}

// rarer reports whether a is rarer than b: fewer malware files, then a
// fresher count, then the kind, then the key.
func rarer(a, b *qrow.Rare) bool {
	return cmp.Or(cmp.Compare(a.Prev.MalFiles, b.Prev.MalFiles),
		cmp.Compare(boolInt(a.Prev.Stale), boolInt(b.Prev.Stale)),
		cmp.Compare(kindRank(a.Kind), kindRank(b.Kind)),
		cmp.Compare(a.Key, b.Key)) < 0
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// known marks the batch's triaged rows new or known, in one query. An
// index that cannot be read leaves them "not known" (the walk goes on).
func known(ctx context.Context, idx Index, rows []qrow.Row) {
	if idx == nil {
		return
	}
	var shas []evidence.BufferID
	for i := range rows {
		if rows[i].State == qrow.Done {
			shas = append(shas, rows[i].SHA256)
		}
	}
	if len(shas) == 0 {
		return
	}
	got, err := idx.KnownSamples(ctx, shas)
	if err != nil {
		return
	}
	for i := range rows {
		r := &rows[i]
		if r.State != qrow.Done {
			continue
		}
		if k, ok := got[r.SHA256]; ok {
			r.Known, r.Polarity, r.Corpora = qrow.InIndex, k.Polarity(), k.Corpora
			r.Rare = r.RareShared // its own counts hold it: one file is itself
		} else {
			r.Known = qrow.New
		}
		r.RareShared = nil
	}
}
