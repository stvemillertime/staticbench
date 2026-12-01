package analyze

import (
	"cmp"
	"context"
	"errors"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
)

// ResniffOptions configure a re-sniff.
type ResniffOptions struct {
	// DryRun reads and sniffs every sample and counts what would change,
	// writing nothing; it works on an index opened with OpenReadOnly.
	DryRun    bool
	Workers   int // default one per CPU, at most 8
	BatchSize int // samples per write transaction (default 5,000)
	Now       func() time.Time
	Progress  func(ResniffStats) // after each batch
}

// Transition counts the samples whose row said From and whose bytes say
// To. From == To is a change of arch or bits only.
type Transition struct {
	From string `json:"from"`
	To   string `json:"to"`
	N    int    `json:"n"`
}

// ResniffStats summarise a re-sniff.
type ResniffStats struct {
	Version  int  `json:"sniffer_version"` // format.SnifferVersion
	Was      int  `json:"was"`             // the index's version before; 0: never stamped
	DryRun   bool `json:"dry_run,omitempty"`
	Resumed  bool `json:"resumed,omitempty"`
	Finished bool `json:"finished"`
	Samples  int  `json:"samples"` // rows this run read from
	Read     int  `json:"read"`
	// Changed rows had a format, arch or bits other than their bytes'
	// (a dry run: would have). Each lost its runs of every slot but
	// YARA-X's (index.SetSampleFormat), so the next corpus analyze reruns
	// them.
	Changed     int           `json:"changed"`
	Missing     int           `json:"missing"` // store file unreadable: the row is left
	Transitions []Transition  `json:"transitions"`
	Elapsed     time.Duration `json:"elapsed_ns"`
}

// NeedsResniff reports whether the index's rows were sniffed under an
// older format.SnifferVersion than this build's (or never stamped).
func NeedsResniff(ctx context.Context, db *index.DB) (bool, error) {
	v, err := stampedVersion(ctx, db)
	return v != format.SnifferVersion, err
}

func stampedVersion(ctx context.Context, db *index.DB) (int, error) {
	v, err := db.Meta(ctx, index.SnifferVersionKey)
	if errors.Is(err, index.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(v)
	return n, nil
}

// Resniff sniffs every stored sample's bytes again (`staticbench index
// resniff`, and the start of a corpus analyze when NeedsResniff) and
// brings its row's format, arch and bits in step, in the transaction that
// records how far it got: an interrupted run resumes at the first sample
// it had not committed. Each file is mapped read-only and only the pages
// format.Sniff reads (the first 1 KiB, a PE's header at e_lfanew) are
// paged in; no engine runs. The end of a complete run stamps the index
// with format.SnifferVersion.
func Resniff(ctx context.Context, db *index.DB, store *corpus.Store, opts ResniffOptions) (st ResniffStats, err error) {
	if opts.Workers <= 0 {
		opts.Workers = min(runtime.NumCPU(), 8)
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = corpus.DefaultBatchSize
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	start := opts.Now()
	st = ResniffStats{Version: format.SnifferVersion, DryRun: opts.DryRun}
	defer func() { st.Elapsed = opts.Now().Sub(start) }()
	if st.Was, err = stampedVersion(ctx, db); err != nil {
		return st, err
	}
	var from int64
	if !opts.DryRun {
		if from, err = resumeAt(ctx, db); err != nil {
			return st, err
		}
		st.Resumed = from > 0
	}
	if st.Samples, err = db.CountSamplesFrom(ctx, from); err != nil {
		return st, err
	}
	trans := map[[2]string]int{}
	for {
		if err := ctx.Err(); err != nil {
			return finishTransitions(st, trans), ErrInterrupted
		}
		rows, err := db.SniffTargets(ctx, from, opts.BatchSize)
		if err != nil {
			return finishTransitions(st, trans), wrapCancel(ctx, err)
		}
		if len(rows) == 0 {
			break
		}
		fresh, ok := sniffRows(ctx, store, rows, opts.Workers)
		if !ok {
			return finishTransitions(st, trans), ErrInterrupted
		}
		next := rows[len(rows)-1].ID + 1
		var changed []int
		for i, r := range rows {
			switch fi := fresh[i]; {
			case fi == nil:
				st.Missing++
			case sameFormat(*fi, r.Format):
			default:
				changed = append(changed, i)
				trans[[2]string{orUnknown(r.Format.Format), orUnknown(fi.Format)}]++
			}
		}
		if !opts.DryRun {
			err := db.Write(context.WithoutCancel(ctx), func(tx *index.Tx) error {
				for _, i := range changed {
					if _, err := tx.SetSampleFormat(ctx, rows[i].ID, *fresh[i]); err != nil {
						return err
					}
				}
				return tx.SetMeta(ctx, index.ResniffNextKey, strconv.Itoa(format.SnifferVersion)+"/"+strconv.FormatInt(next, 10))
			})
			if err != nil {
				return finishTransitions(st, trans), err
			}
		}
		st.Read += len(rows)
		st.Changed += len(changed)
		from = next
		if opts.Progress != nil {
			p := finishTransitions(st, trans)
			p.Elapsed = opts.Now().Sub(start)
			opts.Progress(p)
		}
	}
	if !opts.DryRun {
		err := db.Write(context.WithoutCancel(ctx), func(tx *index.Tx) error {
			if err := tx.DeleteMeta(ctx, index.ResniffNextKey); err != nil {
				return err
			}
			return tx.SetMeta(ctx, index.SnifferVersionKey, strconv.Itoa(format.SnifferVersion))
		})
		if err != nil {
			return finishTransitions(st, trans), err
		}
	}
	st.Finished = true
	return finishTransitions(st, trans), nil
}

// resumeAt is the sample id an interrupted re-sniff for this sniffer
// version stopped at; 0 to start over (none, or one for another version).
func resumeAt(ctx context.Context, db *index.DB) (int64, error) {
	v, err := db.Meta(ctx, index.ResniffNextKey)
	if errors.Is(err, index.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	ver, id, ok := strings.Cut(v, "/")
	if !ok || ver != strconv.Itoa(format.SnifferVersion) {
		return 0, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n < 0 {
		return 0, nil //nolint:nilerr // a mangled cursor starts over
	}
	return n, nil
}

// sniffRows sniffs each row's stored file on workers; a nil entry is a
// file that could not be read. ok is false when ctx was cancelled.
func sniffRows(ctx context.Context, store *corpus.Store, rows []index.SniffTarget, workers int) ([]*evidence.FormatInfo, bool) {
	out := make([]*evidence.FormatInfo, len(rows))
	idx := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(rows)) {
		wg.Go(func() {
			for i := range idx {
				if fi, ok := sniffStored(store.Path(rows[i].SHA256)); ok {
					out[i] = &fi
				}
			}
		})
	}
	ok := true
	for i := range rows {
		if ctx.Err() != nil {
			ok = false
			break
		}
		idx <- i
	}
	close(idx)
	wg.Wait()
	return out, ok
}

// sniffStored sniffs a stored file as ingest does, keeping only what a
// sample row holds (format, arch, bits).
func sniffStored(path string) (evidence.FormatInfo, bool) {
	data, closeFn, err := buffer.Map(path)
	if err != nil {
		return evidence.FormatInfo{}, false
	}
	defer func() { _ = closeFn() }()
	if len(data) == 0 {
		return evidence.FormatInfo{}, false
	}
	var fi evidence.FormatInfo
	if buffer.Guard(func() { fi = format.Sniff(data) }) != nil {
		return evidence.FormatInfo{}, false
	}
	return rowFormat(fi), true
}

// rowFormat is the part of a sniff a sample row stores.
func rowFormat(fi evidence.FormatInfo) evidence.FormatInfo {
	return evidence.FormatInfo{Format: fi.Format, Arch: fi.Arch, Bits: fi.Bits}
}

func sameFormat(a, b evidence.FormatInfo) bool {
	return a.Format == b.Format && a.Arch == b.Arch && a.Bits == b.Bits
}

func orUnknown(f string) string {
	if f == "" {
		return format.Unknown
	}
	return f
}

func finishTransitions(st ResniffStats, m map[[2]string]int) ResniffStats {
	st.Transitions = make([]Transition, 0, len(m))
	for k, n := range m {
		st.Transitions = append(st.Transitions, Transition{From: k[0], To: k[1], N: n})
	}
	slices.SortFunc(st.Transitions, func(a, b Transition) int {
		if c := cmp.Compare(b.N, a.N); c != 0 {
			return c
		}
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	return st
}
