// Package analyze is ingest steps 3 and 4: it
// runs engine adapters headless over stored corpus samples and posts the
// evidence keys they produce, as a separate, re-runnable pass after
// `corpus ingest`.
//
// A pass picks, for every engine, the samples with no run of that engine
// name and version under its current Config() (sample_engine), maps each
// one read-only from the store, runs the adapters through engine.Run (so
// the per-sample result cache fills too, and opening a corpus sample later
// is a cache hit), and diffs the sample's postings within the engine's
// scope: only keys a sample gained or lost are written, and only those are
// queued for recompute. Results commit in transactions of BatchSize
// samples; the end of a complete pass recomputes every queued key under one
// generation. An interrupted pass leaves the generation open and the queue
// in index.db, and the next pass resumes both.
//
// Strings are never indexed and capa is out of M1, so the passes run only
// the yara-x and features slots; FLOSS is never started here.
package analyze

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/cpus"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/guard"
	"staticbench/internal/index"
	"staticbench/internal/inflight"
	"staticbench/internal/memgate"
	"staticbench/internal/rulesets"
	"staticbench/internal/worker"
)

// ErrInterrupted: the pass was cancelled. Every committed batch stays, the
// generation stays open and queued keys stay queued; rerun to resume.
var ErrInterrupted = errors.New("analyze: interrupted; rerun to resume")

// Spec is one engine a pass runs, with the postings it owns: a sample's
// keys in Scope are replaced by what the engine reports for it.
type Spec struct {
	Engine engine.Engine
	Scope  index.PostingScope
}

// Options configure a pass.
type Options struct {
	// Corpus limits the pass to one corpus's samples; "" is every corpus.
	Corpus  string
	Engines []Spec
	// RuleSets is required when an engine fills the yara-x slot: prod is
	// refreshed from disk and synced into the rule table before the pass,
	// and its rules are marked indexed after it.
	RuleSets *engine.RuleSets
	// Reindex limits the pass to samples that already have a yara-x run
	// (`corpus reindex`); samples never analyzed are left to analyze.
	Reindex bool
	// RetryErrors reruns samples whose last run under the current config
	// failed; by default a failed sample waits for a new engine or config.
	RetryErrors bool
	Cache       *engine.ResultCache // nil: no per-sample result cache
	Workers     int                 // default DefaultWorkers()
	// Pool runs the samples' sniff and the YARA-X engines' runs in
	// supervised scan workers (internal/worker): a
	// sample that crashes or hangs one costs that sample's runs, recorded
	// crashed or timeout, and the pass goes on. The sample is not mapped
	// here unless an engine runs in this process (an engine plugin). nil
	// runs everything in this process.
	Pool *worker.Pool
	// MemBudget is what the samples analyzed at once may cost, by their
	// size's estimate and the heap's growth (internal/memgate): a worker
	// waits for room before it maps its next sample. 0
	// is memgate.DefaultBudget.
	MemBudget  int64
	BatchSize  int           // samples per write transaction (default 5,000)
	FlushEvery time.Duration // commit a partial batch after this long (default 10 s)
	Now        func() time.Time
	Warn       func(string)
	Progress   func(Stats) // after each commit, on the writer goroutine
	// ResniffProgress follows the re-sniff a pass starts with when the
	// index's rows predate format.SnifferVersion (Resniff).
	ResniffProgress func(ResniffStats)
}

// DefaultWorkers is a pass's default worker count: one for each
// performance core, 12 at most (no more were measured), and no more than
// the pass's pool runs at once.
//
// It was 4 until Nov 30 2026, from the M1 gate, where more workers made
// a pass over .NET-heavy goodware slower. That no longer holds. On the
// build machine (12 performance and 4 efficiency cores, macOS 27.2.1),
// in scan workers, samples/s with 2, 4, 8, 12 and 16 workers:
//
//	2,342 malware samples (692 MB), the fork build:  -, 255, 342, 380, 376
//	the same, a build with yr dump:                  -, 190,   -, 312, 319
//	611 .NET goodware files (207 MB), the fork build: 46, 65, 80, 85, 85
//	the same, a build with yr dump:                  -,  47,   -,  65,  67
//
// The efficiency cores add nothing, so they are left to the rest of the
// machine.
func DefaultWorkers() int { return min(cpus.Performance(), maxDefaultWorkers) }

const maxDefaultWorkers = 12

func (o *Options) defaults() {
	if o.Workers <= 0 {
		o.Workers = DefaultWorkers()
		if o.Pool != nil {
			o.Workers = min(o.Workers, o.Pool.Size())
		}
	}
	if o.BatchSize <= 0 {
		o.BatchSize = corpus.DefaultBatchSize
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = corpus.DefaultFlushEvery
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Warn == nil {
		o.Warn = func(string) {}
	}
}

// RunStats count one engine's runs in a pass.
type RunStats struct {
	Engine  string `json:"engine"` // name@version
	Config  string `json:"config"`
	Pending int    `json:"pending"` // samples that needed this engine
	OK      int    `json:"ok"`
	Cached  int    `json:"cached"` // OK runs replayed from the result cache
	Errors  int    `json:"errors"`
	// Killed counts the errors that were the scan worker's: it crashed,
	// ran past the deadline or used too much memory on the sample, and
	// the run is recorded crashed or timeout.
	Killed      int `json:"killed,omitempty"`
	Unsupported int `json:"unsupported"`
	Posted      int `json:"posted"`   // postings added
	Unposted    int `json:"unposted"` // postings removed
}

// RuleStats is the rule-set bookkeeping of a pass with the yara-x slot.
type RuleStats struct {
	Set       string `json:"set"`
	Added     int    `json:"added"`
	Changed   int    `json:"changed"`
	Deleted   int    `json:"deleted"`
	Unindexed int    `json:"unindexed"` // rules whose postings predate their source, before the pass
	// DroppedKeys and DroppedPostings are deleted rules' keys and postings.
	DroppedKeys     int `json:"dropped_keys"`
	DroppedPostings int `json:"dropped_postings"`
	// Relabeled runs were moved to the new config without a rescan,
	// because no rule's source changed (only deletions or layout edits).
	Relabeled int `json:"relabeled"`
	// Outdated runs still predate the current config after the pass (other
	// corpora, or an interrupted pass); until it is 0 the changed rules'
	// badges stay stale ("~").
	Outdated int  `json:"outdated"`
	Indexed  bool `json:"indexed"` // every rule is now indexed at its source
}

// Stats summarise a pass.
type Stats struct {
	Corpus   string `json:"corpus,omitempty"`
	Reindex  bool   `json:"reindex,omitempty"`
	Gen      int64  `json:"gen"`
	Resumed  bool   `json:"resumed,omitempty"`
	Finished bool   `json:"finished"`
	Samples  int    `json:"samples"`    // samples in scope
	UpToDate int    `json:"up_to_date"` // every engine already current
	Analyzed int    `json:"analyzed"`   // samples run and committed
	Missing  int    `json:"missing"`    // store file unreadable
	// Crashed counts the samples an earlier pass was working on when the
	// process died (an in-flight marker it left): their
	// runs are recorded as crashed, skipped like errors unless
	// RetryErrors.
	Crashed int `json:"crashed,omitempty"`
	// BuiltFilled counts the month-only build times given their seconds
	// from the file header (backfillBuilt).
	BuiltFilled int `json:"built_filled,omitempty"`
	// Resniff is the re-sniff the pass began with, when the index's rows
	// were sniffed under an older format.SnifferVersion; nil when they
	// were current.
	Resniff *ResniffStats `json:"resniff,omitempty"`
	// Reformatted counts the samples the pass found under a format, arch
	// or bits other than their row's and recorded (index.SetSampleFormat).
	Reformatted int                  `json:"reformatted,omitempty"`
	Bytes       int64                `json:"bytes"`
	Runs        map[string]*RunStats `json:"runs"` // by slot
	Rules       *RuleStats           `json:"rules,omitempty"`
	Recomputed  int                  `json:"recomputed"` // keys whose prevalence was recomputed
	Elapsed     time.Duration        `json:"elapsed_ns"`
}

// Rate is samples analyzed per second.
func (s Stats) Rate() float64 {
	if s.Elapsed <= 0 {
		return 0
	}
	return float64(s.Analyzed) / s.Elapsed.Seconds()
}

func (s Stats) clone() Stats {
	c := s
	c.Runs = make(map[string]*RunStats, len(s.Runs))
	for k, v := range s.Runs {
		r := *v
		c.Runs[k] = &r
	}
	return c
}

// spec is a Spec resolved for this pass.
type spec struct {
	Spec
	info     engine.Info
	config   string
	engineID int64
	done     map[int64]bool
}

// job is one sample and the engines it needs.
type job struct {
	t     index.AnalyzeTarget
	specs []int // indexes into specs
}

// run is one engine's outcome for one sample.
type run struct {
	spec   int
	status string
	cached bool
	keys   map[string]string // key -> source
	// built is the exact build time (unix seconds) behind a
	// feature:pe.timestamp key: the evidence's raw value, which the key
	// keeps only to the month. 0: the run reported none.
	built int64
	// stamps are the exact times of the run's time features, junk left
	// out: what the features slot writes to the stamp table.
	stamps []index.Stamp
}

type result struct {
	job
	runs    []run
	missing bool
	// format is what the bytes sniff as when the sample row says
	// otherwise; the runs used it, and writeOne records it.
	format *evidence.FormatInfo
}

// Run runs one pass (`corpus analyze`, or `corpus reindex` with
// Options.Reindex). It returns ErrInterrupted, with the stats so far, when
// ctx is cancelled.
func Run(ctx context.Context, db *index.DB, paths config.Paths, opts Options) (st Stats, err error) {
	opts.defaults()
	start := opts.Now()
	st = Stats{Corpus: opts.Corpus, Reindex: opts.Reindex, Runs: map[string]*RunStats{}}
	defer func() { st.Elapsed = opts.Now().Sub(start) }()
	if len(opts.Engines) == 0 {
		return st, errors.New("analyze: no engines")
	}
	var corpusID int64
	if opts.Corpus != "" {
		c, err := db.Corpus(ctx, opts.Corpus)
		if err != nil {
			return st, err
		}
		corpusID = c.ID
	}
	specs := make([]*spec, len(opts.Engines))
	var yara *spec
	for i, s := range opts.Engines {
		if opts.Pool != nil {
			s.Engine = opts.Pool.Engine(s.Engine)
		}
		sp := &spec{Spec: s, info: s.Engine.Info()}
		if _, dup := st.Runs[sp.info.Slot]; dup {
			return st, fmt.Errorf("analyze: two engines for slot %s", sp.info.Slot)
		}
		if len(s.Scope.Kinds) == 0 {
			return st, fmt.Errorf("analyze: %s has no posting scope", sp.info.Slot)
		}
		if slices.Contains(s.Scope.Kinds, evidence.KindString) {
			return st, errors.New("analyze: strings are never indexed")
		}
		if sp.info.Slot == SlotYara {
			if opts.RuleSets == nil {
				return st, errors.New("analyze: the yara-x slot needs Options.RuleSets")
			}
			yara = sp
		}
		specs[i] = sp
		st.Runs[sp.info.Slot] = &RunStats{Engine: sp.info.Name + "@" + sp.info.Version}
	}
	if opts.Reindex && yara == nil {
		return st, errors.New("analyze: a reindex needs the yara-x engine")
	}

	reason := "analyze"
	switch {
	case opts.Reindex:
		reason = "reindex " + rulesets.ProdName
	case opts.Corpus != "":
		reason = "analyze " + opts.Corpus
	}
	if yara != nil {
		st.Rules, err = prepareRules(ctx, db, opts, yara)
		if err != nil {
			return st, err
		}
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		var err error
		if st.Gen, st.Resumed, err = tx.BeginGeneration(ctx, reason, opts.Now()); err != nil {
			return err
		}
		for _, sp := range specs {
			if sp != yara { // prepareRules resolved it under the refreshed set
				sp.config = sp.Engine.Config()
			}
			if sp.engineID, err = tx.EnsureSlotEngine(ctx, sp.info.Slot, sp.info.Name, sp.info.Version); err != nil {
				return err
			}
			st.Runs[sp.info.Slot].Config = sp.config
		}
		return nil
	})
	if err != nil {
		return st, err
	}
	if opts.Pool != nil {
		if err := opts.Pool.Check(ctx); err != nil {
			return st, err // not every sample's failure: the worker's
		}
	}
	if st.Crashed, err = recordCrashed(ctx, db, paths.Cache, specs, st.Gen); err != nil {
		return st, err
	}
	marks, err := inflight.Open(paths.Cache, inflightCmd)
	if err != nil {
		return st, err
	}
	store, err := corpus.OpenStore(paths.Store)
	if err != nil {
		return st, err
	}
	// Rows sniffed by an older sniffer get their format first: which
	// engines cover a sample, and so which runs it needs, follow it.
	if stale, err := NeedsResniff(ctx, db); err != nil {
		return st, err
	} else if stale {
		rs, err := Resniff(ctx, db, store, ResniffOptions{BatchSize: opts.BatchSize, Now: opts.Now, Progress: opts.ResniffProgress})
		st.Resniff = &rs
		if err != nil {
			return st, wrapCancel(ctx, err)
		}
	}
	for _, sp := range specs {
		if sp.done, err = db.AnalyzedSamples(ctx, sp.engineID, sp.config, !opts.RetryErrors); err != nil {
			return st, err
		}
	}
	// A reindex rescans what was analyzed: the samples with a run in the
	// yara-x slot.
	onlySlot := ""
	if opts.Reindex {
		onlySlot = SlotYara
	}
	targets, err := db.AnalyzeTargets(ctx, corpusID, onlySlot)
	if err != nil {
		return st, err
	}
	st.Samples = len(targets)
	var jobs []job
	for _, t := range targets {
		j := job{t: t}
		for i, sp := range specs {
			if !sp.done[t.ID] {
				j.specs = append(j.specs, i)
				st.Runs[sp.info.Slot].Pending++
			}
		}
		if len(j.specs) == 0 {
			st.UpToDate++
			continue
		}
		jobs = append(jobs, j)
	}
	for _, sp := range specs {
		sp.done = nil
	}

	if err := pass(ctx, db, store, marks, specs, jobs, opts, &st); err != nil {
		return st, err
	}
	if st.BuiltFilled, err = backfillBuilt(ctx, db, store, corpusID, opts.BatchSize); err != nil {
		return st, wrapCancel(ctx, err)
	}

	err = db.Write(ctx, func(tx *index.Tx) error {
		if yara != nil {
			if err := finishRules(ctx, tx, rulesets.ProdName, yara, st.Rules); err != nil {
				return err
			}
			if err := tx.SetRulesetIndexed(ctx, rulesets.ProdName, opts.Now()); err != nil {
				return err
			}
		}
		n, err := tx.RecomputeDirty(ctx, st.Gen)
		if err != nil {
			return err
		}
		st.Recomputed = n
		return tx.FinishGeneration(ctx, st.Gen, opts.Now())
	})
	if err != nil {
		return st, wrapCancel(ctx, err)
	}
	st.Finished = true
	return st, nil
}

// prepareRules refreshes the rule set from disk, syncs its rule rows, drops
// deleted rules' keys and postings, and, when no rule's source changed
// since the last complete index, moves runs made under that index's config
// to the current one without a rescan. It resolves yara.config.
func prepareRules(ctx context.Context, db *index.DB, opts Options, yara *spec) (*RuleStats, error) {
	rs := &RuleStats{Set: rulesets.ProdName}
	ls, _, err := opts.RuleSets.Refresh(ctx, rulesets.ProdName)
	if err != nil {
		return rs, fmt.Errorf("analyze: rule set %s: %w", rulesets.ProdName, err)
	}
	rep, err := rulesets.Sync(ctx, db, ls.Compiled)
	if err != nil {
		return rs, err
	}
	rs.Added, rs.Changed, rs.Deleted = len(rep.Added), len(rep.Changed), len(rep.Deleted)
	yara.config = yara.Engine.Config()
	err = db.Write(ctx, func(tx *index.Tx) error {
		var err error
		if rs.DroppedKeys, rs.DroppedPostings, err = tx.DropOrphanRuleKeys(ctx, rulesets.ProdName); err != nil {
			return err
		}
		if rs.Unindexed, err = tx.ChangedRules(ctx, rulesets.ProdName); err != nil {
			return err
		}
		if rs.Unindexed > 0 {
			return nil
		}
		info := yara.info
		id, err := tx.EnsureSlotEngine(ctx, info.Slot, info.Name, info.Version)
		if err != nil {
			return err
		}
		prev, err := tx.TxMeta(ctx, indexedConfigKey(rulesets.ProdName))
		if err != nil || prev == "" || prev == yara.config {
			return err
		}
		rs.Relabeled, err = tx.RelabelRuns(ctx, id, prev, yara.config)
		return err
	})
	return rs, err
}

// indexedConfigKey is the meta key holding the yara-x config under which a
// rule set was last completely indexed.
func indexedConfigKey(set string) string { return "indexed_config:" + set }

// finishRules marks the set indexed once no yara-x run predates the
// current engine and config anywhere in the index.
func finishRules(ctx context.Context, tx *index.Tx, set string, yara *spec, rs *RuleStats) error {
	n, err := tx.OutdatedRuns(ctx, yara.info.Slot, yara.engineID, yara.config)
	if err != nil {
		return err
	}
	rs.Outdated = n
	if n > 0 {
		return nil
	}
	if err := tx.MarkRulesIndexed(ctx, set); err != nil {
		return err
	}
	rs.Indexed = true
	return tx.SetMeta(ctx, indexedConfigKey(set), yara.config)
}

func wrapCancel(ctx context.Context, err error) error {
	if ctx.Err() != nil && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return ErrInterrupted
	}
	return err
}

// pass runs the jobs on opts.Workers workers and commits their results.
func pass(ctx context.Context, db *index.DB, store *corpus.Store, marks *inflight.Marks, specs []*spec, jobs []job, opts Options, st *Stats) error {
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	in := make(chan job)
	out := make(chan result, 4*opts.Workers)
	go func() {
		defer close(in)
		for _, j := range jobs {
			select {
			case in <- j:
			case <-pctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	gate := memgate.New(opts.MemBudget, nil)
	for w := range opts.Workers {
		wg.Go(func() {
			for j := range in {
				// Large samples run a few at a time, not six at once.
				wt := memgate.Estimate(j.t.Size)
				if !gate.Acquire(pctx, wt) {
					continue // the pass was cancelled; the sample waits for the next
				}
				// The marker names the sample until it is done: a process
				// that dies on it leaves the marker for the next pass.
				if err := marks.Set(w, crashLines(specs, j)...); err != nil {
					opts.Warn("analyze: in-flight marker: " + err.Error())
				}
				r, ok := guardedOne(pctx, store, opts, specs, j)
				marks.Clear(w)
				gate.Release(wt)
				if ok {
					out <- r
				}
			}
		})
	}
	go func() { wg.Wait(); close(out) }()
	w := &writer{db: db, specs: specs, opts: opts, st: st, ids: map[string]int64{}, start: opts.Now()}
	if err := w.loop(ctx, out); err != nil {
		stop()
		for range out { //nolint:revive // drain so workers exit
		}
		return err
	}
	return wrapCancel(ctx, nil)
}

// guardedOne is analyzeOne whose panic outside an engine's run (an
// engine's own is its run's error, engine.Run) is an error run of every
// engine the sample needed: recorded, and retried with --retry-errors.
func guardedOne(ctx context.Context, store *corpus.Store, opts Options, specs []*spec, j job) (r result, ok bool) {
	err := guard.Call("analyze", func() error {
		if analyzeHook != nil {
			analyzeHook(j.t.SHA256)
		}
		r, ok = analyzeOne(ctx, store, opts, specs, j)
		return nil
	})
	if err == nil {
		return r, ok
	}
	if ctx.Err() != nil {
		return result{job: j}, false
	}
	r = result{job: j}
	for _, i := range j.specs {
		r.runs = append(r.runs, run{spec: i, status: index.RunError})
	}
	return r, true
}

// analyzeHook, when set by a test, runs inside guardedOne's guard.
var analyzeHook func(evidence.BufferID)

// analyzeOne maps one stored sample and runs the engines it needs. ok is
// false when the pass was cancelled part-way; the sample is left for the
// next pass.
func analyzeOne(ctx context.Context, store *corpus.Store, opts Options, specs []*spec, j job) (result, bool) {
	r := result{job: j}
	if ctx.Err() != nil {
		return r, false
	}
	path := store.Path(j.t.SHA256)
	// No bytes to analyze: each engine records an error, retried when
	// the sample is ingested again or with --retry-errors.
	missing := func() (result, bool) {
		r.missing = true
		for _, i := range j.specs {
			r.runs = append(r.runs, run{spec: i, status: index.RunError})
		}
		return r, true
	}
	fi := j.t.Format
	var data []byte
	var closeFn func() error
	if opts.Pool != nil {
		// The worker sniffs; this process maps the sample only for an
		// engine that runs here.
		sniffed, err := opts.Pool.Sniff(ctx, path)
		switch {
		case ctx.Err() != nil:
			return r, false
		case worker.IsFault(err):
			for _, i := range j.specs {
				r.runs = append(r.runs, run{spec: i, status: faultStatus(err)})
			}
			return r, true
		case err != nil:
			return missing()
		}
		if sniffed.Format != "" { // "" is an empty file: nothing sniffed
			if sniffed = rowFormat(sniffed); !sameFormat(sniffed, fi) {
				fi, r.format = sniffed, &sniffed
			}
		}
		if needsBytes(specs, j) {
			var err error
			if data, closeFn, err = buffer.Map(path); err != nil {
				return missing()
			}
		}
	} else {
		var err error
		data, closeFn, err = buffer.Map(path)
		if err != nil {
			return missing()
		}
		var sniffed evidence.FormatInfo
		if buffer.Guard(func() { sniffed = format.Sniff(data) }) == nil && len(data) > 0 {
			if sniffed = rowFormat(sniffed); !sameFormat(sniffed, fi) {
				fi, r.format = sniffed, &sniffed
			}
		}
	}
	buf := evidence.NewBuffer(j.t.SHA256, data, closeFn)
	buf.Format = fi
	defer func() { _ = buf.Close() }()
	hints := engine.Hints{Format: fi, Path: path}
	killed := "" // the status of a run a worker died on: the rest are not tried
	for _, i := range j.specs {
		sp := specs[i]
		if !sp.info.Cover.Covers(fi) {
			r.runs = append(r.runs, run{spec: i, status: index.RunUnsupported})
			continue
		}
		if killed != "" && worker.Remote(sp.Engine) {
			r.runs = append(r.runs, run{spec: i, status: killed})
			continue
		}
		var cached bool
		res, err := engine.Run(ctx, sp.Engine, opts.Cache, buf, hints, func(m tea.Msg) {
			if b, ok := m.(bus.EvidenceBatch); ok && b.Cached {
				cached = true
			}
		})
		if ctx.Err() != nil {
			return r, false
		}
		rn := run{spec: i, status: index.RunOK, cached: cached}
		switch {
		case err != nil:
			rn.status = faultStatus(err)
			if worker.IsFault(err) {
				killed = rn.status
			}
		case unsupported(res.Gaps):
			rn.status = index.RunUnsupported
		default:
			rn.keys = scoped(res.Evidence, sp.Scope)
			rn.built = builtAt(res.Evidence, rn.keys)
			rn.stamps = stampsOf(res.Evidence, rn.keys)
		}
		r.runs = append(r.runs, rn)
	}
	return r, true
}

// faultStatus is the run status of err: crashed or timeout when the
// scan worker died on the sample, else error.
func faultStatus(err error) string {
	var f *worker.Fault
	if errors.As(err, &f) {
		if f.Status() == index.RunTimeout {
			return index.RunTimeout
		}
		return index.RunCrashed
	}
	return index.RunError
}

// needsBytes reports whether one of j's engines runs in this process
// and so reads the mapping.
func needsBytes(specs []*spec, j job) bool {
	for _, i := range j.specs {
		if !worker.Remote(specs[i].Engine) {
			return true
		}
	}
	return false
}

// builtAt is the raw unix seconds of the first feature:pe.timestamp
// evidence whose key is in keys; 0 when there is none or the value is
// not a number.
func builtAt(ev []evidence.Evidence, keys map[string]string) int64 {
	for i := range ev {
		e := &ev[i]
		if !strings.HasPrefix(e.Key, index.BuiltKeyPrefix) {
			continue
		}
		if _, ok := keys[e.Key]; !ok {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(e.Value), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// stampsOf is every exact time of the time features whose keys are in
// keys, by field. Junk times (evidence.JunkTime) are left out.
func stampsOf(ev []evidence.Evidence, keys map[string]string) []index.Stamp {
	var out []index.Stamp
	for i := range ev {
		e := &ev[i]
		path, ok := e.StampField()
		if !ok {
			continue
		}
		if _, ok := keys[e.Key]; !ok {
			continue
		}
		for _, t := range e.Times() {
			if junk, _ := evidence.JunkTime(t); !junk {
				out = append(out, index.Stamp{T: t, Path: path})
			}
		}
	}
	return out
}

func unsupported(gaps []evidence.Gap) bool {
	for _, g := range gaps {
		if g.Reason == evidence.GapUnsupported {
			return true
		}
	}
	return false
}

// scoped collects the distinct top-level keys in scope. Children (YARA-X
// pattern matches, FLOSS occurrences) have no keys.
func scoped(ev []evidence.Evidence, scope index.PostingScope) map[string]string {
	out := map[string]string{}
	for i := range ev {
		e := &ev[i]
		if e.Key == "" || !scope.Holds(e.Kind, e.Source, e.Key) {
			continue
		}
		if _, ok := out[e.Key]; !ok {
			out[e.Key] = e.Source
		}
	}
	return out
}
