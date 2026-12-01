package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/rulesets"
)

// DefaultTimeout is the per-file YARA-X timeout of a corpus pass.
// A file that hits it is counted
// as timed out, never as a non-match.
const DefaultTimeout = 30 * time.Second

// DefaultKeepOffsets is how many matches per pattern a FileHit keeps.
const DefaultKeepOffsets = 8

// maxErrors caps the file errors a Result lists (all are counted).
const maxErrors = 100

// ID names one scan in its messages.
type ID uint64

var nextID atomic.Uint64

// RuleSet is a compiled rule set ready to scan: its public rules (the ones
// that can report a match) and a scanner pool over it.
type RuleSet struct {
	Name  string // namespace
	Hash  string // compiled_hash
	Rules []string
	Pool  *rulesets.Pool
	Guard rulesets.Guard
}

// FromCompiled wraps a compiled set with a new pool configured by po; the
// caller closes the pool, which destroys c's rules (rulesets.Pool). A zero po.Timeout means DefaultTimeout.
func FromCompiled(c *rulesets.Compiled, po rulesets.PoolOptions) *RuleSet {
	if po.Timeout == 0 {
		po.Timeout = DefaultTimeout
	}
	rs := &RuleSet{Name: c.Set.Name, Hash: c.Hash(), Pool: rulesets.NewPoolWith(c.Yara, po), Guard: rulesets.SetGuard(c.Rules)}
	for _, r := range c.Rules {
		if !r.Private {
			rs.Rules = append(rs.Rules, r.Name)
		}
	}
	return rs
}

// Options configure a scan.
type Options struct {
	Store   *corpus.Store
	Workers int // default GOMAXPROCS
	// StopAfterGood stops the scan after the malware phase once every rule
	// has matched at least this many goodware files (0: never). One early
	// goodware hit can end a wizard test; a probe stops at the common
	// threshold.
	StopAfterGood int
	Throttle      *Throttle
	ProgressEvery time.Duration // default 250 ms
	KeepOffsets   int           // matches kept per pattern per hit (default DefaultKeepOffsets)
	Now           func() time.Time
	// StopRules are the rules StopAfterGood counts (nil: every rule). The
	// wizard test names the tested rules, so their near-miss
	// shadows, which match more, do not hold the stop back.
	StopRules []string
	// NoHits leaves Result.Hits empty: hits still arrive in Progress.New,
	// and a caller that keeps what it needs from them (the wizard test,
	// whose shadow rules can match most of a corpus) does not hold every
	// hit twice.
	NoHits bool
	// Open maps a target's bytes (nil: the store file, read-only). The
	// wizard test scans the open sample's own mapping this way.
	Open func(Target) (data []byte, closeFn func() error, err error)
	// Files scans the store's files out of process (the scan worker,
	// internal/worker): a file that crashes or hangs it is that file's
	// error or timeout, and the scan goes on. nil, or
	// an Open, scans in this process.
	Files rulesets.FileScanner
}

func (o *Options) defaults() {
	if o.Workers <= 0 {
		// Every CPU: with the 12 performance cores alone
		// (GOMAXPROCS=12 of 16) BenchmarkScanCorpus1MiBPEsFast was no
		// faster, 15.0 ms against 13.6 (Nov 30 2026).
		o.Workers = runtime.GOMAXPROCS(0)
	}
	if o.ProgressEvery <= 0 {
		o.ProgressEvery = 250 * time.Millisecond
	}
	if o.KeepOffsets <= 0 {
		o.KeepOffsets = DefaultKeepOffsets
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// FileHit is one scanned file that matched at least one rule.
type FileHit struct {
	Target  Target
	Matches []rulesets.Match // pattern matches capped at Options.KeepOffsets
}

// RuleResult is one rule's matches. Sample ID lists are sorted.
type RuleResult struct {
	Rule  string  `json:"rule"`
	Mal   []int64 `json:"mal"`
	Good  []int64 `json:"good"`
	Other []int64 `json:"other"`
	// Patterns counts matched files per pattern that fired. Under FastScan
	// a pattern stops at the first match that settles the rule, so these
	// are lower bounds.
	Patterns map[string]int `json:"patterns"`
}

// Result is a finished (or stopped) scan, kept in memory.
type Result struct {
	ID      ID                    `json:"id"`
	Set     string                `json:"set"`
	Hash    string                `json:"compiled_hash"`
	Guard   rulesets.Guard        `json:"guard"`
	Rules   []*RuleResult         `json:"rules"`
	Hits    []FileHit             `json:"-"` // in plan order
	Phases  [numPhases]PhaseStats `json:"phases"`
	Workers int                   `json:"workers"`
	Stopped Stop                  `json:"stopped,omitempty"`
	Elapsed time.Duration         `json:"elapsed"`
	Errors  []FileError           `json:"errors,omitempty"`
}

// Rule returns the named rule's result, or nil.
func (r *Result) Rule(name string) *RuleResult {
	for _, rr := range r.Rules {
		if rr.Rule == name {
			return rr
		}
	}
	return nil
}

// Progress is published every Options.ProgressEvery while a scan runs,
// carrying the hits found since the previous one.
type Progress struct {
	ID      ID
	Phase   Phase // the phase of the most recently finished file
	Phases  [numPhases]PhaseStats
	Elapsed time.Duration
	New     []FileHit
}

// Done is published once when a scan ends, with its result (also on
// error or cancellation, holding what was scanned).
type Done struct {
	ID     ID
	Result *Result
	Err    error
}

type outcome struct {
	idx     int
	t       Target
	scanned bool
	skipped bool // data check failed
	missing bool
	timeout bool
	err     error
	matches []rulesets.Match
	elapsed time.Duration
}

// Run scans plan with rs and returns the result. publish (may be nil)
// receives Progress messages and a final Done; the bus's Go passes one.
// A cancelled ctx stops the scan between files and returns the partial
// result with ctx's error.
func Run(ctx context.Context, rs *RuleSet, plan *Plan, opts Options, publish func(tea.Msg)) (*Result, error) {
	opts.defaults()
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	if opts.Store == nil && opts.Open == nil {
		return nil, errors.New("scan: no sample store")
	}
	id := ID(nextID.Add(1))
	start := opts.Now()
	res := &Result{ID: id, Set: rs.Name, Hash: rs.Hash, Guard: plan.Guard, Workers: opts.Workers}
	byRule := map[string]*RuleResult{}
	for _, name := range rs.Rules {
		rr := &RuleResult{Rule: name, Patterns: map[string]int{}}
		res.Rules = append(res.Rules, rr)
		byRule[name] = rr
	}
	for ph := range numPhases {
		res.Phases[ph].Planned = plan.Planned[ph]
		res.Phases[ph].PlannedBytes = plan.PlannedBytes[ph]
		res.Phases[ph].GuardSkipped = plan.GuardSkipped[ph]
	}

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Workers count goodware hits per rule themselves, so the goodware
	// limit stops the scan as soon as a worker sees it reached, not when
	// the collector catches up.
	var stopGood atomic.Bool
	goodHits := make(map[string]*atomic.Int64, len(rs.Rules))
	for _, name := range rs.Rules {
		if opts.StopRules == nil || slices.Contains(opts.StopRules, name) {
			goodHits[name] = &atomic.Int64{}
		}
	}
	noteGood := func(ms []rulesets.Match) {
		for _, m := range ms {
			if c := goodHits[m.Rule]; c != nil {
				c.Add(1)
			}
		}
		for _, c := range goodHits {
			if c.Load() < int64(opts.StopAfterGood) {
				return
			}
		}
		stopGood.Store(len(goodHits) > 0)
	}
	// phaseStart is when a worker took each phase's first file (unix
	// nanoseconds; 0 until one does).
	var phaseStart [numPhases]atomic.Int64
	in := make(chan int)
	out := make(chan outcome, 4*opts.Workers)
	go func() {
		defer close(in)
		for i := range plan.Targets {
			select {
			case in <- i:
			case <-sctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for range opts.Workers {
		wg.Go(func() {
			for i := range in {
				t := plan.Targets[i]
				phaseStart[t.Phase].CompareAndSwap(0, opts.Now().UnixNano())
				if t.Phase != PhaseMal && stopGood.Load() {
					out <- outcome{idx: i, t: t}
					continue
				}
				if err := opts.Throttle.wait(sctx); err != nil {
					return
				}
				if sctx.Err() != nil {
					return
				}
				o := scanOne(sctx, rs, opts, i, t)
				if opts.StopAfterGood > 0 && t.Good && len(o.matches) > 0 {
					noteGood(o.matches)
				}
				out <- o
			}
		})
	}
	go func() { wg.Wait(); close(out) }()

	var pending []FileHit
	lastPub := opts.Now()
	lastPhase := PhaseMal
	// phaseFrom is when phase ph began: its first file, else the scan.
	phaseFrom := func(ph Phase) time.Time {
		if n := phaseStart[ph].Load(); n != 0 {
			return time.Unix(0, n)
		}
		return start
	}
	finishPhase := func(ph Phase) {
		ps := &res.Phases[ph]
		if ps.Done == ps.Planned && ps.Elapsed == 0 {
			from := phaseFrom(ph)
			ps.Start, ps.Elapsed = from.Sub(start), opts.Now().Sub(from)
		}
	}
	for o := range out {
		ps := &res.Phases[o.t.Phase]
		ps.Done++
		lastPhase = o.t.Phase
		switch {
		case o.missing:
			ps.Missing++
			res.addError(o)
		case o.skipped:
			ps.DataSkipped++
		case o.timeout:
			ps.Timeouts++
			res.addError(o)
		case o.err != nil:
			ps.Errors++
			res.addError(o)
		case o.scanned:
			ps.Scanned++
			ps.Bytes += o.t.Size
			ps.ScanTime += o.elapsed
		}
		if len(o.matches) > 0 {
			ps.Matched++
			hit := FileHit{Target: o.t, Matches: o.matches}
			if !opts.NoHits {
				res.Hits = append(res.Hits, hit)
			}
			pending = append(pending, hit)
			for _, m := range o.matches {
				rr := byRule[m.Rule]
				if rr == nil {
					continue
				}
				res.count(rr, o.t)
				for _, p := range m.Patterns {
					rr.Patterns[p.ID]++
				}
			}
		}
		finishPhase(o.t.Phase)
		if now := opts.Now(); now.Sub(lastPub) >= opts.ProgressEvery {
			publish(Progress{ID: id, Phase: lastPhase, Phases: res.Phases, Elapsed: now.Sub(start), New: pending})
			pending, lastPub = nil, now
		}
	}
	res.Elapsed = opts.Now().Sub(start)
	for ph := range numPhases {
		if ps := &res.Phases[ph]; ps.Elapsed == 0 && ps.Done > 0 {
			from := phaseFrom(ph)
			ps.Start, ps.Elapsed = from.Sub(start), opts.Now().Sub(from)
		}
	}
	sort.Slice(res.Hits, func(i, j int) bool { return planLess(res.Hits[i].Target, res.Hits[j].Target) })
	for _, rr := range res.Rules {
		slices.Sort(rr.Mal)
		slices.Sort(rr.Good)
		slices.Sort(rr.Other)
	}
	var err error
	switch {
	case ctx.Err() != nil:
		res.Stopped, err = StopCancelled, ctx.Err()
	case stopGood.Load():
		res.Stopped = StopGoodLimit
	}
	publish(Progress{ID: id, Phase: lastPhase, Phases: res.Phases, Elapsed: res.Elapsed, New: pending})
	publish(Done{ID: id, Result: res, Err: err})
	return res, err
}

// planLess orders hits as the plan does: by phase, then sample id.
func planLess(a, b Target) bool {
	if a.Phase != b.Phase {
		return a.Phase < b.Phase
	}
	return a.ID < b.ID
}

func (r *Result) count(rr *RuleResult, t Target) {
	switch {
	case t.Mal:
		rr.Mal = append(rr.Mal, t.ID)
	case !t.Good:
		rr.Other = append(rr.Other, t.ID)
	}
	if t.Good {
		rr.Good = append(rr.Good, t.ID)
	}
}

func (r *Result) addError(o outcome) {
	if len(r.Errors) >= maxErrors {
		return
	}
	msg := "missing from the store"
	if o.err != nil {
		msg = o.err.Error()
	}
	r.Errors = append(r.Errors, FileError{SampleID: o.t.ID, SHA256: o.t.SHA256.String(), Err: msg, Timeout: o.timeout})
}

// scanOne maps one stored sample read-only and scans it.
func scanOne(ctx context.Context, rs *RuleSet, opts Options, i int, t Target) outcome {
	if opts.Files != nil && opts.Open == nil {
		return scanFile(ctx, rs, opts, i, t)
	}
	o := outcome{idx: i, t: t}
	var data []byte
	var closeFn func() error
	var err error
	if opts.Open != nil {
		data, closeFn, err = opts.Open(t)
	} else {
		data, closeFn, err = buffer.Map(opts.Store.Path(t.SHA256))
	}
	if err != nil {
		o.missing = true
		return o
	}
	defer func() { _ = closeFn() }()
	if t.Check && !rs.Guard.AdmitsData(data) {
		o.skipped = true
		return o
	}
	start := time.Now()
	var ms []rulesets.Match
	ferr := buffer.Guard(func() {
		ms, err = rs.Pool.ScanMatches(ctx, data)
	})
	o.elapsed = time.Since(start)
	switch {
	case ferr != nil:
		o.err = fmt.Errorf("scan: reading the mapping: %w", ferr)
	case errors.Is(err, rulesets.ErrTimeout):
		o.timeout, o.err = true, err
	case err != nil:
		o.err = err
	default:
		o.scanned = true
		o.matches = trim(ms, opts.KeepOffsets)
	}
	return o
}

// scanFile is scanOne in the scan worker: it is given the file, applies
// the guard and scans; only the matches kept come back.
func scanFile(ctx context.Context, rs *RuleSet, opts Options, i int, t Target) outcome {
	o := outcome{idx: i, t: t}
	f := rulesets.FileScan{Path: opts.Store.Path(t.SHA256), Keep: opts.KeepOffsets}
	if t.Check {
		g := rs.Guard
		f.Guard = &g
	}
	res, err := opts.Files.ScanFile(ctx, rs.Pool, f)
	o.elapsed = res.Elapsed
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, buffer.ErrSymlink) || errors.Is(err, buffer.ErrNotRegular):
		o.missing = true
	case errors.Is(err, rulesets.ErrTimeout):
		o.timeout, o.err = true, err
	case err != nil:
		o.err = err
	case res.Skipped:
		o.skipped = true
	default:
		o.scanned = true
		o.matches = trim(res.Matches, opts.KeepOffsets)
	}
	return o
}

// trim caps each pattern's kept matches, so a common pattern in a large
// file does not hold thousands of offsets per hit.
func trim(ms []rulesets.Match, keep int) []rulesets.Match {
	for i := range ms {
		for j := range ms[i].Patterns {
			if p := &ms[i].Patterns[j]; len(p.Matches) > keep {
				p.Matches = slices.Clip(p.Matches[:keep])
			}
		}
	}
	return ms
}

// Throttle pauses a scan between files: background probes pause while a
// wizard test runs. A nil
// *Throttle never pauses. Safe for concurrent use.
type Throttle struct {
	mu     sync.Mutex
	paused bool
	resume chan struct{}
}

// Pause holds every worker before its next file.
func (t *Throttle) Pause() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.paused {
		t.paused, t.resume = true, make(chan struct{})
	}
}

// Resume releases paused workers.
func (t *Throttle) Resume() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.paused {
		t.paused = false
		close(t.resume)
	}
}

// Paused reports whether the throttle holds workers.
func (t *Throttle) Paused() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.paused
}

func (t *Throttle) wait(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	paused, ch := t.paused, t.resume
	t.mu.Unlock()
	if !paused {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
