// Package ruleprof times rules one at a time over a fixed slice of the
// corpora (`staticbench rule profile`, the Library's
// time column).
//
// YARA-X can time each rule itself, but only in a library built with
// `rules-profiling`, and neither library staticbench links has it
// (rulesets.RulesProfiling, checked on this branch). So each rule is
// compiled alone: the prelude, the set's global rules and the helpers it
// references (its closure), nothing else. A baseline, the prelude alone,
// is timed the same way: it is what every scan pays whatever the rule
// (the prelude's modules parse every file). A rule's own time is its
// time over the slice minus the baseline's.
//
// Each file of the slice is scanned Reps times and its fastest scan is
// kept, which takes out most of the noise of other work on the machine;
// a rule's time is the sum over the files. Rules are timed by Workers
// goroutines, one rule each, each scan on one thread, and every scan of
// a rule is taken right after a scan of the same file by the worker's
// own baseline, so the two see the same load (with 4 workers a baseline
// timed apart came out 25% off).
//
// Samples are only mapped read-only and scanned by YARA-X; nothing is
// executed and nothing is written.
package ruleprof

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/rulesets"
)

// Defaults of a profile.
const (
	DefaultPerSide = 50       // malware samples, and goodware samples
	DefaultMaxSize = 64 << 20 // the largest file the slice takes
	DefaultReps    = 3
	DefaultWorkers = 4
	DefaultTimeout = 30 * time.Second
)

// Sample is one file of the slice.
type Sample struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Format string `json:"format"`
	Mal    bool   `json:"mal"`
}

// Slice is the files every rule is timed over.
type Slice struct {
	Samples []Sample `json:"samples"`
	MaxSize int64    `json:"max_size"`
	PerSide int      `json:"per_side"` // asked for: 50 malware and 50 goodware
}

// Hash names the slice: sha256 over its files and their sides, in order.
func (s Slice) Hash() string {
	h := sha256.New()
	for _, x := range s.Samples {
		side := "g"
		if x.Mal {
			side = "m"
		}
		fmt.Fprintf(h, "%s %s\n", side, x.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Count is the slice's malware and goodware files and their bytes.
func (s Slice) Count() (mal, good int, bytes int64) {
	for _, x := range s.Samples {
		if x.Mal {
			mal++
		} else {
			good++
		}
		bytes += x.Size
	}
	return mal, good, bytes
}

// Rule is one rule to time: its closure without the prelude.
type Rule struct {
	Name string
	Body string
}

// Request is one profile.
type Request struct {
	ID        uint64
	Namespace string // the set the rules are compiled in ("prod")
	Prelude   string
	Rules     []Rule
	Slice     Slice
	// Open maps a sample read-only; close unmaps it.
	Open func(Sample) (data []byte, closeFn func() error, err error)
	// Files and Path time the scans in the scan worker instead
	// (internal/worker): Path is a sample's file, and
	// the time is the scan's own, measured in the worker. A file that
	// crashes or hangs the worker is that scan's error or timeout. Open
	// is not used then.
	Files   rulesets.FileScanner
	Path    func(Sample) string
	Reps    int
	Workers int
	Timeout time.Duration // per scan
}

// RuleProfile is one rule's times. Own is what the rule adds to a scan
// of the slice; Total includes the baseline.
type RuleProfile struct {
	Rule    string        `json:"rule"`
	Own     time.Duration `json:"own_ns"`
	Total   time.Duration `json:"total_ns"`
	Compile time.Duration `json:"compile_ns"` // the closure with the prelude
	// Slowest is the file the rule added the most time to, and how much.
	Slowest     string        `json:"slowest_sha256,omitempty"`
	SlowestTime time.Duration `json:"slowest_ns,omitempty"`
	MatchedMal  int           `json:"matched_mal"`
	MatchedGood int           `json:"matched_good"`
	Timeouts    int           `json:"timeouts,omitempty"`
	Errors      int           `json:"errors,omitempty"`
	// Warnings are YARA-X's compiler warnings on the rule's own text
	// (slow_pattern, potentially_slow_loop…), "code: title".
	Warnings []string `json:"warnings,omitempty"`
	// Err is why the rule was not timed (it did not compile alone).
	Err string `json:"error,omitempty"`
}

// Report is a profile's result. Rules are the slowest first.
type Report struct {
	ID              uint64        `json:"-"`
	Set             string        `json:"set"`
	YaraX           string        `json:"yara_x"`
	RulesProfiling  bool          `json:"rules_profiling"` // the library could have timed the rules itself
	Slice           Slice         `json:"slice"`
	SliceHash       string        `json:"slice_hash"`
	Reps            int           `json:"reps"`
	Workers         int           `json:"workers"`
	Baseline        time.Duration `json:"baseline_ns"`
	BaselineCompile time.Duration `json:"baseline_compile_ns"`
	Rules           []RuleProfile `json:"rules"`
	Missing         int           `json:"missing,omitempty"` // slice files that could not be mapped
	Elapsed         time.Duration `json:"elapsed_ns"`
	Cancelled       bool          `json:"cancelled,omitempty"`
}

// Progress is sent after the baseline and after each rule.
type Progress struct {
	ID          uint64
	Done, Total int // rules timed, of Total (the baseline is not counted)
	Rule        string
}

// Done ends a profile. Report is nil only when nothing was timed.
type Done struct {
	ID     uint64
	Report *Report
	Err    error
}

// ErrNoSamples is a profile with an empty slice.
var ErrNoSamples = errors.New("ruleprof: the slice is empty: no malware or goodware sample is in the store")

func (r *Request) defaults() {
	if r.Reps <= 0 {
		r.Reps = DefaultReps
	}
	if r.Workers <= 0 {
		r.Workers = DefaultWorkers
	}
	if r.Timeout <= 0 {
		r.Timeout = DefaultTimeout
	}
}

// timed is one rule's outcome, file by file: its fastest scan, and the
// fastest scan of the baseline taken beside it.
type timed struct {
	rule, base       []time.Duration
	matched          []bool
	timeouts, errors int
}

// Run profiles req.Rules. publish (nil: none) gets Progress, then Done.
// A cancelled ctx stops at the next file: the rules timed by then are
// kept in the report, which says it was cancelled, and the error is
// ctx's.
func Run(ctx context.Context, req Request, publish func(tea.Msg)) (*Report, error) {
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	rep, err := run(ctx, req, publish)
	publish(Done{ID: req.ID, Report: rep, Err: err})
	return rep, err
}

func run(ctx context.Context, req Request, publish func(tea.Msg)) (*Report, error) {
	start := time.Now()
	req.defaults()
	rep := &Report{ID: req.ID, Set: req.Namespace, YaraX: yarax.Version, RulesProfiling: rulesets.RulesProfiling(),
		Slice: req.Slice, SliceHash: req.Slice.Hash(), Reps: req.Reps, Workers: req.Workers}
	if len(req.Slice.Samples) == 0 {
		return nil, ErrNoSamples
	}
	// Map the slice once; every rule reads the same mappings. In the
	// worker, each scan is given the file.
	var files []file
	var keep []int // slice index of each file
	for i, s := range req.Slice.Samples {
		var fl file
		if req.Files != nil && req.Path != nil {
			fl.path = req.Path(s)
			if st, err := os.Lstat(fl.path); err != nil || !st.Mode().IsRegular() {
				rep.Missing++
				continue
			}
		} else {
			d, closeFn, err := req.Open(s)
			if err != nil {
				rep.Missing++
				continue
			}
			defer func() { _ = closeFn() }()
			fl.data = d
		}
		files = append(files, fl)
		keep = append(keep, i)
	}
	if len(files) == 0 {
		return nil, ErrNoSamples
	}
	// The baseline compiles once here, so a prelude that does not compile
	// stops the profile before any rule is tried.
	var err error
	if rep.BaselineCompile, err = compilePrelude(req); err != nil {
		return nil, err
	}

	type job struct {
		i          int
		name, body string
	}
	jobs := make(chan job)
	var mu sync.Mutex
	results := make([]RuleProfile, len(req.Rules))
	raw := make([]*timed, len(req.Rules))
	finished := make([]bool, len(req.Rules))
	done := 0
	var wg sync.WaitGroup
	for range min(req.Workers, len(req.Rules)) {
		wg.Go(func() {
			// Each worker scans with its own baseline beside every rule,
			// so the two are timed under the same load.
			bc, err := rulesets.CompileText(req.Namespace, req.Prelude, "")
			if err != nil {
				for range jobs { //nolint:revive // drain: the profile fails below
				}
				return
			}
			base := rulesets.NewPoolWith(bc.Yara, rulesets.PoolOptions{Size: 1, Timeout: req.Timeout})
			defer base.Close()
			for j := range jobs {
				t, compile, warnings, err := timeOne(ctx, req, base, j.name, j.body, files)
				if err != nil && ctx.Err() != nil {
					continue // cancelled: not timed
				}
				rp := RuleProfile{Rule: j.name, Compile: compile, Warnings: warnings}
				if err != nil {
					rp.Err = err.Error()
				}
				mu.Lock()
				raw[j.i], results[j.i], finished[j.i] = t, rp, true
				done++
				n := done
				mu.Unlock()
				publish(Progress{ID: req.ID, Done: n, Total: len(req.Rules), Rule: j.name})
			}
		})
	}
	func() {
		defer close(jobs)
		for i, r := range req.Rules {
			select {
			case jobs <- job{i: i, name: r.Name, body: r.Body}:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()

	// The baseline is each file's fastest baseline scan of the whole run.
	baseMin := make([]time.Duration, len(files))
	for _, t := range raw {
		if t == nil {
			continue
		}
		for f, d := range t.base {
			if baseMin[f] == 0 || d < baseMin[f] {
				baseMin[f] = d
			}
		}
	}
	for _, d := range baseMin {
		rep.Baseline += d
	}
	for i := range results {
		if !finished[i] {
			continue
		}
		rp := results[i]
		if t := raw[i]; t != nil && rp.Err == "" {
			rp.Timeouts, rp.Errors = t.timeouts, t.errors
			var base time.Duration
			for f, d := range t.rule {
				rp.Total += d
				base += t.base[f]
				own := max(d-t.base[f], 0)
				if own > rp.SlowestTime {
					rp.Slowest, rp.SlowestTime = req.Slice.Samples[keep[f]].SHA256, own
				}
				if t.matched[f] {
					if req.Slice.Samples[keep[f]].Mal {
						rp.MatchedMal++
					} else {
						rp.MatchedGood++
					}
				}
			}
			// Over the whole slice, not file by file: a sum of per-file
			// differences clipped at zero would count the noise of every
			// file the rule costs nothing on.
			rp.Own = max(rp.Total-base, 0)
		}
		rep.Rules = append(rep.Rules, rp)
	}
	Sort(rep.Rules)
	rep.Elapsed = time.Since(start)
	if err := ctx.Err(); err != nil {
		rep.Cancelled = true
		return rep, err
	}
	if len(rep.Rules) == 0 {
		return nil, errors.New("ruleprof: the prelude alone did not compile in a worker")
	}
	return rep, nil
}

// compilePrelude compiles the prelude alone once and times it: a prelude
// that does not compile stops the profile before any rule is tried.
func compilePrelude(req Request) (time.Duration, error) {
	t0 := time.Now()
	bc, err := rulesets.CompileText(req.Namespace, req.Prelude, "")
	if err != nil {
		return 0, fmt.Errorf("ruleprof: the prelude alone: %w", err)
	}
	el := time.Since(t0)
	bc.Yara.Destroy()
	return el, nil
}

// Sort orders profiles the slowest first: by own time, then total, then
// name; rules that were not timed last.
func Sort(rs []RuleProfile) {
	sort.SliceStable(rs, func(a, b int) bool {
		x, y := rs[a], rs[b]
		if (x.Err == "") != (y.Err == "") {
			return x.Err == ""
		}
		return cmp.Or(cmp.Compare(y.Own, x.Own), cmp.Compare(y.Total, x.Total), cmp.Compare(x.Rule, y.Rule)) < 0
	})
}

// file is one file of the slice: its mapping, or its path for the
// worker.
type file struct {
	data []byte
	path string
}

// scan times one scan of fl; a timed-out scan counts as the timeout.
func scan(ctx context.Context, req Request, p *rulesets.Pool, fl file) (el time.Duration, hits []string, timedOut bool, err error) {
	if fl.path != "" {
		res, err := req.Files.ScanFile(ctx, p, rulesets.FileScan{Path: fl.path, NamesOnly: true})
		if errors.Is(err, rulesets.ErrTimeout) {
			return req.Timeout, res.Names, true, err
		}
		return res.Elapsed, res.Names, false, err
	}
	start := time.Now()
	ferr := buffer.Guard(func() {
		hits, err = p.ScanNames(ctx, fl.data)
	})
	el = time.Since(start)
	switch {
	case ferr != nil:
		err = ferr
	case errors.Is(err, rulesets.ErrTimeout):
		return req.Timeout, hits, true, err
	}
	return el, hits, false, err
}

// timeOne compiles body against the prelude and scans every mapping Reps
// times, each scan beside one of the baseline (base), keeping each file's
// fastest of both. warnings are YARA-X's on body.
func timeOne(ctx context.Context, req Request, base *rulesets.Pool, name, body string, files []file) (*timed, time.Duration, []string, error) {
	t0 := time.Now()
	c, err := rulesets.CompileText(req.Namespace, req.Prelude, body)
	compile := time.Since(t0)
	if err != nil {
		return nil, compile, nil, err
	}
	var warnings []string
	for _, w := range c.Warnings {
		if w.File == rulesets.DraftOrigin {
			warnings = append(warnings, w.Code+": "+w.Title)
		}
	}
	slices.Sort(warnings)
	warnings = slices.Compact(warnings)
	pool := rulesets.NewPoolWith(c.Yara, rulesets.PoolOptions{Size: 1, Timeout: req.Timeout})
	defer pool.Close()
	t := &timed{rule: make([]time.Duration, len(files)), base: make([]time.Duration, len(files)), matched: make([]bool, len(files))}
	for rep := range req.Reps {
		for f, d := range files {
			if err := ctx.Err(); err != nil {
				return nil, compile, warnings, err
			}
			bel, _, _, _ := scan(ctx, req, base, d)
			el, hits, timedOut, serr := scan(ctx, req, pool, d)
			if rep == 0 {
				switch {
				case timedOut:
					t.timeouts++
				case serr != nil:
					t.errors++
				}
				t.matched[f] = slices.Contains(hits, name)
			}
			if rep == 0 || el < t.rule[f] {
				t.rule[f] = el
			}
			if rep == 0 || bel < t.base[f] {
				t.base[f] = bel
			}
		}
	}
	return t, compile, warnings, nil
}
