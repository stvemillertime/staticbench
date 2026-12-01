// Package abdiff is the rule wizard's A/B diff
// (the A and B columns and "delta B−A").
//
// Variants B…N of a rule are compiled into one set with A, each renamed
// <rule>__v<label>, and tested by ruletest in one run, so one read of the
// corpora serves every variant. Each variant gets
// its own ruletest report (sample, unit tests, metrics, goals, verdict)
// against the same spec. Gained and lost files come from the corpus hits
// as they stream in: every file is scanned with every variant at once, so
// a hit tells exactly which variants matched it. Scan time cannot be split
// within a shared pass, so after it each variant is timed alone over the
// same small slice of the corpora (the cost probe).
package abdiff

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
)

// rule's goals and references).
type Request struct {
	ID         uint64
	Prelude    string
	Variants   []Variant // A first: the others are compared with it
	Spec       ruletest.Spec
	Sample     *ruletest.Sample
	Corpora    []string
	NoGuard    bool
	NoCorpus   bool
	Workers    int
	Timeout    time.Duration
	Redundancy string
	// CostBytes and CostFiles bound the cost probe (0: the defaults);
	// NoCost skips it.
	CostBytes int64
	CostFiles int
	NoCost    bool
}

// Done is published once at the end (also on error or cancellation).
// Progress while the run goes is ruletest.Progress with the same ID.
type Done struct {
	ID     uint64
	Report *Report
	Err    error
}

// Run tests every variant in one pass and diffs each against A. publish
// (may be nil) gets ruletest.Progress snapshots and one Done.
func Run(ctx context.Context, env ruletest.Env, req Request, publish func(tea.Msg)) (*Report, error) {
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	if req.ID == 0 {
		req.ID = ruletest.NewID()
	}
	rep := &Report{ID: req.ID}
	vs, src, err := Build(req.Variants)
	if err != nil {
		publish(Done{ID: req.ID, Report: rep, Err: err})
		return rep, err
	}
	rep.Variants = vs
	treq := ruletest.Request{ID: req.ID, Prelude: req.Prelude, Source: src, Specs: map[string]ruletest.Spec{},
		Self: map[string]string{}, Sample: req.Sample, Corpora: req.Corpora,
		NoGuard: req.NoGuard, NoCorpus: req.NoCorpus, Workers: req.Workers, Timeout: req.Timeout, Redundancy: req.Redundancy}
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = v.Tested
		treq.Specs[v.Tested] = req.Spec.Clone()
		treq.Self[v.Tested] = v.Name
	}
	treq.Rules = names
	col := newCollector(names)
	treq.OnHit = col.add
	trep, err := ruletest.Run(ctx, env, treq, func(m tea.Msg) {
		if _, done := m.(ruletest.Done); !done {
			publish(m)
		}
	})
	rep.Test = trep
	if err != nil && trep != nil && trep.Stage == ruletest.StageCompile {
		err = nameBroken(req.Prelude, vs, err)
	}
	if trep != nil {
		rep.Diffs = col.finish(trep, vs)
	}
	if err == nil && !req.NoCost && trep != nil {
		snap := *trep
		snap.Stage = StageCost
		publish(ruletest.Progress{ID: req.ID, Report: &snap})
		rep.Cost, err = probeCost(ctx, env, req, vs, trep.Guard)
		if rep.Cost != nil {
			for _, d := range rep.Diffs {
				d.Cost = costDelta(rep.Cost, vs, d.Label)
			}
		}
		if err != nil && ctx.Err() == nil {
			rep.Cost = &Cost{Note: "cost probe failed: " + err.Error()}
			err = nil
		}
	}
	publish(Done{ID: req.ID, Report: rep, Err: err})
	return rep, err
}

// nameBroken names the variant that does not compile, compiling each
// alone (the shared set's error has the joined source's lines).
func nameBroken(prelude string, vs []Variant, err error) error {
	for _, v := range vs {
		chk, cerr := rulesets.CheckRule(prelude, mustStrip(v.Text))
		switch {
		case cerr != nil:
			return fmt.Errorf("abdiff: variant %s: %w", v.Label, cerr)
		case !chk.OK():
			return fmt.Errorf("abdiff: variant %s does not compile: %s", v.Label, chk.Errors[0])
		}
	}
	return err
}

// collector diffs each variant against A from the corpus hits.
type collector struct {
	names []string
	diffs []*Diff
	hit   []bool
}

func newCollector(names []string) *collector {
	c := &collector{names: names, hit: make([]bool, len(names))}
	for range names[min(1, len(names)):] {
		c.diffs = append(c.diffs, &Diff{})
	}
	return c
}

func (c *collector) add(h scan.FileHit) {
	hit := false
	for i, n := range c.names {
		c.hit[i] = slices.ContainsFunc(h.Matches, func(m rulesets.Match) bool { return m.Rule == n })
		hit = hit || c.hit[i]
	}
	if !hit {
		return // only shadows matched
	}
	tg := h.Target
	for i, d := range c.diffs {
		b := c.hit[i+1]
		if b == c.hit[0] {
			continue
		}
		set := &d.Lost
		if b {
			set = &d.Gained
		}
		if tg.Mal {
			set[Mal].Put(tg)
		}
		if tg.Good {
			set[Good].Put(tg)
		}
		if !tg.Mal && !tg.Good {
			set[Other].Put(tg)
		}
	}
}

// finish computes each diff's deltas from the variants' reports.
func (c *collector) finish(rep *ruletest.Report, vs []Variant) []*Diff {
	if len(vs) < 2 {
		return nil
	}
	a := rep.Rule(vs[0].Tested)
	goodPartial := rep.Stopped == scan.StopGoodLimit || rep.Phases[scan.PhaseGood].Done < rep.Phases[scan.PhaseGood].Planned
	for i, d := range c.diffs {
		for k := range d.Gained {
			d.Gained[k].Trim()
			d.Lost[k].Trim()
		}
		d.Base, d.Label = vs[0].Label, vs[i+1].Label
		b := rep.Rule(vs[i+1].Tested)
		if a == nil || b == nil {
			continue
		}
		d.GoodPartial = rep.Corpus && goodPartial
		d.VerdictA, d.VerdictB = a.Verdict, b.Verdict
		switch {
		case a.Sample == nil || b.Sample == nil:
		case a.Sample.Matched && !b.Sample.Matched:
			d.Sample = d.Label + " no longer matches this sample"
		case !a.Sample.Matched && b.Sample.Matched:
			d.Sample = d.Label + " matches this sample, " + d.Base + " does not"
		}
		if rep.Corpus {
			ma, mb := a.Metrics, b.Metrics
			d.TP = delta(ma.TPFiles, mb.TPFiles)
			d.FP = delta(ma.FPFiles, mb.FPFiles)
			d.Near = delta(ma.NearMisses[scan.PhaseMal], mb.NearMisses[scan.PhaseMal])
		}
		ga := map[string]ruletest.GoalState{}
		for _, g := range a.Goals {
			ga[g.Goal] = g.State
		}
		for _, g := range b.Goals {
			if s, ok := ga[g.Goal]; ok && s != g.State {
				d.GoalsChanged = append(d.GoalsChanged, fmt.Sprintf("%s: %s → %s", g.Goal, s, g.State))
			}
		}
	}
	return c.diffs
}

func delta(a, b int) IntDelta { return IntDelta{A: a, B: b, D: b - a} }

func costDelta(c *Cost, vs []Variant, label string) *CostDelta {
	if c == nil || len(c.Times) != len(vs) {
		return nil
	}
	for i, v := range vs {
		if v.Label == label && c.Times[0] > 0 {
			return &CostDelta{A: c.Times[0], B: c.Times[i], Pct: 100 * float64(c.Times[i]-c.Times[0]) / float64(c.Times[0])}
		}
	}
	return nil
}

// probeCost scans each variant alone over the same small slice of the
// corpora (and the current sample), on warm pages after one untimed pass
// of A, and reports the summed YARA-X time of each: a CPU measure, so the
// worker count does not change it much.
func probeCost(ctx context.Context, env ruletest.Env, req Request, vs []Variant, guard rulesets.Guard) (*Cost, error) {
	maxBytes, maxFiles := req.CostBytes, req.CostFiles
	if maxBytes <= 0 {
		maxBytes = DefaultCostBytes
	}
	if maxFiles <= 0 {
		maxFiles = DefaultCostFiles
	}
	var targets []index.ScanTarget
	if req.Sample != nil {
		targets = append(targets, index.ScanTarget{SHA256: req.Sample.SHA256, Size: int64(len(req.Sample.Data)), Format: req.Sample.Format})
	}
	if !req.NoCorpus && env.DB != nil && env.Store != nil {
		plan, err := scan.PlanCorpora(ctx, env.DB, guard, scan.PlanOptions{Corpora: req.Corpora, NoGuard: req.NoGuard})
		if err != nil {
			return nil, err
		}
		targets = append(targets, spread(plan.Targets, maxBytes, maxFiles)...)
	}
	c := &Cost{}
	if len(targets) == 0 {
		c.Note = "nothing to time"
		return c, nil
	}
	plan := scan.NewPlan(targets, rulesets.AnyFile())
	open := func(t scan.Target) ([]byte, func() error, error) {
		if req.Sample != nil && t.SHA256 == req.Sample.SHA256 {
			return req.Sample.Data, func() error { return nil }, nil
		}
		if env.Store == nil {
			return nil, nil, errors.New("no sample store")
		}
		return buffer.Map(env.Store.Path(t.SHA256))
	}
	opts := scan.Options{Store: env.Store, Open: open, Workers: min(DefaultCostWorkers, len(targets)), NoHits: true, KeepOffsets: 1}
	sets := make([]*scan.RuleSet, len(vs))
	defer func() {
		for _, rs := range sets {
			if rs != nil {
				rs.Pool.Close()
			}
		}
	}()
	var closers []func()
	defer func() {
		for _, f := range closers {
			f()
		}
	}()
	for i, v := range vs {
		text, err := rulesets.RenameRule(mustStrip(v.Text), v.Name, v.Tested)
		if err != nil {
			return nil, err
		}
		cp, err := rulesets.CompileText(rulesets.DraftsName, req.Prelude, text)
		if err != nil {
			return nil, fmt.Errorf("variant %s: %w", v.Label, err)
		}
		sets[i] = scan.FromCompiled(cp, rulesets.PoolOptions{Size: opts.Workers, Timeout: req.Timeout})
		closers = append(closers, sets[i].Pool.Close) // the pool destroys cp's rules
	}
	timed := func(rs *scan.RuleSet) (time.Duration, *scan.Result, error) {
		res, err := scan.Run(ctx, rs, plan, opts, nil)
		if res == nil {
			return 0, nil, err
		}
		var d time.Duration
		for _, ps := range res.Phases {
			d += ps.ScanTime
		}
		return d, res, err
	}
	_, res, err := timed(sets[0])
	if err != nil {
		return nil, err
	}
	for _, ps := range res.Phases {
		c.Files += ps.Scanned
		c.Bytes += ps.Bytes
	}
	c.Times = make([]time.Duration, len(vs))
	for i, rs := range sets {
		d, _, err := timed(rs)
		if err != nil {
			return nil, err
		}
		c.Times[i] = d
	}
	return c, nil
}

func mustStrip(s string) string {
	if t, err := rulesets.StripImports(s); err == nil {
		return t
	}
	return s
}

// spread picks targets evenly through the plan (both corpora, in plan
// order) up to the byte and file bounds, skipping files the guard would
// only data-check.
func spread(ts []scan.Target, maxBytes int64, maxFiles int) []index.ScanTarget {
	var pool []scan.Target
	for _, t := range ts {
		if !t.Check && t.Size > 0 {
			pool = append(pool, t)
		}
	}
	if len(pool) == 0 {
		return nil
	}
	var total int64
	for _, t := range pool {
		total += t.Size
	}
	n := min(len(pool), maxFiles)
	if total > maxBytes && total > 0 {
		n = min(n, max(1, int(int64(len(pool))*maxBytes/total)))
	}
	out := make([]index.ScanTarget, 0, n)
	var bytes int64
	step := float64(len(pool)) / float64(n)
	for i := 0; i < n; i++ {
		t := pool[int(float64(i)*step)]
		if bytes+t.Size > maxBytes && len(out) > 0 {
			break
		}
		bytes += t.Size
		out = append(out, t.ScanTarget)
	}
	return out
}
