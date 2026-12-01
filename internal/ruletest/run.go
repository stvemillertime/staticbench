package ruletest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
	"staticbench/internal/wizard"
)

// Caps on what a report lists (all are counted).
const (
	MaxListed     = 500 // TP and FP files
	MaxNearMisses = 200
	// RedundantAt is the overlap at which a published rule makes the
	// tested rule redundant (90%).
	RedundantAt = 0.9
	// refOffsets is how many matches per pattern the sample and
	// reference scan keeps, for expect_offsets.
	refOffsets = 4096
)

// Sample is the open sample the rule was written from (the wizard's
// current sample): scanned from its own mapping, first.
type Sample struct {
	SHA256 evidence.BufferID
	Data   []byte
	Format string
}

// Request is one test run.
type Request struct {
	ID      uint64 // names the run in its messages (0: assigned)
	Prelude string
	// Source holds the rules (no imports). Rules names the rules to
	// test; nil tests every public rule of Source.
	Source   string
	Rules    []string
	Specs    map[string]Spec // per rule; a missing rule has an empty spec
	Sample   *Sample
	Corpora  []string // nil: every malware and goodware corpus
	NoGuard  bool
	NoCorpus bool // the sample and the unit tests only (a wizard save)
	Workers  int
	Timeout  time.Duration
	// Redundancy is the rule set whose indexed matches the TP set is
	// compared with (default prod).
	Redundancy string
	// Self names the rule a tested rule stands for in that set, when it
	// was renamed for the run (an A/B variant): its own
	// published matches are not an overlap.
	Self map[string]string
	// OnHit sees every corpus hit (the rules' and the shadows' matches of
	// one file) as it streams in, after the report took it; called from
	// one goroutine at a time (the A/B diff's gained and lost files).
	OnHit func(scan.FileHit)
}

// Env is what a run reads: the index (corpora, published rules'
// postings) and the sample store. Either may be nil: without the index
// the corpus stage and the redundancy check are skipped; without
// the store only the current sample is scanned.
type Env struct {
	DB    *index.DB
	Store *corpus.Store
	// Files scans the corpora's files in the scan worker (internal/
	// worker): a file that crashes or hangs it costs that file only. nil
	// scans in this process.
	Files rulesets.FileScanner
}

// Progress is published while a run goes: a snapshot after each stage
// and every scanner progress tick of the corpus stage.
type Progress struct {
	ID     uint64
	Report *Report
}

// Done is published once at the end, with the final report (also on
// error or cancellation: what was measured).
type Done struct {
	ID     uint64
	Report *Report
	Err    error
}

var nextID atomic.Uint64

// NewID is a fresh run id.
func NewID() uint64 { return nextID.Add(1) }

// tested is a rule under test with its running state.
type tested struct {
	rep    *RuleReport
	parts  rulesets.RuleParts
	shadow string
	spec   Spec
	goals  []Goal
	tpIDs  []int64
	fpIDs  []int64
}

// Run tests the request's rules. publish (may be nil) gets Progress
// snapshots and one Done. A cancelled ctx stops between files and returns
// the partial report with ctx's error.
func Run(ctx context.Context, env Env, req Request, publish func(tea.Msg)) (*Report, error) {
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	if req.ID == 0 {
		req.ID = NewID()
	}
	start := time.Now()
	rep := &Report{ID: req.ID, Stage: StageCompile, YaraVersion: yarax.Version}
	finish := func(err error) (*Report, error) {
		rep.Elapsed = time.Since(start)
		publish(Done{ID: req.ID, Report: rep, Err: err})
		return rep, err
	}
	ts, rs, closeSet, err := compileTest(req, rep)
	if err != nil {
		return finish(err)
	}
	defer closeSet()

	// Stage 1: the current sample and the references.
	rep.Stage = StageSample
	publish(Progress{ID: req.ID, Report: rep.Snapshot()})
	t0 := time.Now()
	if err := sampleStage(ctx, env, req, rs, ts, rep); err != nil {
		rep.SampleDur = time.Since(t0)
		decide(ts, rep, ctx.Err() != nil)
		return finish(err)
	}
	rep.SampleDur = time.Since(t0)
	publish(Progress{ID: req.ID, Report: rep.Snapshot()})

	// Stage 2: the corpora, malware first.
	switch {
	case req.NoCorpus:
	case env.DB == nil || env.Store == nil:
		rep.Notes = append(rep.Notes, "no index or sample store: the corpora were not scanned")
	default:
		rep.Stage = StageCorpus
		if err := corpusStage(ctx, env, req, rs, ts, rep, publish); err != nil {
			decide(ts, rep, true)
			return finish(err)
		}
		// Stage 3: the FP folders and the redundancy check.
		rep.Stage = StageRedundancy
		publish(Progress{ID: req.ID, Report: rep.Snapshot()})
		if err := afterCorpus(ctx, env, req, ts); err != nil {
			decide(ts, rep, true)
			return finish(err)
		}
	}
	rep.Stage = StageDone
	if req.NoCorpus {
		// A unit test only (a wizard save): goals need the corpora and
		// are left for the full test.
		for _, t := range ts {
			if len(t.goals) > 0 && len(rep.Notes) == 0 {
				rep.Notes = append(rep.Notes, "unit test only: goals need the corpora and were not evaluated")
			}
			t.goals = nil
		}
	}
	decide(ts, rep, ctx.Err() != nil)
	return finish(ctx.Err())
}

// compileTest compiles the source with a shadow per tested rule.
func compileTest(req Request, rep *Report) ([]*tested, *scan.RuleSet, func(), error) {
	parts, err := rulesets.ParseRules(req.Source)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ruletest: reading the rules: %w", err)
	}
	var ts []*tested
	var shadows strings.Builder
	byName := map[string]rulesets.RuleParts{}
	for _, p := range parts {
		byName[p.Name] = p
	}
	names := req.Rules
	if names == nil {
		for _, p := range parts {
			if !p.Private && !p.Global {
				names = append(names, p.Name)
			}
		}
	}
	if len(names) == 0 {
		return nil, nil, nil, errors.New("ruletest: no public rule to test")
	}
	for _, n := range names {
		p, ok := byName[n]
		if !ok {
			return nil, nil, nil, fmt.Errorf("ruletest: no rule %s in the source", n)
		}
		if p.Private || p.Global {
			return nil, nil, nil, fmt.Errorf("ruletest: %s is private or global: test a rule that reports matches", n)
		}
		t := &tested{rep: &RuleReport{Rule: n}, parts: p, spec: req.Specs[n]}
		for _, pd := range p.Patterns {
			if !slices.Contains(t.rep.Patterns, pd.ID) {
				t.rep.Patterns = append(t.rep.Patterns, pd.ID)
			}
		}
		for _, g := range t.spec.Goals {
			goal, err := ParseGoal(g)
			if err != nil {
				return nil, nil, nil, err
			}
			t.goals = append(t.goals, goal)
		}
		if sn, text, ok := p.Shadow(); ok {
			if _, clash := byName[sn]; !clash {
				t.shadow = sn
				t.rep.Shadow = true
				shadows.WriteString("\n" + text)
			}
		}
		ts = append(ts, t)
		rep.Rules = append(rep.Rules, t.rep)
	}
	src := req.Source
	if shadows.Len() > 0 {
		src += "\n" + shadows.String()
	}
	c, err := rulesets.CompileText(rulesets.DraftsName, req.Prelude, src)
	if err != nil {
		return nil, nil, nil, err
	}
	atomQuality(req, ts)
	po := rulesets.PoolOptions{Size: req.Workers, Timeout: req.Timeout}
	rs := scan.FromCompiled(c, po)
	rep.Guard = rs.Guard
	return ts, rs, rs.Pool.Close, nil // the pool destroys c's rules
}

// atomQuality fills each rule's atom notes from YARA-X's warnings and the
// wizard's atom check.
func atomQuality(req Request, ts []*tested) {
	chk, _ := rulesets.CheckRule(req.Prelude, req.Source)
	for _, t := range ts {
		for _, pd := range t.parts.Patterns {
			n := AtomNote{Pattern: pd.ID, Sev: "ok"}
			for _, w := range chk.Warnings {
				if w.File == rulesets.DraftOrigin && w.Line == pd.Line {
					n = AtomNote{Pattern: pd.ID, Sev: "warning", Code: w.Code, Text: w.Title}
				}
			}
			if n.Sev == "ok" {
				if f, ok := wizard.AtomCheck(pd.ID, pd.Body, pd.Mods); ok {
					sev := "warning"
					if f.Sev == wizard.SevInfo {
						sev = "info"
					}
					n = AtomNote{Pattern: pd.ID, Sev: sev, Code: f.Code, Text: f.Text}
				}
			}
			t.rep.Atoms = append(t.rep.Atoms, n)
		}
	}
}

// sampleStage scans the current sample and every reference in one
// explicit plan, keeping full offsets.
func sampleStage(ctx context.Context, env Env, req Request, rs *scan.RuleSet, ts []*tested, rep *Report) error {
	var shas []evidence.BufferID
	seen := map[evidence.BufferID]bool{}
	add := func(id evidence.BufferID) {
		if !seen[id] {
			seen[id] = true
			shas = append(shas, id)
		}
	}
	if req.Sample != nil {
		add(req.Sample.SHA256)
	}
	for _, t := range ts {
		for _, r := range append(slices.Clone(t.spec.Match), t.spec.NoMatch...) {
			if id, err := r.ID(); err == nil {
				add(id)
			}
		}
	}
	if len(shas) == 0 {
		return nil
	}
	known := map[evidence.BufferID]index.ScanTarget{}
	if env.DB != nil {
		kts, err := env.DB.ScanTargetsBySHA256(ctx, shas)
		if err != nil {
			return err
		}
		for _, kt := range kts {
			known[kt.SHA256] = kt
		}
	}
	var targets []index.ScanTarget
	for _, sha := range shas {
		t, ok := known[sha]
		if !ok {
			t = index.ScanTarget{SHA256: sha}
			if req.Sample != nil && sha == req.Sample.SHA256 {
				t.Size, t.Format = int64(len(req.Sample.Data)), req.Sample.Format
			} else if env.Store != nil {
				if fi, err := os.Stat(env.Store.Path(sha)); err == nil {
					t.Size = fi.Size()
				}
			}
		}
		targets = append(targets, t)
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
	res, err := scan.Run(ctx, rs, plan, scan.Options{Store: env.Store, Open: open, Files: env.Files, KeepOffsets: refOffsets, Workers: min(len(targets), 4)}, nil)
	if res == nil {
		return err
	}
	hits := map[evidence.BufferID][]rulesets.Match{}
	for _, h := range res.Hits {
		hits[h.Target.SHA256] = h.Matches
	}
	errs := map[string]string{}
	for _, e := range res.Errors {
		errs[e.SHA256] = e.Err
	}
	rep.Errors = append(rep.Errors, res.Errors...)
	phaseOf := map[evidence.BufferID]string{}
	for _, t := range targets {
		switch {
		case t.Mal:
			phaseOf[t.SHA256] = "malware"
		case t.Good:
			phaseOf[t.SHA256] = "goodware"
		case t.ID != 0:
			phaseOf[t.SHA256] = "references"
		default:
			phaseOf[t.SHA256] = "store"
		}
	}
	for _, t := range ts {
		if req.Sample != nil {
			sr := &SampleResult{SHA256: req.Sample.SHA256.String(), Err: errs[req.Sample.SHA256.String()]}
			ms := hits[req.Sample.SHA256]
			if m, ok := matchOf(ms, t.rep.Rule); ok {
				sr.Matched = true
				sr.Patterns = patternHits(m)
			} else if m, ok := matchOf(ms, t.shadow); ok && t.shadow != "" {
				sr.Patterns = patternHits(m)
			}
			for _, p := range t.rep.Patterns {
				if !slices.ContainsFunc(sr.Patterns, func(h PatternHits) bool { return h.ID == p }) {
					sr.Missing = append(sr.Missing, p)
				}
			}
			t.rep.Sample = sr
		}
		for i, list := range [][]Ref{t.spec.Match, t.spec.NoMatch} {
			for _, r := range list {
				t.rep.Units = append(t.rep.Units, unitResult(r, i == 0, t.rep.Rule, hits, errs, phaseOf))
			}
		}
	}
	return err
}

func matchOf(ms []rulesets.Match, rule string) (rulesets.Match, bool) {
	for _, m := range ms {
		if m.Rule == rule {
			return m, true
		}
	}
	return rulesets.Match{}, false
}

func patternHits(m rulesets.Match) []PatternHits {
	var out []PatternHits
	for _, p := range m.Patterns {
		h := PatternHits{ID: p.ID, Count: len(p.Matches)}
		for _, x := range p.Matches[:min(len(p.Matches), 8)] {
			h.Offsets = append(h.Offsets, x.Offset)
		}
		out = append(out, h)
	}
	return out
}

func unitResult(r Ref, match bool, rule string, hits map[evidence.BufferID][]rulesets.Match, errs map[string]string, phaseOf map[evidence.BufferID]string) UnitResult {
	u := UnitResult{Ref: r, Match: match}
	id, err := r.ID()
	if err != nil {
		u.Why = append(u.Why, err.Error())
		return u
	}
	u.Phase = phaseOf[id]
	if e, bad := errs[id.String()]; bad {
		u.Why = append(u.Why, e)
		return u
	}
	m, ok := matchOf(hits[id], rule)
	u.Matched = ok
	if !match {
		u.Pass = !ok
		if ok {
			u.Why = append(u.Why, "matched a no_match reference")
		}
		return u
	}
	if !ok {
		u.Why = append(u.Why, "did not match")
		return u
	}
	fired := map[string][]rulesets.Hit{}
	for _, p := range m.Patterns {
		fired[p.ID] = p.Matches
	}
	for _, s := range r.ExpectStrings {
		if len(fired[s]) == 0 {
			u.Why = append(u.Why, s+" did not fire")
		}
	}
	keys := make([]string, 0, len(r.ExpectOffsets))
	for k := range r.ExpectOffsets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, s := range keys {
		off := r.ExpectOffsets[s]
		if !slices.ContainsFunc(fired[s], func(h rulesets.Hit) bool { return h.Offset == off }) {
			u.Why = append(u.Why, fmt.Sprintf("%s not at 0x%x", s, off))
		}
	}
	u.Pass = len(u.Why) == 0
	return u
}

// corpusStage scans the corpora with the rules and their shadows, keeping
// what the report needs from each hit as it streams in.
func corpusStage(ctx context.Context, env Env, req Request, rs *scan.RuleSet, ts []*tested, rep *Report, publish func(tea.Msg)) error {
	plan, err := scan.PlanCorpora(ctx, env.DB, rs.Guard, scan.PlanOptions{Corpora: req.Corpora, NoGuard: req.NoGuard})
	if err != nil {
		return err
	}
	rep.Corpus = true
	for ph := range rep.Phases {
		rep.Phases[ph].Planned = plan.Planned[ph]
		rep.Phases[ph].PlannedBytes = plan.PlannedBytes[ph]
		rep.Phases[ph].GuardSkipped = plan.GuardSkipped[ph]
	}
	// An fp_files goal is decided by the goodware hit that breaks it, so
	// the scan stops there when every tested rule has one.
	stop, stopRules := 0, []string{}
	for _, t := range ts {
		n := 0
		for _, g := range t.goals {
			if s := g.GoodStop(); s > 0 && (n == 0 || s < n) {
				n = s
			}
		}
		if n == 0 {
			stop, stopRules = 0, nil
			break
		}
		stop = max(stop, n)
		stopRules = append(stopRules, t.rep.Rule)
	}
	rep.StopGood = stop
	for _, t := range ts {
		t.rep.Metrics = Metrics{FPByCategory: map[string]int{}}
	}
	opts := scan.Options{Store: env.Store, Files: env.Files, Workers: req.Workers, StopAfterGood: stop, StopRules: stopRules, NoHits: true, KeepOffsets: 1}
	pub := func(m tea.Msg) {
		p, ok := m.(scan.Progress)
		if !ok {
			return
		}
		for _, h := range p.New {
			for _, t := range ts {
				t.add(h)
			}
			if req.OnHit != nil {
				req.OnHit(h)
			}
		}
		rep.Phases = p.Phases
		rep.Elapsed = p.Elapsed
		publish(Progress{ID: req.ID, Report: rep.Snapshot()})
	}
	res, err := scan.Run(ctx, rs, plan, opts, pub)
	if res != nil {
		rep.Phases, rep.Workers, rep.Stopped = res.Phases, res.Workers, res.Stopped
		rep.Errors = append(rep.Errors, res.Errors...)
	}
	for _, t := range ts {
		t.settle()
	}
	return err
}

// add takes one corpus hit.
func (t *tested) add(h scan.FileHit) {
	m := &t.rep.Metrics
	if _, ok := matchOf(h.Matches, t.rep.Rule); ok {
		tg := h.Target
		switch {
		case tg.Mal:
			m.TPFiles++
			t.tpIDs = append(t.tpIDs, tg.ID)
			t.rep.TP = keep(t.rep.TP, tg, MaxListed, planLess)
		case !tg.Good:
			m.Other++
		}
		if tg.Good {
			m.FPFiles++
			t.fpIDs = append(t.fpIDs, tg.ID)
			t.rep.FP = keep(t.rep.FP, tg, MaxListed, planLess)
		}
		if tg.Mal && tg.Good {
			m.Both++
		}
		return
	}
	sm, ok := matchOf(h.Matches, t.shadow)
	if !ok || t.shadow == "" {
		return
	}
	var hit []string
	for _, p := range sm.Patterns {
		if !slices.Contains(hit, p.ID) {
			hit = append(hit, p.ID)
		}
	}
	if 2*len(hit) < len(t.rep.Patterns) {
		return
	}
	m.NearMisses[h.Target.Phase]++
	nm := NearMiss{Target: h.Target, SHA256: h.Target.SHA256.String(), Phase: h.Target.Phase.String(), Hit: hit}
	for _, p := range t.rep.Patterns {
		if !slices.Contains(hit, p) {
			nm.Missing = append(nm.Missing, p)
		}
	}
	t.rep.NearMisses = keep(t.rep.NearMisses, nm, MaxNearMisses, nearLess)
}

// settle sorts and trims the kept lists.
func (t *tested) settle() {
	t.rep.TP = trimSorted(t.rep.TP, MaxListed, planLess)
	t.rep.FP = trimSorted(t.rep.FP, MaxListed, planLess)
	t.rep.NearMisses = trimSorted(t.rep.NearMisses, MaxNearMisses, nearLess)
	slices.Sort(t.tpIDs)
	slices.Sort(t.fpIDs)
}

func planLess(a, b scan.Target) int {
	if a.Phase != b.Phase {
		return int(a.Phase) - int(b.Phase)
	}
	switch {
	case a.ID < b.ID:
		return -1
	case a.ID > b.ID:
		return 1
	}
	return 0
}

// nearLess puts the closest near-misses first: fewer missing patterns,
// then malware before goodware, then sample id.
func nearLess(a, b NearMiss) int {
	if len(a.Missing) != len(b.Missing) {
		return len(a.Missing) - len(b.Missing)
	}
	return planLess(a.Target, b.Target)
}

// keep appends x, and trims to the best n once the list doubles, so a
// broad rule does not hold every hit.
func keep[T any](s []T, x T, n int, less func(a, b T) int) []T {
	s = append(s, x)
	if len(s) >= 2*n {
		s = trimSorted(s, n, less)
	}
	return s
}

func trimSorted[T any](s []T, n int, less func(a, b T) int) []T {
	slices.SortFunc(s, less)
	if len(s) > n {
		s = slices.Clip(s[:n])
	}
	return s
}

// afterCorpus reads the FP categories and the
// published rules' overlaps.
func afterCorpus(ctx context.Context, env Env, req Request, ts []*tested) error {
	set := req.Redundancy
	if set == "" {
		set = rulesets.ProdName
	}
	// The FP files are split by goodware folder only where the goodware
	// has more than one: with one, or none, the split says nothing.
	split, err := env.DB.GoodSplits(ctx)
	if err != nil {
		return err
	}
	for _, t := range ts {
		// Each FP file counts once in every goodware folder it is in:
		// its paths say which.
		if split {
			folders, err := env.DB.GoodFolders(ctx, t.fpIDs)
			if err != nil {
				return err
			}
			t.rep.FPCats = make(map[int64]string, len(folders))
			m := &t.rep.Metrics
			for _, id := range t.fpIDs {
				f := folders[id]
				t.rep.FPCats[id] = strings.Join(f, ", ")
				if len(f) == 0 {
					m.FPByCategory[""]++
				}
				for _, d := range f {
					m.FPByCategory[d]++
				}
			}
		}
		ovs, err := env.DB.RuleOverlaps(ctx, set, t.tpIDs)
		if err != nil {
			return err
		}
		self := "yara:" + set + "/" + t.rep.Rule
		if n := req.Self[t.rep.Rule]; n != "" {
			self = "yara:" + set + "/" + n
		}
		for _, o := range ovs {
			if o.Key == self {
				continue
			}
			ov := Overlap{Rule: o.Key, Shared: o.Shared, OursOnly: len(t.tpIDs) - o.Shared, TheirOnly: o.Theirs - o.Shared}
			if len(t.tpIDs) > 0 {
				ov.Overlap = float64(o.Shared) / float64(len(t.tpIDs))
			}
			ov.Redundant = ov.Overlap >= RedundantAt
			t.rep.Overlaps = append(t.rep.Overlaps, ov)
			if len(t.rep.Overlaps) == 5 {
				break
			}
		}
	}
	return nil
}

func phaseName(ph scan.Phase) string {
	switch ph {
	case scan.PhaseMal:
		return "malware"
	case scan.PhaseGood:
		return "goodware"
	}
	return "reference"
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// phaseDone: every file of the phase was scanned. After the goodware stop
// the remaining goodware targets are marked done without a scan, so the
// goodware phase is incomplete then.
func phaseDone(rep *Report, ph scan.Phase) bool {
	ps := rep.Phases[ph]
	if ph != scan.PhaseMal && rep.Stopped == scan.StopGoodLimit {
		return false
	}
	return rep.Corpus && ps.Done == ps.Planned
}

// decide evaluates goals and the verdict of every rule.
func decide(ts []*tested, rep *Report, partial bool) {
	for _, t := range ts {
		r := t.rep
		r.Goals = nil
		for _, g := range t.goals {
			r.Goals = append(r.Goals, g.Eval(t.value(g, rep)))
		}
		r.Why = nil
		fail, undecided, checked := false, false, false
		if r.Sample != nil {
			checked = true
			if !r.Sample.Matched {
				fail = true
				why := "the current sample did not match"
				if len(r.Sample.Missing) > 0 {
					why += " (missing " + strings.Join(r.Sample.Missing, ", ") + ")"
				}
				r.Why = append(r.Why, why)
			}
		}
		for _, u := range r.Units {
			checked = true
			if !u.Pass {
				fail = true
				r.Why = append(r.Why, fmt.Sprintf("unit test %.12s: %s", u.Ref.SHA256, strings.Join(u.Why, "; ")))
			}
		}
		for _, g := range r.Goals {
			checked = true
			switch g.State {
			case GoalFail:
				fail = true
				r.Why = append(r.Why, "goal "+g.Goal+" failed ("+g.Have+")")
			case GoalUnknown:
				undecided = true
				r.Why = append(r.Why, "goal "+g.Goal+" undecided: "+g.Why)
			}
		}
		if partial && !fail {
			undecided = true
			r.Why = append(r.Why, "the run did not finish")
		}
		switch {
		case fail:
			r.Verdict = Fail
		case undecided:
			r.Verdict = Incomplete
		case !checked:
			r.Verdict = Untested
			r.Why = append(r.Why, "no sample, reference or goal to check")
		default:
			r.Verdict = Pass
		}
		// A redundant overlap is not a reason here: it never decides the
		// verdict, and among the reasons a test did not pass it read as
		// one. It is on the overlap's own row (Overlap.Redundant).
	}
}

// value measures goal g's metric.
func (t *tested) value(g Goal, rep *Report) Value {
	m := t.rep.Metrics
	malDone, goodDone := phaseDone(rep, scan.PhaseMal), phaseDone(rep, scan.PhaseGood)
	// A file that timed out or failed was not scanned to the end: it may
	// match, so it widens the count instead of counting as a non-match.
	count := func(n int, done bool, why string, ph scan.Phase) Value {
		if !rep.Corpus {
			return Unknown("the corpora were not scanned")
		}
		if !done {
			return AtLeast(float64(n), fmt.Sprint(n), why)
		}
		if u := rep.Phases[ph].Unscanned(); u > 0 {
			return Value{Lo: float64(n), Hi: float64(n + u), Text: fmt.Sprintf("%d to %d", n, n+u),
				Why: fmt.Sprintf("%d %s file%s timed out or failed: not counted as non-matches", u, phaseName(ph), plural(u))}
		}
		return Exact(float64(n), fmt.Sprint(n))
	}
	switch g.Metric {
	case MetricTP:
		return count(m.TPFiles, malDone, "the malware scan did not finish", scan.PhaseMal)
	case MetricFP:
		why := "the goodware scan did not finish"
		if rep.Stopped == scan.StopGoodLimit {
			why = fmt.Sprintf("the scan stopped at %d goodware hits", rep.StopGood)
		}
		return count(m.FPFiles, goodDone, why, scan.PhaseGood)
	case MetricNearMiss:
		return count(m.NearMisses[scan.PhaseMal], malDone, "the malware scan did not finish", scan.PhaseMal)
	case MetricOverlap:
		if !rep.Corpus || rep.Stage != StageDone && rep.Stage != StageRedundancy {
			return Unknown("the corpora were not scanned")
		}
		best := 0.0
		for _, o := range t.rep.Overlaps {
			best = max(best, o.Overlap)
		}
		if !malDone {
			return Unknown("the malware scan did not finish")
		}
		return Exact(best, fmt.Sprintf("%.2f", best))
	}
	return Unknown("unknown metric")
}
