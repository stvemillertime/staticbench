package report

import (
	"slices"
	"staticbench/internal/rulesets/rulesrc"
	"staticbench/internal/scan/plan"
	"time"
)

// Stage is where a run is.
type Stage string

const (
	StageCompile    Stage = "compile"
	StageSample     Stage = "sample" // the current sample and the references
	StageCorpus     Stage = "corpus" // malware, then goodware
	StageRedundancy Stage = "redundancy"
	StageDone       Stage = "done"
)

// PatternHits is one pattern that fired in a file, with its first offsets.
type PatternHits struct {
	ID      string  `json:"id"`
	Count   int     `json:"count"`
	Offsets []int64 `json:"offsets"` // the first few
}

// SampleResult is the current sample's scan
// (it must match, and shows which strings hit at which offsets).
type SampleResult struct {
	SHA256   string        `json:"sha256"`
	Matched  bool          `json:"matched"`
	Patterns []PatternHits `json:"patterns,omitempty"`
	Missing  []string      `json:"missing,omitempty"` // patterns that did not fire
	Err      string        `json:"error,omitempty"`
}

// UnitResult is one reference of the unit test.
type UnitResult struct {
	Ref     Ref      `json:"ref"`
	Match   bool     `json:"match"` // a match reference (else no_match)
	Matched bool     `json:"matched"`
	Pass    bool     `json:"pass"`
	Why     []string `json:"why,omitempty"`
	Phase   string   `json:"phase,omitempty"` // the corpus it is in, or "references"/"store"
}

// AtomNote is the atom quality of one pattern: YARA-X's warnings on its
// line and the wizard's atom check (wizard.AtomCheck).
type AtomNote struct {
	Pattern string `json:"pattern"`
	Sev     string `json:"severity"` // "ok", "warning", "info"
	Code    string `json:"code,omitempty"`
	Text    string `json:"text,omitempty"`
}

// NearMiss is a file the rule's shadow matched and the rule did not, with
// at least half of the rule's patterns firing.
// Missing patterns are named; when every pattern fired, the
// rest of the condition (a feature, the guard, a count) failed.
type NearMiss struct {
	Target  plan.Target `json:"-"`
	SHA256  string      `json:"sha256"`
	Phase   string      `json:"phase"`
	Hit     []string    `json:"hit"`
	Missing []string    `json:"missing,omitempty"`
}

// Overlap is a published rule whose indexed malware matches overlap the
// TP set.
type Overlap struct {
	Rule      string  `json:"rule"` // yara:prod/<name>
	Shared    int     `json:"shared"`
	OursOnly  int     `json:"ours_only"`
	TheirOnly int     `json:"theirs_only"`
	Overlap   float64 `json:"overlap"` // Shared ÷ TP files
	Redundant bool    `json:"redundant"`
}

// Metrics are a rule's corpus counts.
// While the corpus stage runs they are running counts.
type Metrics struct {
	TPFiles int `json:"tp_files"`
	FPFiles int `json:"fp_files"`
	// FPByCategory groups FP files by goodware folder: the top-level
	// folder of each of the file's paths under the goodware corpus root.
	// A file in two folders counts in both, so the counts
	// can add up to more than FPFiles; "" is a file in none.
	FPByCategory map[string]int `json:"fp_by_category,omitempty"`
	Other        int            `json:"other"`
	Both         int            `json:"both"`        // files in both corpora (counted in TP and FP)
	NearMisses   [3]int         `json:"near_misses"` // per phase
}

// Clone copies the counts (a snapshot's).
func (m Metrics) Clone() Metrics {
	c := m
	c.FPByCategory = cloneMap(m.FPByCategory)
	return c
}

func cloneMap(m map[string]int) map[string]int {
	if m == nil {
		return nil
	}
	c := make(map[string]int, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// Verdict is a rule's overall outcome: promotion needs pass.
type Verdict string

const (
	Pass       Verdict = "pass"
	Fail       Verdict = "fail"
	Incomplete Verdict = "incomplete" // undecided goals, or a partial run
	Untested   Verdict = "untested"   // no sample, unit test or goal to check
)

// RuleReport is one tested rule.
type RuleReport struct {
	Rule     string        `json:"rule"`
	Patterns []string      `json:"patterns"`
	Shadow   bool          `json:"shadow"` // near-misses were measured
	Sample   *SampleResult `json:"sample,omitempty"`
	Units    []UnitResult  `json:"units,omitempty"`
	Metrics  Metrics       `json:"metrics"`
	Atoms    []AtomNote    `json:"atoms,omitempty"`
	// TP and FP list matched files (up to MaxListed, in plan order);
	// NearMisses the closest near-misses (up to MaxNearMisses).
	TP         []plan.Target    `json:"-"`
	FP         []plan.Target    `json:"-"`
	NearMisses []NearMiss       `json:"near_misses,omitempty"`
	Overlaps   []Overlap        `json:"overlaps,omitempty"`
	Goals      []GoalResult     `json:"goals,omitempty"`
	Verdict    Verdict          `json:"verdict"`
	Why        []string         `json:"why,omitempty"`
	FPCats     map[int64]string `json:"-"` // FP sample → its goodware folders, ", " between them
}

// Report is a run's result, or a snapshot of it while it runs.
type Report struct {
	ID        uint64             `json:"-"`
	Stage     Stage              `json:"stage"`
	Rules     []*RuleReport      `json:"rules"`
	Phases    [3]plan.PhaseStats `json:"phases"`
	Guard     rulesrc.Guard      `json:"guard"`
	Workers   int                `json:"workers"`
	Corpus    bool               `json:"corpus_scanned"`
	Stopped   plan.Stop          `json:"stopped,omitempty"`
	StopGood  int                `json:"stop_after_good,omitempty"`
	Elapsed   time.Duration      `json:"elapsed"`
	Notes     []string           `json:"notes,omitempty"`
	Errors    []plan.FileError   `json:"errors,omitempty"`
	SampleDur time.Duration      `json:"sample_elapsed"`
	// YaraVersion is the YARA-X that compiled and scanned the rules (a publish
	// reuses a passing test's hits only under the same version).
	YaraVersion string `json:"yara_x"`
}

// Rule returns the named rule's report, or nil.
func (r *Report) Rule(name string) *RuleReport {
	for _, rr := range r.Rules {
		if rr.Rule == name {
			return rr
		}
	}
	return nil
}

// Pass is true when every rule passed.
func (r *Report) Pass() bool {
	for _, rr := range r.Rules {
		if rr.Verdict != Pass {
			return false
		}
	}
	return len(r.Rules) > 0
}

// Snapshot copies what a running report shows: stage, counts and phase
// stats, not the file lists, which are complete only at the end.
func (r *Report) Snapshot() *Report {
	c := *r
	c.Rules = make([]*RuleReport, len(r.Rules))
	for i, rr := range r.Rules {
		cr := *rr
		cr.Metrics = rr.Metrics.Clone()
		cr.TP, cr.FP, cr.NearMisses, cr.Overlaps, cr.Goals, cr.FPCats = nil, nil, nil, nil, nil, nil
		cr.Units = slices.Clone(rr.Units)
		c.Rules[i] = &cr
	}
	c.Notes = slices.Clone(r.Notes)
	c.Errors = nil
	return &c
}
