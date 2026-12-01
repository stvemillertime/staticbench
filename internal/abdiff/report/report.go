// Package report is an A/B run's report as value types: the variants,
// each one's diff against A and the cost probe. It is a leaf (no index,
// SQLite or YARA-X), so the rule wizard's view draws an A/B report
// without them (ADR 0003). abdiff aliases it.
package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"staticbench/internal/rulesets/rulesrc"
	rtreport "staticbench/internal/ruletest/report"
	"staticbench/internal/scan/plan"
)

// MaxListed caps each gained or lost list (all are counted).
const MaxListed = 500

// Suffix joins a rule's name and a variant's label in the compiled set:
// <rule>__v<label>.
const Suffix = "__v"

// StageCost is the cost probe after the corpus pass.
const StageCost rtreport.Stage = "cost"

// Cost probe defaults: about 32 MiB or 128 files of the corpora, on up to
// 4 workers.
const (
	DefaultCostBytes   = 32 << 20
	DefaultCostFiles   = 128
	DefaultCostWorkers = 4
)

// Variant is one version of the rule. Text holds exactly one public rule
// (no imports).
type Variant struct {
	Label string `json:"label"` // A, B, … (Label(i))
	From  string `json:"from,omitempty"`
	Text  string `json:"-"`
	// Name is the rule's name as written and Tested its name in the
	// compiled set (both set by Build).
	Name   string `json:"rule"`
	Tested string `json:"tested_as"`
}

// Label is the i-th variant's label: A…Z, then A27, A28, ….
func Label(i int) string {
	if i >= 0 && i < 26 {
		return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i : i+1]
	}
	return fmt.Sprintf("A%d", i+1)
}

// Build names each variant's rule <name>__v<label> and joins them into one
// source. Every variant must hold exactly one public rule.
func Build(vs []Variant) ([]Variant, string, error) {
	if len(vs) == 0 {
		return nil, "", errors.New("abdiff: no variants")
	}
	out := make([]Variant, len(vs))
	var b strings.Builder
	for i, v := range vs {
		if v.Label == "" {
			v.Label = Label(i)
		}
		text, err := rulesrc.StripImports(v.Text)
		if err != nil {
			return nil, "", fmt.Errorf("abdiff: variant %s: %w", v.Label, err)
		}
		ps, err := rulesrc.ParseRules(text)
		if err != nil {
			return nil, "", fmt.Errorf("abdiff: variant %s: %w", v.Label, err)
		}
		if len(ps) != 1 {
			return nil, "", fmt.Errorf("abdiff: variant %s holds %d rules: a variant is one rule", v.Label, len(ps))
		}
		if ps[0].Private || ps[0].Global {
			return nil, "", fmt.Errorf("abdiff: variant %s: %s is private or global", v.Label, ps[0].Name)
		}
		v.Name, v.Tested = ps[0].Name, ps[0].Name+Suffix+v.Label
		if text, err = rulesrc.RenameRule(text, v.Name, v.Tested); err != nil {
			return nil, "", fmt.Errorf("abdiff: variant %s: %w", v.Label, err)
		}
		for _, o := range out[:i] {
			if o.Label == v.Label {
				return nil, "", fmt.Errorf("abdiff: two variants are labeled %s", v.Label)
			}
		}
		out[i] = v
		b.WriteString(text)
		b.WriteString("\n")
	}
	return out, b.String(), nil
}

// Request is one A/B run. Every variant is held to the same spec (the

// FileSet is files one variant matches and the other does not, in one
// corpus.
type FileSet struct {
	Count  int           `json:"count"`
	Files  []plan.Target `json:"-"` // the first MaxListed, in plan order
	SHA256 []string      `json:"files,omitempty"`
}

// Corpora of a FileSet triple.
const (
	Mal   = int(plan.PhaseMal)
	Good  = int(plan.PhaseGood)
	Other = int(plan.PhaseOther)
)

// IntDelta is a count in A and in the variant.
type IntDelta struct {
	A int `json:"a"`
	B int `json:"b"`
	D int `json:"delta"`
}

// CostDelta is the cost probe's YARA-X time for A and the variant.
type CostDelta struct {
	A   time.Duration `json:"a"`
	B   time.Duration `json:"b"`
	Pct float64       `json:"pct"` // (B−A)/A in percent
}

// Diff is one variant against A ("delta B−A").
type Diff struct {
	Base  string `json:"base"`  // A
	Label string `json:"label"` // B, C, …
	// Gained: files the variant matches and A does not; Lost: the other
	// way round. Indexed Mal, Good, Other; a file in both corpora is in
	// both lists.
	Gained [3]FileSet `json:"gained"`
	Lost   [3]FileSet `json:"lost"`
	// GoodPartial: the goodware scan stopped early (an fp_files goal), so
	// the goodware lists are partial.
	GoodPartial bool `json:"goodware_partial,omitempty"`
	// Sample: "" when both or neither matched; else what changed.
	Sample       string           `json:"sample,omitempty"`
	TP           IntDelta         `json:"tp_files"`
	FP           IntDelta         `json:"fp_files"`
	Near         IntDelta         `json:"near_misses"` // malware
	Cost         *CostDelta       `json:"cost,omitempty"`
	VerdictA     rtreport.Verdict `json:"verdict_a"`
	VerdictB     rtreport.Verdict `json:"verdict_b"`
	GoalsChanged []string         `json:"goals_changed,omitempty"` // "fp_files == 0: pass → fail"
}

// Cost is the cost probe: each variant scanned alone over the same files.
type Cost struct {
	Files int             `json:"files"`
	Bytes int64           `json:"bytes"`
	Times []time.Duration `json:"yarax_time"` // per variant
	Note  string          `json:"note,omitempty"`
}

// Report is an A/B run: the shared ruletest report (one RuleReport per
// variant, in variant order) and each variant's diff against A.
type Report struct {
	ID       uint64           `json:"-"`
	Variants []Variant        `json:"variants"`
	Test     *rtreport.Report `json:"test"`
	Diffs    []*Diff          `json:"diffs"`
	Cost     *Cost            `json:"cost,omitempty"`
}

// Rule is variant i's report.
func (r *Report) Rule(i int) *rtreport.RuleReport {
	if r == nil || r.Test == nil || i < 0 || i >= len(r.Variants) {
		return nil
	}
	return r.Test.Rule(r.Variants[i].Tested)
}

// Put adds t, trimming the list past twice MaxListed.
func (s *FileSet) Put(t plan.Target) {
	s.Count++
	s.Files = append(s.Files, t)
	if len(s.Files) >= 2*MaxListed {
		s.Trim()
	}
}

// Trim keeps the first MaxListed files in plan order.
func (s *FileSet) Trim() {
	slices.SortFunc(s.Files, func(a, b plan.Target) int {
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
	})
	if len(s.Files) > MaxListed {
		s.Files = slices.Clip(s.Files[:MaxListed])
	}
	s.SHA256 = s.SHA256[:0]
	for _, t := range s.Files {
		s.SHA256 = append(s.SHA256, t.SHA256.String())
	}
}

// Summary is a diff in one line: "TP +6 · FP +2".
func (d *Diff) Summary() string {
	var parts []string
	if d.Sample != "" {
		parts = append(parts, d.Sample)
	}
	if d.TP != (IntDelta{}) || d.FP != (IntDelta{}) {
		parts = append(parts, "TP "+signed(d.TP.D), "FP "+signed(d.FP.D))
	}
	if d.Cost != nil {
		parts = append(parts, fmt.Sprintf("cost %+.0f%%", d.Cost.Pct))
	}
	if len(parts) == 0 {
		return "no change"
	}
	return strings.Join(parts, " · ")
}

func signed(n int) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	if n < 0 {
		return fmt.Sprintf("−%d", -n)
	}
	return "±0"
}

// Dropped is a variant that lost a pick.
type Dropped struct {
	Label string `toml:"label"`
	From  string `toml:"from,omitempty"`
	Text  string `toml:"text"`
}

// Decision is one "pick winner" (keep the
// chosen variant, record the other in the rule's history).
type Decision struct {
	Date     string    `toml:"date"`
	Kept     string    `toml:"kept"`
	KeptFrom string    `toml:"kept_from,omitempty"`
	Summary  string    `toml:"summary"`
	Dropped  []Dropped `toml:"dropped"`
}

// Meta is the decision as the rule's meta notes it.
func (d Decision) Meta() string {
	s := fmt.Sprintf("%s kept over", d.Kept)
	for i, x := range d.Dropped {
		if i > 0 {
			s += ","
		}
		s += " " + x.Label
	}
	return s + " on " + d.Date + ": " + d.Summary
}
