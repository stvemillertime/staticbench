// Package scan is the on-demand corpus test scanner.
// It scans one compiled rule set over
// stored corpus samples, malware first, skipping files the rules' guards
// rule out, and streams hits and progress as messages. Results stay in
// memory: the scanner never writes index.db, and callers (the wizard test,
// the A/B diff, background probes, M3a's code prevalence) keep what they
// need.
//
// Samples are only mapped read-only and scanned by YARA-X; nothing is
// executed.
package scan

import (
	"context"
	"slices"

	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan/plan"
)

// The phases, targets, stops and stats are the leaf plan's (ADR 0003).
type (
	Phase      = plan.Phase
	Target     = plan.Target
	Stop       = plan.Stop
	FileError  = plan.FileError
	PhaseStats = plan.PhaseStats
)

const (
	PhaseMal      = plan.PhaseMal
	PhaseGood     = plan.PhaseGood
	PhaseOther    = plan.PhaseOther
	numPhases     = Phase(plan.NumPhases)
	Completed     = plan.Completed
	StopGoodLimit = plan.StopGoodLimit
	StopCancelled = plan.StopCancelled
)

// PhaseOf is the phase a sample is scanned in: malware when any of its
// corpora is malware, even when it is also goodware.
func PhaseOf(t index.ScanTarget) Phase {
	switch {
	case t.Mal:
		return PhaseMal
	case t.Good:
		return PhaseGood
	}
	return PhaseOther
}

// Plan is what a scan reads, in order.
type Plan struct {
	Targets []Target
	Guard   rulesets.Guard
	// Planned and GuardSkipped count samples per phase: those in Targets,
	// and those the guard ruled out from their format and size alone.
	Planned      [numPhases]int
	PlannedBytes [numPhases]int64
	GuardSkipped [numPhases]int
}

// PlanOptions select the samples of a plan.
type PlanOptions struct {
	// Corpora are the corpus names to scan; empty means every malware and
	// goodware corpus.
	Corpora []string
	// Formats keeps only samples of these sample.format values (for
	// example "unknown" for the format census); nil keeps every format.
	Formats []string
	// NoGuard scans every selected sample whatever the rules' guards say.
	NoGuard bool
}

// PlanCorpora plans a scan with guard over corpus samples from db.
func PlanCorpora(ctx context.Context, db *index.DB, guard rulesets.Guard, o PlanOptions) (*Plan, error) {
	ts, err := db.ScanTargets(ctx, o.Corpora)
	if err != nil {
		return nil, err
	}
	if o.Formats != nil {
		ts = slices.DeleteFunc(ts, func(t index.ScanTarget) bool { return !slices.Contains(o.Formats, t.Format) })
	}
	if o.NoGuard {
		guard = rulesets.AnyFile()
	}
	return NewPlan(ts, guard), nil
}

// NewPlan orders targets malware first, then goodware, then other, keeping
// their relative order (sample id order from ScanTargets), and applies the
// guard.
func NewPlan(ts []index.ScanTarget, guard rulesets.Guard) *Plan {
	p := &Plan{Guard: guard}
	byPhase := [numPhases][]Target{}
	for _, t := range ts {
		ph := PhaseOf(t)
		v := guard.Check(t.Format, t.Size)
		if v == rulesets.Skip {
			p.GuardSkipped[ph]++
			continue
		}
		byPhase[ph] = append(byPhase[ph], Target{ScanTarget: t, Phase: ph, Check: v == rulesets.Check})
		p.Planned[ph]++
		p.PlannedBytes[ph] += t.Size
	}
	for _, b := range byPhase {
		p.Targets = append(p.Targets, b...)
	}
	return p
}

// Total is the number of planned targets.
func (p *Plan) Total() int { return len(p.Targets) }
