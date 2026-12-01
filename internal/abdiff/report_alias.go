// The A/B report's types are the leaf report's (ADR 0003): the names
// below keep abdiff's callers as they were. Their declarations and
// documentation are in report.
package abdiff

import "staticbench/internal/abdiff/report"

type (
	Cost      = report.Cost
	CostDelta = report.CostDelta
	Decision  = report.Decision
	Diff      = report.Diff
	Dropped   = report.Dropped
	FileSet   = report.FileSet
	IntDelta  = report.IntDelta
	Report    = report.Report
	Variant   = report.Variant
)

const (
	DefaultCostBytes   = report.DefaultCostBytes
	DefaultCostFiles   = report.DefaultCostFiles
	DefaultCostWorkers = report.DefaultCostWorkers
	Good               = report.Good
	Mal                = report.Mal
	MaxListed          = report.MaxListed
	Other              = report.Other
	StageCost          = report.StageCost
	Suffix             = report.Suffix
)

var (
	Build = report.Build
	Label = report.Label
)
