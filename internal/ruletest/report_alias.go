// The report and spec types and their helpers are the leaf report's
// (ADR 0003): the names below keep ruletest's callers as they were.
// Their declarations and documentation are in report.
package ruletest

import "staticbench/internal/ruletest/report"

type (
	AtomNote     = report.AtomNote
	Goal         = report.Goal
	GoalResult   = report.GoalResult
	GoalState    = report.GoalState
	Metrics      = report.Metrics
	NearMiss     = report.NearMiss
	Overlap      = report.Overlap
	PatternHits  = report.PatternHits
	Ref          = report.Ref
	Report       = report.Report
	RuleReport   = report.RuleReport
	SampleResult = report.SampleResult
	Spec         = report.Spec
	Stage        = report.Stage
	UnitResult   = report.UnitResult
	Value        = report.Value
	Verdict      = report.Verdict
)

const (
	Fail            = report.Fail
	GoalFail        = report.GoalFail
	GoalPass        = report.GoalPass
	GoalUnknown     = report.GoalUnknown
	Incomplete      = report.Incomplete
	MetricFP        = report.MetricFP
	MetricNearMiss  = report.MetricNearMiss
	MetricOverlap   = report.MetricOverlap
	MetricTP        = report.MetricTP
	Pass            = report.Pass
	StageCompile    = report.StageCompile
	StageCorpus     = report.StageCorpus
	StageDone       = report.StageDone
	StageRedundancy = report.StageRedundancy
	StageSample     = report.StageSample
	TestSuffix      = report.TestSuffix
	Untested        = report.Untested
)

var (
	AtLeast    = report.AtLeast
	AtMost     = report.AtMost
	Exact      = report.Exact
	Load       = report.Load
	Parse      = report.Parse
	ParseGoal  = report.ParseGoal
	SaveSpec   = report.SaveSpec
	SplitGoals = report.SplitGoals
	TestPath   = report.TestPath
	Unknown    = report.Unknown
)
