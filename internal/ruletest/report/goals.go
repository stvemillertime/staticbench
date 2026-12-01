package report

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Metric names a goal can test.
const (
	MetricTP       = "tp_files"    // malware files matched
	MetricFP       = "fp_files"    // goodware files matched
	MetricOverlap  = "overlap"     // the largest share of the TP set a published rule already matches
	MetricNearMiss = "near_misses" // malware near-misses
)

var metrics = []string{MetricTP, MetricFP, MetricOverlap, MetricNearMiss}

// Goal is one target such as "fp_files == 0".
type Goal struct {
	Text   string
	Metric string
	Op     string
	Value  float64
}

var reGoal = regexp.MustCompile(`^\s*([a-z_]+)\s*(>=|<=|==|!=|>|<)\s*([0-9]*\.?[0-9]+)\s*$`)

// ParseGoal reads "<metric> <op> <number>". op is one of >=, <=, ==, !=,
// >, <.
func ParseGoal(s string) (Goal, error) {
	m := reGoal.FindStringSubmatch(s)
	if m == nil {
		return Goal{}, fmt.Errorf("ruletest: goal %q: want <metric> <op> <number>, e.g. fp_files == 0 or tp_files >= 3", s)
	}
	g := Goal{Text: strings.TrimSpace(s), Metric: m[1], Op: m[2]}
	known := false
	for _, k := range metrics {
		known = known || k == g.Metric
	}
	if !known {
		return Goal{}, fmt.Errorf("ruletest: goal %q: unknown metric %s (one of %s)", s, g.Metric, strings.Join(metrics, ", "))
	}
	v, err := strconv.ParseFloat(m[3], 64)
	if err != nil {
		return Goal{}, fmt.Errorf("ruletest: goal %q: %w", s, err)
	}
	g.Value = v
	return g, nil
}

// SplitGoals reads goals separated by ";" or newlines (the wizard's one-line
// editor), dropping empty ones.
func SplitGoals(s string) ([]string, error) {
	var out []string
	for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ';' || r == '\n' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		g, err := ParseGoal(part)
		if err != nil {
			return nil, err
		}
		out = append(out, g.Text)
	}
	return out, nil
}

// GoalState is a goal's outcome.
type GoalState uint8

const (
	GoalUnknown GoalState = iota // not decided: the run was partial, or a metric is unavailable
	GoalPass
	GoalFail
)

func (s GoalState) String() string {
	switch s {
	case GoalPass:
		return "pass"
	case GoalFail:
		return "fail"
	}
	return "undecided"
}

// MarshalText makes states readable in JSON.
func (s GoalState) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a state written by MarshalText.
func (s *GoalState) UnmarshalText(b []byte) error {
	switch string(b) {
	case "pass":
		*s = GoalPass
	case "fail":
		*s = GoalFail
	case "undecided":
		*s = GoalUnknown
	default:
		return fmt.Errorf("ruletest: goal state %q", b)
	}
	return nil
}

// GoalResult is one goal after a run.
type GoalResult struct {
	Goal  string    `json:"goal"`
	State GoalState `json:"state"`
	Have  string    `json:"have"`          // the metric as measured ("0.80 (4/5)", "≥ 3")
	Why   string    `json:"why,omitempty"` // why it is undecided
}

// Value is a metric's measurement: the true value lies in [Lo, Hi]. A
// partial run gives a bound (more files could still match), and a metric
// that cannot be measured is (-Inf, +Inf).
type Value struct {
	Lo, Hi float64
	Text   string
	Why    string // why the value is a bound or unknown
}

// Exact is a fully measured value.
func Exact(v float64, text string) Value { return Value{Lo: v, Hi: v, Text: text} }

// AtLeast is a lower bound.
func AtLeast(v float64, text, why string) Value {
	return Value{Lo: v, Hi: math.Inf(1), Text: "≥ " + text, Why: why}
}

// AtMost is an upper bound.
func AtMost(v float64, text, why string) Value {
	return Value{Lo: math.Inf(-1), Hi: v, Text: "≤ " + text, Why: why}
}

// Unknown is a metric that could not be measured.
func Unknown(why string) Value {
	return Value{Lo: math.Inf(-1), Hi: math.Inf(1), Text: "n/a", Why: why}
}

// Eval decides g over v: pass when the comparison holds for every value
// v allows, fail when it holds for none, undecided otherwise.
func (g Goal) Eval(v Value) GoalResult {
	k := g.Value
	var all, none bool
	switch g.Op {
	case ">=":
		all, none = v.Lo >= k, v.Hi < k
	case ">":
		all, none = v.Lo > k, v.Hi <= k
	case "<=":
		all, none = v.Hi <= k, v.Lo > k
	case "<":
		all, none = v.Hi < k, v.Lo >= k
	case "==":
		all, none = v.Lo == k && v.Hi == k, k < v.Lo || k > v.Hi
	case "!=":
		all, none = k < v.Lo || k > v.Hi, v.Lo == k && v.Hi == k
	}
	r := GoalResult{Goal: g.Text, Have: v.Text}
	switch {
	case all:
		r.State = GoalPass
	case none:
		r.State = GoalFail
	default:
		r.Why = v.Why
	}
	return r
}

// GoodStop is the goodware hit count after which goal g is decided as a
// failure (fp_files <= 2 fails at the third goodware file), or 0 when no
// count of goodware hits decides it.
func (g Goal) GoodStop() int {
	if g.Metric != MetricFP || g.Value < 0 {
		return 0
	}
	k := int(math.Floor(g.Value))
	switch g.Op {
	case "<=", "==":
		return k + 1
	case "<":
		if float64(k) == g.Value {
			return max(k, 1)
		}
		return k + 1
	}
	return 0
}
