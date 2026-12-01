package wizard

import (
	"fmt"

	rtreport "staticbench/internal/ruletest/report"
	"staticbench/internal/scan/plan"
	"staticbench/internal/theme"
)

// The shapes a finished corpus test's verdict sentence takes.
// The sentence says what the counts mean for the rule, and
// what to try next.
const (
	StoryNone       = ""         // no finished corpus test of the rule as it stands
	StoryOnlyItself = "itself"   // no corpus malware: it finds only its reference
	StoryCorpus     = "corpus"   // corpus malware and no goodware
	StoryGoodware   = "goodware" // goodware: it would fire on clean files
)

// Story is the verdict as a sentence, for the active variant's finished
// corpus test of the rule as it now stands: its shape, the sentence and
// the role it is drawn in. StoryNone when there is no such test.
func Story(s State) (shape, text string, role theme.Role) {
	ts := s.Test
	if s.Draft == nil || ts.Report == nil || ts.Running || ts.Stale || ts.UnitsOnly || !ts.Report.Corpus {
		return StoryNone, "", theme.Dim
	}
	label := ""
	if s.Active < len(s.Variants) {
		label = s.Variants[s.Active].Label
	}
	rr := ruleFor(ts.Report, label)
	if rr == nil {
		return StoryNone, "", theme.Dim
	}
	return storyOf(ts.Report, rr)
}

func storyOf(rep *rtreport.Report, rr *rtreport.RuleReport) (shape, text string, role theme.Role) {
	m := rr.Metrics
	mal, good := rep.Phases[plan.PhaseMal].Scanned, rep.Phases[plan.PhaseGood].Scanned
	self := "matches this sample"
	if sr := rr.Sample; sr == nil {
		self = "has no sample to match"
	} else if !sr.Matched {
		self = "misses this sample"
	}
	near := m.NearMisses[plan.PhaseMal]
	switch {
	case m.FPFiles > 0:
		return StoryGoodware, fmt.Sprintf("%s, %s of %s malware and %s of %s goodware: it would fire on clean software. Look at the FP FILES and tighten a string or the guard",
			self, num(m.TPFiles), num(mal), num(m.FPFiles), num(good)), theme.LintError
	case m.TPFiles == 0:
		next := "try strings that more related samples share (g M finds them)"
		if near > 0 {
			next = fmt.Sprintf("%d near %s below lack only a string or two: loosen one, or widen the selection with them (w +)", near, plural(near, "miss", "misses"))
		}
		return StoryOnlyItself, fmt.Sprintf("%s, 0 of %s malware, 0 goodware: it only finds what you already have. %s",
			self, num(mal), capitalize(next)), theme.LintWarning
	}
	return StoryCorpus, fmt.Sprintf("%s and %s of %s malware, no goodware: it finds more than its reference",
		self, num(m.TPFiles), num(mal)), theme.TestPass
}

func capitalize(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}
