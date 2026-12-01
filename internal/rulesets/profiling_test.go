package rulesets

import "testing"

// TestRulesProfilingNotInLibrary records the check: the
// YARA-X library staticbench links (stock 1.25.0, and the fork) is built
// without `rules-profiling`, so Scanner.SlowestRules is not supported
// and `rule profile` times each rule alone. A library built with the
// feature fails this test: ruleprof could then ask YARA-X instead.
func TestRulesProfilingNotInLibrary(t *testing.T) {
	if RulesProfiling() {
		t.Fatal("the linked YARA-X library has rules-profiling: internal/ruleprof could use Scanner.SlowestRules")
	}
	if RulesProfiling() { // asked once, remembered
		t.Fatal("second answer differs")
	}
}
