package rulesets

import (
	"sync"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// YARA-X can time each rule itself (Scanner.SlowestRules, the C API's
// yrx_scanner_iter_slowest_rules), but only in a library built with the
// cargo feature `rules-profiling`. Checked against
// both libraries staticbench links (stock 1.25.0 and the one with the
// capi-module-outputs patch, both built as scripts/bootstrap-yarax.sh
// builds them: `cargo cinstall -p yara-x-capi --release`, no extra
// features): the
// symbol is exported, and the call returns YRX_NOT_SUPPORTED, on which
// the Go binding panics. So `rule profile` (internal/ruleprof) compiles
// each rule alone and times its scans; RulesProfiling says which library
// this build has, and TestRulesProfilingNotInLibrary keeps the answer
// honest.

var (
	profOnce sync.Once
	profOK   bool
)

// RulesProfiling reports whether the linked YARA-X library was built with
// `rules-profiling` (Scanner.SlowestRules works). It scans an empty
// buffer once with a trivial rule and asks.
func RulesProfiling() bool {
	profOnce.Do(func() {
		rules, err := CompileBare("sb_profcheck", "rule sb_profcheck { condition: true }")
		if err != nil {
			return
		}
		defer rules.Destroy()
		s := yara_x.NewScanner(rules)
		defer s.Destroy()
		if _, err := s.Scan(nil); err != nil {
			return
		}
		profOK = func() (ok bool) {
			defer func() {
				if recover() != nil {
					ok = false
				}
			}()
			_ = s.SlowestRules(1)
			return true
		}()
	})
	return profOK
}
