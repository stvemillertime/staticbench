// Package racebuild says whether the binary was built with the race
// detector (go test -race), for the tests that measure time or memory:
// under it code runs several times slower and holds shadow memory, so a
// budget means nothing there. Production
// code does not branch on it.
package racebuild

import "os"

// Skip is the reason a budget test gives when it skips under -race.
const Skip = "budget test: timed and measured without -race only; make check runs it in go test"

// BudgetsEnv, set to "off", skips the budget tests where a time means
// nothing for another reason: a shared CI runner, whose cores are fewer,
// slower and somebody else's too (.github/workflows/check.yml sets it).
// The budgets are the build machine's.
const BudgetsEnv = "STATICBENCH_BUDGETS"

// SkipBudget is why a budget test skips in this run, or "" when it runs.
func SkipBudget() string {
	if On {
		return Skip
	}
	if os.Getenv(BudgetsEnv) == "off" {
		return "budget test: " + BudgetsEnv + "=off (a time on this machine is not the budget's)"
	}
	return ""
}
