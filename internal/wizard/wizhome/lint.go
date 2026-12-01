package wizhome

import (
	"staticbench/internal/rulesets"
	"staticbench/internal/wizard"
)

// Lint compiles the rule against the prelude (rulesets.CheckRule) and
// adds the wizard's own checks (wizard.LintChecked). It runs off the UI
// goroutine.
func Lint(r wizard.Rendered, prelude string, imports []string) wizard.LintResult {
	chk, err := rulesets.CheckRule(prelude, r.Text)
	return wizard.LintChecked(r, imports, chk, err)
}
