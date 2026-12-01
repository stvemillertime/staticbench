package rulesets

import (
	"staticbench/internal/rulesets/rulesrc"

	yara_x "github.com/VirusTotal/yara-x/go"
)

func errDiag(e yara_x.CompileError) Diag {
	return Diag{Code: e.Code, Title: e.Title, File: origin(e.Labels), Line: e.Line, Column: e.Column, Text: e.Text}
}

func warnDiag(w yara_x.Warning) Diag {
	return Diag{Code: w.Code, Title: w.Title, File: origin(w.Labels), Line: w.Line, Column: w.Column, Text: w.Text}
}

// CheckRule compiles src (one or more rules, no imports) against prelude
// in the drafts namespace, the way the drafts set compiles it, and returns
// its module rejections (rulesrc.CheckModules) and
// YARA-X's errors and warnings with lines relative to src (File is
// DraftOrigin, or PreludeRel for a problem in the prelude). Nothing is
// cached or kept: the rule wizard's live lint calls it on
// every edit, off the UI goroutine.
//
// Which warnings YARA-X 1.23.0 reports through the Go binding was checked:
// slow_pattern
// (an all-zero or long-jump hex pattern; not for short text or wildcarded
// hex), non_bool_expr, invariant_expr, potentially_slow_loop, text_as_hex
// and deprecated_field. Short atoms are not reported, so the wizard checks
// those itself.
func CheckRule(prelude, src string) (DraftCheck, error) {
	comp, err := newCompiler()
	if err != nil {
		return DraftCheck{}, err
	}
	defer comp.Destroy()
	comp.NewNamespace(DraftsName)
	_ = comp.AddSource(prelude, yara_x.WithOrigin(PreludeRel))
	_ = comp.AddSource(src, yara_x.WithOrigin(DraftOrigin))
	// Module rejections first: they say why, where YARA-X's ban of the
	// same import only repeats it.
	c := DraftCheck{Errors: rulesrc.CheckModules(prelude, src)}
	seen := map[string]bool{} // the compiler's ban carries the same title
	for _, d := range c.Errors {
		seen[d.Title] = true
	}
	for _, e := range comp.Errors() {
		if d := errDiag(e); !seen[d.Title] {
			c.Errors = append(c.Errors, d)
		}
	}
	for _, w := range comp.Warnings() {
		c.Warnings = append(c.Warnings, warnDiag(w))
	}
	return c, nil
}
