package rulesets

import (
	yara_x "github.com/VirusTotal/yara-x/go"
)

// Named is one rule's text under its name.
type Named struct {
	Name string
	Text string
}

// CheckEach compiles rules one at a time, in the order given, into one
// namespace that already holds prelude and the files of have (import
// lines stripped), and returns the first error of each rule that YARA-X
// refuses. A refused rule is left out and the rest go on, so a rule that
// names a refused one is refused too: give the rules after the rules they
// name. It is how an import (publish.Import) finds the rules of a large
// file that would break the set, without compiling the set once per rule.
func CheckEach(prelude string, have []File, rules []Named) (map[string]Diag, error) {
	comp, err := newCompiler()
	if err != nil {
		return nil, err
	}
	defer comp.Destroy()
	comp.NewNamespace(ProdName)
	_ = comp.AddSource(prelude, yara_x.WithOrigin(PreludeRel))
	for _, f := range have {
		src := f.Src
		if src == "" {
			if s, err := StripImports(f.Raw); err == nil {
				src = s
			} else {
				src = f.Raw
			}
		}
		_ = comp.AddSource(src, yara_x.WithOrigin(f.Rel))
	}
	seen := len(comp.Errors())
	bad := map[string]Diag{}
	for _, r := range rules {
		if err := comp.AddSource(r.Text, yara_x.WithOrigin(r.Name)); err == nil {
			continue
		}
		errs := comp.Errors()
		d := Diag{Title: "does not compile"}
		if len(errs) > seen {
			d = errDiag(errs[seen])
		}
		seen = len(errs)
		bad[r.Name] = d
	}
	return bad, nil
}
