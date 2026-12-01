package rulesets

import (
	"staticbench/internal/rulesets/rulesrc"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// CompileBare compiles machine-written rules that use no module and no
// prelude helper — background prevalence probes — in their
// own namespace, without the prelude. They are never saved, exported or
// published. The prelude's imports make YARA-X run its modules on every
// file: a probe scan of a 1 MiB PE took 185 µs with the prelude and 142
// µs without, and a probe pass reads
// every corpus file.
func CompileBare(namespace, src string) (*yara_x.Rules, error) {
	if bad := rulesrc.CheckModules("", src); len(bad) > 0 {
		return nil, &CompileError{Set: namespace, Errors: bad}
	}
	comp, err := newCompiler()
	if err != nil {
		return nil, err
	}
	defer comp.Destroy()
	comp.NewNamespace(namespace)
	_ = comp.AddSource(src, yara_x.WithOrigin(namespace+".yar"))
	if errs := comp.Errors(); len(errs) > 0 {
		ce := &CompileError{Set: namespace}
		for _, e := range errs {
			ce.Errors = append(ce.Errors, errDiag(e))
		}
		return nil, ce
	}
	rules := comp.Build()
	if err := checkImports(namespace, rules); err != nil {
		rules.Destroy()
		return nil, err
	}
	return rules, nil
}
