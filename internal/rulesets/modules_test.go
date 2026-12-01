package rulesets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/rulesets/rulesrc"
)

const consoleRule = "import \"console\"\nrule Chatty { condition: console.log(\"x\") }\n"

// rejected fails unless err is a CompileError of module rejections only,
// and returns them.
func rejected(t *testing.T, err error) []Diag {
	t.Helper()
	var ce *CompileError
	if !errors.As(err, &ce) || len(ce.Errors) == 0 {
		t.Fatalf("not rejected: %v", err)
	}
	for _, d := range ce.Errors {
		if !rulesrc.IsModuleDiag(d) {
			t.Fatalf("not a module rejection: %+v", d)
		}
	}
	return ce.Errors
}

func TestCompileRejectsUnapprovedModules(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "ok.yar", "rule Fine { condition: is_pe }\n")
	fx.write(t, "prod", "fam/chatty.yar", "// a comment\n"+consoleRule)
	fx.write(t, "prod", "vt.yar", "import \"vt\"\nrule V { condition: true }\n")
	_, err := fx.compile(t, "prod")
	ds := rejected(t, err)
	var got []string
	for _, d := range ds {
		got = append(got, d.Code+" "+d.File+":"+string(rune('0'+d.Line)))
	}
	want := []string{"banned_module fam/chatty.yar:2", "banned_module fam/chatty.yar:3", "unapproved_module vt.yar:1"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if entries, _ := os.ReadDir(filepath.Join(fx.cache, "prod")); len(entries) != 0 {
		t.Fatalf("a rejected set was cached: %v", entries)
	}
}

// A use with no import (the import was stripped somewhere on the way) is
// a rejection too, not YARA-X's "unknown identifier".
func TestCompileTextRejectsModuleUse(t *testing.T) {
	_, err := CompileText(DraftsName, DefaultPrelude, "rule Chatty { condition: console.log(\"x\") }")
	if ds := rejected(t, err); ds[0].Code != rulesrc.CodeBannedModule {
		t.Fatalf("diags = %+v", ds)
	}
}

func TestPreludeImportRejected(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "a.yar", "rule A { condition: true }\n")
	fx.write(t, "prod", PreludeRel, DefaultPrelude+"import \"console\"\n")
	_, err := fx.compile(t, "prod")
	if ds := rejected(t, err); ds[0].File != PreludeRel || ds[0].Code != rulesrc.CodeBannedModule {
		t.Fatalf("diags = %+v", ds)
	}
}

// consoleRules are compiled rules that import console, built by a
// compiler with no ban: what an old cache entry, or anything else that
// hands the app compiled rules, could hold.
func consoleRules(t *testing.T) []byte {
	t.Helper()
	r, err := yara_x.Compile(consoleRule)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Destroy()
	var b bytes.Buffer
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadRulesRefusesUnapprovedImports(t *testing.T) {
	_, err := ReadRules(bytes.NewReader(consoleRules(t)))
	rejected(t, err)
}

// A cache entry holding rules that import console is not used: the set
// is compiled again from its (clean) source.
func TestCacheEntryWithUnapprovedImport(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "a.yar", "rule A { condition: true }\n")
	c := fx.mustCompile(t, "prod")
	rulesPath, _ := cachePaths(fx.cache, c.Source)
	if err := os.WriteFile(rulesPath, consoleRules(t), 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := fx.mustCompile(t, "prod")
	if c2.Cached || slices.Contains(c2.Yara.Imports(), "console") {
		t.Fatalf("cached %v, imports %v", c2.Cached, c2.Yara.Imports())
	}
}

func TestCheckRuleRejects(t *testing.T) {
	chk, err := CheckRule(DefaultPrelude, consoleRule)
	if err != nil {
		t.Fatal(err)
	}
	if chk.OK() || chk.Errors[0].Code != rulesrc.CodeBannedModule || chk.Errors[0].File != DraftOrigin || chk.Errors[0].Line != 1 {
		t.Fatalf("errors = %+v", chk.Errors)
	}
	if chk, _ := CheckRule(DefaultPrelude+"import \"vt\"\n", "rule A { condition: true }"); chk.OK() || chk.Errors[0].File != PreludeRel {
		t.Fatalf("prelude import: %+v", chk.Errors)
	}
	if chk, _ := CheckRule(DefaultPrelude, "import \"pe\"\nrule A { condition: pe.is_dll() }"); !chk.OK() {
		t.Fatalf("approved import: %+v", chk.Errors)
	}
}

func TestCompileBareRejects(t *testing.T) {
	_, err := CompileBare("probe", consoleRule)
	rejected(t, err)
}

// The compiler's own ban, with no source check before it.
func TestCompilerBansUnapprovedModules(t *testing.T) {
	for _, m := range rulesrc.KnownModules {
		comp, err := newCompiler()
		if err != nil {
			t.Fatal(err)
		}
		_ = comp.AddSource("import \"" + m + "\"\nrule A { condition: true }")
		errs := comp.Errors()
		comp.Destroy()
		if approved := rulesrc.ModuleApproved(m); approved != (len(errs) == 0) {
			t.Errorf("%s: approved %v, errors %v", m, approved, errs)
		} else if !approved && !strings.Contains(errs[0].Title, m) {
			t.Errorf("%s: ban error %+v", m, errs[0])
		}
	}
}

// What Rules.Imports reports (YARA-X 1.25.0, checked):
// every module the sources import, used by a rule
// or not. So checkImports sees the whole prelude.
func TestImportsListsEveryImport(t *testing.T) {
	c, err := CompileText(DraftsName, DefaultPrelude, "rule A { condition: true }")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Yara.Destroy()
	want, _ := PreludeImports(DefaultPrelude)
	got := c.Yara.Imports()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("imports = %v, want %v", got, want)
	}
}

func TestFeatureModulesApproved(t *testing.T) {
	for _, m := range yarax.FeatureModules {
		if !rulesrc.ModuleApproved(m) {
			t.Errorf("feature module %s is not approved", m)
		}
	}
}

// The source check and the compiler's ban report one import once.
func TestCheckRuleReportsOnce(t *testing.T) {
	chk, err := CheckRule(DefaultPrelude, "import \"vt\"\nrule A { condition: true }")
	if err != nil || len(chk.Errors) != 1 {
		t.Fatalf("errors = %+v, %v", chk.Errors, err)
	}
}
