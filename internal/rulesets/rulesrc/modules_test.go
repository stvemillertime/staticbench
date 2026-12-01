package rulesrc

import (
	"fmt"
	"strings"
	"testing"
)

func TestCheckModules(t *testing.T) {
	for _, tc := range []struct {
		name, prelude, src string
		want               []string // "file:line code", in order
	}{
		{"approved import and use", DefaultPrelude, "import \"pe\"\nrule A { condition: pe.is_dll() and math.entropy(0, 10) > 7.0 }", nil},
		{"console import", DefaultPrelude, "import \"console\"\nrule A { condition: true }", []string{"draft.yar:1 banned_module"}},
		{"console use, no import", DefaultPrelude, "rule A {\n condition:\n  console.log(\"x\")\n}", []string{"draft.yar:3 banned_module"}},
		{"console import and use", DefaultPrelude, "import \"console\"\nrule A { condition: console.log(\"x\") and console.hex(1) }",
			[]string{"draft.yar:1 banned_module", "draft.yar:2 banned_module"}},
		{"unapproved known", DefaultPrelude, "import \"vt\"\nrule A { condition: vt.metadata.new_file }", []string{"draft.yar:1 unapproved_module", "draft.yar:2 unapproved_module"}},
		{"unknown module", DefaultPrelude, "import \"brandnew\"\nrule A { condition: true }", []string{"draft.yar:1 unapproved_module"}},
		{"prelude imports console", "import \"pe\"\nimport \"console\"\n", "rule A { condition: true }", []string{"_global/prelude.yar:2 banned_module"}},
		{"loop variable fields", DefaultPrelude, "rule A { condition: for any s in pe.sections : (s.name == \".text\") }", nil},
		{"a rule named console", DefaultPrelude, "rule console { condition: true }\nrule B { condition: console and magic }\nrule magic { condition: false }", nil},
		{"module name as a field", DefaultPrelude, "rule A { condition: pe.console.log == 1 }", nil},
		{"module name in a string and a comment", DefaultPrelude, "rule A { strings: $a = \"console.log(\" condition: $a // console.log(1)\n}", nil},
		{"unreadable source", DefaultPrelude, "rule A { condition: \"unterminated", nil},
	} {
		var got []string
		for _, d := range CheckModules(tc.prelude, tc.src) {
			if !IsModuleDiag(d) || d.Title == "" || !strings.Contains(d.Text, d.Title) {
				t.Errorf("%s: diag %+v", tc.name, d)
			}
			got = append(got, fmt.Sprintf("%s:%d %s", d.File, d.Line, d.Code))
		}
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestModuleLists(t *testing.T) {
	for _, m := range ApprovedModules {
		if _, _, refused := ModuleRefusal(m); refused {
			t.Errorf("approved module %s refused", m)
		}
		if _, never := NeverModules[m]; never {
			t.Errorf("%s is approved and never allowed", m)
		}
	}
	if code, title, refused := ModuleRefusal("console"); !refused || code != CodeBannedModule || !strings.Contains(title, "never allowed") {
		t.Errorf("console: %q %q %v", code, title, refused)
	}
	imports, err := PreludeImports(DefaultPrelude)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range imports {
		if !ModuleApproved(m) {
			t.Errorf("the default prelude imports %s, which is not approved", m)
		}
	}
}

func TestPrepareRejects(t *testing.T) {
	s, err := TextSource("drafts", DefaultPrelude, "import \"pe\"\nimport \"console\"\nrule A { condition: pe.is_dll() }")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Prepare(); err != nil {
		t.Fatal(err)
	}
	if len(s.Rejected) != 1 || s.Rejected[0].Code != CodeBannedModule || s.Rejected[0].Line != 2 {
		t.Fatalf("rejected = %+v", s.Rejected)
	}
	if len(s.Notes) != 1 || !strings.Contains(s.Notes[0].Text, "the prelude imports pe") {
		t.Fatalf("notes = %+v", s.Notes) // the refused import is an error, not a note
	}
}

func FuzzCheckModules(f *testing.F) {
	f.Add(tricky)
	f.Add("import \"console\"\nrule A { condition: console.log(\"x\") }")
	f.Add("rule A { condition: vt.")
	f.Fuzz(func(t *testing.T, src string) {
		for _, d := range CheckModules(src, src) {
			if !IsModuleDiag(d) || d.Line < 1 {
				t.Fatalf("diag %+v", d)
			}
		}
	})
}
