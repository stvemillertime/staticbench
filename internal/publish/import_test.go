package publish

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/publish/entry"
	"staticbench/internal/rulesets"
)

// importSource is a rule file as somebody else keeps one: its own
// imports, several rules, helpers, and rules prod cannot take.
const importSource = `import "pe"
import "vt"
import "math"

rule Imp_A : fam {
    meta:
        description = "plain"
    strings:
        $a = "sbgen/alpha/marker"
    condition:
        is_pe and $a
}

private rule Imp_Helper {
    condition:
        pe.number_of_sections > 0
}

rule Imp_B {
    strings:
        $b = "imp-b"
    condition:
        Imp_Helper and $b and math.entropy(0, filesize) >= 0
}

rule Imp_Vt {
    condition:
        vt.metadata.new_file
}

rule Imp_UsesVt {
    condition:
        Imp_Vt and filesize > 10
}

global rule Imp_Global {
    condition:
        filesize < 10MB
}

rule Imp_Bad {
    strings:
        $x = "x"
    condition:
        $y
}

rule Imp_Str {
    condition:
        string.length("ab") == 2
}

rule Pub_Alpha {
    strings:
        $z = "something else"
    condition:
        $z
}

rule Imp_A {
    condition:
        true
}
`

func names(rs []ImportedRule) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Rule
	}
	slices.Sort(out)
	return out
}

func why(rs []ImportedRule, rule string) string {
	for _, r := range rs {
		if r.Rule == rule {
			return r.Why
		}
	}
	return ""
}

func TestImport(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "sbrules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "everything.yar")
	if err := os.WriteFile(file, []byte(importSource), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := e.home.Import(ctx, ImportRequest{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Source != "sbrules" || rep.Files != 1 {
		t.Fatalf("source %q, %d files", rep.Source, rep.Files)
	}
	if got, want := names(rep.Imported), []string{"Imp_A", "Imp_B", "Imp_Helper"}; !slices.Equal(got, want) {
		t.Fatalf("imported %v, want %v\n%+v", got, want, rep)
	}
	if got, want := names(rep.Drafts), []string{"Imp_Bad", "Imp_Global", "Imp_Str", "Imp_UsesVt", "Imp_Vt"}; !slices.Equal(got, want) {
		t.Fatalf("drafts %v, want %v\n%+v", got, want, rep)
	}
	for rule, want := range map[string]string{
		"Imp_Vt":     "module vt is not an approved module",
		"Imp_UsesVt": "YARA-X:",
		"Imp_Global": "global rule",
		"Imp_Bad":    "YARA-X:",
		"Imp_Str":    "not in the prelude",
	} {
		if w := why(rep.Drafts, rule); !strings.Contains(w, want) {
			t.Errorf("%s went to drafts for %q, want %q", rule, w, want)
		}
	}
	if w := why(rep.Skipped, "Pub_Alpha"); !strings.Contains(w, "different rule") {
		t.Errorf("Pub_Alpha: %q", w)
	}
	if w := why(rep.Skipped, "Imp_A"); !strings.Contains(w, "twice") {
		t.Errorf("the second Imp_A: %q", w)
	}
	if rep.Commit == "" {
		t.Error("no commit")
	}

	// One rule per file, no import line, and prod is clean in git.
	for _, r := range rep.Imported {
		b, err := os.ReadFile(filepath.Join(e.prod, filepath.FromSlash(r.File)))
		if err != nil {
			t.Fatal(err)
		}
		ns, err := rulesets.RuleNames(string(b))
		if err != nil || len(ns) != 1 || ns[0] != r.Rule {
			t.Errorf("%s holds %v (%v)", r.File, ns, err)
		}
		if strings.Contains(string(b), "\nimport ") || !strings.HasPrefix(r.File, "sbrules/") {
			t.Errorf("%s:\n%s", r.File, b)
		}
	}
	if out, err := rulesets.Git(ctx, e.prod, "status", "--porcelain"); err != nil || strings.TrimSpace(out) != "" {
		t.Errorf("prod is not clean: %q %v", out, err)
	}
	if err := e.home.checkProd(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(e.paths.Rulesets, "drafts", "sbrules", "Imp_Vt.yar"))
	if err != nil || !strings.Contains(string(b), "// Not in prod: module vt is not an approved module") {
		t.Errorf("the draft does not say why: %v\n%s", err, b)
	}

	// They are rules like any other: listed, and switched off one at a time.
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	where := map[string]entry.Where{}
	for _, en := range lib.Entries {
		where[en.Rule] = en.Where
	}
	if where["Imp_A"] != entry.Published || where["Imp_B"] != entry.Published || where["Imp_Vt"] != entry.Draft {
		t.Errorf("library: %v", where)
	}
	if _, ok := where["Imp_Helper"]; ok {
		t.Error("a private rule is listed")
	}
	if _, err := e.home.Disable(ctx, "Imp_A"); err != nil {
		t.Fatalf("disable an imported rule: %v", err)
	}
	if _, err := e.home.Enable(ctx, "Imp_A", 0, nil); err != nil {
		t.Fatalf("enable it again: %v", err)
	}

	// The export puts the imports back and compiles on its own.
	files, err := e.home.Export(ExportRequest{Standalone: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f.Path, ".yar") {
			continue
		}
		if !strings.Contains(string(f.Data), `import "pe"`) {
			t.Errorf("%s has no imports", f.Path)
		}
		r, err := yara_x.Compile(string(f.Data))
		if err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		r.Destroy()
	}

	// Again: nothing new, nothing committed.
	again, err := e.home.Import(ctx, ImportRequest{Path: file, As: "sbrules"})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Imported) != 0 || again.Unchanged != 3 || again.Commit != "" || len(again.Drafts) != 0 {
		t.Errorf("second import: %+v", again)
	}
	if w := why(again.Skipped, "Imp_Vt"); !strings.Contains(w, "already in drafts") {
		t.Errorf("Imp_Vt again: %q", w)
	}

	// A changed rule is replaced only when asked.
	changed := strings.Replace(importSource, `$a = "sbgen/alpha/marker"`, `$a = "sbgen/alpha/other"`, 1)
	if err := os.WriteFile(file, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	keep, err := e.home.Import(ctx, ImportRequest{Path: file, As: "sbrules"})
	if err != nil {
		t.Fatal(err)
	}
	if len(keep.Updated) != 0 || !strings.Contains(why(keep.Skipped, "Imp_A"), "different rule") {
		t.Errorf("without update: %+v", keep)
	}
	upd, err := e.home.Import(ctx, ImportRequest{Path: file, As: "sbrules", Update: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(upd.Updated); !slices.Equal(got, []string{"Imp_A", "Pub_Alpha"}) {
		t.Errorf("updated %v\n%+v", got, upd)
	}
	b, _ = os.ReadFile(filepath.Join(e.prod, "sbrules", "Imp_A.yar"))
	if !strings.Contains(string(b), "sbgen/alpha/other") {
		t.Errorf("Imp_A was not replaced:\n%s", b)
	}
}

func TestImportHostile(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dir := t.TempDir()
	// A file name is drawn in a comment: it cannot add a line to the rule.
	evil := filepath.Join(dir, "a\nrule Injected { condition: true }\n.yar")
	if err := os.WriteFile(evil, []byte("rule Ok_One { condition: filesize > 1 }\n"), 0o600); err != nil {
		t.Skip("the file system refuses the name")
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.yar"), []byte("rule Open { condition: true"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "case.yar"), []byte("rule Same { condition: filesize > 2 }\nrule same { condition: filesize > 3 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := e.home.Import(ctx, ImportRequest{Path: dir, As: "../../_global"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(rep.Source, "/.") && strings.HasPrefix(rep.Source, ".") || strings.Contains(rep.Source, "/") {
		t.Fatalf("source %q", rep.Source)
	}
	if got := names(rep.Imported); !slices.Equal(got, []string{"Ok_One", "Same", "same"}) {
		t.Fatalf("imported %v\n%+v", got, rep)
	}
	seen := map[string]bool{}
	for _, r := range rep.Imported {
		if seen[strings.ToLower(r.File)] {
			t.Errorf("two rules share %s", r.File)
		}
		seen[strings.ToLower(r.File)] = true
		b, _ := os.ReadFile(filepath.Join(e.prod, filepath.FromSlash(r.File)))
		if ns, _ := rulesets.RuleNames(string(b)); len(ns) != 1 {
			t.Errorf("%s holds %v", r.File, ns)
		}
	}
	if len(rep.Notes) == 0 || !strings.Contains(strings.Join(rep.Notes, "\n"), "broken.yar") {
		t.Errorf("the broken file is not reported: %v", rep.Notes)
	}
	if _, err := e.home.Import(ctx, ImportRequest{Path: filepath.Join(dir, "nothing-here")}); err == nil {
		t.Error("a missing path imported")
	}
}
