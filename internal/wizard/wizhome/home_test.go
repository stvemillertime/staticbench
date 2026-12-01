package wizhome

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
	"staticbench/internal/wizard"
	"strings"
	"testing"
)

var sha = func() evidence.BufferID {
	var b evidence.BufferID
	for i := range b {
		b[i] = byte(i + 0x10)
	}
	return b
}()

func items() []cart.Item {
	return []cart.Item{
		{ID: 1, Kind: cart.KindString, Var: "$s1", Body: `"krnl32.dll"`, Mods: []string{"ascii"}, Snippet: `$s1 = "krnl32.dll" ascii`},
		{ID: 2, Kind: cart.KindString, Var: "$s2", Body: `"/gate.php?id=%s"`, Mods: []string{"wide"}, Snippet: `$s2 = "/gate.php?id=%s" wide`},
		{ID: 3, Kind: cart.KindHex, Var: "$h1", Body: "{ 8A 0C 08 80 F1 5A 88 0C }", Snippet: "$h1 = { 8A 0C 08 80 F1 5A 88 0C }"},
		{ID: 4, Kind: cart.KindFeature, Snippet: `pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744"`},
		{ID: 5, Kind: cart.KindBlob, Snippet: `hash.sha256(0x400, 1024) == "` + strings.Repeat("ab", 32) + `"`},
		{ID: 6, Kind: cart.KindRule, Snippet: "// copy\nrule X { condition: true }"},
		{ID: 7, Kind: cart.KindString, Var: "$s3", Body: `"stage2"`, Mods: []string{"ascii"}, FLOSS: "decoded", Snippet: `$s3 = "stage2" ascii`},
		{ID: 8, Kind: cart.KindBlob, Pending: "hashing…"},
	}
}

func draft(t *testing.T) *wizard.Draft {
	t.Helper()
	return wizard.New(items(), wizard.Sample{SHA256: sha, Size: 300 << 10, Format: "pe"}, wizard.DefaultSetup("sm"), "2026-11-13")
}

func writePrelude(t *testing.T, dir string) string {
	p := filepath.Join(dir, "prod", "_global", "prelude.yar")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rulesets.DefaultPrelude), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A module that is not approved is refused by the lint and the save, and
// the wizard does not say to add it to the prelude.
func TestLintAndSaveRejectModules(t *testing.T) {
	d := draft(t)
	d.Template = wizard.StringsNofM
	d.Meta.Set("description", "a test rule for the wizard")
	d.Items = append(d.Items, cart.Item{ID: 20, Kind: cart.KindFeature, Snippet: `console.log("x")`})
	res := Lint(d.Sync(), rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports)
	codes := map[string]bool{}
	for _, f := range res.Findings {
		codes[f.Code] = true
	}
	if !codes["banned_module"] || codes["missing_module"] || res.Compiles {
		t.Errorf("console: %+v", res)
	}
	h := Home{Rulesets: t.TempDir()}
	if _, err := h.Save(d, "2026-11-24", rulesets.DefaultPrelude); err == nil || !strings.Contains(err.Error(), "rejected: ") || !strings.Contains(err.Error(), "module console is never allowed") {
		t.Errorf("save: %v", err)
	}
}

func TestLint(t *testing.T) {
	d := draft(t)
	d.Template = wizard.StringsNofM
	d.Meta.Set("description", "a test rule for the wizard")
	d.Items = append(d.Items,
		cart.Item{ID: 10, Kind: cart.KindString, Var: "$s4", Body: `"ab"`, Mods: []string{"ascii"}, Snippet: "x"},
		cart.Item{ID: 11, Kind: cart.KindHex, Var: "$h2", Body: "{ 00 00 00 00 }", Snippet: "x"},
		cart.Item{ID: 12, Kind: cart.KindHex, Var: "$h3", Body: "{ 8B 45 ?? 89 45 FC ?? 33 }", Snippet: "x"},
		cart.Item{ID: 14, Kind: cart.KindFeature, Snippet: "pe.number_of_sections == 3"},
	)
	r := d.Sync()
	res := Lint(r, rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports)
	codes := map[string]bool{}
	for _, f := range res.Findings {
		codes[f.Code] = true
		if f.Line == 0 && f.Code != "no_items" {
			t.Errorf("finding without a line: %+v", f)
		}
	}
	for _, c := range []string{"short_atom", "slow_pattern", "deprecated_field", "common_atom"} {
		if !codes[c] {
			t.Errorf("no %s finding: %+v", c, res.Findings)
		}
	}
	if !res.Compiles || res.Errors() != 0 {
		t.Errorf("warnings only: %+v", res)
	}
	// A module the prelude does not import: YARA-X's error and the wizard's.
	d.Items = append(d.Items, cart.Item{ID: 13, Kind: cart.KindFeature, Snippet: "lnk.is_lnk"})
	res = Lint(d.Sync(), rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports)
	codes = map[string]bool{}
	for _, f := range res.Findings {
		codes[f.Code] = true
	}
	if !codes["missing_module"] || !codes["E009"] || res.Compiles {
		t.Errorf("lnk: %+v", res)
	}
	// short_atom names the hex with only 3 fixed bytes.
	found := false
	for _, f := range res.Findings {
		if f.Code == "short_atom" && strings.HasPrefix(f.Text, "$h3: 3 fixed bytes") {
			found = true
		}
	}
	if !found {
		t.Errorf("$h3 short atom: %+v", res.Findings)
	}

	// A clean rule: compiles, nothing but infos.
	d = draft(t)
	d.Meta.Set("description", "a test rule for the wizard")
	res = Lint(d.Sync(), rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports)
	if !res.Compiles || len(res.Findings) != 0 {
		t.Errorf("clean rule: %+v", res)
	}
	// Guard only.
	for f := range d.Tunes {
		delete(d.Tunes, f)
	}
	d.Items = nil
	res = Lint(d.Sync(), rulesets.DefaultPrelude, nil)
	if res.Errors() == 0 || res.Findings[0].Code != "no_items" {
		t.Errorf("empty rule: %+v", res.Findings)
	}
	// A bad name.
	d.Name, d.NameSet = "rule", true
	if res = Lint(d.Sync(), rulesets.DefaultPrelude, nil); !slices.ContainsFunc(res.Findings, func(f wizard.Finding) bool { return f.Code == "name" }) {
		t.Errorf("bad name: %+v", res.Findings)
	}
}

func TestSave(t *testing.T) {
	dir := t.TempDir()
	h := Home{Rulesets: dir}
	d := draft(t)
	d.Meta.Set("description", "a test rule for the wizard")
	d.Sync()
	sv, err := h.Save(d, "2026-11-13", rulesets.DefaultPrelude)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Rel != "MAL_Win_10111213.yar" || sv.Replaced {
		t.Errorf("saved %+v", sv)
	}
	b, _ := os.ReadFile(sv.Path)
	if !strings.Contains(string(b), `date = "2026-11-13"`) || strings.Contains(string(b), "modified") || strings.Contains(string(b), "import \"") {
		t.Errorf("file:\n%s", b)
	}
	// The drafts set compiles with it.
	src, err := rulesets.Load(rulesets.Set{Name: rulesets.DraftsName, Dir: filepath.Join(dir, rulesets.DraftsName)}, writePrelude(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rulesets.Compile(src, t.TempDir()); err != nil {
		t.Fatalf("drafts set: %v", err)
	}

	// Saving again keeps the date and sets modified.
	sv2, err := h.Save(d, "2026-11-20", rulesets.DefaultPrelude)
	if err != nil || !sv2.Replaced {
		t.Fatalf("resave %+v %v", sv2, err)
	}
	b, _ = os.ReadFile(sv2.Path)
	if !strings.Contains(string(b), `date = "2026-11-13"`) || !strings.Contains(string(b), `modified = "2026-11-20"`) {
		t.Errorf("resaved:\n%s", b)
	}

	// A rule an earlier staticbench saved in a subfolder is saved where
	// it is (new drafts are flat, old ones stay put).
	d.Name, d.NameSet = "Old", true
	_ = os.MkdirAll(filepath.Join(dir, "drafts", "unknown"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "drafts", "unknown", "Old.yar"), []byte("rule Old {\n    meta:\n        date = \"2026-10-01\"\n        family = \"unknown\"\n    condition:\n        true\n}\n"), 0o600)
	svo, err := h.Save(d, "2026-11-20", rulesets.DefaultPrelude)
	if err != nil || svo.Rel != "unknown/Old.yar" || !svo.Replaced {
		t.Fatalf("a rule in a subfolder: %+v %v", svo, err)
	}
	if b, _ := os.ReadFile(svo.Path); !strings.Contains(string(b), `date = "2026-10-01"`) || strings.Contains(string(b), "family") {
		t.Errorf("resaved in its subfolder:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "Old.yar")); err == nil {
		t.Error("a second copy was written flat")
	}
	// A file holding other rules is not overwritten.
	d.Name, d.NameSet = "Other", true
	_ = os.WriteFile(filepath.Join(dir, "drafts", "Other.yar"), []byte("rule Other { condition: true }\nrule Two { condition: true }\n"), 0o600)
	if _, err := h.Save(d, "2026-11-20", rulesets.DefaultPrelude); err == nil {
		t.Error("overwrote a two-rule file")
	}
	// Invalid metadata or a bad rule is refused.
	d.Name = "Fresh"
	d.Meta.Set("score", "x")
	if _, err := h.Save(d, "2026-11-20", rulesets.DefaultPrelude); err == nil || !strings.Contains(err.Error(), "score") {
		t.Errorf("bad meta: %v", err)
	}
	d.Meta.Set("score", "50")
	d.Cond = "lnk.is_lnk"
	if _, err := h.Save(d, "2026-11-20", rulesets.DefaultPrelude); err == nil || !strings.Contains(err.Error(), "compile") {
		t.Errorf("bad rule: %v", err)
	}
	if _, err := (Home{}).Save(d, "x", ""); err == nil {
		t.Error("saved without a home")
	}
}

func TestSetup(t *testing.T) {
	dir := t.TempDir()
	s, err := Home{Rulesets: dir, Author: "sm"}.Setup(context.Background(), sha)
	if err != nil || s.Author != "sm" || s.Schema.Source != "default" || len(s.Imports) != 7 {
		t.Fatalf("empty home: %+v %v", s, err)
	}
	writePrelude(t, dir)
	_ = os.WriteFile(filepath.Join(dir, "prod", "schema.toml"), []byte("[fields.reviewer]\nrequired = true\n"), 0o600)
	s, _ = Home{Rulesets: dir}.Setup(context.Background(), sha)
	if s.Schema.Source != "prod/schema.toml" || s.Author == "" {
		t.Errorf("prod schema: %+v", s.Schema.Source)
	}
	_ = os.MkdirAll(filepath.Join(dir, "drafts"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "drafts", "schema.toml"), []byte("[fields.x]\ntype = 3\n"), 0o600)
	s, _ = Home{Rulesets: dir}.Setup(context.Background(), sha)
	if s.SchemaErr == "" || s.Schema.Source != "default" {
		t.Errorf("bad drafts schema: %+v", s)
	}
}

// The automatic name takes a suffix (g L's function), so two rules from
// one sample differ.
// Meta.Note adds a field the schema has not, on that draft only.
func TestMetaNote(t *testing.T) {
	base := draft(t)
	base.Meta.Set("description", "a test rule for the wizard")
	d := base.Clone()
	// Meta.Note adds the decision field when the schema has none.
	d.Meta.Note("decision", "B kept over A")
	if f, ok := (wizard.Schema{Fields: d.Meta.Fields}).Field("decision"); !ok || !f.Auto || !strings.Contains(d.Sync().Text, `decision = "B kept over A"`) {
		t.Fatal(d.Sync().Text)
	}
	if _, ok := (wizard.Schema{Fields: base.Meta.Fields}).Field("decision"); ok {
		t.Fatal("the base's schema changed")
	}
}

// TestBreakLongLines: a hex pattern and an "of" list that do not fit in
// RuleWidth are written on several aligned lines, short ones are left
// alone, and no line of either is longer than RuleWidth.

// TestSaveRenamed: a rule renamed since its last save is saved over that
// save. One draft before, one draft after, with its test and history.
func TestSaveRenamed(t *testing.T) {
	dir := t.TempDir()
	h := Home{Rulesets: dir}
	d := draft(t)
	d.Meta.Set("description", "a test rule for the wizard")
	d.Sync()
	first, err := h.Save(d, "2026-11-13", rulesets.DefaultPrelude)
	if err != nil {
		t.Fatal(err)
	}
	was := d.Name
	drafts := filepath.Join(dir, "drafts")
	for _, suffix := range []string{".test.toml", ".history.toml"} {
		if err := os.WriteFile(filepath.Join(drafts, was+suffix), []byte("# "+suffix+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.Name, d.NameSet = "MAL_Win_Renamed", true
	d.Sync()
	sv, err := h.SaveAs(d, was, "2026-11-20", rulesets.DefaultPrelude)
	if err != nil {
		t.Fatal(err)
	}
	if sv.Rel != "MAL_Win_Renamed.yar" || !sv.Replaced || sv.Was != was || sv.Rule != "MAL_Win_Renamed" {
		t.Errorf("saved %+v", sv)
	}
	b, _ := os.ReadFile(sv.Path)
	if !strings.Contains(string(b), "rule MAL_Win_Renamed") || !strings.Contains(string(b), `date = "2026-11-13"`) || !strings.Contains(string(b), `modified = "2026-11-20"`) {
		t.Errorf("the renamed draft:\n%s", b)
	}
	if _, err := os.Stat(first.Path); err == nil {
		t.Error("the old draft is still there: the rename made a second rule")
	}
	var names []string
	es, _ := os.ReadDir(drafts)
	for _, e := range es {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, " "); got != "MAL_Win_Renamed.history.toml MAL_Win_Renamed.test.toml MAL_Win_Renamed.yar" {
		t.Errorf("drafts holds %q", got)
	}
	// was that names no draft, or the rule's own name: a plain save.
	if sv, err := h.SaveAs(d, "MAL_Nobody", "2026-11-21", rulesets.DefaultPrelude); err != nil || sv.Was != "" || !sv.Replaced {
		t.Errorf("save with a name that is no draft: %+v %v", sv, err)
	}
	// A name another draft has is not taken over: both stay.
	other := draft(t)
	other.Name, other.NameSet = "MAL_Win_Other", true
	other.Meta.Set("description", "another")
	other.Sync()
	if _, err := h.Save(other, "2026-11-21", rulesets.DefaultPrelude); err != nil {
		t.Fatal(err)
	}
	other.Name = "MAL_Win_Renamed"
	other.Sync()
	if sv, err := h.SaveAs(other, "MAL_Win_Other", "2026-11-22", rulesets.DefaultPrelude); err != nil || sv.Was != "" {
		t.Errorf("save onto another draft's name: %+v %v", sv, err)
	}
	if _, err := os.Stat(filepath.Join(drafts, "MAL_Win_Other.yar")); err != nil {
		t.Error("a save onto another draft's name removed a draft")
	}
}
