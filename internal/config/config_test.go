package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHomeHonoursEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(EnvHome, dir+"/./x/")
	h, err := Home()
	if err != nil {
		t.Fatal(err)
	}
	if h != filepath.Join(dir, "x") {
		t.Fatalf("Home() = %q", h)
	}
}

func TestHomeRejectsRelative(t *testing.T) {
	t.Setenv(EnvHome, "relative/home")
	if _, err := Home(); !errors.Is(err, ErrRelativeHome) {
		t.Fatalf("err = %v", err)
	}
}

func TestHomeDefault(t *testing.T) {
	t.Setenv(EnvHome, "")
	fake := t.TempDir()
	t.Setenv("HOME", fake)
	h, err := Home()
	if err != nil {
		t.Fatal(err)
	}
	if h != filepath.Join(fake, ".staticbench") {
		t.Fatalf("Home() = %q", h)
	}
}

func TestEnsureCreatesPrivateDirs(t *testing.T) {
	t.Setenv(EnvHome, filepath.Join(t.TempDir(), "home"))
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := p.Ensure(); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	for _, d := range []string{p.Home, p.Store, p.Cache} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v", d, fi.Mode())
		}
	}
	if p.Index != filepath.Join(p.Home, "index.db") {
		t.Errorf("Index = %q", p.Index)
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	f, warn, err := ReadFile(path)
	if err != nil || len(warn) > 0 || len(f.Views) > 0 {
		t.Fatalf("missing file: %v %v %v", f, warn, err)
	}
	src := `
[views.evidence]
profile = "rare-mal"
sort = ["good asc", "mal desc"]
[views.strings]
profile = "rare-strings"
[views.hex]
profile = "x"
[layouts]
n = "triage"
[keys]
"evidence.step" = { n = "j" }
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, warn, err = ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if v := f.View("evidence"); v.Profile != "rare-mal" || len(v.Sort) != 2 {
		t.Errorf("evidence: %+v", v)
	}
	// The Strings view took a profile once: the
	// table is reported, with what replaced it, and ignored.
	if f.View("strings").Profile != "" || f.View("hex").Profile != "" {
		t.Errorf("views: %+v", f.Views)
	}
	if len(warn) != 3 || !slices.ContainsFunc(warn, func(w string) bool {
		return strings.Contains(w, "[views.strings]") && strings.Contains(w, "STRINGS chip")
	}) {
		t.Errorf("warnings: %q", warn)
	}
	if err := os.WriteFile(path, []byte("[views.evidence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFile(path); err == nil {
		t.Error("broken TOML accepted")
	}
}

// An older config.toml's [labeling] section (the label-suggestion
// thresholds) still loads, and says nothing.
func TestOldLabelingConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte("[labeling]\nmin_purity = 0.9\nmin_group_size = 4\nmin_shared_evidence = 0.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, warn, err := ReadFile(p); err != nil || len(warn) != 0 {
		t.Fatalf("%v %v", err, warn)
	}
}

// [carve] passwords: unset is nil (the built-in list), an empty list is
// empty (try none).
func TestCarveConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	for src, want := range map[string][]string{
		"":                          nil,
		"[carve]\npasswords = []\n": {},
		"[carve]\npasswords = [\"a\", \"b c\"]\n": {"a", "b c"},
	} {
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		f, warn, err := ReadFile(p)
		if err != nil || len(warn) != 0 {
			t.Fatalf("%q: %v %v", src, err, warn)
		}
		got := f.Carve.Passwords
		if (got == nil) != (want == nil) || len(got) != len(want) || len(got) == 2 && got[1] != "b c" {
			t.Errorf("%q: passwords %#v, want %#v", src, got, want)
		}
	}
}

// TestKeysTable: [keys] is read into entries in name order, whichever
// way a command's name and a binding's key are written.
func TestKeysTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	text := `[keys]
"cart.copy" = "f2"
cart.toggle = ["c", "ctrl+t"]
"keys.sheet" = []
"diff.step" = { "] d" = "ctrl+j", "[ d" = "ctrl+k" }
region.step."] r" = "ctrl+n"
bad = 3
worse = ["a", 1]
empty = {}
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f, warn, err := ReadFile(path)
	if err != nil || len(warn) != 0 {
		t.Fatalf("ReadFile: %v %v", warn, err)
	}
	var got []string
	for _, e := range f.Keys {
		s := strings.Join(e.Path, "|") + " = " + strings.Join(e.Keys, ",")
		if e.Keys == nil {
			s += "<nil>"
		}
		if e.Err != "" {
			s += " ! " + e.Err
		}
		got = append(got, s)
	}
	want := []string{
		"bad = <nil> ! a key is a string or a list of strings, not 3",
		"cart|toggle = c,ctrl+t",
		"cart.copy = f2",
		"diff.step|[ d = ctrl+k",
		"diff.step|] d = ctrl+j",
		"empty = <nil> ! an empty table: give a key, or [] for none",
		"keys.sheet = ",
		"region|step|] r = ctrl+n",
		"worse = <nil> ! a key is a string, not 1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("[keys] read as\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if f, _, _ := ReadFile(filepath.Join(t.TempDir(), "none.toml")); len(f.Keys) != 0 {
		t.Errorf("no file: %v", f.Keys)
	}
}

// An older ui.toml's scan, new_rules and
// [[rule_folder]] are read, so the app can say which rule sets are gone.
// A write keeps them as they are (a command that changes one setting
// must not lose what the app has not said yet); the app writes
// WithoutOldRuleSets once it has said it.
func TestUIOldRuleSets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ui.toml")
	old := "theme = \"mocha\"\nscan = [\"drafts\", \"sbrules\", \"linked\"]\nnew_rules = [\"prod\", \"team\", \"drafts\", \"team\"]\n" +
		"[[rule_folder]]\nname = \"sbrules\"\npath = \"/shared/sbrules\"\n[mutations]\npicked = [\"x\"]\n"
	if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := ReadUI(p)
	if err != nil {
		t.Fatal(err)
	}
	gone, drafts := u.GoneRuleSets()
	want := []GoneRuleSet{{Name: "sbrules", Path: "/shared/sbrules"}, {Name: "linked"}, {Name: "team"}}
	if !slices.Equal(gone, want) || !drafts {
		t.Fatalf("GoneRuleSets = %+v, %v", gone, drafts)
	}
	if err := WriteUI(p, u); err != nil {
		t.Fatal(err)
	}
	if again, err := ReadUI(p); err != nil || !reflect.DeepEqual(again, u) {
		t.Fatalf("a write lost the old keys: %+v, %v", again, err)
	}
	if err := WriteUI(p, u.WithoutOldRuleSets()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"scan", "new_rules", "rule_folder", "sbrules"} {
		if strings.Contains(string(b), k) {
			t.Errorf("ui.toml written still has %s:\n%s", k, b)
		}
	}
	out, err := ReadUI(p)
	if err != nil || out.Theme != "mocha" || len(out.Mutations.Picked) != 1 {
		t.Fatalf("read back %+v, %v", out, err)
	}
	if gone, drafts := out.GoneRuleSets(); len(gone) != 0 || drafts {
		t.Errorf("after the write: %+v, %v", gone, drafts)
	}
	if gone, drafts := (UI{}).GoneRuleSets(); len(gone) != 0 || drafts {
		t.Errorf("no ui.toml: %+v, %v", gone, drafts)
	}
}

// TestLLMConfig: [llm] is read, and a value it cannot use
// is a warning and the default.
func TestLLMConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("[llm]\nagent = \"claude\"\nmodel = \"opus\"\ntimeout_s = 90\nmax_cost_usd = 0.2\n\n[llm.claude]\npath = \"/opt/bin/claude\"\n")
	f, warn, err := ReadFile(p)
	if err != nil || len(warn) != 0 {
		t.Fatalf("%v %v", err, warn)
	}
	l := f.LLM
	if l.Agent != "claude" || l.Model != "opus" || *l.TimeoutS != 90 || *l.MaxCostUSD != 0.2 || l.PathOf("claude") != "/opt/bin/claude" || l.PathOf("codex") != "codex" || l.PathOf("antigravity") != "agy" {
		t.Errorf("%+v", l)
	}
	write("[llm]\nagent = \"gemini\"\ntimeout_s = 0\nmax_cost_usd = -1\n")
	f, warn, err = ReadFile(p)
	if err != nil || len(warn) != 3 || f.LLM.Agent != "" || f.LLM.TimeoutS != nil || f.LLM.MaxCostUSD != nil {
		t.Errorf("%v %q %+v", err, warn, f.LLM)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "gemini") {
		t.Error("config.toml was written")
	}
}

// TestUIFLOSS: [floss] and its [[floss.install]] read
// back, each install's off and floss on PATH's too; use and on_open, which
// an older staticbench kept, still load (the app reads
// and ignores them); and Clone does not share the installs.
func TestUIFLOSS(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ui.toml")
	off := false
	in := UI{FLOSS: UIFLOSS{Use: "go", OnOpen: &off, PathOff: true, Timeout: "90s", LargeFile: true, Installs: []UIFLOSSInstall{
		{Name: "v3", Path: "/opt/floss3/bin/floss", Off: true},
		{Name: "go", Path: "/opt/floss-go", Args: []string{"-j", "--format", "{format}"}},
	}}}
	if err := WriteUI(p, in); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "[[floss.install]]") {
		t.Errorf("ui.toml:\n%s", b)
	}
	out, err := ReadUI(p)
	if err != nil {
		t.Fatal(err)
	}
	f := out.FLOSS
	if !f.PathOff || f.TimeoutDur() != 90*time.Second || !f.LargeFile || len(f.Installs) != 2 || !f.Installs[0].Off || f.Installs[1].Off {
		t.Fatalf("read back %+v", f)
	}
	if in, ok := f.Install("go"); !ok || in.Path != "/opt/floss-go" || len(in.Args) != 3 {
		t.Errorf("install go %+v %v", in, ok)
	}
	if _, ok := f.Install("gone"); ok {
		t.Error("an install that is not there was found")
	}
	c := out.Clone()
	c.FLOSS.Installs[1].Args[0] = "x"
	*c.FLOSS.OnOpen = true
	if out.FLOSS.Installs[1].Args[0] != "-j" || *out.FLOSS.OnOpen {
		t.Error("Clone shares [floss]")
	}
	if (UIFLOSS{Timeout: "soon"}).TimeoutDur() != 0 {
		t.Error("a bad timeout is not the default")
	}
	// No [floss] written for the zero value.
	if err := WriteUI(p, UI{Theme: "mocha"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); strings.Contains(string(b), "floss") {
		t.Errorf("empty [floss] written:\n%s", b)
	}
}
