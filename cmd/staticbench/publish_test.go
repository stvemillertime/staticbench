package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/publish"
	"staticbench/testdata/gen"
)

// TestRulePublishCommands publishes a draft over the synthetic corpora,
// tests every published rule, exports them and unpublishes the rule.
// Samples are only mapped and scanned.
func TestRulePublishCommands(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")
	run(t, "corpus", "analyze", "--engine", "yara-x")

	var ref string
	for _, f := range m.Files {
		if f.Strain == "bravo" && ref == "" {
			ref = f.SHA256
		}
	}
	drafts := filepath.Join(home, "rulesets", "drafts", "bravo")
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		t.Fatal(err)
	}
	src := `// Saved by the staticbench rule wizard. No imports: the prelude supplies them.
rule MAL_Win_Bravo_Cfg
{
    meta:
        version = 1
        status = "draft"
        case = "0123abcd"
        ttp = "T1027"
    strings:
        $c = "SBGEN-BRAVO-CFG"
    condition:
        is_pe and $c
}
`
	spec := "goals = [\"fp_files == 0\", \"tp_files >= 9\"]\n[[match]]\nsha256 = \"" + ref + "\"\n"
	for name, body := range map[string]string{"MAL_Win_Bravo_Cfg.yar": src, "MAL_Win_Bravo_Cfg.test.toml": spec} {
		if err := os.WriteFile(filepath.Join(drafts, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runOut("rule", "publish", "MAL_Win_Bravo_Cfg")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"rule MAL_Win_Bravo_Cfg: PASS", "published MAL_Win_Bravo_Cfg v1 → prod/bravo/MAL_Win_Bravo_Cfg.yar",
		"reused the test's hits", "prevalence mal 9 good 0", "prod fully indexed"} {
		if !strings.Contains(out, want) {
			t.Errorf("publish output lacks %q:\n%s", want, out)
		}
	}
	// Blocked: alpha's marker hits two goodware copies. This draft is saved
	// flat (drafts/<Rule>.yar), as a new one is; bravo's keeps its subfolder.
	alpha := strings.NewReplacer("Bravo", "Alpha", "bravo", "alpha", "SBGEN-BRAVO-CFG", "sbgen/alpha/marker").Replace(src)
	if err := os.WriteFile(filepath.Join(home, "rulesets", "drafts", "MAL_Win_Alpha_Cfg.yar"), []byte(alpha), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "rulesets", "drafts", "MAL_Win_Alpha_Cfg.test.toml"), []byte("goals = [\"fp_files == 0\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runOut("rule", "publish", "MAL_Win_Alpha_Cfg", "--json")
	if !errors.Is(err, errTestFailed) {
		t.Fatalf("blocked publish: %v\n%s", err, out)
	}
	var res publish.Result
	if err := json.Unmarshal([]byte(out[:strings.LastIndex(out, "}")+1]), &res); err != nil || res.Published || len(res.Blocked) == 0 {
		t.Fatalf("blocked JSON: %v %+v", err, res)
	}

	// Every published rule against its test file.
	out, err = runOut("rule", "test", "--all")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "1 published rules: 1 pass, 0 untested, 0 fail or undecided") {
		t.Fatalf("test --all: %s", out)
	}
	if out, err := runOut("rule", "test", "--all", "--goal", "tp_files > 0"); err == nil {
		t.Errorf("--all with --goal accepted: %s", out)
	}

	// Export: standalone to stdout; with tests to a tarball.
	out, _ = run(t, "rule", "export", "--standalone")
	if strings.Contains(out, "import ") || !strings.Contains(out, "private rule is_pe ") || !strings.Contains(out, "rule MAL_Win_Bravo_Cfg") {
		t.Fatalf("standalone export:\n%s", out)
	}
	if _, err := runOut("rule", "export"); err == nil {
		t.Error("a multi-file export went to stdout")
	}
	tgz := filepath.Join(t.TempDir(), "lib.tgz")
	run(t, "rule", "export", "--with-tests", "--out", tgz)
	names := tarNames(t, tgz)
	for _, want := range []string{"lib/_global/prelude.yar", "lib/bravo/MAL_Win_Bravo_Cfg.yar", "lib/tests/MAL_Win_Bravo_Cfg.test.toml", "lib/manifest.json"} {
		if !names[want] {
			t.Errorf("tarball lacks %s: %v", want, names)
		}
	}

	// Unpublish.
	// Off and on again: nothing moves, nothing is lost.
	out, _ = run(t, "rule", "disable", "MAL_Win_Bravo_Cfg")
	if !strings.Contains(out, "disabled MAL_Win_Bravo_Cfg: prod/bravo/MAL_Win_Bravo_Cfg.yar.off") {
		t.Fatalf("disable: %s", out)
	}
	out, _ = run(t, "rule", "enable", "MAL_Win_Bravo_Cfg")
	if !strings.Contains(out, "enabled MAL_Win_Bravo_Cfg: prod/bravo/MAL_Win_Bravo_Cfg.yar (commit") {
		t.Fatalf("enable: %s", out)
	}

	// A new name and back: the same rule, with its postings.
	out, _ = run(t, "rule", "rename", "MAL_Win_Bravo_Cfg", "MAL_Win_Bravo_Config")
	if !strings.Contains(out, "renamed MAL_Win_Bravo_Cfg to MAL_Win_Bravo_Config") || !strings.Contains(out, "prod/bravo/MAL_Win_Bravo_Config.yar (commit") || strings.Contains(out, "index error") {
		t.Fatalf("rename: %s", out)
	}
	if _, err := runOut("rule", "rename", "MAL_Win_Bravo_Cfg", "MAL_Win_Other"); err == nil {
		t.Error("renamed a rule that is not there any more")
	}
	run(t, "rule", "rename", "MAL_Win_Bravo_Config", "MAL_Win_Bravo_Cfg")

	// Unpublish. The 9 postings went through both renames with no scan.
	out, _ = run(t, "rule", "unpublish", "MAL_Win_Bravo_Cfg")
	if !strings.Contains(out, "unpublished MAL_Win_Bravo_Cfg: prod/bravo/MAL_Win_Bravo_Cfg.yar → drafts/bravo/MAL_Win_Bravo_Cfg.yar") ||
		!strings.Contains(out, "removed 9 postings") {
		t.Fatalf("unpublish: %s", out)
	}
	if _, err := os.Stat(filepath.Join(drafts, "MAL_Win_Bravo_Cfg.test.toml")); err != nil {
		t.Error("the test file did not move back")
	}
}

func tarNames(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // test output
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	out := map[string]bool{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = true
	}
}
