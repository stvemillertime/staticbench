package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/ruletest"
	"staticbench/testdata/gen"
)

// TestRuleTestCommand tests a rule over the synthetic corpora with a unit
// test file and goals. The generator copies two alpha samples into the
// goodware, so the rule has two FP files (win11). Samples are only mapped
// and scanned.
func TestRuleTestCommand(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")

	var ref, refPath string
	for _, f := range m.Files {
		if f.Strain == "alpha" && ref == "" {
			ref, refPath = f.SHA256, filepath.Join(m.Dir, filepath.FromSlash(f.Path))
		}
	}
	if ref == "" {
		t.Fatal("no alpha PE in the corpus")
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "alpha.yar")
	src := `import "pe"
rule D_Alpha {
    strings:
        $m = "sbgen/alpha/marker"
        $c = "SBGEN-ALPHA-CFG"
    condition:
        is_pe and $m and $c
}
`
	if err := os.WriteFile(rules, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := "goals = [\"fp_files <= 2\", \"tp_files >= 9\"]\n[[match]]\nsha256 = \"" + ref + "\"\nexpect_strings = [\"$m\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "D_Alpha"+ruletest.TestSuffix), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runOut("rule", "test", rules, "--sample", refPath)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "rule D_Alpha: PASS") || !strings.Contains(out, "sample") || !strings.Contains(out, "✓ matched") ||
		!strings.Contains(out, "goal fp_files <= 2: pass (2)") || !strings.Contains(out, "goal tp_files >= 9: pass (9)") || !strings.Contains(out, "FP files 2, by folder: win11 2") || !strings.Contains(out, "TP files") {
		t.Fatalf("rule test: %s", out)
	}
	out, _ = run(t, "rule", "test", rules, "--json", "--corpora", "malware,goodware")
	var rep ruletest.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	r := rep.Rules[0]
	if r.Verdict != ruletest.Pass || r.Metrics.TPFiles == 0 || len(r.Units) != 1 || !r.Units[0].Pass || !r.Shadow {
		t.Fatalf("json: %s", out)
	}

	// --no-corpus runs the sample and the unit test only; goals wait for
	// the corpora.
	out, err = runOut("rule", "test", rules, "--goal", "tp_files >= 100000", "--no-corpus")
	if err != nil || !strings.Contains(out, "PASS") || !strings.Contains(out, "goals need the corpora") {
		t.Fatalf("err %v\n%s", err, out)
	}
	// A goal that fails exits 2 (errTestFailed), after printing.
	var o, e bytes.Buffer
	root := newRoot()
	root.SetOut(&o)
	root.SetErr(&e)
	root.SetArgs([]string{"rule", "test", rules, "--goal", "tp_files >= 100000"})
	if err := root.ExecuteContext(context.Background()); !errors.Is(err, errTestFailed) || !strings.Contains(o.String(), "FAIL") {
		t.Fatalf("err %v\n%s", err, o.String())
	}
}

func runOut(args ...string) (string, error) {
	root := newRoot()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String() + errOut.String(), err
}
