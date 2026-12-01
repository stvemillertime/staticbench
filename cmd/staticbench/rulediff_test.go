package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/testdata/gen"
)

// TestRuleDiffCommand diffs a rule against a narrowed variant over the
// synthetic corpora: B keeps a filesize bound no corpus file fits, so it
// loses every TP and FP file of A. Samples are only mapped and scanned.
func TestRuleDiffCommand(t *testing.T) {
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

	dir := t.TempDir()
	a := filepath.Join(dir, "a.yar")
	rule := `rule D_Alpha {
    strings:
        $m = "sbgen/alpha/marker"
        $c = "SBGEN-ALPHA-CFG"
    condition:
        is_pe and $m and $c
}
`
	two := filepath.Join(dir, "two.yar")
	if err := os.WriteFile(a, []byte("import \"pe\"\n"+rule), 0o600); err != nil {
		t.Fatal(err)
	}
	narrow := strings.Replace(rule, "is_pe and", "is_pe and filesize < 100 and", 1)
	if err := os.WriteFile(two, []byte(narrow+"rule Other { condition: false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runOut("rule", "diff", a, two); err == nil || !strings.Contains(err.Error(), "name one as") {
		t.Fatalf("two rules without FILE:RULE: %v %s", err, out)
	}
	out, err := runOut("rule", "diff", a, two+":D_Alpha", "--goal", "fp_files <= 5")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "one pass for 2 variants") || !strings.Contains(out, "delta B−A: TP −") ||
		!strings.Contains(out, "lost malware:") || !strings.Contains(out, "lost goodware: 2") || !strings.Contains(out, "each variant alone") {
		t.Fatalf("rule diff: %s", out)
	}
	out, _ = run(t, "rule", "diff", a, two+":D_Alpha", "--json", "--no-cost")
	var rep struct {
		Variants []struct{ Label, Rule string }
		Diffs    []struct {
			Lost [3]struct{ Count int }
			TP   struct{ A, B, Delta int } `json:"tp_files"`
		}
		Test struct {
			Rules []struct{ Rule string }
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	d := rep.Diffs[0]
	if len(rep.Variants) != 2 || rep.Variants[1].Rule != "D_Alpha" || d.TP.A == 0 || d.TP.B != 0 || d.Lost[0].Count != d.TP.A ||
		rep.Test.Rules[1].Rule != "D_Alpha__vB" {
		t.Fatalf("json: %s", out)
	}
}
