package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// TestGoodwareFolderSplitByLayout: the goodware split by folder is
// printed where the goodware corpus has more than one folder, and not
// where it has none (every file at its root): prevalence and rule test
// print the same counts without it, and the ingest warns once for the
// files at the root, not once a file. Samples are only mapped and
// scanned.
func TestGoodwareFolderSplitByLayout(t *testing.T) {
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	const key = "yara:prod/SB_Alpha"
	rule := "rule SB_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n"
	for _, tc := range []struct {
		name, good string
		split      bool
	}{
		{"a folder per OS", "good", true},
		{"flat", filepath.Join("good", "win11"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hermeticHome(t)
			run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
			run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, tc.good))
			run(t, "corpus", "ingest", "malware")
			out, errOut := run(t, "corpus", "ingest", "goodware")
			if !tc.split {
				if n := strings.Count(errOut, "warning:"); n != 1 || !strings.Contains(errOut, "goodware files at the corpus root") || strings.Contains(out, "folder ") {
					t.Errorf("flat ingest: %d warnings\n%s\n%s", n, out, errOut)
				}
			}
			prod := filepath.Join(os.Getenv(config.EnvHome), "rulesets", rulesets.ProdName)
			if _, err := rulesets.EnsureProd(context.Background(), prod); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte(rule), 0o600); err != nil {
				t.Fatal(err)
			}
			run(t, "corpus", "analyze", "--engine", "yara-x")

			out, _ = run(t, "prevalence", key)
			if !strings.Contains(out, " good") {
				t.Fatalf("prevalence: %s", out)
			}
			if got := strings.Contains(out, "goodware by folder:") && strings.Contains(out, "win11"); got != tc.split {
				t.Errorf("prevalence split %v, want %v:\n%s", got, tc.split, out)
			}
			if !tc.split && strings.Contains(out, "(top)") {
				t.Errorf("prevalence names the root:\n%s", out)
			}
			// The old flag still answers.
			if out, _ = run(t, "prevalence", key, "--os=false"); strings.Contains(out, "by folder") {
				t.Errorf("--os=false: %s", out)
			}

			rules := filepath.Join(t.TempDir(), "alpha.yar")
			if err := os.WriteFile(rules, []byte("rule D_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, _ = runOut("rule", "test", rules, "--corpora", "malware,goodware")
			if !strings.Contains(out, "FP files 2") {
				t.Fatalf("rule test: %s", out)
			}
			if got := strings.Contains(out, "FP files 2, by folder: win11 2"); got != tc.split {
				t.Errorf("rule test split %v, want %v:\n%s", got, tc.split, out)
			}
			if !tc.split && (strings.Contains(out, "by folder") || strings.Contains(out, "(top)")) {
				t.Errorf("rule test names a folder:\n%s", out)
			}
		})
	}
}
