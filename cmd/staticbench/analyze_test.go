package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// TestAnalyzeCommands drives analyze and reindex end to end over the
// synthetic corpus with a generated rule. Nothing is executed; yr, when on
// PATH, only parses the stored samples.
func TestAnalyzeCommands(t *testing.T) {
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
	run(t, "corpus", "ingest", "malware")
	prod := filepath.Join(home, "rulesets", rulesets.ProdName)
	if _, err := rulesets.EnsureProd(context.Background(), prod); err != nil {
		t.Fatal(err)
	}
	rule := "rule SB_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n"
	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _ := run(t, "corpus", "analyze", "--json", "--workers", "4")
	var st analyze.Stats
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Finished || st.Analyzed == 0 || st.Analyzed != st.Samples || st.Rules == nil || !st.Rules.Indexed {
		t.Fatalf("analyze: %s", out)
	}
	out, _ = run(t, "corpus", "analyze", "--corpus", "malware")
	if !strings.Contains(out, "0 analyzed") || !strings.Contains(out, "finished") {
		t.Errorf("second analyze: %q", out)
	}

	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte("// moved\n"+rule), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "corpus", "reindex")
	if !strings.Contains(out, "reindex gen") || !strings.Contains(out, "0 analyzed") ||
		!strings.Contains(out, "runs relabeled") {
		t.Errorf("reindex: %q", out)
	}

	for _, args := range [][]string{
		{"corpus", "analyze", "--engine", "strings"},
		{"corpus", "analyze", "--engine", "floss"}, // FLOSS is never in indexing (ADR 0006)
		{"corpus", "analyze", "--engine", "capa"},
		{"corpus", "reindex", "--ruleset", "drafts"}, // one rule set: the flag is gone
		{"corpus", "analyze", "--corpus", "nope"},
	} {
		root := newRoot()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
}
