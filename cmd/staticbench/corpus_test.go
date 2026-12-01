package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/testdata/gen"
)

func run(t *testing.T, args ...string) (string, string) {
	t.Helper()
	root := newRoot()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("staticbench %s: %v\nstderr: %s", strings.Join(args, " "), err, errOut.String())
	}
	return out.String(), errOut.String()
}

func TestCorpusCommands(t *testing.T) {
	t.Setenv(config.EnvHome, t.TempDir())
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 7)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))

	out, _ := run(t, "corpus", "ingest", "malware", "--dry-run")
	if !strings.Contains(out, "dry run") {
		t.Errorf("dry run output %q", out)
	}
	out, _ = run(t, "corpus", "ingest", "malware", "--workers", "3", "--json")
	var st corpus.Stats
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !st.Finished || st.New == 0 {
		t.Errorf("json stats %+v", st)
	}
	out, errOut := run(t, "corpus", "ingest", "goodware")
	if !strings.Contains(out, "finished") || !strings.Contains(out, "folder win11") || !strings.Contains(errOut, "stray.bin") {
		t.Errorf("ingest output %q / %q", out, errOut)
	}
}

func TestCorpusRemoveCommand(t *testing.T) {
	t.Setenv(config.EnvHome, t.TempDir())
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 7)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "ingest", "malware")

	out, _ := run(t, "corpus", "remove", "malware")
	if !strings.Contains(out, "would remove malware") || !strings.Contains(out, "Rerun with --yes") {
		t.Errorf("remove without --yes: %q", out)
	}
	// Still registered: a second add must fail.
	root := newRoot()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal")})
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatal("dry run removed the corpus")
	}

	out, _ = run(t, "corpus", "remove", "malware", "--yes", "--json")
	var st corpus.RemoveStats
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if st.DryRun || st.Orphans == 0 || st.StoreDeleted != st.Orphans {
		t.Errorf("remove --yes: %+v", st)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "good"))
	out, _ = run(t, "corpus", "ingest", "malware")
	if !strings.Contains(out, "finished") {
		t.Errorf("re-ingest with a new root: %q", out)
	}
}
