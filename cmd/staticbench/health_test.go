package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// TestCorpusHealthCommand drives `corpus health`
// over the synthetic corpus: its intra-corpus duplicate, its two samples
// in both corpora, a store file deleted by hand, the samples no pass has
// run over and then a pass over malware. index.db's
// bytes are the same after it as before: it only reads.
func TestCorpusHealthCommand(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 7)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")

	health := func() corpus.HealthReport {
		t.Helper()
		out, _ := run(t, "corpus", "health", "--json")
		var r corpus.HealthReport
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return r
	}
	of := func(r corpus.HealthReport, name string) index.CorpusHealth {
		t.Helper()
		for _, h := range r.Corpora {
			if h.Name == name {
				return h
			}
		}
		t.Fatalf("no %s in %+v", name, r)
		return index.CorpusHealth{}
	}

	r := health()
	mal, good := of(r, "malware"), of(r, "goodware")
	if mal.DupPaths != 1 || good.DupPaths != 0 {
		t.Errorf("duplicate paths: malware %d (want 1: nested/dup-copy), goodware %d", mal.DupPaths, good.DupPaths)
	}
	if mal.Shared != 2 || good.Shared != 2 || mal.SharedWith["goodware"] != 2 || good.SharedWith["malware"] != 2 || r.Multi != 2 {
		t.Errorf("shared: malware %d %v, goodware %d %v, multi %d (want 2: the also-mal copies)", mal.Shared, mal.SharedWith, good.Shared, good.SharedWith, r.Multi)
	}
	if mal.NotAnalyzed != mal.Files || good.NotAnalyzed != good.Files || mal.Files == 0 {
		t.Errorf("not analyzed before any pass: malware %d of %d, goodware %d of %d", mal.NotAnalyzed, mal.Files, good.NotAnalyzed, good.Files)
	}
	if good.Unparsed != 0 || mal.Missing != 0 || good.Missing != 0 || r.Missing != 0 || r.Samples != mal.Files+good.Files-2 {
		t.Errorf("unparsed goodware %d (all PE, ELF, Mach-O), missing %d/%d/%d, samples %d", good.Unparsed, mal.Missing, good.Missing, r.Missing, r.Samples)
	}

	// A pass over malware, and a store file gone.
	paths := config.PathsFor(home)
	var shared evidence.BufferID
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "good/win11/also-mal-") {
			if shared, err = evidence.ParseBufferID(f.SHA256); err != nil {
				t.Fatal(err)
			}
		}
	}
	prod := filepath.Join(home, "rulesets", rulesets.ProdName)
	if _, err := rulesets.EnsureProd(context.Background(), prod); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte("rule SB_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "analyze", "--corpus", "malware")
	if err := os.Remove(corpus.ReadStore(paths.Store).Path(shared)); err != nil {
		t.Fatal(err)
	}
	before := fileState(t, paths.Index)

	r = health()
	mal, good = of(r, "malware"), of(r, "goodware")
	if mal.Missing != 1 || good.Missing != 1 || r.Missing != 1 {
		t.Errorf("missing after a store file was deleted: malware %d, goodware %d, all %d (want 1 each)", mal.Missing, good.Missing, r.Missing)
	}
	// The malware pass ran over the two samples goodware shares too.
	if mal.NotAnalyzed != 0 || good.NotAnalyzed != good.Files-2 {
		t.Errorf("not analyzed after a malware pass: malware %d, goodware %d of %d", mal.NotAnalyzed, good.NotAnalyzed, good.Files)
	}

	// The text: one line per corpus, and the sharing spelled out; a name
	// keeps only that corpus.
	out, _ := run(t, "corpus", "health")
	for _, want := range []string{"corpus health: ", "2 in more than one corpus", "1 missing from the store",
		"1 duplicate paths · 2 in other corpora · ", "shared: 2 with goodware", "shared: 2 with malware"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	out, _ = run(t, "corpus", "health", "goodware")
	if strings.Contains(out, "  malware ") || !strings.Contains(out, "  goodware ") {
		t.Errorf("health goodware:\n%s", out)
	}
	root := newRoot()
	var errOut bytes.Buffer
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&errOut)
	root.SetArgs([]string{"corpus", "health", "nope"})
	if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "the corpora are goodware, malware") {
		t.Errorf("an unknown corpus: %v", err)
	}
	if after := fileState(t, paths.Index); after != before {
		t.Error("corpus health changed index.db")
	}
}
