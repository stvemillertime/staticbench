package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/testdata/gen"
)

// TestRVSTOR001CorpusAnalyzeWritesNoCache: a corpus pass does not fill
// the per-sample result cache, which only an open reads. On the real
// home it holds 588 k corpus samples' results, 29.2 GiB in 1.74 M files,
// of which the analyst has opened a few dozen.
func TestRVSTOR001CorpusAnalyzeWritesNoCache(t *testing.T) {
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
	run(t, "corpus", "analyze", "--engine", "features")
	n := 0
	_ = filepath.WalkDir(filepath.Join(home, "cache"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".sbr") || strings.HasSuffix(p, ".sbp")) {
			n++
		}
		return nil
	})
	if n != 0 {
		t.Errorf("corpus analyze wrote %d result-cache entries", n)
	}
}
