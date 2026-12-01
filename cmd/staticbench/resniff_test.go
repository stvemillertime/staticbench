package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/testdata/gen"
)

// TestIndexResniff drives `index resniff` over a temp home whose PDF was
// ingested as "unknown" (an older sniffer's answer): the dry run prints
// the change and leaves index.db's bytes alone, the real run makes it.
func TestIndexResniff(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	dir := filepath.Join(t.TempDir(), "c")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pdf := gen.PDF()
	if err := os.WriteFile(filepath.Join(dir, "a.pdf"), pdf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.elf"), gen.ELF(), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", dir)
	run(t, "corpus", "ingest", "malware")
	idx := filepath.Join(home, "index.db")
	w, err := sql.Open("sqlite3", "file:"+idx)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pdf)
	if _, err := w.Exec(`UPDATE sample SET format = 'unknown' WHERE sha256 = ?`, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	before := fileState(t, idx)

	out, _ := run(t, "index", "resniff", "--dry-run")
	if !strings.Contains(out, "dry run") || !strings.Contains(out, "1 would change") || !strings.Contains(out, "unknown    → pdf") {
		t.Errorf("dry run output %q", out)
	}
	if after := fileState(t, idx); after != before {
		t.Errorf("the dry run changed index.db: %s → %s", before, after)
	}

	out, _ = run(t, "index", "resniff", "--json")
	var st analyze.ResniffStats
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Finished || st.Changed != 1 || st.Read != 2 || len(st.Transitions) != 1 || st.Transitions[0].To != "pdf" {
		t.Fatalf("resniff: %s", out)
	}
	out, _ = run(t, "index", "resniff")
	if !strings.Contains(out, "was 1") || !strings.Contains(out, "0 changed") {
		t.Errorf("second run %q", out)
	}
}

func fileState(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return string(s[:4])
}
