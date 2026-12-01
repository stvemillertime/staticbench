package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/index"
)

// TestQueueCommand: staticbench queue walks a folder and prints a row
// per file with the real engines: a corpus sample is known malware with
// its prod hits, a file the index lacks is new, an empty file is
// skipped with its reason; --json is one object per line; the index has
// no more samples after it than before (the queue only reads).
func TestQueueCommand(t *testing.T) {
	corpusSample, detect, _ := triageHome(t)
	dir := t.TempDir()
	cp := func(src, name string) {
		b, err := os.ReadFile(src) //nolint:gosec // a generated fixture
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp(corpusSample, "known.exe")
	cp(detect, "sub/../detect.exe")
	if err := os.WriteFile(filepath.Join(dir, "empty.bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		db, err := index.Open(context.Background(), filepath.Join(os.Getenv(config.EnvHome), "index.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		st, err := db.CorpusStats(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range st {
			n += s.Files
		}
		return n
	}
	before := count()

	out, errOut := run(t, "queue", dir, "--floss", noFloss)
	if !strings.HasPrefix(out, "KNOWN") || !strings.Contains(errOut, "3 files in") || !strings.Contains(errOut, "2 triaged, 1 skipped, 0 failed") {
		t.Fatalf("text:\n%s\n%s", out, errOut)
	}
	rows := map[string]queueRow{}
	jout, _ := run(t, "queue", dir, "--json", "--floss", noFloss)
	sc := bufio.NewScanner(strings.NewReader(jout))
	for sc.Scan() {
		var r queueRow
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("%v: %q", err, sc.Text())
		}
		rows[filepath.Base(r.Path)] = r
	}
	k := rows["known.exe"]
	if k.State != "done" || k.Known != "mal" || k.HitCount < 1 || k.Rare == nil || k.Format != "pe" || len(k.SHA256) != 64 {
		t.Errorf("known: %+v", k)
	}
	if d := rows["detect.exe"]; d.Known != "new" || d.HitCount != 1 || d.Hits[0].Rule != "SB_AnyPE" || d.Kept != nil && *d.Kept < 0 {
		t.Errorf("detect: %+v", d)
	}
	if e := rows["empty.bin"]; e.State != "skipped" || e.Reason != "empty file" || e.SHA256 != "" {
		t.Errorf("empty: %+v", e)
	}
	if after := count(); after != before {
		t.Errorf("the index had %d samples, now %d", before, after)
	}
	if err := runErr("queue", filepath.Join(dir, "empty.bin")); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("a file: %v", err)
	}
}
