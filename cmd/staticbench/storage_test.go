package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/storage"
	"staticbench/testdata/gen"
)

// TestStorageCommand: `staticbench storage`
// sizes each store of a throwaway home read-only (index.db's bytes are
// the same after it), lists a backup with the command that removes it,
// and `cache prune` keeps the cache under ui.toml's cache_cap_mb.
func TestStorageCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "ingest", "malware")
	paths := config.PathsFor(home)
	if err := os.WriteFile(paths.Index+".bak-3", make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	// Three packs of 600 KiB of opened samples, the oldest first.
	if err := os.MkdirAll(paths.Cases, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		h := sha256.Sum256([]byte{byte(i)})
		x := hex.EncodeToString(h[:])
		p := filepath.Join(paths.Cache, x[:2], x+engine.PackExt)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, 600<<10), 0o600); err != nil {
			t.Fatal(err)
		}
		// Opened (a case file), so prune keeps them and only the cap evicts.
		if err := os.WriteFile(filepath.Join(paths.Cases, x+".case"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(i-5) * time.Hour)
		_ = os.Chtimes(p, at, at)
	}
	idx, _ := os.ReadFile(paths.Index)

	out, _ := run(t, "storage", "--json")
	var r storage.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if r.Store.Files == 0 || r.Index.Pages == 0 || len(r.Backups) != 1 || r.Cache.Packs != 3 || r.Cache.Cap != engine.DefaultCacheCap {
		t.Errorf("report %+v", r)
	}
	out, _ = run(t, "storage")
	for _, want := range []string{"index ", "free pages", "backup ", "index.db.bak-3, schema 3", "staticbench index remove-backup index.db.bak-3",
		"sample store", "result cache", "3 packs, under a cap of 2.0 GB", "cache, other", "chaff", "the rest", "total"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if now, _ := os.ReadFile(paths.Index); !bytes.Equal(now, idx) {
		t.Error("storage changed index.db")
	}

	// ui.toml's cap: 1 MiB keeps the newest pack alone.
	if err := os.WriteFile(paths.UIPath(), []byte("cache_cap_mb = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "storage")
	if !strings.Contains(out, "under a cap of 1.0 MB") {
		t.Errorf("the cap from ui.toml:\n%s", out)
	}
	out, _ = run(t, "cache", "prune")
	if !strings.Contains(out, "removed 2 least recently used packs") || !strings.Contains(out, "to stay under 0.00 GiB") {
		t.Errorf("cache prune under ui.toml's cap:\n%s", out)
	}
	packs, _ := engine.NewResultCache(paths.Cache).Packs(nil)
	if len(packs) != 1 {
		t.Errorf("%d packs left", len(packs))
	}
}
