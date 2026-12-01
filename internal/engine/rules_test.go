package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"staticbench/internal/rulesets"
)

func hermeticGit(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func TestRuleSetsKeepCompiledInMemory(t *testing.T) {
	hermeticGit(t)
	ctx := context.Background()
	home := t.TempDir()
	rsDir, cacheDir := filepath.Join(home, "rulesets"), filepath.Join(home, "cache", "rules")
	rs := NewRuleSets(rsDir, cacheDir, 2, 0)
	defer rs.Close()

	if rs.Prod() != nil {
		t.Fatal("EnsureProd ran before the first load")
	}
	a, err := rs.Get(ctx, rulesets.ProdName)
	if err != nil {
		t.Fatal(err)
	}
	if p := rs.Prod(); p == nil || !p.RepoCreated || !p.WrotePrelude {
		t.Fatalf("first load did not EnsureProd: %+v", p)
	}
	if _, err := os.Stat(filepath.Join(rsDir, "prod", ".git")); err != nil {
		t.Fatalf("prod is not a git repo: %v", err)
	}
	b, err := rs.Get(ctx, rulesets.ProdName)
	if err != nil || b != a {
		t.Fatalf("second Get returned a different set (%p vs %p, %v)", b, a, err)
	}
	if c, changed, err := rs.Refresh(ctx, rulesets.ProdName); err != nil || changed || c != a {
		t.Fatalf("Refresh with no edits: changed %v, same %v, err %v", changed, c == a, err)
	}

	rule := "rule Test_MZ { condition: is_pe }\n"
	if err := os.WriteFile(filepath.Join(rsDir, "prod", "test.yar"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, _ := rs.Get(ctx, rulesets.ProdName); c != a {
		t.Error("Get reloaded without Refresh")
	}
	c, changed, err := rs.Refresh(ctx, rulesets.ProdName)
	if err != nil || !changed || c.Hash() == a.Hash() {
		t.Fatalf("Refresh after an edit: changed %v, err %v", changed, err)
	}
	if _, err := a.Pool.Scan(ctx, []byte("MZ")); err == nil {
		t.Error("the replaced set's pool still scans")
	}
	pe := append([]byte("MZ"), make([]byte, 0x200)...)
	pe[0x3c] = 0x40
	copy(pe[0x40:], "PE\x00\x00")
	if _, err := c.Pool.Scan(ctx, pe); err != nil {
		t.Errorf("scan with the reloaded set: %v", err)
	}

	// A restart loads from the compiled cache, not a fresh compile.
	rs2 := NewRuleSets(rsDir, cacheDir, 1, 0)
	defer rs2.Close()
	d, err := rs2.Get(ctx, rulesets.ProdName)
	if err != nil || !d.Cached || d.Hash() != c.Hash() {
		t.Fatalf("restart: cached %v, hash match %v, err %v", d != nil && d.Cached, d != nil && d.Hash() == c.Hash(), err)
	}
	if p := rs2.Prod(); p == nil || p.RepoCreated {
		t.Errorf("second process re-initialised prod: %+v", p)
	}
	rs2.Close()
	if _, err := rs2.Get(ctx, rulesets.ProdName); err == nil {
		t.Error("Get after Close succeeded")
	}
}
