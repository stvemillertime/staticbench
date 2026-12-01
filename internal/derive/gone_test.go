package derive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOldRecipeFileLoads: a recipe saved when samples had families has a
// `family` key. The file still loads, the key is dropped, and neither
// Encode nor a save writes it back.
func TestOldRecipeFileLoads(t *testing.T) {
	const old = "recipe = \"base64 | zlib\"\ndescription = \"config blob\"\nfamily = \"qakbot\"\nautoscan = false\n"
	s, err := Decode("qakbot-config", []byte(old))
	if err != nil {
		t.Fatalf("an old recipe file: %v", err)
	}
	if s.ID != "qakbot-config" || s.Recipe != "base64 | zlib" || s.Description != "config blob" || s.AutoScan {
		t.Errorf("decoded %+v", s)
	}
	out, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(out)), "famil") || !strings.Contains(string(out), "base64 | zlib") {
		t.Errorf("encoded:\n%s", out)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "qakbot-config.toml"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	set := LoadDir(dir)
	got, ok := set.Get("qakbot-config")
	if !ok || len(set.Problems) != 0 || got.Recipe != "base64 | zlib" || got.Description != "config blob" || got.AutoScan {
		t.Fatalf("loaded %+v, problems %q", got, set.Problems)
	}
	path, err := Save(dir, got)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(saved)), "famil") {
		t.Errorf("saved again:\n%s", saved)
	}
}
