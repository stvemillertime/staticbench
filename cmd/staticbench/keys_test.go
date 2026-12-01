package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
)

// keys list prints every binding under the name [keys] takes, with
// config.toml's [keys] applied: a changed key is marked, a refused line
// is listed with its reason.
func TestKeysCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	out, _ := run(t, "keys", "list")
	for _, want := range []string{"cart.note ", " e ", "diff.step", "] d", "[keys] in " + filepath.Join(home, "config.toml")} {
		if !strings.Contains(out, want) {
			t.Fatalf("keys list has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "yours") || strings.Contains(out, "refused") {
		t.Errorf("keys list with no [keys]:\n%s", out)
	}
	cfg := "[keys]\n\"cart.note\" = \"F2\"\n\"history.list\" = []\n\"pivot.open\" = \"y\"\nnope = \"x\"\n"
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "keys", "list")
	for _, want := range []string{"f2  (yours; was e)", "(none)  (yours; was g j)",
		"refused: [keys] pivot.open: y is already Copy as YARA-X (cart.copy)", "refused: [keys] nope: no command has this name"} {
		if !strings.Contains(out, want) {
			t.Errorf("keys list has no %q:\n%s", want, out)
		}
	}
	out, _ = run(t, "keys", "list", "--json")
	var got struct {
		Bindings []struct {
			Command string
			Keys    []string
			Was     []string
		}
		Refused []struct{ Entry, Error string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("--json: %v\n%s", err, out)
	}
	found := false
	for _, b := range got.Bindings {
		if b.Command == "cart.note" {
			found = len(b.Keys) == 1 && b.Keys[0] == "f2" && len(b.Was) == 1 && b.Was[0] == "e"
		}
	}
	if !found || len(got.Refused) != 2 {
		t.Errorf("--json: cart.note found=%v, refused %v", found, got.Refused)
	}
}
