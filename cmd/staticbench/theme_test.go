package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/theme"
)

// theme export --as writes a file that is then a theme: it is listed,
// loads, and is not overwritten; a broken file is listed with its error.
func TestThemeCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	dir := filepath.Join(home, "themes")

	out, _ := run(t, "theme", "export", "gruvbox")
	if !strings.Contains(out, "[base]") || !strings.Contains(out, `bar_low = "#32302f"`) || strings.Contains(out, "name =") {
		t.Fatalf("export: %q", out)
	}
	out, _ = run(t, "theme", "export", "gruvbox", "--as", "mine")
	if !strings.Contains(out, filepath.Join(dir, "mine.toml")) || !strings.Contains(out, "Settings") {
		t.Fatalf("export --as: %q", out)
	}
	th, err := theme.Load(dir, "mine")
	if err != nil || th.Base.BG != "#282828" || th.About != "from gruvbox" {
		t.Fatalf("mine: %+v %v", th, err)
	}
	for _, args := range [][]string{
		{"theme", "export", "gruvbox", "--as", "mine"},  // there already
		{"theme", "export", "gruvbox", "--as", "latte"}, // a built-in's name
		{"theme", "export", "gruvbox", "--as", "../x"},  // not a name
		{"theme", "export", "nope"},
	} {
		if err := runErr(args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.toml"), []byte("[base]\nbg = \"red\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "theme", "list")
	for _, want := range []string{"mocha", "built in", "mine             file", "from gruvbox", "broken           file", "cannot be used: base.bg"} {
		if !strings.Contains(out, want) {
			t.Errorf("list: no %q in\n%s", want, out)
		}
	}
}
