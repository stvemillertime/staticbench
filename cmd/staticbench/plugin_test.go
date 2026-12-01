package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/plugin/plugintest"
)

// runOutErr is run for a command that is expected to fail.
func runOutErr(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := newRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), err
}

// TestPluginCommand: list shows every folder and whether it is on; check
// reads a plugin and starts it only when it is on or --run is given, and
// a plugin that goes wrong is an error with the sentence; new writes a
// plugin that builds, is listed, and answers.
func TestPluginCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	paths := config.PathsFor(home)

	out, _ := run(t, "plugin", "list")
	if !strings.Contains(out, "no plugins installed") || !strings.Contains(out, "plugins are folders in "+paths.Plugins) {
		t.Errorf("list with no plugins:\n%s", out)
	}

	plugintest.Install(t, paths.Plugins, "xorbf", "ok", plugintest.Manifest("xorbf", "transform", `about = "Tries XOR keys"`))
	plugintest.Install(t, paths.Plugins, "chatty", "garbage", plugintest.Manifest("chatty", "view"))
	if err := os.MkdirAll(filepath.Join(paths.Plugins, "half"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteUI(paths.UIPath(), config.UI{Plugins: []string{"chatty"}}); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "plugin", "list")
	for _, want := range []string{
		"chatty               0.1.0     view       exec  on",
		"xorbf                0.1.0     transform  exec  off  Tries XOR keys",
		"half                 cannot be used: no plugin.toml in it",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("list has no %q:\n%s", want, out)
		}
	}
	out, _ = run(t, "plugin", "list", "--json")
	var rows []struct {
		Name, Kind, Error string
		On                bool
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 3 || rows[0].Name != "chatty" || !rows[0].On || rows[1].Error == "" || rows[2].On {
		t.Errorf("list --json: %v\n%s", err, out)
	}

	// Off: read, not started.
	out, _ = run(t, "plugin", "check", "xorbf")
	for _, want := range []string{"xorbf 0.1.0  (transform, exec)", "Tries XOR keys", "plugin.toml  ok", "limits       256 MB of memory, 5s for one call",
		"switched on  no", "handshake    not run: the plugin is not switched on; --run starts"} {
		if !strings.Contains(out, want) {
			t.Errorf("check of a plugin that is off has no %q:\n%s", want, out)
		}
	}
	out, _ = run(t, "plugin", "check", "xorbf", "--run")
	if !strings.Contains(out, "handshake    answers: api 1, xorbf 9.9.9, in ") {
		t.Errorf("check --run:\n%s", out)
	}
	// On: started, and what it does wrong is the error.
	out, err := runOutErr(t, "plugin", "check", "chatty")
	if err == nil || !strings.Contains(err.Error(), "plugin chatty wrote something that is not JSON-RPC on its standard output") ||
		!strings.Contains(out, "switched on  yes") || !strings.Contains(out, "handshake    failed") {
		t.Errorf("check of a plugin that prints: %v\n%s", err, out)
	}
	for args, want := range map[string]string{
		"half":     "no plugin.toml in it",
		"nothing":  "no plugin nothing: there is no folder",
		"Bad Name": "is not a plugin's name",
		"./nope/":  "is not a folder",
	} {
		if _, err := runOutErr(t, "plugin", "check", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("check %s: %v, want %q", args, err, want)
		}
	}

	// new: into the plugins folder, built, listed, answering.
	out, _ = run(t, "plugin", "new", "engine", "entropy")
	dir := filepath.Join(paths.Plugins, "entropy")
	for _, want := range []string{"wrote " + filepath.Join(dir, "plugin.toml"), "wrote " + filepath.Join(dir, "main.go"), "go build && staticbench plugin check entropy --run", "Settings (,), PLUGINS"} {
		if !strings.Contains(out, want) {
			t.Errorf("new has no %q:\n%s", want, out)
		}
	}
	if _, err := runOutErr(t, "plugin", "check", "entropy"); err == nil || !strings.Contains(err.Error(), "a program has to be built first") {
		t.Errorf("check before the build: %v", err)
	}
	build := exec.Command("go", "build")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the scaffold: %v\n%s", err, b)
	}
	out, _ = run(t, "plugin", "check", "entropy", "--run")
	if !strings.Contains(out, "entropy 0.1.0  (engine, exec)") || !strings.Contains(out, "handshake    answers: api 1, entropy 0.1.0, in ") {
		t.Errorf("check of the built scaffold:\n%s", out)
	}
	if _, err := runOutErr(t, "plugin", "new", "engine", "entropy"); err == nil || !strings.Contains(err.Error(), "nothing is overwritten") {
		t.Errorf("new over a folder: %v", err)
	}
	// --dir, the default name, a folder checked by its path.
	work := t.TempDir()
	out, _ = run(t, "plugin", "new", "view", "--dir", work)
	if !strings.Contains(out, "wrote "+filepath.Join(work, "my-view", "go.mod")) || strings.Contains(out, "Settings (,)") {
		t.Errorf("new --dir:\n%s", out)
	}
	for _, bad := range [][]string{{"new", "exporter"}, {"new", "view", "Bad Name"}, {"new", "view", "--dir", filepath.Join(work, "nowhere")}} {
		if _, err := runOutErr(t, append([]string{"plugin"}, bad...)...); err == nil {
			t.Errorf("plugin %v went through", bad)
		}
	}
	// A view: check says what its tab is and how many words it explains.
	plugintest.Install(t, paths.Plugins, "magic", "ok", plugintest.Manifest("magic", "view", "[view]", `title = "Magic"`, `follows = ["selection", "evidence"]`,
		"[[glossary]]", `term = "OFFSET"`, `text = "Where the bytes are."`))
	out, _ = run(t, "plugin", "check", "magic")
	for _, want := range []string{"magic 0.1.0  (view, exec)", "tab          Magic, in Analysis (g Y shows it)", "drawn again  when the selection or the evidence moves", "explains     1 of its words (plugin.toml's [[glossary]])"} {
		if !strings.Contains(out, want) {
			t.Errorf("check of a view has no %q:\n%s", want, out)
		}
	}
	copyDir := filepath.Join(work, "xorbf")
	if err := os.CopyFS(copyDir, os.DirFS(filepath.Join(paths.Plugins, "xorbf"))); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(copyDir, "run"), 0o700); err != nil { //nolint:gosec // a test's own program
		t.Fatal(err)
	}
	out, _ = run(t, "plugin", "check", copyDir+"/")
	if !strings.Contains(out, "installed    no") || !strings.Contains(out, "handshake    not run") {
		t.Errorf("check of a folder by its path:\n%s", out)
	}
}
