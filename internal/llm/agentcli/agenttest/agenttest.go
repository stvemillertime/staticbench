// Package agenttest builds the fake agent CLI (testdata/fakeagent) for
// tests, as programs named "claude", "codex" and "antigravity" in one folder.
// It reaches no network.
package agenttest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

var (
	once  sync.Once
	built string
	err   error
)

// Dir is the folder holding the fake CLIs, built once per
// source and Go version.
func Dir(tb testing.TB) string {
	tb.Helper()
	once.Do(func() { built, err = build() })
	if err != nil {
		tb.Fatalf("building the fake agent: %v", err)
	}
	return built
}

// Path is the fake for kind ("claude", "codex" or "antigravity").
func Path(tb testing.TB, kind string) string {
	tb.Helper()
	return filepath.Join(Dir(tb), kind)
}

//nolint:gosec // test helper: every path is under the temp dir it creates
func build() (string, error) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
	src, err := os.ReadFile(filepath.Join(root, "testdata", "fakeagent", "main.go"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(src, runtime.Version()...))
	dir := filepath.Join(os.TempDir(), "staticbench-fakeagent-"+hex.EncodeToString(sum[:8]))
	if _, err := os.Stat(filepath.Join(dir, "codex")); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(dir, "build-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	for _, name := range []string{"claude", "antigravity", "codex"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(tmp, name), "./testdata/fakeagent")
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("%w: %s", err, b)
		}
	}
	for _, name := range []string{"claude", "antigravity", "codex"} { // codex last: its presence means all are there
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
			return "", err
		}
	}
	return dir, nil
}
