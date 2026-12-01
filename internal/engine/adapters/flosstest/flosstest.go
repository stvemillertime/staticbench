// Package flosstest builds the fake floss executable (testdata/fakefloss)
// that tests run in place of upstream FLOSS. The fake never reads the
// sample; it prints canned JSON chosen through FAKEFLOSS_* variables.
package flosstest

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

// Binary builds the fake floss once per test process and returns its path.
// The binary is shared between test processes under the temp directory,
// keyed by the hash of its source, so parallel packages build it once and
// nothing accumulates.
func Binary(tb testing.TB) string {
	tb.Helper()
	once.Do(func() { built, err = build() })
	if err != nil {
		tb.Fatalf("building fake floss: %v", err)
	}
	return built
}

//nolint:gosec // test helper: every path is under the temp dir it creates
func build() (string, error) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
	src, err := os.ReadFile(filepath.Join(root, "testdata", "fakefloss", "main.go"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(src, runtime.Version()...))
	dir := filepath.Join(os.TempDir(), "staticbench-fakefloss-"+hex.EncodeToString(sum[:8]))
	out := filepath.Join(dir, "floss")
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(dir, "build-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	cmd := exec.Command("go", "build", "-o", filepath.Join(tmp, "floss"), "./testdata/fakefloss")
	cmd.Dir = root
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%w: %s", err, b)
	}
	if err := os.Rename(filepath.Join(tmp, "floss"), out); err != nil {
		return "", err
	}
	return out, nil
}

// Canned writes json to a file and points the fake at it (FAKEFLOSS_JSON).
func Canned(tb testing.TB, json string) {
	tb.Helper()
	p := filepath.Join(tb.TempDir(), "floss.json")
	if err := os.WriteFile(p, []byte(json), 0o600); err != nil {
		tb.Fatal(err)
	}
	tb.Setenv("FAKEFLOSS_JSON", p)
}
