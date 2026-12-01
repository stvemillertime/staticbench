// Package plugintest installs the fake plugin (testdata/fakeplugin) that
// tests run in place of a real one. The fake never reads a sample; how
// it behaves (answers, hangs, crashes, floods, prints garbage) is its
// mode.
package plugintest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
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

	wasmOnce  sync.Once
	wasmBuilt string
	wasmErr   error
)

// Binary builds the fake plugin once per test process and returns its
// path. The binary is shared between test processes under the temp
// directory, keyed by the hash of its source.
func Binary(tb testing.TB) string {
	tb.Helper()
	once.Do(func() { built, err = build("fakeplugin", "fakeplugin") })
	if err != nil {
		tb.Fatalf("building the fake plugin: %v", err)
	}
	return built
}

// Module builds the fake wasm transform (testdata/fakewasm) as a WASI
// command once per test process and returns the module's path.
func Module(tb testing.TB) string {
	tb.Helper()
	wasmOnce.Do(func() {
		wasmBuilt, wasmErr = build("fakewasm", "fakewasm.wasm", "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	})
	if wasmErr != nil {
		tb.Fatalf("building the fake wasm transform: %v", wasmErr)
	}
	return wasmBuilt
}

//nolint:gosec // test helper: every path is under the temp dir it creates
func build(pkg, name string, env ...string) (string, error) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..")
	src, err := os.ReadFile(filepath.Join(root, "testdata", pkg, "main.go"))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(src, runtime.Version()...))
	dir := filepath.Join(os.TempDir(), "staticbench-"+pkg+"-"+hex.EncodeToString(sum[:8]))
	out := filepath.Join(dir, name)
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
	cmd := exec.Command("go", "build", "-o", filepath.Join(tmp, name), "./testdata/"+pkg)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%w: %s", err, b)
	}
	if err := os.Rename(filepath.Join(tmp, name), out); err != nil {
		return "", err
	}
	return out, nil
}

// Manifest is the plugin.toml Install writes for a plugin called name:
// kind, then any more lines (limits, about…).
func Manifest(name, kind string, more ...string) string {
	s := fmt.Sprintf("name = %q\nversion = \"0.1.0\"\nkind = %q\nruntime = \"exec\"\nentry = \"run\"\napi = \"1\"\n", name, kind)
	for _, l := range more {
		s += l + "\n"
	}
	return s
}

// TransformParams are the [[params]] of the fakes' transform, for a
// manifest: key, op and salt.
const TransformParams = `[[params]]
name = "key"
type = "int"
about = "XORed with every byte"
default = 0
min = 0
max = 255
[[params]]
name = "op"
type = "string"
default = ""
[[params]]
name = "salt"
type = "bytes"
default = ""
`

// WASMManifest is the plugin.toml InstallWASM writes for a transform
// called name, then any more lines.
func WASMManifest(name string, more ...string) string {
	s := fmt.Sprintf("name = %q\nversion = \"0.1.0\"\nkind = \"transform\"\nruntime = \"wasm\"\nentry = \"t.wasm\"\napi = \"1\"\n", name)
	for _, l := range more {
		s += l + "\n"
	}
	return s
}

// InstallWASM puts the fake wasm transform in <plugins>/<name> with the
// manifest text and returns its folder.
func InstallWASM(tb testing.TB, plugins, name, manifest string) string {
	tb.Helper()
	return install(tb, plugins, name, Module(tb), "t.wasm", manifest)
}

// Install puts the fake plugin in <plugins>/<name>, with the manifest
// text and the mode, and returns its folder.
func Install(tb testing.TB, plugins, name, mode, manifest string) string {
	tb.Helper()
	dir := filepath.Join(plugins, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	SetMode(tb, dir, mode)
	return install(tb, plugins, name, Binary(tb), "run", manifest)
}

//nolint:gosec // test helper: the paths are the test's own
func install(tb testing.TB, plugins, name, bin, as, manifest string) string {
	tb.Helper()
	dir := filepath.Join(plugins, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	entry := filepath.Join(dir, as)
	_ = os.Remove(entry)
	if err := os.Link(bin, entry); err != nil { // another volume: copy
		src, err := os.Open(bin)
		if err != nil {
			tb.Fatal(err)
		}
		defer func() { _ = src.Close() }()
		dst, err := os.OpenFile(entry, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o700)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := io.Copy(dst, src); err != nil {
			tb.Fatal(err)
		}
		if err := dst.Close(); err != nil {
			tb.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.toml"), []byte(manifest), 0o600); err != nil {
		tb.Fatal(err)
	}
	return dir
}

// SetMode changes how an installed fake behaves the next time it starts.
func SetMode(tb testing.TB, dir, mode string) {
	tb.Helper()
	if err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0o600); err != nil {
		tb.Fatal(err)
	}
}
