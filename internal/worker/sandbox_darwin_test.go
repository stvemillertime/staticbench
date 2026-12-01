//go:build darwin

package worker

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

// TestAllowImages: only what was loaded from outside the system is
// allowed, once, with the folders above it, and a path cannot end the
// profile's string.
func TestAllowImages(t *testing.T) {
	got := allowImages([]string{
		"/usr/lib/libSystem.B.dylib",
		"/System/Library/Frameworks/Security.framework/Versions/A/Security",
		"/Users/a/x/libyara_x_capi.1.dylib",
		"/Users/a/x/libyara_x_capi.1.dylib",
		`/Users/a/odd"dir\lib.dylib`,
		"@rpath/relative.dylib",
	})
	want := "\n" + `(allow file-read* file-map-executable (literal "/Users/a/x/libyara_x_capi.1.dylib"))` +
		"\n" + `(allow file-read* file-map-executable (literal "/Users/a/odd\"dir\\lib.dylib"))` +
		"\n" + `(allow file-read-metadata (literal "/Users/a/x"))` +
		"\n" + `(allow file-read-metadata (literal "/Users/a"))` +
		"\n" + `(allow file-read-metadata (literal "/Users"))` + "\n"
	if got != want {
		t.Errorf("allowImages:\n got %q\nwant %q", got, want)
	}
	if allowImages([]string{"/usr/lib/libSystem.B.dylib"}) != "" {
		t.Error("nothing from outside the system: the profile is unchanged")
	}
}

// TestAllowAbove: every folder above a path, once, and never the path.
func TestAllowAbove(t *testing.T) {
	got := allowAbove("/a/b/c", "/a/d", "/nonexistent")
	want := "\n" + `(allow file-read-metadata (literal "/a/b"))` +
		"\n" + `(allow file-read-metadata (literal "/a"))`
	if got != want {
		t.Errorf("allowAbove:\n got %q\nwant %q", got, want)
	}
}

// TestLoadedImages: the loader's list has this test's own program.
func TestLoadedImages(t *testing.T) {
	imgs := loadedImages()
	if len(imgs) == 0 {
		t.Fatal("no images")
	}
	if !strings.Contains(imgs[0], "worker.test") {
		t.Errorf("first image %q is not the test program", imgs[0])
	}
}

// TestSandboxYrDump: yr dump reads a sample from /dev/stdin under the
// profile, as a build without the YARA-X fork runs it for every file's
// module outputs (TestEngineParity sees the same through a whole worker,
// on a build without the fork).
func TestSandboxYrDump(t *testing.T) {
	yr, err := exec.LookPath("yr")
	if err != nil {
		t.Skip("no yr on PATH")
	}
	if _, err := os.Stat(sandboxExec); err != nil {
		t.Skip("no sandbox-exec")
	}
	argv, ok := sandboxed([]string{real(yr), "dump", "--output-format", "json", "--module", "pe", "--", "/dev/stdin"}, t.TempDir())
	if !ok {
		t.Fatal("not sandboxed")
	}
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // sandbox-exec and yr, on a generated PE
	cmd.Stdin = bytes.NewReader(gen.PE())
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte(`"pe"`)) {
		t.Fatalf("yr dump under the sandbox: %v: %.300s", err, out)
	}
}
