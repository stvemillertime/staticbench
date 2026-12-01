//go:build darwin

package worker

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed sandbox.sb
var sandboxProfile string

// SandboxName says how the worker is confined on this system.
const SandboxName = "sandbox-exec (no network, no file but its own folder and the system's libraries, no program but itself and yr)"

// sandboxExec is macOS's sandbox runner. It is deprecated but still
// works: checked on macOS 27.2.1 (Darwin 27) on Nov 30 2026, where a
// connection, a write or a read outside the folder and running another
// program are all refused (TestSandbox).
const sandboxExec = "/usr/bin/sandbox-exec"

// Sandbox says how the worker is confined here and whether it is: on
// macOS, whether sandbox-exec is there (staticbench doctor).
func Sandbox() (how string, ok bool) {
	if _, err := os.Stat(sandboxExec); err != nil {
		return sandboxExec + " is not there: a scan worker has only its own limits (memory, time, files)", false
	}
	return SandboxName, true
}

// sandboxed is argv run under the profile, with tmp the worker's own
// folder. With no sandbox-exec, argv runs as it is, and the worker's own
// rlimits are all it has (sandboxed says so with ok false).
func sandboxed(argv []string, tmp string) (out []string, ok bool) {
	if _, err := os.Stat(sandboxExec); err != nil {
		return argv, false
	}
	yr := "/nonexistent"
	if p, err := exec.LookPath("yr"); err == nil {
		yr = real(p)
	}
	tmp, bin := real(tmp), real(argv[0])
	out = []string{sandboxExec,
		"-D", "TMP=" + tmp,
		"-D", "BIN=" + bin,
		"-D", "YR=" + yr,
		"-p", sandboxProfile + allowAbove(tmp, bin, yr) + allowImages(loadedImages()),
	}
	return append(out, argv...), true
}

// systemLibs are the folders the profile's import already lets a
// program load from.
var systemLibs = []string{"/usr/lib/", "/System/", "/Library/Apple/"}

// allowAbove is the profile text that lets the worker see the folders
// above paths: their names and dates, not what is in them. The program
// is found, and the folder it was started in is named, by walking down
// from the root.
func allowAbove(paths ...string) string {
	var b strings.Builder
	seen := map[string]bool{"/": true, ".": true}
	for _, p := range paths {
		for d := filepath.Dir(p); !seen[d]; d = filepath.Dir(d) {
			seen[d] = true
			b.WriteString("\n(allow file-read-metadata (literal ")
			b.WriteString(sbString(d))
			b.WriteString("))")
		}
	}
	return b.String()
}

// allowImages is the profile text that lets the worker load the
// libraries this program has loaded from outside the system: the worker
// is the same program and loads the same ones. A statically linked build
// has none. Wherever the YARA-X C library was installed, this finds it,
// so no install prefix is written into the sandbox.
func allowImages(images []string) string {
	var b strings.Builder
	seen := map[string]bool{}
	var files []string
	for _, img := range images {
		// The file, and the names the loader may open it by: the
		// program asks for libx.1.dylib, a link to libx.1.2.3.dylib,
		// and the loader's list has only the file.
		for _, p := range append([]string{filepath.Clean(img), real(img)}, linksTo(real(img))...) {
			if seen[p] || !filepath.IsAbs(p) || slices.ContainsFunc(systemLibs, func(s string) bool { return strings.HasPrefix(p, s) }) {
				continue
			}
			seen[p] = true
			files = append(files, p)
			b.WriteString("\n(allow file-read* file-map-executable (literal ")
			b.WriteString(sbString(p))
			b.WriteString("))")
		}
	}
	if len(files) == 0 {
		return ""
	}
	b.WriteString(allowAbove(files...))
	b.WriteString("\n")
	return b.String()
}

// linksTo is every link beside file that names it.
func linksTo(file string) []string {
	dir := filepath.Dir(file)
	if slices.ContainsFunc(systemLibs, func(s string) bool { return strings.HasPrefix(file, s) }) {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.Type()&os.ModeSymlink == 0 {
			continue
		}
		if p := filepath.Join(dir, e.Name()); real(p) == file {
			out = append(out, p)
		}
	}
	return out
}

// sbString is s as a string of the profile language.
func sbString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// real is p with its links resolved, as the sandbox sees paths (/var is
// /private/var); p itself when it cannot be resolved.
func real(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		if a, err := filepath.Abs(r); err == nil {
			return a
		}
	}
	return p
}
