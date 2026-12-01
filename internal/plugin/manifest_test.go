package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `name = "xor-bruteforce"
version = "0.3.1"
about = "Tries every XOR key of a length"
kind = "transform"
runtime = "exec"
entry = "xorbf"
api = "1"

[limits]
memory_mb = 64
timeout_ms = 2000

[ui]
menu = "Transform/XOR brute force"
shortcut = "x b"

[[params]]
name = "key_len"
type = "int"
default = 1
min = 1
max = 16

[[params]]
name = "ratio"
type = "float"
default = 0.5
min = 0
max = 1.0
`

// TestParse: the example manifest reads, the limits a manifest leaves out
// are the defaults, and every line that cannot be used is refused with
// what is wrong.
func TestParse(t *testing.T) {
	m, err := Parse("xor-bruteforce", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != Transform || m.Runtime != Exec || m.Entry != "xorbf" || m.Limits.MemoryMB != 64 || m.Limits.Timeout().Seconds() != 2 ||
		m.UI.Shortcut != "x b" || len(m.Params) != 2 || m.Params[0].Default != int64(1) {
		t.Errorf("parsed %+v", m)
	}
	min := "name = \"a\"\nversion = \"1\"\nkind = \"view\"\nruntime = \"exec\"\nentry = \"bin/a\"\napi = \"1\"\n"
	if m, err = Parse("a", []byte(min)); err != nil || m.Limits.MemoryMB != DefaultMemoryMB || m.Limits.TimeoutMS != DefaultTimeoutMS {
		t.Fatalf("the smallest manifest: %+v %v", m, err)
	}
	edit := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("no %q in the manifest", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for _, tc := range []struct{ text, want string }{
		{edit(`name = "xor-bruteforce"`, `name = "other"`), `name = "other", but the folder is xor-bruteforce`},
		{edit(`name = "xor-bruteforce"`, ``), `no name`},
		{edit(`version = "0.3.1"`, `version = "0 3"`), `version = "0 3"`},
		{edit(`api = "1"`, `api = "2"`), `this staticbench speaks api 1`},
		{edit(`api = "1"`, ``), `no api`},
		{edit(`kind = "transform"`, `kind = "exporter"`), `the kinds are view, engine and transform`},
		{edit(`runtime = "exec"`, `runtime = "native"`), `"exec" (a program) or "wasm"`},
		{edit(`kind = "transform"`, `kind = "view"`) + "", ``}, // a view as a program is fine
		{strings.Replace(edit(`kind = "transform"`, `kind = "view"`), `runtime = "exec"`, `runtime = "wasm"`, 1), `runtime = "wasm" is for transforms`},
		{edit(`entry = "xorbf"`, `entry = "/bin/sh"`), `not an absolute one`},
		{edit(`entry = "xorbf"`, `entry = "../../bin/sh"`), `cannot leave the plugin's folder`},
		{edit(`entry = "xorbf"`, `entry = "a/../../sh"`), `cannot leave the plugin's folder`},
		{edit(`entry = "xorbf"`, `entry = "C:\\x.exe"`), `not an absolute one`},
		{edit(`entry = "xorbf"`, ``), `no entry`},
		{edit(`memory_mb = 64`, `memory_mb = 100000`), `limits.memory_mb = 100000`},
		{edit(`timeout_ms = 2000`, `timeout_ms = -1`), `limits.timeout_ms = -1`},
		{edit(`shortcut = "x b"`, `shortcut = "x b"`+"\ncolor = \"red\""), `unknown key ui.color`},
		{edit(`about = "Tries`, `about = "\u001b[2JTries`), `about has a control character`},
		{edit(`name = "key_len"`, `name = "Key Len"`), `params[0].name`},
		{edit(`name = "ratio"`, `name = "key_len"`), `the parameter key_len is there twice`},
		{edit(`type = "int"`, `type = "blob"`), `parameter key_len: type = "blob"`},
		{"name = \"xor-bruteforce\"\nversion = \"1\"\nkind = \"transform\"\nruntime = \"exec\"\nentry = \"x\"\napi = \"1\"\n[[params]]\nname = \"key\"\ntype = \"bytes\"\ndefault = \"abc\"\n", ""},
		{edit(`default = 1`, `default = "one"`), `parameter key_len: default = one is not an int`},
		{edit(`default = 1`, `default = 40`), `parameter key_len: default = 40 is outside min and max`},
		{edit(`max = 16`, `max = 0`), `parameter key_len: min 1 is over max 0`},
		{edit(`max = 16`, `max = 1.5`), `parameter key_len: max = 1.5 is not an int`},
		{"name = [", `toml`},
		{strings.Repeat("#", maxManifestSize+1), `larger than`},
	} {
		_, err := Parse("xor-bruteforce", []byte(tc.text))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("refused: %v", err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
}

func write(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// TestParseEngine: an engine names the formats and architectures it is
// asked to analyze, or none for every file; the table is an engine's
// alone; and an engine's name can be written in a key.
func TestParseEngine(t *testing.T) {
	man := func(name, kind, more string) string {
		return "name = \"" + name + "\"\nversion = \"1.0\"\nkind = \"" + kind + "\"\nruntime = \"exec\"\nentry = \"run\"\napi = \"1\"\n" + more
	}
	m, err := Parse("my-eng", []byte(man("my-eng", "engine", "[engine]\nformats = [\"pe\", \"elf\"]\narchs = [\"x86_64\"]\n")))
	if err != nil || strings.Join(m.Engine.Formats, ",") != "pe,elf" || strings.Join(m.Engine.Archs, ",") != "x86_64" {
		t.Fatalf("%+v %v", m, err)
	}
	if m, err := Parse("my-eng", []byte(man("my-eng", "engine", ""))); err != nil || len(m.Engine.Formats) != 0 {
		t.Errorf("an engine that names nothing: %+v %v", m, err)
	}
	for _, tc := range []struct{ name, kind, more, want string }{
		{"v", "view", "[engine]\nformats = [\"pe\"]\n", "[engine] is for engine plugins, and this is a view"},
		{"e", "engine", "[engine]\nformats = [\"PE files\"]\n", `engine.formats: "PE files" is not a name`},
		{"e", "engine", "[engine]\narchs = [\"\"]\n", `engine.archs: "" is not a name`},
		{"e", "engine", "[engine]\nformat = [\"pe\"]\n", "unknown key engine.format"},
		{"7zip", "engine", "", "a part of a key cannot start with a digit"},
	} {
		if _, err := Parse(tc.name, []byte(man(tc.name, tc.kind, tc.more))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %s: got %v, want %q", tc.kind, tc.more, err, tc.want)
		}
	}
	if _, err := Parse("7zip", []byte(man("7zip", "transform", ""))); err != nil {
		t.Errorf("a transform whose name starts with a digit: %v", err)
	}
}

// TestList: every folder in plugins/ is listed by name; one that cannot
// be used has its error, and an entry has to be an executable file that
// is really inside the folder.
func TestList(t *testing.T) {
	dir := t.TempDir()
	man := func(name string) string {
		return "name = \"" + name + "\"\nversion = \"1.0\"\nkind = \"engine\"\nruntime = \"exec\"\nentry = \"run\"\napi = \"1\"\n"
	}
	for _, n := range []string{"ok", "notbuilt", "noexec", "link", "broken"} {
		write(t, filepath.Join(dir, n, ManifestName), man(n), 0o600)
	}
	write(t, filepath.Join(dir, "ok", "run"), "#!/bin/sh\n", 0o700)
	write(t, filepath.Join(dir, "noexec", "run"), "#!/bin/sh\n", 0o600)
	if err := os.Symlink("/bin/sh", filepath.Join(dir, "link", "run")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "broken", ManifestName), "kind = 3\n", 0o600)
	write(t, filepath.Join(dir, "wasm", ManifestName), strings.NewReplacer("engine", "transform", "exec", "wasm", "\"run\"", "\"t.wasm\"").Replace(man("wasm")), 0o600)
	write(t, filepath.Join(dir, "wasm", "t.wasm"), "\x00asm", 0o600)
	for _, d := range []string{"empty", "Bad Name", ".git", "_off"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "README.md"), "not a plugin", 0o600)

	got := map[string]string{}
	var order []string
	for _, e := range List(dir) {
		order = append(order, e.Name)
		got[e.Name] = "ok"
		if e.Err != nil {
			got[e.Name] = e.Err.Error()
			if e.Manifest != nil {
				t.Errorf("%s has an error and a manifest", e.Name)
			}
		} else if e.Manifest.Dir != e.Dir || !filepath.IsAbs(e.Manifest.EntryPath()) {
			t.Errorf("%s: dir %q, entry %q", e.Name, e.Manifest.Dir, e.Manifest.EntryPath())
		}
	}
	if strings.Join(order, " ") != "Bad Name broken empty link noexec notbuilt ok wasm" {
		t.Errorf("listed %q", order)
	}
	for name, want := range map[string]string{
		"ok": "ok", "wasm": "ok",
		"notbuilt": "the entry run is not there yet",
		"noexec":   "the entry run is not executable",
		"link":     "a link to a file outside the plugin's folder",
		"broken":   "plugin.toml: ",
		"empty":    "no plugin.toml in it",
		"Bad Name": "a plugin folder's name is lower-case",
	} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	if List("") != nil || List(filepath.Join(dir, "nowhere")) != nil {
		t.Error("no folder is not no plugins")
	}
}

// FuzzParseManifest: Parse never panics, and what it accepts is inside
// the limits.
func FuzzParseManifest(f *testing.F) {
	f.Add(good)
	f.Add("name = \"a\"\nversion = \"1\"\nkind = \"view\"\nruntime = \"exec\"\nentry = \"a\"\napi = \"1\"\n[[params]]\nname = \"n\"\ntype = \"float\"\nmin = nan\n")
	f.Add("[limits]\nmemory_mb = 9223372036854775807\n")
	f.Fuzz(func(t *testing.T, text string) {
		m, err := Parse("a", []byte(text))
		if err != nil {
			return
		}
		if m.Name != "a" || m.API != API || m.Limits.MemoryMB < 1 || m.Limits.MemoryMB > MaxMemoryMB || m.Limits.TimeoutMS < 1 || m.Limits.TimeoutMS > MaxTimeoutMS ||
			filepath.IsAbs(m.Entry) || strings.Contains(m.Entry, "..") && checkEntry(m.Entry) != nil {
			t.Fatalf("accepted %+v", m)
		}
	})
}
