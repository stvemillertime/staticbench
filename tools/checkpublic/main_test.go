package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The leaks below are put together here, so that this file holds none.
var (
	usersDir = "/Us" + "ers/"
	homeDir  = "/ho" + "me/"
	sha      = strings.Repeat("3fa9c1d2", 8)
)

// TestRules: what each built-in rule finds, and what it leaves alone.
func TestRules(t *testing.T) {
	for _, c := range []struct {
		line string
		want string // "rule: text", or "" for nothing
	}{
		{"cd " + usersDir + "jsmith/src", "home directory: " + usersDir + "jsmith"},
		{"-L" + homeDir + "j.smith/lib", "home directory: " + homeDir + "j.smith"},
		{`C:\Us` + `ers\jsmith\x.pdb`, `home directory: C:\Us` + `ers\jsmith`},
		{usersDir + "alice/Library and " + homeDir + "dev/x and " + homeDir + "*/.config", ""},
		{"samples are in ~" + "/vx/2026", "sample folder: ~" + "/vx/"},
		{"~/vxworks and ~/.local/bin", ""},
		{"built on Jsmiths-MBP" + ".localdomain today", "host name: Jsmiths-MBP" + ".localdomain"},
		{"ssh build-box" + ".local", "host name: build-box" + ".local"},
		{".claude/settings.local.json, ~/.local/share, a.local/b, x.localhost", ""},
		{"From: J Smith <j.smith" + "@" + "corp-mail.com>", "e-mail address: j.smith" + "@" + "corp-mail.com"},
		{"noreply@" + "anthropic.com, dev@" + "example.org, 1+x@" + "users.noreply.github.com, a@b.community", ""},
		{"sha256 " + sha + ".", "64 hex digits: " + sha},
		{"x" + sha + " " + sha + "00 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f " + strings.Repeat("0", 64), ""},
	} {
		var got []string
		for _, f := range scan("f", []byte("first line\n"+c.line+"\n"), generic(), nil) {
			if f.Line != 2 {
				t.Errorf("%q: line %d", c.line, f.Line)
			}
			got = append(got, f.Rule+": "+f.Text)
		}
		if s := strings.Join(got, "|"); s != c.want {
			t.Errorf("%q\n got %q\nwant %q", c.line, s, c.want)
		}
	}
}

// TestAllowAndDeny: allow.txt's values are let through whatever their
// case, a deny file's lines are expressions matched without regard to
// case, and a line that cannot be one is an error, not skipped.
func TestAllowAndDeny(t *testing.T) {
	allow := allowed("# why\n" + strings.ToUpper(sha) + "  a test vector\n")
	if f := scan("f", []byte(sha), generic(), allow); len(f) != 0 {
		t.Errorf("an allowed value was found: %+v", f)
	}
	rules, err := denyRules(strings.NewReader("# private\n\nsecret-?tool\nstra(in)?x\n"))
	if err != nil || len(rules) != 2 {
		t.Fatalf("denyRules: %d rules, %v", len(rules), err)
	}
	f := scan("f", []byte("uses SecretTool\nand StraX\nand nothing"), rules, nil)
	if len(f) != 2 || f[0].Text != "SecretTool" || f[0].Rule != "deny file, line 3" || f[1].Line != 2 {
		t.Errorf("deny findings: %+v", f)
	}
	for _, bad := range []string{"a(b", "x*"} {
		if _, err := denyRules(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was taken as a rule", bad)
		}
	}
	if f := scan("f", []byte("\x00\x01"+sha), generic(), nil); f != nil {
		t.Errorf("a binary file was read as text: %+v", f)
	}
}

// TestRun: only tracked files are read, a finding is a count and a line,
// and the last line says when there was no deny file.
func TestRun(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write("clean.txt", "nothing here\n")
	write("leak.txt", "one\nat "+usersDir+"jsmith/x\n")
	write("untracked.txt", usersDir+"jsmith\n")
	git("init", "-q")
	git("add", "clean.txt", "leak.txt")

	var out strings.Builder
	n, err := run(dir, filepath.Join(dir, denyName), &out)
	if err != nil || n != 1 {
		t.Fatalf("run: %d, %v\n%s", n, err, out.String())
	}
	if want := "leak.txt:2: home directory: " + usersDir + "jsmith\ncheck-public: 1 found in 2 files (the built-in rules only: there is no " + denyName + ")\n"; out.String() != want {
		t.Errorf("output\n got %q\nwant %q", out.String(), want)
	}

	write("leak.txt", "one\n")
	write(denyName, "clean\\.txt|NOTHING\n")
	out.Reset()
	if n, err := run(dir, filepath.Join(dir, denyName), &out); err != nil || n != 1 || !strings.Contains(out.String(), "clean.txt:1: deny file, line 1: nothing\n") {
		t.Errorf("with a deny file: %d, %v\n%s", n, err, out.String())
	}
}
