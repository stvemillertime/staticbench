package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
)

// docMachine is a machine where everything is right, in a home under dir.
func docMachine(dir string) docEnv {
	return docEnv{
		build:   buildInfo{Revision: "0123456789abcdef", GoVersion: "go1.x", YaraX: "1.23.0", Fork: true, Schema: 7},
		modules: func() (string, error) { return "capi", nil },
		git:     func() (string, string, error) { return "/usr/bin/git", "git version 2.50", nil },
		floss: func(bin string, _ bool) adapters.FLOSSProbe {
			return adapters.FLOSSProbe{Path: "/opt/bin/" + filepath.Base(bin), Version: "3.1.1", Dialect: adapters.FLOSSDialectV3}
		},
		sandbox: func() (string, bool) { return "sandbox-exec", true },
		home:    func() (string, error) { return filepath.Join(dir, "home"), nil },
		ui:      func(config.Paths) (config.UI, error) { return config.UI{}, nil },
		upgrade: func(string) (int, int, bool) { return 0, 0, false },
		terminal: func() docTerminal {
			return docTerminal{TTY: true, Colour: "24-bit colour", True: true, Term: "ghostty", Asked: true, Enhance: true}
		},
	}
}

func docFind(t *testing.T, lines []docLine, name string) docLine {
	t.Helper()
	for _, l := range lines {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no %s line in %+v", name, lines)
	return docLine{}
}

// TestDoctor: a machine with everything is all ok; each thing a new
// install lacks is its own line, in the state that says how much it
// matters, with the fix. A missing FLOSS and a plain keyboard are
// optional, never a failure.
func TestDoctor(t *testing.T) {
	dir := t.TempDir()
	for _, l := range doctor(docMachine(dir)) {
		if l.State != docOK || l.Fix != "" {
			t.Errorf("a machine with everything: %+v", l)
		}
	}
	for _, c := range []struct {
		name  string
		set   func(*docEnv)
		line  string
		state string
		says  string
		fix   string
	}{
		{"no git", func(e *docEnv) {
			e.git = func() (string, string, error) { return "", "", exec.ErrNotFound }
		}, "git", docFail, "not on PATH", "git"},
		{"no floss", func(e *docEnv) {
			e.floss = func(string, bool) adapters.FLOSSProbe {
				return adapters.FLOSSProbe{Version: "none", Missing: "FLOSS not installed"}
			}
		}, "FLOSS", docOptional, "not installed (optional)", "pip install flare-floss"},
		{"stock build, no yr", func(e *docEnv) {
			e.build.Fork = false
			e.modules = func() (string, error) { return "", errors.New("yarax: yr not found on PATH") }
		}, "YARA-X", docFail, "native parsers only", "make bootstrap && make install"},
		{"stock build with yr", func(e *docEnv) {
			e.build.Fork, e.build.YrDump = false, "/usr/local/bin/yr"
			e.modules = func() (string, error) { return "dump", nil }
		}, "YARA-X", docWarn, "a yr process per file", "make bootstrap"},
		{"no sandbox", func(e *docEnv) {
			e.sandbox = func() (string, bool) { return "rlimits only", false }
		}, "sandbox", docWarn, "no sandbox", ""},
		{"relative home", func(e *docEnv) {
			e.home = func() (string, error) { return "", config.ErrRelativeHome }
		}, "home", docFail, "absolute", config.EnvHome},
		{"home is a file", func(e *docEnv) {
			f := filepath.Join(dir, "afile")
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			e.home = func() (string, error) { return f, nil }
		}, "home", docFail, "is a file", config.EnvHome},
		{"home cannot be made", func(e *docEnv) {
			ro := filepath.Join(dir, "ro")
			if err := os.Mkdir(ro, 0o500); err != nil {
				t.Fatal(err)
			}
			e.home = func() (string, error) { return filepath.Join(ro, "a", "home"), nil }
		}, "home", docFail, "cannot be made", config.EnvHome},
		{"home open to others", func(e *docEnv) {
			h := filepath.Join(dir, "wide")
			if err := os.Mkdir(h, 0o755); err != nil {
				t.Fatal(err)
			}
			e.home = func() (string, error) { return h, nil }
		}, "home", docWarn, "open to other users", "chmod 700"},
		{"settings do not read", func(e *docEnv) {
			e.ui = func(config.Paths) (config.UI, error) { return config.UI{}, errors.New("line 3: bad") }
		}, "settings", docWarn, "defaults are in use", "Settings writes a new one"},
		{"a named install is gone", func(e *docEnv) {
			e.ui = func(config.Paths) (config.UI, error) {
				return config.UI{FLOSS: config.UIFLOSS{Installs: []config.UIFLOSSInstall{{Name: "mine", Path: "/gone/floss"}}}}, nil
			}
			e.floss = func(bin string, _ bool) adapters.FLOSSProbe {
				if bin == "/gone/floss" {
					return adapters.FLOSSProbe{Missing: "no program at /gone/floss"}
				}
				return adapters.FLOSSProbe{Path: "/opt/bin/floss", Version: "3.1.1"}
			}
		}, "FLOSS mine", docWarn, "no program at /gone/floss", "Settings → FLOSS"},
		{"256 colours", func(e *docEnv) {
			e.terminal = func() docTerminal {
				return docTerminal{TTY: true, Colour: "256 colours", Term: "Apple_Terminal", Asked: true}
			}
		}, "colour", docWarn, "256 colours (Apple_Terminal)", "COLORTERM=truecolor"},
		{"a plain keyboard", func(e *docEnv) {
			e.terminal = func() docTerminal { return docTerminal{TTY: true, Colour: "24-bit colour", True: true, Asked: true} }
		}, "keyboard", docOptional, "every action has another key", ""},
		{"not a terminal", func(e *docEnv) {
			e.terminal = func() docTerminal { return docTerminal{} }
		}, "terminal", docOptional, "not a terminal", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := docMachine(dir)
			c.set(&e)
			l := docFind(t, doctor(e), c.line)
			if l.State != c.state || !strings.Contains(l.Says, c.says) || !strings.Contains(l.Fix, c.fix) || (c.fix == "") != (l.Fix == "") && c.state != docWarn {
				t.Errorf("%+v, want %s with %q and the fix %q", l, c.state, c.says, c.fix)
			}
		})
	}
}

// TestDoctorWritesNothing: a home that is not there is not made, and the
// folder it will be made in is left as it was.
func TestDoctorWritesNothing(t *testing.T) {
	dir := t.TempDir()
	l := docFind(t, doctor(docMachine(dir)), "home")
	if l.State != docOK || !strings.Contains(l.Says, "the first start makes it") {
		t.Errorf("%+v", l)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Errorf("doctor left %v", es)
	}
}

// TestDoctorCmd: the command prints a line per check, and its exit is the
// failure of a line that has to be fixed.
func TestDoctorCmd(t *testing.T) {
	t.Setenv(config.EnvHome, filepath.Join(t.TempDir(), "home"))
	// A line that has to be fixed (a stock build with no yr, a machine
	// with no git) is the command's failure, and still prints.
	root := newRoot()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"doctor"})
	if err := root.ExecuteContext(context.Background()); err != nil && !errors.Is(err, errDoctor) {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"build", "YARA-X", "home", "sandbox", "terminal  not asked: this is not a terminal"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	var b strings.Builder
	printDoctor(&b, []docLine{{Name: "git", State: docFail, Says: "not on PATH", Fix: "install it"}})
	if got := b.String(); !strings.Contains(got, "✗ git       not on PATH\n") || !strings.Contains(got, "fix: install it") || !strings.Contains(got, "1 to fix") {
		t.Errorf("%q", got)
	}
}

// TestKbdAnswer: the terminal's answer to the keyboard question.
func TestKbdAnswer(t *testing.T) {
	for _, c := range []struct {
		r               string
		done, asked, on bool
	}{
		{"\x1b[?1u\x1b[?62;22c", true, true, true},
		{"\x1b[?0u\x1b[?1;2c", true, true, true},
		{"\x1b[?64;1;2;6c", true, true, false},
		{"\x1b[?1u", false, true, true},
		{"", false, false, false},
	} {
		if d := kbdDone(c.r); d != c.done {
			t.Errorf("%q: done %v", c.r, d)
		}
		if a, on := kbdAnswer(c.r); a != c.asked || on != c.on {
			t.Errorf("%q: asked %v, enhanced %v", c.r, a, on)
		}
	}
}
