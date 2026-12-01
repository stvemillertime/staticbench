package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/rulesets"
)

// TestRuleMutate: a rule from -s and from a file compiles against the
// prelude; --list names the groups; an unknown mutation is an error.
func TestRuleMutate(t *testing.T) {
	out, errOut := run(t, "rule", "mutate", "-s", "kernel32.dll", "-s", "VirtualAlloc", "-m", "flipflop,Stack strings (x86/x64)", "--pe", "--n", "2")
	if !strings.Contains(out, "$kernel32dll_flipflop") || !strings.Contains(out, "is_pe and 2 of them") || !strings.Contains(errOut, "2 strings") {
		t.Errorf("out:\n%s\nerr: %s", out, errOut)
	}
	if chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, out); err != nil || !chk.OK() {
		t.Errorf("does not compile: %v %v", err, chk.Errors)
	}
	list := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(list, []byte("cmd.exe\r\n\nwhoami\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "rule", "mutate", "-f", list)
	if !strings.Contains(out, "$cmdexe_reverse") || !strings.Contains(out, "$whoami_reverse") || strings.Contains(out, "caesar") {
		t.Errorf("from a file:\n%s", out)
	}
	out, _ = run(t, "rule", "mutate", "--list")
	if !strings.Contains(out, "Base-N") || !strings.Contains(out, "caesar3") || !strings.Contains(out, "(not default)") {
		t.Errorf("list:\n%s", out)
	}
	if _, err := runOut("rule", "mutate", "-s", "x", "-m", "nope"); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("unknown mutation: %v", err)
	}
}
