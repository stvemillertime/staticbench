package main

import (
	"strings"
	"testing"

	"staticbench/internal/triage"
)

// With nothing to confine the scan workers, the start says so: one
// notice, which the ledger's startup step and the welcome view list. With
// a sandbox there is none.
func TestNoSandboxIsANotice(t *testing.T) {
	var notes startNotes
	noSandbox(func() (string, bool) { return "sandbox-exec", true }, notes.warn)
	if len(notes.list) != 0 {
		t.Fatalf("a sandbox that is there: %v", notes.list)
	}
	noSandbox(func() (string, bool) { return "/usr/bin/sandbox-exec is not there", false }, notes.warn)
	if len(notes.list) != 1 || notes.list[0].What != "sandbox" || !strings.Contains(notes.list[0].Why, "is not there") {
		t.Fatalf("no sandbox: %v", notes.list)
	}
	steps := triage.Steps(triage.Facts{Startup: notes.list})
	var found bool
	for _, s := range steps {
		if s.Parent == triage.StepStartup && s.Label == "sandbox" {
			found = true
		}
	}
	if !found {
		t.Error("the ledger's startup step has no sandbox part")
	}
}
