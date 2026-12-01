package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/termsafe"
	"staticbench/internal/triage"
	"staticbench/testdata/gen"
)

// TestRVSEC004CLIText: staticbench triage
// prints a sample's names and strings. To a terminal or a pipe alike
// (terminalSafe, as main wires it) they carry no
// control, and JSON stays the same JSON with its controls as \u escapes.
// --raw gives the bytes as they are.
func TestRVSEC004CLIText(t *testing.T) {
	_, _, _ = triageHome(t)
	h := "Z\x1b]52;c;ZXZpbA==\x07Z\u009b2JZ\u202eexe.txtZ\x1b[2JZ"
	pe := gen.PE(gen.PE64, gen.DLL, gen.Seed(3),
		gen.Section("\x1b]52;c\x07", []byte("\x00plain "+h+" text\x00")),
		gen.Imports("k"+h+".dll", "Get"+h),
		gen.Exports("e"+h+".dll", "Ex"+h))
	path := filepath.Join(t.TempDir(), "s"+strings.ReplaceAll(h, "/", "_")+".dll")
	if err := os.WriteFile(path, pe, 0o600); err != nil {
		t.Fatal(err)
	}
	// cli is what the terminal gets, both streams; stdout is the last
	// run's standard output alone, which is all a JSON document is (a
	// start-up warning goes to standard error).
	var stdout string
	cli := func(args ...string) string {
		t.Helper()
		root := newRoot()
		var out, errOut bytes.Buffer
		w, ew := terminalSafe(&out), terminalSafe(&errOut)
		root.SetOut(w)
		root.SetErr(ew)
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		flush(w, ew)
		stdout = out.String()
		return stdout + errOut.String()
	}
	if raw := cli("triage", path, "--floss", noFloss, "--raw"); !strings.Contains(raw, "\x1b]52;c;") {
		t.Error("--raw does not give the export name as it is")
	}
	for _, args := range [][]string{{"triage", path, "--floss", noFloss}, {"evidence", path, "--floss", noFloss}} {
		got := cli(args...)
		if strings.ContainsFunc(got, termsafe.Bad) {
			i := strings.IndexFunc(got, termsafe.Bad)
			t.Errorf("%s: a control reaches the terminal: %q", args[0], got[max(0, i-40):min(len(got), i+40)])
		}
	}
	if all := cli("triage", path, "--json", "--floss", noFloss); strings.ContainsFunc(all, termsafe.Bad) {
		t.Error("triage --json: a control reaches the terminal")
	}
	js := stdout
	var rep triage.Report
	if err := json.Unmarshal([]byte(js), &rep); err != nil || len(rep.Evidence) == 0 {
		t.Fatalf("JSON through the terminal writer: %v", err)
	}
	if i := strings.IndexFunc(js, termsafe.Hidden); i >= 0 {
		t.Errorf("the JSON carries a control raw: %q", js[max(0, i-60):min(len(js), i+40)])
	}
	// Nothing is lost: the JSON's strings are the sample's own, and the
	// same as --raw's.
	var rawRep triage.Report
	cli("triage", path, "--json", "--floss", noFloss, "--raw")
	if err := json.Unmarshal([]byte(stdout), &rawRep); err != nil {
		t.Fatal(err)
	}
	// A step's time is the run's, not the sample's.
	for _, r := range []*triage.Report{&rep, &rawRep} {
		for i := range r.Steps {
			r.Steps[i].Elapsed, r.Steps[i].Cached = 0, false
		}
	}
	a, _ := json.Marshal(rep)
	b, _ := json.Marshal(rawRep)
	if !bytes.Equal(a, b) || !bytes.Contains(a, []byte(`\u001b]52;c;`)) {
		t.Error("the escaped JSON does not decode to the sample's text")
	}
}
