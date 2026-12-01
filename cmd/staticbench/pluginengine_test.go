package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/triage"
)

// TestPluginEngineCommand is the command half of engine plugins: an
// engine plugin's evidence is indexed only by corpus analyze --engine
// plugin.<name>, and only while the plugin is switched on; the default
// pass never runs it; after its pass prevalence and pivot answer for its
// keys, and triage --json prints its records with the counts the TUI
// holds for the same file (TestTriageParity's parity, with a plugin on).
func TestPluginEngineCommand(t *testing.T) {
	sample, _, _ := triageHome(t)
	paths := config.PathsFor(os.Getenv(config.EnvHome))
	dir := plugintest.Install(t, paths.Plugins, "my-eng", "ok", plugintest.Manifest("my-eng", "engine", "[engine]", `formats = ["pe"]`))
	plugintest.Install(t, paths.Plugins, "xf", "ok", plugintest.Manifest("xf", "transform"))

	// Off: named or not, it is not run.
	if err := runErr("corpus", "analyze", "--engine", "plugin.my-eng"); err == nil || !strings.Contains(err.Error(), "plugin my-eng is not switched on, so it is not run") {
		t.Errorf("a pass with a plugin that is off: %v", err)
	}
	if _, err := os.Stat(dir + "/child"); err == nil {
		t.Error("the plugin ran")
	}
	if err := config.WriteUI(paths.UIPath(), config.UI{Plugins: []string{"my-eng", "xf"}}); err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"plugin.nope": "no plugin nope in ",
		"plugin.xf":   "plugin xf is a transform, not an engine",
		"plugin.":     "no plugin  in ",
	} {
		if err := runErr("corpus", "analyze", "--engine", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--engine %s: %v, want %q", args, err, want)
		}
	}

	// The default pass does not name it: nothing to do, and no run of it.
	out, _ := run(t, "corpus", "analyze", "--json")
	var st analyze.Stats
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	if _, ran := st.Runs["plugin.my-eng"]; ran || st.Analyzed != 0 {
		t.Fatalf("the default pass: %s", out)
	}

	// Its own pass: every sample is given to it or is not a PE.
	out, _ = run(t, "corpus", "analyze", "--engine", "plugin.my-eng", "--json")
	st = analyze.Stats{}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatal(err)
	}
	r := st.Runs["plugin.my-eng"]
	if r == nil || !st.Finished || len(st.Runs) != 1 || r.OK == 0 || r.Errors != 0 || r.OK+r.Unsupported != st.Samples || r.Posted < 2*r.OK || r.Engine != "my-eng@0.1.0" {
		t.Fatalf("the plugin's pass: %s", out)
	}
	out, _ = run(t, "corpus", "analyze", "--engine", "plugin.my-eng")
	if !strings.Contains(out, "0 analyzed") {
		t.Errorf("a second pass: %s", out)
	}

	// triage prints its records, with the counts, and the TUI holds the
	// same ones.
	var rep triage.Report
	out, _ = run(t, "triage", sample, "--json", "--floss", noFloss)
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	printed := byKey(t, rep.Evidence)
	recs, engs, _, _ := tuiHolds(t, sample, noFloss)
	held := byKey(t, recs)
	n, magic := 0, ""
	for k, p := range printed {
		if !strings.HasPrefix(k, "feature:plugin.my_eng.") {
			continue
		}
		n++
		if strings.HasPrefix(k, "feature:plugin.my_eng.magic=") {
			magic = k
		}
		if held[k] != p {
			t.Errorf("%s differs\n tui:    %s\n triage: %s", k, held[k], p)
		}
	}
	if n != 3 || len(held) != len(printed) {
		t.Errorf("%d plugin records; the TUI holds %d records and triage prints %d", n, len(held), len(printed))
	}
	for _, rec := range rep.Evidence {
		if rec.Key == magic && (rec.Prevalence == nil || rec.Prevalence.MalFiles == 0 || rec.Source != "plugin.my-eng") {
			t.Errorf("the magic record: %+v %+v", rec, rec.Prevalence)
		}
	}
	hs, ps := bySlot(engs), bySlot(rep.Engines)
	if h, p := hs["plugin.my-eng"], ps["plugin.my-eng"]; h.Slot == "" || h.Count != 3 || h.Count != p.Count || h.Name != "my-eng" || h.Version != p.Version {
		t.Errorf("the slot: tui %+v, triage %+v", h, p)
	}

	// The index answers for its keys.
	out, _ = run(t, "prevalence", magic)
	if !strings.Contains(out, magic) || strings.Contains(out, "not in the index") {
		t.Errorf("prevalence:\n%s", out)
	}
	out, _ = run(t, "pivot", magic)
	if n := strings.Count(out, "\n"); n < r.OK {
		t.Errorf("pivot lists %d lines for %d samples:\n%s", n, r.OK, out)
	}

	// check says what it adds and how it is indexed.
	out, _ = run(t, "plugin", "check", "my-eng")
	for _, want := range []string{
		"  evidence     feature:plugin.my_eng.<path>=<value>",
		"  analyzes     pe files",
		"  indexed by   staticbench corpus analyze --engine plugin.my-eng",
		"  handshake    answers: api 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check has no %q:\n%s", want, out)
		}
	}
}
