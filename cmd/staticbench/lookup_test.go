package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/triage"
	"staticbench/testdata/gen"
)

// TestLookupCommands: over the synthetic corpus analyzed with one rule,
// prevalence, pivot and evidence agree with each other and with the
// manifest, as text and JSON; strings and unknown corpora are refused.
// Samples are only mapped and parsed.
func TestLookupCommands(t *testing.T) {
	hermeticHome(t)
	home := os.Getenv(config.EnvHome)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")
	prod := filepath.Join(home, "rulesets", rulesets.ProdName)
	if _, err := rulesets.EnsureProd(context.Background(), prod); err != nil {
		t.Fatal(err)
	}
	rule := "rule SB_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n"
	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "analyze", "--engine", "yara-x")
	const key = "yara:prod/SB_Alpha"

	out, _ := run(t, "prevalence", key, "--json")
	var prev prevalenceReport
	if err := json.Unmarshal([]byte(out), &prev); err != nil {
		t.Fatal(err)
	}
	if !prev.Indexed || prev.MalFiles == 0 || prev.Key != key {
		t.Fatalf("prevalence: %s", out)
	}
	if out, _ = run(t, "prevalence", key); !strings.Contains(out, " mal / ") {
		t.Errorf("prevalence text: %q", out)
	}

	out, _ = run(t, "pivot", key, "--corpus", "malware", "--json")
	var piv index.PivotResult
	if err := json.Unmarshal([]byte(out), &piv); err != nil {
		t.Fatal(err)
	}
	if piv.Total != prev.MalFiles || len(piv.Rows) != piv.Total {
		t.Fatalf("pivot total %d rows %d, prevalence %d mal", piv.Total, len(piv.Rows), prev.MalFiles)
	}
	var sample string
	for _, f := range m.Files {
		if f.Corpus == "mal" && f.SHA256 == piv.Rows[0].SHA256.String() {
			sample = filepath.Join(m.Dir, filepath.FromSlash(f.Path))
		}
	}
	if sample == "" {
		t.Fatal("pivot row is not a manifest file")
	}
	if out, _ = run(t, "pivot", key, "--limit", "1"); !strings.Contains(out, "(first 1)") || !strings.Contains(out, "SHA256") {
		t.Errorf("pivot text: %q", out)
	}

	out, _ = run(t, "evidence", sample, "--json", "--kind", "yara,feature")
	var rep triage.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	var found *evidence.Evidence
	for i, e := range rep.Evidence {
		if e.Kind != evidence.KindYaraRule && e.Kind != evidence.KindFeature {
			t.Errorf("kind filter let %s through", e.Kind)
		}
		if e.Key == key {
			found = &rep.Evidence[i].Evidence
		}
	}
	if found == nil || found.Prevalence == nil || found.Prevalence.MalFiles != prev.MalFiles || len(found.Children) == 0 {
		t.Fatalf("evidence lacks %s with its prevalence: %+v", key, found)
	}
	if !strings.Contains(out, `"kind": "yara_rule"`) {
		t.Error("kinds are not named in JSON")
	}
	if out, _ = run(t, "evidence", sample); !strings.Contains(out, key) || !strings.Contains(out, "KIND") {
		t.Errorf("evidence text: %q", out)
	}

	for _, args := range [][]string{
		{"prevalence", "string:" + strings.Repeat("ab", 20)},
		{"prevalence", "not-a-key"},
		{"pivot", key, "--corpus", "nope"},
		{"evidence", sample, "--kind", "bogus"},
	} {
		root := newRoot()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil {
			t.Errorf("%v should fail", args)
		}
	}
}

// TestPivotTime is the time pivots' CLI: pivot --time lists the corpus
// samples with that exact second in a timestamp field, --within those
// near it with the field and the distance, a time term is the same
// pivot, a junk time is refused, and evidence prints a time in full.
func TestPivotTime(t *testing.T) {
	hermeticHome(t)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	// The generator writes no build time: give three malware PEs one.
	const at = 1708012345 // 2024-02-15 15:52:25 UTC
	var stamped []string
	for _, f := range m.Files {
		p := filepath.Join(m.Dir, f.Path)
		data, err := os.ReadFile(p)
		if err != nil || !strings.HasPrefix(f.Path, "mal/") || len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' || len(stamped) == 3 {
			continue
		}
		lfanew := binary.LittleEndian.Uint32(data[0x3c:])
		if int(lfanew)+12 > len(data) {
			continue
		}
		binary.LittleEndian.PutUint32(data[lfanew+8:], at+uint32(len(stamped))*3600) //nolint:gosec // 0..2
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		stamped = append(stamped, p)
	}
	if len(stamped) != 3 {
		t.Fatalf("%d PE files stamped, want 3", len(stamped))
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "analyze", "--engine", "features")

	out, _ := run(t, "pivot", "--time", "1708012345")
	if !strings.Contains(out, "2024-02-15 15:52:25 UTC (1708012345): 1 samples") || !strings.Contains(out, "pe.timestamp") || !strings.Contains(out, "DELTA") {
		t.Errorf("exact: %q", out)
	}
	for _, args := range [][]string{
		{"pivot", "--time", "2024-02-15T15:52:25Z", "--within", "24h", "--json"},
		{"pivot", "time:1708012345±86400", "--json"},
	} {
		out, _ = run(t, args...)
		var res index.PivotResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		if !res.Time || res.Total != 3 || len(res.Rows) != 3 || res.Rows[0].Delta != 0 || res.Rows[2].Delta != 7200 ||
			res.Rows[1].Field != "pe.timestamp" || res.Key != "time:1708012345±86400" {
			t.Errorf("%v: %+v", args, res)
		}
	}
	if out, _ = run(t, "pivot", "--time", "1708012345", "--within", "2h"); !strings.Contains(out, "±2h: 3 samples") || !strings.Contains(out, "+02:00:00") {
		t.Errorf("±2h: %q", out)
	}
	if out, _ = run(t, "evidence", stamped[0], "--kind", "feature"); !strings.Contains(out, "feature:pe.timestamp=2024-02  2024-02-15 15:52:25 UTC") {
		t.Errorf("evidence does not print the time in full:\n%s", out)
	}
	for _, args := range [][]string{
		{"pivot", "--time", "0"},                      // junk
		{"pivot", "--time", "708992537"},              // Delphi's constant
		{"pivot", "--time", "last tuesday"},           // not a time
		{"pivot", "--time", "1708012345", "yara:x/Y"}, // a key and a time
		{"pivot", "yara:prod/X", "--within", "24h"},   // --within with no --time
		{"pivot"},
	} {
		root := newRoot()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		if err := root.Execute(); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}
