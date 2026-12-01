package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/publish"
	"staticbench/internal/ruleprof"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

// TestRuleProfileCommand: `rule profile` times each published rule over
// the synthetic corpora's slice, the slowest first, says why it times
// rules alone, prints the slice and the baseline, records the times for
// the Library (not with --no-record), names a rule, prints JSON, and
// refuses an unknown rule. Samples are only mapped and scanned.
func TestRuleProfileCommand(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 3)
	if err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")

	// Before prod exists.
	if out, err := runOut("rule", "profile"); err == nil || !strings.Contains(err.Error(), "no prod rule set yet") {
		t.Fatalf("no prod: %v %s", err, out)
	}
	prod := filepath.Join(home, "rulesets", rulesets.ProdName)
	if _, err := rulesets.EnsureProd(context.Background(), prod); err != nil {
		t.Fatal(err)
	}
	rules := map[string]string{
		"a/Cheap.yar": "rule Cheap { strings: $m = \"sbgen/alpha/marker\" condition: is_pe and $m }\n",
		"b/Slow.yar":  "rule Slow { condition: for all i in (0..filesize - 1) : (uint8(i) != 0xAB) }\n",
	}
	for rel, text := range rules {
		p := filepath.Join(prod, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out, err := runOut("rule", "profile", "--reps", "1", "--no-record", "--slice")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"is built without rules-profiling: each rule is compiled alone with the prelude and timed",
		"the first by sha256 of at most 64.0 MiB; each scanned once", "baseline: the prelude alone takes",
		"rule  ", "own", "slowest file (own)", "2 rules timed in", "not recorded (--no-record)", "  mal  "} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// Both rules have a row. Which is first is the times' to say, and on
	// files of a few KiB that is noise (Slow's own time was 0 on a Linux
	// VM): ruleprof.TestRunSlowestFirst has the order.
	if i, j := strings.Index(out, "\nSlow "), strings.Index(out, "\nCheap "); i < 0 || j < 0 {
		t.Errorf("a rule has no row:\n%s", out)
	}
	cache := filepath.Join(home, "cache", filepath.FromSlash(publish.ProfileFile))
	if _, err := os.Stat(cache); err == nil {
		t.Fatal("--no-record wrote the cache")
	}

	out, err = runOut("rule", "profile", "Cheap", "--reps", "1", "--json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var rep ruleprof.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Rules) != 1 || rep.Rules[0].Rule != "Cheap" || rep.Rules[0].MatchedMal == 0 || len(rep.Slice.Samples) == 0 {
		t.Fatalf("json: %v %+v", err, rep)
	}
	b, err := os.ReadFile(cache)
	if err != nil || !strings.Contains(string(b), `"Cheap"`) || strings.Contains(string(b), `"Slow"`) {
		t.Fatalf("cache: %v %s", err, b)
	}

	if out, err := runOut("rule", "profile", "Nope"); err == nil || !strings.Contains(err.Error(), "Nope") {
		t.Fatalf("unknown rule: %v %s", err, out)
	}
}
