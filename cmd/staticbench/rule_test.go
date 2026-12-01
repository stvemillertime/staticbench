package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/scan"
	"staticbench/testdata/gen"
)

// TestRuleScanCommand scans the synthetic corpora with a drafts rule and
// the format census. Samples are only mapped and scanned.
func TestRuleScanCommand(t *testing.T) {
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
	// Unknown-format malware for the census: an RTF, a PowerShell
	// one-liner and an MZ with no PE header.
	for name, body := range map[string]string{
		"doc.rtf":  "{\\rtf1\\ansi hello}",
		"run.ps1":  "powershell -enc AAAA; IEX (New-Object Net.WebClient)",
		"stub.exe": "MZ" + strings.Repeat("\x00", 100),
	} {
		if err := os.WriteFile(filepath.Join(m.Dir, "mal", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")

	drafts := filepath.Join(home, "rulesets", "drafts")
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		t.Fatal(err)
	}
	rule := "rule D_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: is_pe and $m }\n"
	if err := os.WriteFile(filepath.Join(drafts, "d.yar"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := run(t, "rule", "scan")
	if !strings.Contains(out, "set drafts") || !strings.Contains(out, "guard: pe") || !strings.Contains(out, "D_Alpha") ||
		!strings.Contains(out, "skipped by guard") {
		t.Fatalf("rule scan: %s", out)
	}
	out, errOut := run(t, "rule", "scan", "--json", "--hits", "--corpus", "malware", "--progress")
	var res struct {
		scan.Result
		Hits []scanHitJSON `json:"hits"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(res.Rules) != 1 || len(res.Rules[0].Mal) == 0 || len(res.Hits) != len(res.Rules[0].Mal) ||
		res.Phases[scan.PhaseGood].Planned != 0 || !strings.Contains(errOut, "files") {
		t.Fatalf("json: %+v\nstderr %s", res, errOut)
	}
	for _, h := range res.Hits {
		if h.Phase != "malware" || h.Format != "pe" || len(h.Rules) != 1 {
			t.Fatalf("hit %+v", h)
		}
	}

	census, err := filepath.Abs(filepath.Join("testdata", "format_census.yar"))
	if err != nil {
		t.Fatal(err)
	}
	// The census is for what format.Sniff does not name;
	// it names RTF (and OLE and PDF), so the corpus's RTF
	// sample is asked for by its own format.
	out, _ = run(t, "rule", "scan", "--rules", census, "--format", "unknown", "--format", "rtf", "--json")
	var cres scan.Result
	if err := json.Unmarshal([]byte(out), &cres); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if cres.Set != "adhoc" || len(cres.Rules) < 25 || cres.Guard.Formats != nil {
		t.Fatalf("census: %s", out)
	}
	scanned := 0
	for _, ph := range cres.Phases {
		scanned += ph.Scanned
	}
	if scanned < 3 {
		t.Fatalf("census scanned %d: %s", scanned, out)
	}
	for _, name := range []string{"CEN_RTF", "CEN_PowerShell", "CEN_MZ_no_PE", "CEN_Text_Like"} {
		if rr := cres.Rule(name); rr == nil || len(rr.Mal) == 0 {
			t.Errorf("census %s: %+v", name, rr)
		}
	}
}
