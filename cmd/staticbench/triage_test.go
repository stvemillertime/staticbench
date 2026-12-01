package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/rulesets"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

type chanSender chan tea.Msg

func (c chanSender) Send(m tea.Msg) { c <- m }

// noFloss keeps a FLOSS that may be installed on the machine out of the
// test: both sides fall back to native strings.
const noFloss = "/nonexistent/floss"

// triageHome is a temporary home with the synthetic corpus ingested and
// analyzed under two prod rules, one of which matches every PE. It
// returns a corpus malware PE, and gen.DetectPE (crypto constants and
// stack strings) and gen.HoodPE (a strings table) written to files.
func triageHome(t *testing.T) (corpusSample, detect, hood string) {
	t.Helper()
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
	rules := "rule SB_Alpha { strings: $m = \"sbgen/alpha/marker\" condition: $m }\n" +
		"rule SB_AnyPE { condition: uint16(0) == 0x5a4d }\n"
	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, "corpus", "analyze")
	for _, f := range m.Files {
		p := filepath.Join(m.Dir, filepath.FromSlash(f.Path))
		if b, err := os.ReadFile(p); f.Corpus == "mal" && err == nil && bytes.HasPrefix(b, []byte("MZ")) { //nolint:gosec // a generated fixture
			corpusSample = p
			break
		}
	}
	if corpusSample == "" {
		t.Fatal("the synthetic corpus has no malware PE")
	}
	data, _ := gen.DetectPE()
	detect = filepath.Join(t.TempDir(), "detect.exe")
	if err := os.WriteFile(detect, data, 0o600); err != nil {
		t.Fatal(err)
	}
	hdata, _ := gen.HoodPE()
	hood = filepath.Join(filepath.Dir(detect), "hood.exe")
	if err := os.WriteFile(hood, hdata, 0o600); err != nil {
		t.Fatal(err)
	}
	return corpusSample, detect, hood
}

// hiddenPE writes a PE whose name, a section's name and an import hold
// hidden characters: an RLO in the name (x.exe U+202E exe.txt), ESC in
// the section, an isolate in the import.
func hiddenPE(t *testing.T) string {
	t.Helper()
	data := gen.PE(gen.PE64, gen.Seed(17), gen.Section(".t\x1b[2J", []byte("plain text here\x00")),
		gen.Imports("k\u2066x.dll", "Get\u202eProc"))
	p := filepath.Join(t.TempDir(), "x.exe\u202eexe.txt")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// xorC2PE writes gen.XORC2: addresses under XOR keys.
func xorC2PE(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "xorc2.exe")
	if err := os.WriteFile(p, gen.XORC2(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// tuiHolds opens path in the App with the engine pool open builds, lets
// every job land and returns what its evidence store holds, through the
// projection triage prints with.
func tuiHolds(t *testing.T, path, floss string) ([]triage.Record, []triage.EngineReport, []runlog.Step, *session.StringStats) {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetErr(io.Discard)
	// What Settings keeps (ui.toml), as open reads it: the plugins that
	// are switched on are part of the pool.
	var ui config.UI
	if paths, err := config.Load(); err == nil {
		ui, _ = config.ReadUI(paths.UIPath())
	}
	// What start-up could not set up goes to the ledger, as open gives it
	// (a build with no module outputs has one such note).
	var notes startNotes
	eng, _, _, _, _, _, closeEngines := openEngines(cmd, adapters.FLOSSOptions{Binary: floss}, ui, notes.warn)
	if eng == nil {
		t.Fatal("engines not started")
	}
	defer closeEngines()
	s, err := tui.OpenSamples(context.Background(), []string{path}, tui.Options{Theme: theme.MonoTheme(), Engines: eng,
		Settings: tui.SettingsOptions{Startup: notes.list}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	deadline := time.After(time.Minute)
	quiet := 0
	for quiet < 3 { // settled, and still settled after the last messages
		select {
		case m := <-ch:
			s.App.Update(m)
			quiet = 0
		case <-time.After(50 * time.Millisecond):
			if s.App.Settled() && s.App.XrefsDone() && s.App.DetectorsDone() {
				quiet++
			}
		case <-deadline:
			t.Fatal("the open did not settle in a minute")
		}
	}
	recs, _ := triage.Records(s.App.Evidence(), triage.View{})
	steps, strs := s.App.Ledger()
	return recs, triage.EngineReports(s.App.Evidence()), steps, strs
}

// byStep is each step as JSON under its ID, less what differs by which
// side ran the engines and how fast: whether the result cache had it and
// how long it took.
func byStep(t *testing.T, steps []runlog.Step) (map[string]string, []string) {
	t.Helper()
	out := map[string]string{}
	var order []string
	for _, s := range steps {
		s.Cached, s.Elapsed = false, 0
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := out[s.ID]; dup {
			t.Errorf("step %s listed twice", s.ID)
		}
		out[s.ID] = string(b)
		order = append(order, s.ID)
	}
	return out, order
}

// byKey is each record as JSON under its key: the whole record is
// compared, not only its key.
func byKey(t *testing.T, recs []triage.Record) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := out[r.Key]; dup {
			t.Errorf("key %s listed twice", r.Key)
		}
		out[r.Key] = string(b)
	}
	return out
}

func bySlot(ers []triage.EngineReport) map[string]triage.EngineReport {
	out := map[string]triage.EngineReport{}
	for _, er := range ers {
		er.Cached = false // whichever ran second read the other's cache
		out[er.Slot] = er
	}
	return out
}

// TestTriageParity is the CLI half of the M5
// gate: for a synthetic PE, staticbench triage --json prints the evidence
// records, the prevalence and the gaps the TUI holds for the same file.
// It runs for a corpus sample (keys with malware and goodware counts) and
// for DetectPE and HoodPE (the code steps' constants, stack strings and
// data tables), the CLI first for some and the TUI first for another, so each side is
// once the one that runs the engines and once the one that replays the
// result cache.
func TestTriageParity(t *testing.T) {
	corpusSample, detect, hoodPE := triageHome(t)
	for _, tc := range []struct {
		name, path string
		cliFirst   bool
		want       []string // keys, key prefixes ending in ":", or text of a record, that must be there
		floss      string   // the FLOSS to run; "" none
	}{
		{"corpus sample", corpusSample, true, []string{"yara:prod/SB_AnyPE", "feature:"}, ""},
		{"DetectPE", detect, false, []string{"yara:prod/SB_AnyPE", "region:const:", "string:", `"source":"stackstr"`}, ""},
		{"HoodPE", hoodPE, true, []string{"region:table:", "string:"}, ""},
		// Hidden characters (card C-17): in the file's name, a section's
		// name and an import, one row each kind.
		{"hidden", hiddenPE(t), false, []string{"feature:sb.hidden.char=U+202E", "feature:sb.hidden.char=U+001B", "feature:sb.hidden.char=U+2066"}, ""},
		// The addresses under XOR keys, which the carve job scans for in
		// the TUI and the run itself in triage.
		{"XOR addresses", xorC2PE(t), false, []string{`"source":"xorscan"`, `"value":"` + gen.XORC2Text[0] + `"`, `"value":"` + gen.XORC2Text[1] + `"`,
			`"value":"` + gen.XORC2Text[2] + `"`, `"value":"` + gen.XORC2Text[3] + `"`, `"key":"xor 0xdeadbeef"`, `"ioc":"ip"`}, ""},
		// FLOSS 4's static strings, tags, sections and structures, and a
		// string only FLOSS found.
		{"FLOSS 4", hoodPE, false, []string{`"tags":"#winapi #common"`, `"section":".rdata"`, `"structure":"import table"`, `"source":"floss"`, `"value":"stack"`}, flossFixture(t, hoodPE)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			floss := cmpOr(tc.floss, noFloss)
			var rep triage.Report
			cli := func() {
				out, _ := run(t, "triage", tc.path, "--json", "--floss", floss)
				if err := json.Unmarshal([]byte(out), &rep); err != nil {
					t.Fatal(err)
				}
			}
			var recs []triage.Record
			var engs []triage.EngineReport
			var steps []runlog.Step
			var strs *session.StringStats
			if tc.cliFirst {
				cli()
				recs, engs, steps, strs = tuiHolds(t, tc.path, floss)
			} else {
				recs, engs, steps, strs = tuiHolds(t, tc.path, floss)
				cli()
			}

			// The ledger: the Status page's steps are
			// the STATUS block's, in the same order, each with the same
			// state, count and reason; and the strings by source are the
			// same numbers.
			hl, horder := byStep(t, steps)
			pl, porder := byStep(t, rep.Steps)
			if len(hl) < 25 || strs == nil {
				t.Errorf("the TUI's ledger has %d steps and strings by source %v", len(hl), strs != nil)
			}
			if !slices.Equal(horder, porder) {
				t.Errorf("steps\n tui:    %v\n triage: %v", horder, porder)
			}
			for id, h := range hl {
				if p, ok := pl[id]; ok && p != h {
					t.Errorf("step %s differs\n tui:    %s\n triage: %s", id, h, p)
				}
			}
			if hb, _ := json.Marshal(strs); true {
				pb, _ := json.Marshal(rep.Strings)
				if string(hb) != string(pb) {
					t.Errorf("strings by source differ\n tui:    %s\n triage: %s", hb, pb)
				}
			}

			held, printed := byKey(t, recs), byKey(t, rep.Evidence)
			if len(held) == 0 {
				t.Fatal("the TUI holds no evidence")
			}
			for k, h := range held {
				p, ok := printed[k]
				switch {
				case !ok:
					t.Errorf("the TUI holds %s and triage does not print it", k)
				case p != h:
					t.Errorf("%s differs\n tui:    %s\n triage: %s", k, h, p)
				}
			}
			for k := range printed {
				if _, ok := held[k]; !ok {
					t.Errorf("triage prints %s and the TUI does not hold it", k)
				}
			}
			for _, w := range tc.want {
				found := false
				for k, rec := range printed {
					found = found || k == w || strings.HasSuffix(w, ":") && strings.HasPrefix(k, w) || strings.Contains(rec, w)
				}
				if !found {
					t.Errorf("no %s evidence: the fixture no longer exercises it", w)
				}
			}

			// Prevalence: every indexed record has one, and the rule that
			// matches every PE has the corpus's counts.
			withCounts := 0
			for _, r := range rep.Evidence {
				indexed := r.Kind == evidence.KindYaraRule || r.Kind == evidence.KindCapaRule || r.Kind == evidence.KindFeature
				if indexed != (r.Prevalence != nil) {
					t.Errorf("%s: indexed %v, prevalence %v", r.Key, indexed, r.Prevalence)
				}
				if r.Prevalence != nil && r.Prevalence.MalFiles+r.Prevalence.GoodFiles > 0 {
					withCounts++
				}
				if r.Key == "yara:prod/SB_AnyPE" && (r.Prevalence == nil || r.Prevalence.MalFiles == 0 || r.Prevalence.GoodFiles == 0 || r.Prevalence.MalTotal == 0) {
					t.Errorf("SB_AnyPE prevalence %+v", r.Prevalence)
				}
			}
			if withCounts == 0 {
				t.Error("no record has corpus counts")
			}

			// Gaps: the same slots, each with the same engine, count,
			// gaps and error.
			hs, ps := bySlot(engs), bySlot(rep.Engines)
			if len(hs) != len(ps) {
				t.Errorf("slots: tui %d, triage %d", len(hs), len(ps))
			}
			gaps := 0
			for slot, h := range hs {
				hb, _ := json.Marshal(h)
				pb, _ := json.Marshal(ps[slot])
				if string(hb) != string(pb) {
					t.Errorf("slot %s differs\n tui:    %s\n triage: %s", slot, hb, pb)
				}
				gaps += len(h.Gaps)
			}
			if gaps == 0 {
				t.Error("no gap on either side: capa should be not enabled")
			}
		})
	}
}

// TestTriageCommand: the text form, a profile, a folder as JSON lines
// and into --out, evidence --profile, and the refusals.
func TestTriageCommand(t *testing.T) {
	corpusSample, detect, _ := triageHome(t)

	out, _ := run(t, "triage", detect, "--floss", noFloss)
	// The pe module's row is ✓ where this build reads YARA-X's module
	// outputs (the patched library, or yr on PATH) and ! where it does not.
	peRow := "✓ pe "
	if strings.Contains(out, "module outputs are not read in this build") {
		peRow = "! pe "
	}
	for _, want := range []string{"md5 ", "tlsh T1", "STATUS  ", "✓ rules (prod)", peRow, "– elf ", "not an ELF", "! floss ", "no program at",
		"✓ strx " + adapters.StrxVersion, "✓ stack strings", "✓ crypto constants", "– capa", "STRINGS BY SOURCE", "stackstr", "KIND", "yara:prod/SB_AnyPE", "region:const:", "more strings"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}

	// A profile: what it lists and what it hides add up to everything,
	// and the order is its sort.
	var all, rare triage.Report
	out, _ = run(t, "triage", detect, "--json", "--floss", noFloss)
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		t.Fatal(err)
	}
	if all.Profile != "" || all.Hidden != 0 || all.Size == 0 || all.MD5 == "" || all.SHA1 == "" {
		t.Errorf("no profile: profile %q hidden %d size %d md5 %q", all.Profile, all.Hidden, all.Size, all.MD5)
	}
	// SB_AnyPE is in goodware, so no-goodware hides it.
	out, _ = run(t, "triage", detect, "--json", "--profile", "no-goodware", "--floss", noFloss)
	if err := json.Unmarshal([]byte(out), &rare); err != nil {
		t.Fatal(err)
	}
	if rare.Profile != "no-goodware" || rare.Filter == "" || rare.Hidden == 0 || len(rare.Evidence)+rare.Hidden != len(all.Evidence) {
		t.Errorf("profile %q filter %q: %d listed + %d hidden, %d in all", rare.Profile, rare.Filter, len(rare.Evidence), rare.Hidden, len(all.Evidence))
	}
	for _, r := range rare.Evidence {
		if r.Key == "yara:prod/SB_AnyPE" {
			t.Error("no-goodware lists a rule that matches goodware")
		}
	}
	if out, _ = run(t, "triage", detect, "--profile", "no-goodware", "--floss", noFloss); !strings.Contains(out, "profile no-goodware:") || !strings.Contains(out, "hidden") {
		t.Errorf("text with a profile:\n%s", out)
	}

	// evidence is the same document narrowed to kinds, and takes the
	// profile too.
	var ev triage.Report
	out, _ = run(t, "evidence", detect, "--json", "--kind", "yara,region", "--floss", noFloss)
	if err := json.Unmarshal([]byte(out), &ev); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for k, v := range byKey(t, all.Evidence) {
		if strings.HasPrefix(k, "yara:") || strings.HasPrefix(k, "region:") {
			want[k] = v
		}
	}
	got := byKey(t, ev.Evidence)
	if len(got) != len(want) || len(got) == 0 {
		t.Errorf("evidence --kind yara,region: %d records, triage has %d of those kinds", len(got), len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("evidence and triage differ on %s\n evidence: %s\n triage:   %s", k, got[k], v)
		}
	}
	for _, er := range ev.Engines {
		if er.Slot == adapters.SlotStrings {
			t.Error("evidence ran the strings slot with no strings asked for")
		}
	}
	out, _ = run(t, "evidence", detect, "--json", "--kind", "yara", "--profile", "no-goodware", "--floss", noFloss)
	ev = triage.Report{}
	if err := json.Unmarshal([]byte(out), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Hidden == 0 || ev.Profile != "no-goodware" {
		t.Errorf("evidence --profile: hidden %d profile %q", ev.Hidden, ev.Profile)
	}

	// A profile of the analyst's own, from profiles/.
	pdir := filepath.Join(os.Getenv(config.EnvHome), "profiles")
	if err := os.MkdirAll(pdir, 0o750); err != nil {
		t.Fatal(err)
	}
	b, err := profile.Encode(&profile.Profile{ID: "consts", Filter: `kind == region`, Capa: true, Features: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pdir, "consts.toml"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "triage", detect, "--json", "--profile", "consts", "--floss", noFloss)
	var mine triage.Report
	if err := json.Unmarshal([]byte(out), &mine); err != nil {
		t.Fatal(err)
	}
	if len(mine.Evidence) == 0 {
		t.Error("the file profile lists nothing")
	}
	for _, r := range mine.Evidence {
		if r.Kind != evidence.KindRegion {
			t.Errorf("profile consts lists %s", r.Key)
		}
	}

	// A folder: one document per line, in name order; --out writes one
	// file per sample.
	batch := t.TempDir()
	for name, src := range map[string]string{"b.exe": detect, "sub/a.bin": corpusSample} {
		data, err := os.ReadFile(src) //nolint:gosec // a fixture the test wrote
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(batch, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, _ = run(t, "triage", batch, "--json", "--floss", noFloss)
	var paths, shas []string
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		var r triage.Report
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("a line is not one document: %v", err)
		}
		paths = append(paths, filepath.Base(r.Path))
		shas = append(shas, r.Sample.String())
	}
	if len(paths) != 2 || paths[0] != "b.exe" || paths[1] != "a.bin" {
		t.Errorf("folder documents: %v", paths)
	}
	reports := filepath.Join(t.TempDir(), "reports")
	out, _ = run(t, "triage", batch, "--json", "--out", reports, "--floss", noFloss)
	if strings.Count(out, "\n") != 2 {
		t.Errorf("--out prints a line per file:\n%s", out)
	}
	des, err := os.ReadDir(reports)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, de := range des {
		names = append(names, de.Name())
	}
	sort.Strings(shas)
	if len(names) != 2 || names[0] != shas[0]+".json" || names[1] != shas[1]+".json" {
		t.Errorf("--out wrote %v, want %v.json", names, shas)
	}
	rb, err := os.ReadFile(filepath.Join(reports, names[0])) //nolint:gosec // the test's own output
	if err != nil {
		t.Fatal(err)
	}
	var one triage.Report
	if err := json.Unmarshal(rb, &one); err != nil || one.Sample.String() != shas[0] || len(one.Evidence) == 0 {
		t.Errorf("report file: %v, sample %s", err, one.Sample)
	}

	// Refusals; a folder with a file that cannot be read still does the
	// rest and fails at the end.
	if err := os.Symlink(detect, filepath.Join(batch, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(batch, "sub", "locked"), []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"triage", detect, "--profile", "nope"},
		{"triage", filepath.Join(batch, "missing")},
		{"triage", t.TempDir()},
		{"evidence", detect, "--profile", "nope"},
	} {
		root := newRoot()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil {
			t.Errorf("%v should fail", args)
		}
	}
	if os.Geteuid() != 0 {
		root := newRoot()
		var o, e bytes.Buffer
		root.SetOut(&o)
		root.SetErr(&e)
		root.SetArgs([]string{"triage", batch, "--json", "--floss", noFloss})
		err := root.ExecuteContext(context.Background())
		if err == nil || !strings.Contains(err.Error(), "1 of 3 files failed") || strings.Count(o.String(), "\n") != 2 || !strings.Contains(e.String(), "locked") {
			t.Errorf("a folder with an unreadable file: err %v, %d documents, stderr %q", err, strings.Count(o.String(), "\n"), e.String())
		}
	}
}

// flossFixture is the fake FLOSS 4 answering for the PE at path: three of
// its static strings with FLOSS's tags, section and structure, a piece of
// one that strx does not list on its own (FLOSS only), and a stack
// string. It returns the fake's path.
func flossFixture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var static []gen.FLOSS4Static
	for start, i := -1, 0; i <= len(data) && len(static) < 3; i++ {
		if i < len(data) && data[i] >= 0x20 && data[i] < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 8 {
			static = append(static, gen.FLOSS4Static{String: string(data[start:i]), Offset: int64(start)})
		}
		start = -1
	}
	if len(static) < 3 {
		t.Fatal("the fixture has too few strings")
	}
	static[0].Tags, static[0].Section, static[0].Structure = []string{"#winapi", "#common"}, ".rdata", "import table"
	static[1].Tags, static[1].Section = []string{"#code"}, ".text"
	piece := static[2]
	piece.String, piece.Offset, piece.Tags, piece.Section = piece.String[3:], piece.Offset+3, []string{"#capa"}, ".rdata"
	static = append(static, piece)
	t.Setenv("FAKEFLOSS_DIALECT", "v4")
	flosstest.Canned(t, string(gen.FLOSS4JSON(gen.FLOSS4{Static: static, Stack: []string{"parity-stack-str"}, Function: 0x401000, PC: 0x401004, Deob: true})))
	return flosstest.Binary(t)
}
