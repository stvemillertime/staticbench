package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui/views"
)

// errTestFailed makes `rule test` exit 2: a rule did not pass
// (exit codes are stable for scripting).
var errTestFailed = errors.New("rule test failed")

type ruleTestFlags struct {
	rules, corpora, goals []string
	sample, testFile      string
	noCorpus, noGuard     bool
	workers               int
	timeout               time.Duration
	asJSON, progress      bool
	list                  int
	all                   bool
}

func newRuleTestCmd() *cobra.Command {
	var f ruleTestFlags
	c := &cobra.Command{
		Use:   "test RULES.yar | --all",
		Short: "Test rules: sample, unit tests, malware then goodware, goals (exit 2 on a failure)",
		Long: `Test the rules of a .yar file the way the rule wizard does: the --sample file and each rule's reference binaries first,
then the malware and goodware corpora (malware first) through the corpus
test scanner. Rules compile against prod/_global/prelude.yar; import lines
are stripped, and a rule that uses a module that is not approved is rejected.

Each rule's goals and reference binaries come from
<rule>.test.toml next to the file (or --test for a file with one rule):

    goals = ["fp_files == 0", "tp_files >= 3"]
    [[match]]
    sha256 = "…"                          # must match
    expect_strings = ["$url"]             # optional
    expect_offsets = { "$url" = 0x4c12 }  # optional
    [[no_match]]
    sha256 = "…"                          # must never match

Reported per rule: TP files, FP files by goodware category,
scan time, atom quality, near-misses (files where
at least half of the rule's patterns fired but the rule did not match,
from a shadow rule with the same strings), and published rules whose
indexed matches cover 90% or more of the TP files (redundant).

An fp_files goal stops the goodware scan at the hit that breaks it.
Results are printed and never written to index.db; samples are mapped
read-only and scanned, nothing is executed. Exit status: 0 every rule
passed, 2 a rule failed or is undecided, 1 an error.

--all tests every published rule (rulesets/prod) against the test file
beside it, in one pass, and records each verdict for the detection
library (:library). Rules without a test file are reported as untested
and do not fail the run; a failing or undecided rule exits 2.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if f.all {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.all {
				if f.sample != "" || f.testFile != "" || len(f.goals) > 0 {
					return errors.New("--all reads each rule's own test file: --sample, --test and --goal do not apply")
				}
				return runRuleTestAll(cmd, f)
			}
			return runRuleTest(cmd, args[0], f)
		},
	}
	fl := c.Flags()
	fl.StringArrayVar(&f.rules, "rule", nil, "test only this rule (repeatable; default every public rule)")
	fl.StringSliceVar(&f.corpora, "corpora", nil, "corpora to scan, comma-separated (default every malware and goodware corpus)")
	fl.StringVar(&f.sample, "sample", "", "the sample the rule was written from: must match (mapped read-only)")
	fl.StringVar(&f.testFile, "test", "", "the unit test file (only with one rule; default <rule>.test.toml beside the rules)")
	fl.StringArrayVar(&f.goals, "goal", nil, "add a goal, e.g. 'fp_files == 0' (repeatable)")
	fl.BoolVar(&f.noCorpus, "no-corpus", false, "only the sample and the unit tests")
	fl.BoolVar(&f.noGuard, "no-guard", false, "scan every sample, ignoring the rules' guards")
	fl.IntVar(&f.workers, "workers", 0, "scan workers (default: one per CPU)")
	fl.DurationVar(&f.timeout, "timeout", scan.DefaultTimeout, "per-file YARA-X timeout")
	fl.IntVar(&f.list, "list", 10, "list this many TP, FP and near-miss files per rule")
	fl.BoolVar(&f.asJSON, "json", false, "print the report as JSON")
	fl.BoolVar(&f.progress, "progress", false, "print progress to stderr")
	fl.BoolVar(&f.all, "all", false, "test every published rule against its test file and record the verdicts")
	return c
}

func runRuleTest(cmd *cobra.Command, path string, f ruleTestFlags) error {
	ctx := cmd.Context()
	raw, err := os.ReadFile(path) //nolint:gosec // the analyst names the rule file
	if err != nil {
		return err
	}
	paths, db, err := openHome(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	prodDir := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prodDir); err != nil {
		return err
	}
	prelude, err := os.ReadFile(filepath.Join(prodDir, rulesets.PreludeRel)) //nolint:gosec // the home's prelude
	if err != nil {
		return err
	}
	src, err := rulesets.StripImports(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	parts, err := rulesets.ParseRules(src)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	names := f.rules
	if names == nil {
		for _, p := range parts {
			if !p.Private && !p.Global {
				names = append(names, p.Name)
			}
		}
	}
	if f.testFile != "" && len(names) != 1 {
		return errors.New("--test needs exactly one rule (use --rule)")
	}
	req := ruletest.Request{Prelude: string(prelude), Source: src, Rules: names, Specs: map[string]ruletest.Spec{},
		Corpora: f.corpora, NoGuard: f.noGuard, NoCorpus: f.noCorpus, Workers: f.workers, Timeout: f.timeout}
	for _, n := range names {
		tp := ruletest.TestPath(path, n)
		if f.testFile != "" {
			tp = f.testFile
		}
		spec, _, err := ruletest.Load(tp)
		if err != nil {
			return fmt.Errorf("%s: %w", tp, err)
		}
		spec.Goals = append(spec.Goals, f.goals...)
		if err := spec.Validate(); err != nil {
			return err
		}
		req.Specs[n] = spec
	}
	if f.sample != "" {
		data, closeFn, err := buffer.Map(f.sample)
		if err != nil {
			return err
		}
		defer func() { _ = closeFn() }()
		req.Sample = &ruletest.Sample{SHA256: evidence.BufferID(sha256.Sum256(data)), Data: data, Format: format.Sniff(data).Format}
	}
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		return err
	}
	var publish func(tea.Msg)
	if f.progress {
		errw := cmd.ErrOrStderr()
		last := time.Time{}
		publish = func(m tea.Msg) {
			p, ok := m.(ruletest.Progress)
			if !ok || time.Since(last) < 5*time.Second && p.Report.Stage == ruletest.StageCorpus {
				return
			}
			last = time.Now()
			done, total := 0, 0
			for _, ph := range p.Report.Phases {
				done += ph.Done
				total += ph.Planned
			}
			fmt.Fprintf(errw, "%s %d/%d files\n", p.Report.Stage, done, total)
		}
	}
	env := ruletest.Env{DB: db, Store: st}
	if wp := batchPool(cmd, readUI(paths), poolSize(f.workers, 4)); wp != nil {
		defer wp.Close()
		env.Files = wp // the corpora are scanned in scan workers
	}
	rep, err := ruletest.Run(ctx, env, req, publish)
	if rep == nil {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), rep)
	} else {
		perr = printRuleTest(cmd.OutOrStdout(), rep, f.list)
	}
	switch {
	case err != nil:
		return err
	case perr != nil:
		return perr
	case !rep.Pass():
		n := 0
		for _, r := range rep.Rules {
			if r.Verdict != ruletest.Pass {
				n++
			}
		}
		return fmt.Errorf("%w: %d of %d rules did not pass", errTestFailed, n, len(rep.Rules))
	}
	return nil
}

func printRuleTest(w io.Writer, rep *ruletest.Report, list int) error {
	var b strings.Builder
	if rep.Corpus {
		fmt.Fprintf(&b, "guard: %s; %d workers", rep.Guard, rep.Workers)
		if rep.StopGood > 0 {
			fmt.Fprintf(&b, "; goodware stops at %d hits", rep.StopGood)
		}
		b.WriteByte('\n')
		for ph, ps := range rep.Phases {
			if ps.Planned == 0 && ps.GuardSkipped == 0 {
				continue
			}
			fmt.Fprintf(&b, "%s: scanned %d of %d (%s), %d skipped by guard, in %s (YARA-X %s)", scan.Phase(ph), ps.Scanned, ps.Planned,
				humanBytes(ps.Bytes), ps.GuardSkipped+ps.DataSkipped, ps.Elapsed.Round(time.Millisecond), ps.ScanTime.Round(time.Millisecond))
			if ps.Missing+ps.Errors+ps.Timeouts > 0 {
				fmt.Fprintf(&b, "; %d missing, %d errors, %d timeouts", ps.Missing, ps.Errors, ps.Timeouts)
			}
			b.WriteByte('\n')
		}
		b.WriteString(timedOutLine(rep.Errors))
		if rep.Stopped != scan.Completed {
			fmt.Fprintf(&b, "stopped: %s\n", rep.Stopped)
		}
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	for _, r := range rep.Rules {
		fmt.Fprintf(&b, "\nrule %s: %s\n", r.Rule, strings.ToUpper(string(r.Verdict)))
		if s := r.Sample; s != nil {
			fmt.Fprintf(&b, "  sample %.12s: %s\n", s.SHA256, sampleLine(s))
		}
		for _, u := range r.Units {
			kind := "match"
			if !u.Match {
				kind = "no_match"
			}
			mark := "✓"
			if !u.Pass {
				mark = "✗ " + strings.Join(u.Why, "; ")
			}
			fmt.Fprintf(&b, "  %s %.12s %s %s\n", kind, u.Ref.SHA256, u.Phase, mark)
		}
		if rep.Corpus {
			m := r.Metrics
			fmt.Fprintf(&b, "  TP files %d", m.TPFiles)
			fmt.Fprintf(&b, "\n  FP files %d", m.FPFiles)
			if len(m.FPByCategory) > 0 {
				cats := map[string]int{}
				for k, v := range m.FPByCategory {
					cats[views.OSLabel(k)] = v
				}
				fmt.Fprintf(&b, ", by folder: %s", topCounts(cats, len(cats)))
			}
			b.WriteByte('\n')
			if r.Shadow {
				fmt.Fprintf(&b, "  near-misses: %d malware, %d goodware\n", m.NearMisses[scan.PhaseMal], m.NearMisses[scan.PhaseGood])
			}
		}
		for _, a := range r.Atoms {
			if a.Sev != "ok" {
				fmt.Fprintf(&b, "  atom %s: %s (%s)\n", a.Pattern, a.Text, a.Code)
			}
		}
		for _, o := range r.Overlaps {
			mark := ""
			if o.Redundant {
				mark = " REDUNDANT"
			}
			fmt.Fprintf(&b, "  overlap %.2f with %s (%d shared, +%d ours, +%d theirs)%s\n", o.Overlap, o.Rule, o.Shared, o.OursOnly, o.TheirOnly, mark)
		}
		for _, g := range r.Goals {
			fmt.Fprintf(&b, "  goal %s: %s (%s)", g.Goal, g.State, g.Have)
			if g.Why != "" {
				fmt.Fprintf(&b, ": %s", g.Why)
			}
			b.WriteByte('\n')
		}
		for _, l := range []struct {
			name string
			ts   []scan.Target
		}{{"TP", r.TP}, {"FP", r.FP}} {
			for _, t := range l.ts[:min(len(l.ts), list)] {
				fmt.Fprintf(&b, "  %s %s %s\n", l.name, t.SHA256, t.Format)
			}
		}
		for _, nm := range r.NearMisses[:min(len(r.NearMisses), list)] {
			fmt.Fprintf(&b, "  near-miss %s %s hit %s", nm.Phase, nm.SHA256, strings.Join(nm.Hit, ","))
			if len(nm.Missing) > 0 {
				fmt.Fprintf(&b, ", missing %s", strings.Join(nm.Missing, ","))
			} else {
				b.WriteString(", every pattern fired: the rest of the condition failed")
			}
			b.WriteByte('\n')
		}
		for _, why := range r.Why {
			fmt.Fprintf(&b, "  - %s\n", why)
		}
	}
	fmt.Fprintf(&b, "\ntotal %s\n", rep.Elapsed.Round(time.Millisecond))
	_, err := io.WriteString(w, b.String())
	return err
}

func sampleLine(s *ruletest.SampleResult) string {
	var parts []string
	for _, p := range s.Patterns {
		parts = append(parts, fmt.Sprintf("%s@0x%x", p.ID, p.Offsets[0]))
	}
	out := "✓ matched"
	if !s.Matched {
		out = "✗ no match"
		if len(s.Missing) > 0 {
			out += ", missing " + strings.Join(s.Missing, ",")
		}
	}
	if s.Err != "" {
		out += " (" + s.Err + ")"
	}
	if len(parts) > 0 {
		out += "; " + strings.Join(parts, " ")
	}
	return out
}

func topCounts(m map[string]int, n int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, n)
	for _, k := range keys[:min(len(keys), n)] {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	if len(keys) > n {
		parts = append(parts, fmt.Sprintf("+%d more", len(keys)-n))
	}
	return strings.Join(parts, ", ")
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
