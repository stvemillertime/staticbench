package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/abdiff"
	"staticbench/internal/buffer"
	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
)

type ruleDiffFlags struct {
	corpora, goals    []string
	sample, testFile  string
	noCorpus, noGuard bool
	noCost            bool
	workers           int
	timeout           time.Duration
	asJSON, progress  bool
	list              int
}

func newRuleDiffCmd() *cobra.Command {
	var f ruleDiffFlags
	c := &cobra.Command{
		Use:   "diff A.yar B.yar [C.yar …]",
		Short: "A/B diff: test rule variants in one pass and show gained and lost files",
		Long: `Compare variants of a rule. Each argument is
a .yar file holding one rule, or FILE:RULE to pick one rule of a file. The
first is A; every other variant is compared with it. All variants compile
into one set (each renamed <rule>__v<label>) and are tested the way
'rule test' tests a rule, in one read of the corpora: the --sample file and
the references first, then malware, then goodware.

Every variant is held to A's test: <rule>.test.toml beside A (or --test),
plus --goal. Reported: each variant's TP files, FP
files, near-misses, goals and verdict; for each
variant against A, the files it gains and loses per corpus,
the deltas, and the YARA-X time of each variant scanned
alone over the same slice of the corpora (the shared pass cannot be split).

Results are printed and never written to index.db; samples are mapped
read-only and scanned, nothing is executed. Exit status: 0 the diff ran,
1 an error.`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error { return runRuleDiff(cmd, args, f) },
	}
	fl := c.Flags()
	fl.StringSliceVar(&f.corpora, "corpora", nil, "corpora to scan, comma-separated (default every malware and goodware corpus)")
	fl.StringVar(&f.sample, "sample", "", "the sample the rule was written from (mapped read-only)")
	fl.StringVar(&f.testFile, "test", "", "the unit test file (default <A's rule>.test.toml beside A)")
	fl.StringArrayVar(&f.goals, "goal", nil, "add a goal, e.g. 'fp_files == 0' (repeatable)")
	fl.BoolVar(&f.noCorpus, "no-corpus", false, "only the sample and the unit tests")
	fl.BoolVar(&f.noGuard, "no-guard", false, "scan every sample, ignoring the rules' guards")
	fl.BoolVar(&f.noCost, "no-cost", false, "skip timing each variant alone")
	fl.IntVar(&f.workers, "workers", 0, "scan workers (default: one per CPU)")
	fl.DurationVar(&f.timeout, "timeout", scan.DefaultTimeout, "per-file YARA-X timeout")
	fl.IntVar(&f.list, "list", 10, "list this many gained and lost files per corpus")
	fl.BoolVar(&f.asJSON, "json", false, "print the report as JSON")
	fl.BoolVar(&f.progress, "progress", false, "print progress to stderr")
	return c
}

// variantArg reads FILE or FILE:RULE as one rule's text.
func variantArg(arg string) (text, path string, err error) {
	path, rule := arg, ""
	if _, serr := os.Stat(arg); serr != nil {
		if i := strings.LastIndexByte(arg, ':'); i > 0 {
			path, rule = arg[:i], arg[i+1:]
		}
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the analyst names the rule file
	if err != nil {
		return "", path, err
	}
	src, err := rulesets.StripImports(string(raw))
	if err != nil {
		return "", path, fmt.Errorf("%s: %w", path, err)
	}
	ps, err := rulesets.ParseRules(src)
	if err != nil {
		return "", path, fmt.Errorf("%s: %w", path, err)
	}
	var pick []rulesets.RuleParts
	for _, p := range ps {
		if rule == "" && !p.Private && !p.Global || p.Name == rule {
			pick = append(pick, p)
		}
	}
	switch {
	case rule != "" && len(pick) == 0:
		return "", path, fmt.Errorf("%s: no rule %s", path, rule)
	case len(pick) != 1:
		return "", path, fmt.Errorf("%s holds %d public rules: name one as %s:RULE", path, len(pick), path)
	}
	return src[pick[0].Start:pick[0].End] + "\n", path, nil
}

func runRuleDiff(cmd *cobra.Command, args []string, f ruleDiffFlags) error {
	ctx := cmd.Context()
	var vs []abdiff.Variant
	var aPath string
	for i, arg := range args {
		text, path, err := variantArg(arg)
		if err != nil {
			return err
		}
		if i == 0 {
			aPath = path
		}
		vs = append(vs, abdiff.Variant{Label: abdiff.Label(i), From: arg, Text: text})
	}
	built, _, err := abdiff.Build(vs)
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
	tp := ruletest.TestPath(aPath, built[0].Name)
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
	req := abdiff.Request{Prelude: string(prelude), Variants: vs, Spec: spec, Corpora: f.corpora,
		NoGuard: f.noGuard, NoCorpus: f.noCorpus, NoCost: f.noCost, Workers: f.workers, Timeout: f.timeout}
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
	rep, err := abdiff.Run(ctx, env, req, publish)
	if rep == nil || rep.Test == nil || rep.Test.Stage == ruletest.StageCompile {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), rep)
	} else {
		perr = printRuleDiff(cmd.OutOrStdout(), rep, f.list)
	}
	return errors.Join(err, perr)
}

func printRuleDiff(w io.Writer, rep *abdiff.Report, list int) error {
	var b strings.Builder
	tr := rep.Test
	if tr.Corpus {
		fmt.Fprintf(&b, "one pass for %d variants: guard %s; %d workers\n", len(rep.Variants), tr.Guard, tr.Workers)
		for ph, ps := range tr.Phases {
			if ps.Planned == 0 && ps.GuardSkipped == 0 {
				continue
			}
			fmt.Fprintf(&b, "%s: scanned %d of %d (%s) in %s (YARA-X %s)\n", scan.Phase(ph), ps.Scanned, ps.Planned,
				humanBytes(ps.Bytes), ps.Elapsed.Round(time.Millisecond), ps.ScanTime.Round(time.Millisecond))
		}
		b.WriteString(timedOutLine(tr.Errors))
		if tr.Stopped != scan.Completed {
			fmt.Fprintf(&b, "stopped: %s\n", tr.Stopped)
		}
	}
	for _, n := range tr.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	// One column per variant.
	b.WriteString("\n           ")
	for _, v := range rep.Variants {
		fmt.Fprintf(&b, " %-14s", v.Label)
	}
	b.WriteByte('\n')
	row := func(label string, cell func(rr *ruletest.RuleReport) string) {
		fmt.Fprintf(&b, "%-11s", label)
		for i := range rep.Variants {
			s := "—"
			if rr := rep.Rule(i); rr != nil {
				s = cell(rr)
			}
			fmt.Fprintf(&b, " %-14s", s)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%-11s", "rule")
	for _, v := range rep.Variants {
		fmt.Fprintf(&b, " %-14s", v.Name)
	}
	b.WriteByte('\n')
	row("sample", func(rr *ruletest.RuleReport) string {
		switch {
		case rr.Sample == nil:
			return "—"
		case rr.Sample.Matched:
			return "✓ hit"
		}
		return "✗ miss"
	})
	if tr.Corpus {
		row("TP files", func(rr *ruletest.RuleReport) string { return fmt.Sprint(rr.Metrics.TPFiles) })
		row("FP files", func(rr *ruletest.RuleReport) string { return fmt.Sprint(rr.Metrics.FPFiles) })
		row("near-miss", func(rr *ruletest.RuleReport) string { return fmt.Sprint(rr.Metrics.NearMisses[scan.PhaseMal]) })
	}
	if c := rep.Cost; c != nil && len(c.Times) == len(rep.Variants) {
		fmt.Fprintf(&b, "%-11s", "cost")
		for _, t := range c.Times {
			fmt.Fprintf(&b, " %-14s", t.Round(10*time.Microsecond))
		}
		fmt.Fprintf(&b, "\n%-11s %d files, %s, each variant alone\n", "", c.Files, humanBytes(c.Bytes))
	} else if c != nil && c.Note != "" {
		fmt.Fprintf(&b, "cost: %s\n", c.Note)
	}
	row("verdict", func(rr *ruletest.RuleReport) string { return strings.ToUpper(string(rr.Verdict)) })
	for i := range rep.Variants {
		rr := rep.Rule(i)
		if rr == nil {
			continue
		}
		for _, g := range rr.Goals {
			fmt.Fprintf(&b, "goal %s %s: %s (%s)\n", rep.Variants[i].Label, g.Goal, g.State, g.Have)
		}
	}
	names := []string{"malware", "goodware", "other"}
	for _, d := range rep.Diffs {
		fmt.Fprintf(&b, "\ndelta %s−%s: %s\n", d.Label, d.Base, d.Summary())
		for _, g := range d.GoalsChanged {
			fmt.Fprintf(&b, "  goal %s\n", g)
		}
		for k, n := range names {
			for _, x := range []struct {
				what string
				fs   abdiff.FileSet
			}{{"gained", d.Gained[k]}, {"lost", d.Lost[k]}} {
				if x.fs.Count == 0 {
					continue
				}
				partial := ""
				if k == abdiff.Good && d.GoodPartial {
					partial = " (goodware scan stopped early: partial)"
				}
				fmt.Fprintf(&b, "  %s %s: %d%s\n", x.what, n, x.fs.Count, partial)
				for _, t := range x.fs.Files[:min(len(x.fs.Files), list)] {
					fmt.Fprintf(&b, "    %s %s\n", t.SHA256, t.Format)
				}
			}
		}
	}
	fmt.Fprintf(&b, "\ntotal %s\n", tr.Elapsed.Round(time.Millisecond))
	_, err := io.WriteString(w, b.String())
	return err
}
