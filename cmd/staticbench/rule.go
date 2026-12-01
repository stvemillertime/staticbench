package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
)

func newRuleCmd() *cobra.Command {
	c := &cobra.Command{Use: "rule", Short: "Test, publish and export YARA-X rules"}
	c.AddCommand(newRuleScanCmd(), newRuleTestCmd(), newRuleDiffCmd(), newRulePublishCmd(), newRuleUnpublishCmd(), newRuleSwitchCmd(false), newRuleSwitchCmd(true), newRuleRenameCmd(), newRuleExportCmd(), newRuleImportCmd(), newRuleMutateCmd(), newRuleProfileCmd())
	return c
}

type ruleScanFlags struct {
	rules           string
	prod            bool
	corpora, format []string
	noGuard, fast   bool
	workers         int
	stopAfterGood   int
	timeout         time.Duration
	hits, asJSON    bool
	progress        bool
}

func newRuleScanCmd() *cobra.Command {
	var f ruleScanFlags
	c := &cobra.Command{
		Use:   "scan",
		Short: "Scan a rule set over the corpora (malware first) and report matches",
		Long: `Scan one rule set over the stored corpus samples with the corpus test
scanner: malware first, then goodware, skipping samples the rules' file-type
and filesize guards rule out. Results are printed and never written to
index.db. Samples are mapped read-only and scanned; nothing is executed.

The rules are the drafts, or --prod for the published rules, or --rules
PATH: a .yar file or a directory of rule files compiled as the ad hoc set
"adhoc". Each compiles against prod/_global/prelude.yar.

--format keeps only samples of the given sample.format values, for example
--format unknown for the format census.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runRuleScan(cmd, f) },
	}
	fl := c.Flags()
	fl.BoolVar(&f.prod, "prod", false, "scan the published rules instead of the drafts")
	fl.StringVar(&f.rules, "rules", "", "scan this .yar file or directory instead")
	fl.StringArrayVar(&f.corpora, "corpus", nil, "corpus to scan (repeatable; default every malware and goodware corpus)")
	fl.StringArrayVar(&f.format, "format", nil, "only samples of this sample.format (repeatable)")
	fl.BoolVar(&f.noGuard, "no-guard", false, "scan every sample, ignoring the rules' guards")
	fl.BoolVar(&f.fast, "fast", false, "YARA-X fast-scan mode (pattern counts become lower bounds)")
	fl.IntVar(&f.workers, "workers", 0, "scan workers (default: one per CPU)")
	fl.IntVar(&f.stopAfterGood, "stop-after-good", 0, "stop after malware once every rule matched N goodware files")
	fl.DurationVar(&f.timeout, "timeout", scan.DefaultTimeout, "per-file YARA-X timeout")
	fl.BoolVar(&f.hits, "hits", false, "list every matched sample")
	fl.BoolVar(&f.asJSON, "json", false, "print the result as JSON")
	fl.BoolVar(&f.progress, "progress", false, "print progress to stderr")
	return c
}

func runRuleScan(cmd *cobra.Command, f ruleScanFlags) error {
	ctx := cmd.Context()
	paths, db, err := openHome(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	prodDir := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prodDir); err != nil {
		return err
	}
	var set rulesets.Set
	cacheDir := paths.Compiled
	if f.rules != "" {
		dir, cleanup, err := adhocSet(f.rules)
		if err != nil {
			return err
		}
		defer cleanup()
		set = rulesets.Set{Name: "adhoc", Role: index.RoleDrafts, Dir: dir}
		if cacheDir, err = os.MkdirTemp("", "sb-adhoc-rules-"); err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(cacheDir) }()
	} else {
		name := rulesets.DraftsName
		if f.prod {
			name = rulesets.ProdName
		}
		if set, err = rulesets.SetFor(paths.Rulesets, name); err != nil {
			return err
		}
	}
	src, err := rulesets.Load(set, filepath.Join(prodDir, rulesets.PreludeRel))
	if err != nil {
		return err
	}
	c, err := rulesets.Compile(src, cacheDir)
	if err != nil {
		return err
	}
	rs := scan.FromCompiled(c, rulesets.PoolOptions{Size: f.workers, Timeout: f.timeout, FastScan: f.fast})
	defer rs.Pool.Close()
	plan, err := scan.PlanCorpora(ctx, db, rs.Guard, scan.PlanOptions{Corpora: f.corpora, Formats: nilIfEmpty(f.format), NoGuard: f.noGuard})
	if err != nil {
		return err
	}
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		return err
	}
	var publish func(tea.Msg)
	if f.progress {
		errw := cmd.ErrOrStderr()
		total := plan.Total()
		publish = func(m tea.Msg) {
			if p, ok := m.(scan.Progress); ok {
				done, bytes := 0, int64(0)
				for _, ph := range p.Phases {
					done += ph.Done
					bytes += ph.Bytes
				}
				fmt.Fprintf(errw, "%s %d/%d files, %s, %s/s\n", p.Phase, done, total, humanBytes(bytes),
					humanBytes(int64(float64(bytes)/max(p.Elapsed.Seconds(), 1e-9))))
			}
		}
	}
	sopts := scan.Options{Store: st, Workers: f.workers, StopAfterGood: f.stopAfterGood, ProgressEvery: 5 * time.Second}
	if wp := batchPool(cmd, readUI(paths), poolSize(f.workers, runtime.GOMAXPROCS(0))); wp != nil {
		defer wp.Close()
		sopts.Files = wp // each file is scanned in a scan worker
	}
	res, err := scan.Run(ctx, rs, plan, sopts, publish)
	if res == nil {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), jsonScan(res, f.hits))
	} else {
		perr = printScan(cmd.OutOrStdout(), res, f.hits)
	}
	if err != nil {
		return err
	}
	return perr
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// adhocSet gives a directory holding the rules at path: path itself when
// it is a directory, otherwise a temporary copy of the file.
func adhocSet(path string) (string, func(), error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	if fi.IsDir() {
		return path, func() {}, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // the analyst names the rule file
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "sb-adhoc-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	name := filepath.Base(path)
	if ext := strings.ToLower(filepath.Ext(name)); ext != ".yar" && ext != ".yara" {
		name += ".yar"
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { //nolint:gosec // name is a base name inside a fresh temp dir
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

type scanHitJSON struct {
	SampleID int64    `json:"sample_id"`
	SHA256   string   `json:"sha256"`
	Phase    string   `json:"phase"`
	Format   string   `json:"format"`
	Size     int64    `json:"size"`
	Rules    []string `json:"rules"`
}

type scanJSON struct {
	*scan.Result
	Hits []scanHitJSON `json:"hits,omitempty"`
}

func jsonScan(res *scan.Result, withHits bool) scanJSON {
	out := scanJSON{Result: res}
	if withHits {
		out.Hits = hitRows(res)
	}
	return out
}

func hitRows(res *scan.Result) []scanHitJSON {
	rows := make([]scanHitJSON, 0, len(res.Hits))
	for _, h := range res.Hits {
		r := scanHitJSON{SampleID: h.Target.ID, SHA256: h.Target.SHA256.String(), Phase: h.Target.Phase.String(),
			Format: h.Target.Format, Size: h.Target.Size}
		for _, m := range h.Matches {
			r.Rules = append(r.Rules, m.Rule)
		}
		rows = append(rows, r)
	}
	return rows
}

func printScan(w io.Writer, res *scan.Result, withHits bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "set %s [%.12s], %s; guard: %s\n", res.Set, res.Hash, nOf(len(res.Rules), "rule"), res.Guard)
	var bytes int64
	for ph, ps := range res.Phases {
		bytes += ps.Bytes
		if ps.Planned == 0 && ps.GuardSkipped == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s: %d planned (%s), %d skipped by guard", scan.Phase(ph), ps.Planned, humanBytes(ps.PlannedBytes), ps.GuardSkipped+ps.DataSkipped)
		fmt.Fprintf(&b, "; scanned %d (%s) by %s; %d matched, %d unmatched", ps.Scanned, humanBytes(ps.Bytes),
			ps.Elapsed.Round(time.Millisecond), ps.Matched, ps.Scanned-ps.Matched)
		if ps.Missing+ps.Errors+ps.Timeouts > 0 {
			fmt.Fprintf(&b, "; %d missing, %d errors, %d timeouts", ps.Missing, ps.Errors, ps.Timeouts)
		}
		b.WriteByte('\n')
	}
	b.WriteString(timedOutLine(res.Errors))
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "rule\tmal\tgood\tother\t")
	for _, rr := range res.Rules {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t\n", rr.Rule, len(rr.Mal), len(rr.Good), len(rr.Other))
	}
	_ = tw.Flush()
	rate := float64(bytes) / max(res.Elapsed.Seconds(), 1e-9)
	fmt.Fprintf(&b, "total %s, %d workers, %s/s", res.Elapsed.Round(time.Millisecond), res.Workers, humanBytes(int64(rate)))
	if res.Stopped != scan.Completed {
		fmt.Fprintf(&b, "; stopped: %s", res.Stopped)
	}
	b.WriteByte('\n')
	for _, e := range res.Errors {
		fmt.Fprintf(&b, "  error: sample %d %s: %s\n", e.SampleID, e.SHA256, e.Err)
	}
	if withHits {
		for _, h := range hitRows(res) {
			fmt.Fprintf(&b, "%s %s %s %d %s\n", h.Phase, h.SHA256, h.Format, h.Size, strings.Join(h.Rules, ","))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// timedOutLine lists the files that hit the per-file timeout:
// they were not scanned to the end, so they are neither
// matches nor non-matches. "" when none did.
func timedOutLine(errs []scan.FileError) string {
	var ids []string
	n := 0
	for _, e := range errs {
		if !e.Timeout {
			continue
		}
		n++
		if len(ids) < 10 {
			ids = append(ids, fmt.Sprintf("%d:%.16s", e.SampleID, e.SHA256))
		}
	}
	if n == 0 {
		return ""
	}
	more := ""
	if n > len(ids) {
		more = fmt.Sprintf(" (+%d more)", n-len(ids))
	}
	return fmt.Sprintf("timed out, not counted as non-matches (raise --timeout to scan them): %s%s\n", strings.Join(ids, " "), more)
}

// nOf is "1 rule" or "3 rules".
func nOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
