package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/publish"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
)

// publishHome opens the home for promotion, unpublishing, test --all and
// export.
func publishHome(cmd *cobra.Command, workers int, timeout time.Duration) (*publish.Home, func(), error) {
	paths, db, err := openHome(cmd.Context())
	if err != nil {
		if db != nil {
			_ = db.Close()
		}
		return nil, nil, err
	}
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	if _, err := rulesets.EnsureProd(cmd.Context(), filepath.Join(paths.Rulesets, rulesets.ProdName)); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	h := homeFor(paths, db, st)
	h.Workers, h.Timeout = workers, timeout
	// Rule tests and profiles scan the corpora in scan workers.
	wp := batchPool(cmd, readUI(paths), poolSize(workers, 4))
	if wp != nil {
		h.Files = wp
	}
	return h, func() {
		if wp != nil {
			wp.Close()
		}
		_ = db.Close()
	}, nil
}

// poolSize is n workers, or def when n is 0.
func poolSize(n, def int) int {
	if n > 0 {
		return n
	}
	return def
}

func homeFor(paths config.Paths, db *index.DB, st *corpus.Store) *publish.Home {
	return &publish.Home{Rulesets: paths.Rulesets, Compiled: paths.Compiled, Cache: paths.Cache, DB: db, Store: st}
}

type publishFlags struct {
	workers  int
	timeout  time.Duration
	noIndex  bool
	rescan   bool
	asJSON   bool
	progress bool
	list     int
}

func newRulePublishCmd() *cobra.Command {
	var f publishFlags
	c := &cobra.Command{
		Use:   "publish RULE",
		Short: "Promote a draft to prod: test, commit with its test, index (exit 2 when blocked)",
		Long: `Promote the draft rule RULE (rulesets/drafts/RULE.yar, as the rule
wizard saves it) to the prod rule set:

  1. re-run its unit test (RULE.test.toml) and goals over the references and
     both corpora; anything but a pass blocks the promotion (exit 2)
  2. write the rule (status "published", version bumped over the rule it
     replaces), its test file and its A/B history (RULE.history.toml) into
     rulesets/prod and check the prod set still compiles
  3. commit exactly those files to prod's git repo, with a message naming the
     rule, version, metrics, case and A/B decisions; the draft is removed
  4. index the rule across both corpora so its prevalence shows everywhere:
     the gating test's hits are posted directly when the prelude, YARA-X
     version and corpus contents are what the test saw; otherwise the rule
     is scanned again on its own

Samples are mapped read-only and scanned; nothing is executed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return runRulePublish(cmd, args[0], f) },
	}
	fl := c.Flags()
	fl.IntVar(&f.workers, "workers", 0, "scan workers (default: one per CPU)")
	fl.DurationVar(&f.timeout, "timeout", scan.DefaultTimeout, "per-file YARA-X timeout")
	fl.BoolVar(&f.noIndex, "no-index", false, "leave indexing to `corpus reindex`")
	fl.BoolVar(&f.rescan, "rescan", false, "index by scanning the rule again instead of reusing the test's hits")
	fl.IntVar(&f.list, "list", 5, "list this many TP, FP and near-miss files of the test")
	fl.BoolVar(&f.asJSON, "json", false, "print the result as JSON")
	fl.BoolVar(&f.progress, "progress", false, "print progress to stderr")
	return c
}

func runRulePublish(cmd *cobra.Command, rule string, f publishFlags) error {
	h, closeFn, err := publishHome(cmd, f.workers, f.timeout)
	if err != nil {
		return err
	}
	defer closeFn()
	var pub func(tea.Msg)
	if f.progress {
		errw := cmd.ErrOrStderr()
		last, stage := time.Time{}, publish.Stage("")
		pub = func(m tea.Msg) {
			p, ok := m.(publish.Progress)
			if !ok || p.Stage == stage && time.Since(last) < 5*time.Second {
				return
			}
			last, stage = time.Now(), p.Stage
			line := string(p.Stage)
			if p.Test != nil {
				done, total := 0, 0
				for _, ph := range p.Test.Phases {
					done += ph.Done
					total += ph.Planned
				}
				line += fmt.Sprintf(" %s %d/%d files", p.Test.Stage, done, total)
			}
			fmt.Fprintln(errw, line)
		}
	}
	res, err := h.Promote(cmd.Context(), publish.Request{Rule: rule, NoIndex: f.noIndex, ForceRescan: f.rescan}, pub)
	if res == nil {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), res)
	} else {
		perr = printPublish(cmd.OutOrStdout(), res, f.list)
	}
	switch {
	case errors.Is(err, publish.ErrBlocked):
		return fmt.Errorf("%w: %s was not published", errTestFailed, rule)
	case err != nil:
		return err
	}
	return perr
}

func printPublish(w io.Writer, res *publish.Result, list int) error {
	var b strings.Builder
	if res.Test != nil {
		var tb strings.Builder
		if err := printRuleTest(&tb, res.Test, list); err != nil {
			return err
		}
		b.WriteString(strings.TrimLeft(tb.String(), "\n"))
		b.WriteByte('\n')
	}
	if !res.Published {
		fmt.Fprintf(&b, "BLOCKED: %s stays a draft (drafts/%s)\n", res.Rule, res.Draft)
		for _, why := range res.Blocked {
			fmt.Fprintf(&b, "  - %s\n", why)
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	verb := "published"
	if res.Replaced {
		verb = "republished"
	}
	fmt.Fprintf(&b, "%s %s v%d → prod/%s (commit %s)\n", verb, res.Rule, res.Version, res.Prod, res.Commit)
	fmt.Fprintf(&b, "  files: %s\n", strings.Join(res.Files, ", "))
	if res.History > 0 {
		fmt.Fprintf(&b, "  A/B history: %d decision(s) carried into prod\n", res.History)
	}
	if ix := res.Index; ix == nil {
		fmt.Fprintf(&b, "  index: %s\n", res.Reuse.Why)
	} else {
		how := "scanned " + fmt.Sprint(ix.Scanned) + " samples"
		if res.Reuse.Reused {
			how = fmt.Sprintf("reused the test's hits for %d samples (%s), scanned %d", ix.Reused, res.Reuse.Why, ix.Scanned)
		} else {
			how += " (" + res.Reuse.Why + ")"
		}
		fmt.Fprintf(&b, "  index: %s; posted %d, removed %d; prevalence mal %d good %d", how, ix.Posted, ix.Removed,
			ix.Prev.MalFiles, ix.Prev.GoodFiles)
		if ix.Indexed {
			fmt.Fprintf(&b, "; prod fully indexed (%d runs relabeled)", ix.Relabeled)
		}
		b.WriteByte('\n')
		for _, n := range ix.Notes {
			fmt.Fprintf(&b, "  note: %s\n", n)
		}
	}
	if res.IndexErr != "" {
		fmt.Fprintf(&b, "  index error: %s (`corpus reindex` repairs it)\n", res.IndexErr)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func newRuleUnpublishCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "unpublish RULE",
		Short: "Move a published rule back to drafts with a commit and drop it from the index",
		Long: `Move RULE (with its test and A/B history files) from rulesets/prod back to
rulesets/drafts, commit the removal to prod's git repo (its history stays
there), and drop the rule from index.db: its postings and prevalence go.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h, closeFn, err := publishHome(cmd, 0, 0)
			if err != nil {
				return err
			}
			defer closeFn()
			res, err := h.Unpublish(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "unpublished %s: prod/%s → drafts/%s (commit %s)\n", res.Rule, res.Prod, res.Draft, res.Commit)
			if ix := res.Index; ix != nil {
				fmt.Fprintf(w, "  index: removed %d postings", ix.Removed)
				if ix.Indexed {
					fmt.Fprintf(w, "; prod fully indexed (%d runs relabeled)", ix.Relabeled)
				}
				fmt.Fprintln(w)
			}
			if res.IndexErr != "" {
				fmt.Fprintf(w, "  index error: %s\n", res.IndexErr)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return c
}

// newRuleSwitchCmd is `rule disable` and `rule enable`.
func newRuleSwitchCmd(enable bool) *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "disable RULE",
		Short: "Switch a published rule off: it stays in prod and matches nothing",
		Long: `Switch RULE off. Its file in rulesets/prod is renamed <file>.yar.off with a
commit; its test and A/B history stay beside it. The rule leaves the
compiled set, the index and the export until ` + "`rule enable`" + ` switches it on
again. Nothing is deleted and nothing moves to drafts.`,
		Args: cobra.ExactArgs(1),
	}
	if enable {
		c.Use, c.Short = "enable RULE", "Switch a disabled rule on again and index it"
		c.Long = `Switch RULE on again: its file in rulesets/prod takes its name back with a
commit, prod must still compile with it, and the rule is indexed across
the corpora.`
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		h, closeFn, err := publishHome(cmd, 0, 0)
		if err != nil {
			return err
		}
		defer closeFn()
		var res *publish.SwitchResult
		if enable {
			res, err = h.Enable(cmd.Context(), args[0], 0, nil)
		} else {
			res, err = h.Disable(cmd.Context(), args[0])
		}
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSON(cmd.OutOrStdout(), res)
		}
		w := cmd.OutOrStdout()
		word := "disabled"
		if enable {
			word = "enabled"
		}
		fmt.Fprintf(w, "%s %s: prod/%s (commit %s)\n", word, res.Rule, res.File, res.Commit)
		if ix := res.Index; ix != nil && enable {
			fmt.Fprintf(w, "  index: on %d files\n", ix.Matched)
		} else if ix != nil {
			fmt.Fprintf(w, "  index: removed %d postings\n", ix.Removed)
		}
		if res.IndexErr != "" {
			fmt.Fprintf(w, "  index error: %s (`corpus reindex` repairs it)\n", res.IndexErr)
		}
		return nil
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return c
}

// newRuleRenameCmd is `rule rename`.
func newRuleRenameCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "rename RULE NEW",
		Short: "Give a rule a new name: the same rule, with nothing to test or index",
		Long: `Give RULE the name NEW wherever it is saved: the published rule in
rulesets/prod (on or switched off, with a commit) and its draft in
rulesets/drafts. The rule's file takes the name when it had the old one,
and its test, its A/B history, its test status and its index key
(yara:prod/NEW) go with it. A name is not what a rule matches, so nothing
is tested or scanned, and no second rule is left behind.

It is refused when a rule already has the name, or when another
published rule's condition uses RULE.`,
		Args: cobra.ExactArgs(2),
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		h, closeFn, err := publishHome(cmd, 0, 0)
		if err != nil {
			return err
		}
		defer closeFn()
		res, err := h.Rename(cmd.Context(), args[0], args[1])
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSON(cmd.OutOrStdout(), res)
		}
		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "renamed %s to %s\n", res.Was, res.Rule)
		if res.Prod != "" {
			fmt.Fprintf(w, "  prod/%s (commit %s)\n", res.Prod, res.Commit)
		}
		if res.Draft != "" {
			fmt.Fprintf(w, "  drafts/%s\n", res.Draft)
		}
		if res.IndexErr != "" {
			fmt.Fprintf(w, "  index error: %s (`corpus reindex` repairs it)\n", res.IndexErr)
		}
		return nil
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return c
}

// runRuleTestAll is `rule test --all`: every published rule against its
// test file, in one pass. Exit 2 when a rule fails or is undecided;
// rules without a test file are reported as untested and allowed.
func runRuleTestAll(cmd *cobra.Command, f ruleTestFlags) error {
	h, closeFn, err := publishHome(cmd, f.workers, f.timeout)
	if err != nil {
		return err
	}
	defer closeFn()
	rep, err := h.TestAll(cmd.Context(), publish.TestAllRequest{Rules: f.rules, Corpora: f.corpora, NoCorpus: f.noCorpus, NoGuard: f.noGuard}, progressPrinter(cmd, f.progress))
	if rep == nil {
		return err
	}
	var perr error
	if f.asJSON {
		perr = writeJSON(cmd.OutOrStdout(), rep)
	} else {
		perr = printRuleTest(cmd.OutOrStdout(), rep, f.list)
	}
	if err != nil {
		return err
	}
	if perr != nil {
		return perr
	}
	bad, untested := 0, 0
	for _, r := range rep.Rules {
		switch r.Verdict {
		case ruletest.Pass:
		case ruletest.Untested:
			untested++
		default:
			bad++
		}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%d published rules: %d pass, %d untested, %d fail or undecided\n", len(rep.Rules), len(rep.Rules)-bad-untested, untested, bad)
	if bad > 0 {
		return fmt.Errorf("%w: %d of %d published rules", errTestFailed, bad, len(rep.Rules))
	}
	return nil
}

// progressPrinter prints a test's stage and file counts to stderr.
func progressPrinter(cmd *cobra.Command, on bool) func(tea.Msg) {
	if !on {
		return nil
	}
	errw := cmd.ErrOrStderr()
	last := time.Time{}
	return func(m tea.Msg) {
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

type exportFlags struct {
	standalone bool
	withTests  bool
	out        string
}

func newRuleExportCmd() *cobra.Command {
	var f exportFlags
	c := &cobra.Command{
		Use:   "export [RULE...]",
		Short: "Export published rules: --standalone inlines imports and helpers, --with-tests adds tests and reference hashes",
		Long: `Export rules of a rule set (default prod; every public rule unless named).

Without --standalone the rules keep their files, with the private rules they
use, beside _global/prelude.yar, which they compile against (rules never
carry imports). --standalone writes one self-contained rules.yar instead:
the import lines the rules use, the prelude helpers and set rules they
depend on, then the rules; it compiles with YARA-X and no prelude.

--with-tests adds each rule's test file under tests/ and manifest.json with
the reference binaries' sha256s, goals and last test status. Binaries are
never exported.

--out names a folder (created; it must be empty) or a .tar.gz / .tgz file.
Without --out, a --standalone export without tests is printed to stdout.`,
		RunE: func(cmd *cobra.Command, args []string) error { return runRuleExport(cmd, args, f) },
	}
	fl := c.Flags()
	fl.BoolVar(&f.standalone, "standalone", false, "one self-contained rules.yar with the imports and helpers inlined")
	fl.BoolVar(&f.withTests, "with-tests", false, "add test files and manifest.json with reference hashes (no binaries)")
	fl.StringVar(&f.out, "out", "", "output folder or .tar.gz file")
	return c
}

func runRuleExport(cmd *cobra.Command, names []string, f exportFlags) error {
	paths, err := config.Load()
	if err != nil {
		return err
	}
	h := &publish.Home{Rulesets: paths.Rulesets, Cache: paths.Cache}
	var rules []string
	if len(names) > 0 {
		rules = names
	}
	files, err := h.Export(publish.ExportRequest{Rules: rules, Standalone: f.standalone, WithTests: f.withTests})
	if err != nil {
		return err
	}
	switch {
	case f.out == "":
		if len(files) != 1 {
			return errors.New("this export has several files: name a folder or a .tar.gz with --out")
		}
		_, err := cmd.OutOrStdout().Write(files[0].Data)
		return err
	case strings.HasSuffix(f.out, ".tar.gz") || strings.HasSuffix(f.out, ".tgz"):
		fh, err := os.OpenFile(f.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // the analyst names the export
		if err != nil {
			return err
		}
		top := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(f.out), ".tgz"), ".tar.gz")
		err = publish.WriteTarGz(fh, top, files, time.Now())
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(f.out)
			return err
		}
	default:
		if err := publish.WriteDir(f.out, files); err != nil {
			return err
		}
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "exported %d files to %s\n", len(files), f.out)
	return nil
}

// newRuleImportCmd is `rule import`.
func newRuleImportCmd() *cobra.Command {
	var (
		as             string
		update, asJSON bool
	)
	c := &cobra.Command{
		Use:   "import PATH",
		Short: "Bring rules written elsewhere into prod, one rule per file",
		Long: `Import the rules of PATH, a .yar or .yara file or a folder of them, into
rulesets/prod. Each rule becomes a file of its own under prod/NAME/ (NAME
is PATH's name, or --as), without import lines: the prelude supplies them.
Prod must compile with them, and they are committed once. From then on they
are rules like any other: listed on the Rules page, edited, tested, switched
off and removed one at a time. PATH is only read.

A rule prod cannot take is written to rulesets/drafts/NAME/ with the reason
as its first line: one that uses a module that is not approved or not in the
prelude, a global rule, a rule YARA-X refuses, and a rule that names one of
those. A rule prod already has under the same name is left alone unless its
text is the same (nothing to do) or --update is given (it is replaced).

The new rules are not indexed: ` + "`corpus reindex`" + ` gives them their counts.`,
		Args: cobra.ExactArgs(1),
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		h, closeFn, err := publishHome(cmd, 0, 0)
		if err != nil {
			return err
		}
		defer closeFn()
		rep, err := h.Import(cmd.Context(), publish.ImportRequest{Path: args[0], As: as, Update: update})
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSON(cmd.OutOrStdout(), rep)
		}
		w := cmd.OutOrStdout()
		fmt.Fprintln(w, rep.Summary())
		if rep.Commit != "" {
			fmt.Fprintf(w, "  commit %s\n", rep.Commit)
		}
		for _, r := range rep.Drafts {
			fmt.Fprintf(w, "  draft    %s: %s\n", r.Rule, r.Why)
		}
		for _, r := range rep.Skipped {
			fmt.Fprintf(w, "  skipped  %s: %s\n", r.Rule, r.Why)
		}
		for _, n := range rep.Notes {
			fmt.Fprintf(w, "  note     %s\n", n)
		}
		if len(rep.Imported)+len(rep.Updated) > 0 {
			fmt.Fprintln(w, "  not indexed yet: `staticbench corpus reindex` gives the new rules their counts")
		}
		return nil
	}
	c.Flags().StringVar(&as, "as", "", "the folder in prod the rules go into (default: PATH's name)")
	c.Flags().BoolVar(&update, "update", false, "replace a published rule of the same name whose text differs")
	c.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return c
}
