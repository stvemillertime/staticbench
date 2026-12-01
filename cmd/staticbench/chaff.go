package main

import (
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/chaff"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
)

func newChaffCmd() *cobra.Command {
	c := &cobra.Command{Use: "chaff", Short: "Build the goodware chaff filter"}
	c.AddCommand(newChaffBuildCmd())
	return c
}

func newChaffBuildCmd() *cobra.Command {
	var (
		corpora   []string
		opts      chaff.BuildOptions
		budget    string
		mem       string
		floor     string
		asJSON    bool
		excludeOS []string
	)
	c := &cobra.Command{
		Use:   "build",
		Short: "Build a new chaff filter from goodware and make it current",
		Long: `Build reads every goodware sample from the store once and writes the exact
string tier, split at T (--exact-min-df): strings in T or more goodware files
keep their counts and OS directories in strings.sst, rarer ones go to the
filter-only rare.fuse. It then writes the n-gram tier (ngram<N>.fuse) and
publishes them with a manifest.toml as a new versioned build under chaff/ in
the home. Older builds are kept.

With --budget, the exact tier must fit in the budget less --ngram-floor:
T is raised until it does (rare.fuse is never thinned). The n-gram tier's
min-df is then raised until it fits in what is left. The manifest records
the requested and final values. Before the budget check, the exact tier's
projected split at several T is printed on stderr.`,
		Example: `  staticbench chaff build --corpus goodware --n 6 --min-df 2 --budget 900MB`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			var err error
			if budget != "" {
				if opts.Budget, err = chaff.ParseSize(budget); err != nil {
					return err
				}
			}
			if mem != "" {
				if opts.MemBudget, err = chaff.ParseSize(mem); err != nil {
					return err
				}
			}
			if opts.NgramFloor, err = chaff.ParseSize(floor); err != nil {
				return err
			}
			if opts.ExactMinDF < 1 {
				return fmt.Errorf("--exact-min-df %d: must be at least 1", opts.ExactMinDF)
			}
			for _, e := range excludeOS {
				for _, o := range strings.Split(e, ",") {
					if o = strings.TrimSpace(o); o != "" {
						opts.ExcludeOS = append(opts.ExcludeOS, o)
					}
				}
			}
			paths, db, err := openHome(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			for _, name := range corpora {
				co, err := db.Corpus(ctx, name)
				if err != nil {
					return err
				}
				if co.Polarity != index.Good {
					return fmt.Errorf("corpus %q is %s, not goodware", name, co.Polarity)
				}
			}
			store, err := corpus.OpenStore(paths.Store)
			if err != nil {
				return err
			}
			sources, err := chaff.Sources(ctx, db, store, corpora...)
			if err != nil {
				return err
			}
			if len(sources) == 0 {
				return errors.New("no goodware samples: ingest a goodware corpus first")
			}
			errOut := cmd.ErrOrStderr()
			if !asJSON {
				start, last := time.Now(), time.Time{}
				opts.Progress = func(done, total int) {
					if now := time.Now(); done == total || now.Sub(last) >= 2*time.Second {
						last = now
						fmt.Fprintf(errOut, "… %d/%d goodware files (%v)\n", done, total, now.Sub(start).Round(time.Second))
					}
				}
			}
			opts.Corpora = corpora
			// Hold the Go heap near --mem; without a limit the GC lets it
			// grow to twice the live data.
			defer debug.SetMemoryLimit(debug.SetMemoryLimit(chaff.MemoryLimit(opts.MemBudget)))
			res, err := chaff.Build(ctx, sources, paths.Chaff, opts)
			if len(res.Stats.ExactSplits) > 0 && !asJSON {
				printExactSplits(errOut, res.Stats.ExactSplits)
			}
			if err != nil {
				return err
			}
			for _, f := range res.Stats.Failed {
				fmt.Fprintf(errOut, "warning: %s: %v\n", f.Source.SHA256, f.Err)
			}
			if len(res.Stats.Overflow) > 0 {
				fmt.Fprintf(errOut, "warning: over %d OS directories; %s share the %q bit\n",
					chaff.MaxOS, strings.Join(res.Stats.Overflow, ", "), chaff.OtherOS)
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res.Manifest)
			}
			printChaffBuild(cmd, res)
			return nil
		},
	}
	f := c.Flags()
	f.StringArrayVar(&corpora, "corpus", nil, "goodware corpus to read (repeatable; default: every goodware corpus)")
	f.IntVar(&opts.N, "n", chaff.DefaultN, "n-gram window length in characters")
	f.IntVar(&opts.MinDF, "min-df", 2, "keep n-grams found in at least this many goodware files")
	f.StringVar(&budget, "budget", "", "size limit for the build, e.g. 900MB; raises T, then min-df, to fit (default: none)")
	f.IntVar(&opts.ExactMinDF, "exact-min-df", chaff.DefaultExactMinDF, "T: strings in fewer goodware files go to rare.fuse, without counts (1: no split)")
	f.StringVar(&floor, "ngram-floor", "300MB", "budget kept for the n-gram tier when fitting the exact tier")
	f.StringArrayVar(&excludeOS, "exclude-os", nil, "OS directory to leave out of the n-gram tier (repeatable or comma-separated)")
	f.IntVar(&opts.Workers, "workers", 0, "extraction workers (default: one per CPU)")
	f.StringVar(&mem, "mem", "", "memory for the build's buffers before they spill to disk (default 1GiB)")
	f.IntVar(&opts.MinLen, "min-len", 0, "minimum string length (default 5)")
	f.BoolVar(&asJSON, "json", false, "print the manifest as JSON")
	return c
}

func printChaffBuild(cmd *cobra.Command, res chaff.Result) {
	w := cmd.OutOrStdout()
	m := res.Manifest
	fmt.Fprintf(w, "chaff build %s (current) → %s\n", res.ID, res.Dir)
	fmt.Fprintf(w, "  goodware: %d files, %.1f MB, %d strings, %d failed; os: %s\n",
		m.Files, float64(m.Bytes)/1e6, m.Strings, m.Failed, strings.Join(m.OS, ", "))
	tNote := fmt.Sprintf("df >= %d", m.Exact.MinDF)
	if m.Exact.MinDF != m.Exact.MinDFRequested {
		tNote += fmt.Sprintf(" (T raised from %d to fit the budget)", m.Exact.MinDFRequested)
	}
	fmt.Fprintf(w, "  %-14s %12d keys  %10s  %s, with counts\n", m.Exact.File, m.Exact.Keys, chaff.FormatSize(m.Exact.Size), tNote)
	if m.Rare.File != "" {
		fmt.Fprintf(w, "  %-14s %12d keys  %10s  df < %d, filter only\n", m.Rare.File, m.Rare.Keys, chaff.FormatSize(m.Rare.Size), m.Rare.Below)
	}
	dfNote := fmt.Sprintf("min-df %d", m.Ngram.MinDF)
	if m.Ngram.MinDF != m.Ngram.MinDFRequested {
		dfNote += fmt.Sprintf(" (raised from %d to fit the budget)", m.Ngram.MinDFRequested)
	}
	fmt.Fprintf(w, "  %-14s %12d keys  %10s  n=%d, %s, %d files\n",
		m.Ngram.File, m.Ngram.Keys, chaff.FormatSize(m.Ngram.Size), m.Ngram.N, dfNote, m.Ngram.Files)
	total := "  total " + chaff.FormatSize(m.Total)
	if m.Budget > 0 {
		total += " of " + chaff.FormatSize(m.Budget)
	}
	fmt.Fprintln(w, total)
}

// printExactSplits prints the exact tier's df histogram as projected
// splits: at each min-df T, the keys that keep
// counts in strings.sst and the ones a filter-only rare.fuse would hold.
func printExactSplits(w io.Writer, splits []chaff.ExactSplit) {
	fmt.Fprintln(w, "exact tier by goodware document frequency (projected split at min-df T):")
	fmt.Fprintf(w, "  %6s %14s %14s %10s %10s %10s\n", "T", "keys df>=T", "keys df<T", "sst", "rare", "total")
	for _, s := range splits {
		fmt.Fprintf(w, "  %6d %14d %14d %10s %10s %10s\n", s.MinDF, s.Common, s.Rare,
			chaff.FormatSize(s.SSTBytes), chaff.FormatSize(s.RareBytes), chaff.FormatSize(s.Total()))
	}
}
