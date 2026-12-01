package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/format"
	"staticbench/internal/index"
)

// newIndexResniffCmd is `staticbench index resniff`: every stored
// sample's format, arch and bits sniffed again from its bytes, with no
// engine run (analyze.Resniff).
func newIndexResniffCmd() *cobra.Command {
	var dryRun, asJSON bool
	var workers int
	c := &cobra.Command{
		Use:   "resniff",
		Short: "Sniff every stored sample's format again and correct the index (resumable; --dry-run counts only)",
		Long: `resniff reads the first bytes of every stored sample again, names its
format, arch and bits with this build's sniffer, and corrects each sample
row that says otherwise: a PDF ingested before staticbench knew PDFs is
"unknown" until then. No engine runs. A corrected sample loses its runs
of every engine but YARA-X's, so the next corpus analyze reruns them
under the right format; its postings stay until then.

It is resumable: an interrupted run (Ctrl-C) keeps every committed batch
and the next run continues. The end of a complete run records the
sniffer's version (sniffer ` + strconv.Itoa(format.SnifferVersion) + `) in index.db; corpus analyze runs this
first by itself on an index sniffed by an older version.

--dry-run opens index.db read-only, writes nothing, and prints how many
samples would change, per old and new format.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			var db *index.DB
			var store *corpus.Store
			if dryRun {
				paths, err := config.Load()
				if err != nil {
					return err
				}
				if db, err = index.OpenReadOnly(ctx, paths.Index); err != nil {
					return err
				}
				store = corpus.ReadStore(paths.Store)
			} else {
				paths, d, err := openHome(ctx)
				if err != nil {
					return err
				}
				db = d
				if store, err = corpus.OpenStore(paths.Store); err != nil {
					_ = db.Close()
					return err
				}
			}
			defer func() { _ = db.Close() }()
			opts := analyze.ResniffOptions{DryRun: dryRun, Workers: workers}
			if !asJSON {
				errOut := cmd.ErrOrStderr()
				opts.Progress = func(s analyze.ResniffStats) {
					fmt.Fprintf(errOut, "… %d of %d read, %d changed\n", s.Read, s.Samples, s.Changed)
				}
			}
			st, err := analyze.Resniff(ctx, db, store, opts)
			if err != nil && !errors.Is(err, analyze.ErrInterrupted) {
				return err
			}
			if asJSON {
				if jerr := writeJSON(cmd.OutOrStdout(), st); jerr != nil {
					return jerr
				}
			} else {
				printResniff(cmd.OutOrStdout(), st)
			}
			return err
		},
	}
	c.Flags().BoolVar(&dryRun, "dry-run", false, "open index.db read-only and only count what would change")
	c.Flags().IntVar(&workers, "workers", 0, "files read at once (default: one per CPU, at most 8)")
	c.Flags().BoolVar(&asJSON, "json", false, "print the summary as JSON")
	return c
}

// printResniff writes a re-sniff's summary and one line per change of
// format (old → new).
func printResniff(w io.Writer, st analyze.ResniffStats) {
	what := "resniff"
	if st.DryRun {
		what = "resniff dry run"
	}
	state := "finished"
	switch {
	case !st.Finished:
		state = "interrupted, rerun to resume"
	case st.Resumed:
		state = "finished (resumed)"
	}
	verb := "changed"
	if st.DryRun {
		verb = "would change"
	}
	was := "never recorded"
	if st.Was > 0 {
		was = "was " + strconv.Itoa(st.Was)
	}
	fmt.Fprintf(w, "%s (sniffer %d, %s) %s: %d of %d samples read, %d %s, %d missing from the store, in %v\n",
		what, st.Version, was, state, st.Read, st.Samples, st.Changed, verb, st.Missing, st.Elapsed.Round(time.Millisecond))
	for _, t := range st.Transitions {
		note := ""
		if t.From == t.To {
			note = "  (arch or bits)"
		}
		fmt.Fprintf(w, "  %-10s → %-10s %d%s\n", t.From, t.To, t.N, note)
	}
	if st.Changed > 0 && !st.DryRun {
		fmt.Fprintln(w, "  their engines rerun at the next corpus analyze; YARA-X's runs are kept")
	}
}
