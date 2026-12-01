package main

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/corpus"
	"staticbench/internal/index"
)

func newCorpusCmd() *cobra.Command {
	c := &cobra.Command{Use: "corpus", Short: "Register, ingest and analyze corpora"}
	c.AddCommand(newCorpusAddCmd(), newCorpusIngestCmd(), newCorpusAnalyzeCmd(), newCorpusReindexCmd(), newCorpusRemoveCmd(), newCorpusHealthCmd())
	return c
}

func newCorpusAddCmd() *cobra.Command {
	var polarity string
	c := &cobra.Command{
		Use:   "add <name> <root>",
		Short: "Register a corpus folder (nothing is read until ingest)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, db, err := openHome(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			co, err := corpus.Add(ctx, db, paths, args[0], index.Polarity(polarity), args[1], time.Now())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "corpus %s (%s) → %s\n", co.Name, co.Polarity, co.Root)
			return err
		},
	}
	c.Flags().StringVar(&polarity, "polarity", "", "mal, good or unknown (required)")
	_ = c.MarkFlagRequired("polarity")
	return c
}

func newCorpusIngestCmd() *cobra.Command {
	var opts corpus.Options
	var asJSON bool
	c := &cobra.Command{
		Use:   "ingest <name>",
		Short: "Walk, hash, store and register a corpus's new files (resumable)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, db, err := openHome(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			errOut := cmd.ErrOrStderr()
			opts.Warn = func(s string) { fmt.Fprintln(errOut, "warning:", s) }
			if !asJSON {
				opts.Progress = func(s corpus.Stats) {
					fmt.Fprintf(errOut, "… %d registered, %d skipped, %d errors (%.0f/s)\n",
						s.New+s.Known+s.Dup, s.Skipped, s.Errors, s.Rate())
				}
			}
			// Each file's format is sniffed in a scan worker.
			if wp := batchPool(cmd, readUI(paths), poolSize(opts.Workers, runtime.NumCPU())); wp != nil {
				defer wp.Close()
				opts.Pool = wp
			}
			st, err := corpus.Ingest(ctx, db, paths, args[0], opts)
			if err != nil && !errors.Is(err, corpus.ErrInterrupted) {
				return err
			}
			if asJSON {
				if jerr := writeJSON(cmd.OutOrStdout(), st); jerr != nil {
					return jerr
				}
			} else {
				printIngest(cmd, st)
			}
			return err
		},
	}
	c.Flags().IntVar(&opts.Workers, "workers", 0, "hash workers (default: one per CPU)")
	c.Flags().BoolVar(&opts.DryRun, "dry-run", false, "walk only: count what would be hashed and skipped")
	c.Flags().BoolVar(&asJSON, "json", false, "print the summary as JSON")
	return c
}

func printIngest(cmd *cobra.Command, st corpus.Stats) {
	w := cmd.OutOrStdout()
	if st.DryRun {
		fmt.Fprintf(w, "%s (dry run): %d walked, %d unchanged, %d to hash, %d to skip, %d deleted\n",
			st.Corpus, st.Walked, st.Unchanged, st.ToHash, st.Skipped, st.Deleted)
	} else {
		state := "finished"
		if !st.Finished {
			state = "interrupted, rerun to resume"
		}
		fmt.Fprintf(w, "%s gen %d %s: %d new, %d known from other corpora, %d dup, %d skipped, %d errors, %d unchanged\n",
			st.Corpus, st.Gen, state, st.New, st.Known, st.Dup, st.Skipped, st.Errors, st.Unchanged)
		fmt.Fprintf(w, "stored %d cloned, %d copied; %.1f MB hashed in %v (%.0f samples/s)\n",
			st.Cloned, st.Copied, float64(st.Bytes)/1e6, st.Elapsed.Round(time.Millisecond), st.Rate())
		if st.Deleted > 0 || st.Pruned.Members > 0 {
			fmt.Fprintf(w, "removed: %d deleted paths, %d memberships, %d samples only here (%d store files); %d keys queued for recompute\n",
				st.Deleted, st.Pruned.Members, st.Pruned.Orphans, st.StoreDeleted, st.Pruned.Keys)
		}
	}
	oses := make([]string, 0, len(st.PerOS))
	for os := range st.PerOS {
		oses = append(oses, os)
	}
	sort.Strings(oses)
	for _, os := range oses {
		fmt.Fprintf(w, "  folder %-20s %d\n", os, st.PerOS[os])
	}
	if st.Warnings > 0 {
		fmt.Fprintf(w, "%d warnings (see stderr)\n", st.Warnings)
	}
}

func newCorpusRemoveCmd() *cobra.Command {
	var opts corpus.RemoveOptions
	var yes, asJSON bool
	c := &cobra.Command{
		Use:   "remove <name>",
		Short: "Unregister a corpus: drop its memberships and the samples only it holds (dry run unless --yes)",
		Long: `Unregister a corpus so its name can be added again, for example with a new root.

Its memberships and walked paths are deleted, samples that no other corpus
holds are deleted from the index and the store, and prevalence is recomputed. Files under the
corpus root are never read or touched.

Without --yes this only reports what would be removed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, db, err := openHome(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			opts.DryRun = opts.DryRun || !yes
			st, err := corpus.Remove(ctx, db, paths, args[0], opts)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(w, st)
			}
			verb := "removed"
			if st.DryRun {
				verb = "would remove"
			}
			fmt.Fprintf(w, "%s %s (%s, root %s)\n", verb, st.Corpus, st.Polarity, st.Root)
			fmt.Fprintf(w, "  %d members, %d walked paths\n", st.Members, st.SourceFiles)
			fmt.Fprintf(w, "  %d samples only in this corpus (%.1f MB), %d kept because another corpus holds them\n",
				st.Orphans, float64(st.OrphanBytes)/1e6, st.Shared)
			fmt.Fprintf(w, "  %d postings; prevalence recomputed for %d keys\n", st.Postings, st.Keys)
			switch {
			case st.DryRun && opts.KeepStore:
				fmt.Fprintf(w, "  store files kept (--keep-store)\n")
			case st.DryRun:
				fmt.Fprintf(w, "  %d store files would be deleted\n", st.Orphans)
			case st.StoreKept:
				fmt.Fprintf(w, "  store files kept (--keep-store)\n")
			default:
				fmt.Fprintf(w, "  %d store files deleted, %d already missing\n", st.StoreDeleted, st.StoreMissing)
			}
			for _, e := range st.StoreErrors {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", e)
			}
			if st.Polarity == index.Good && !st.DryRun {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: the current chaff build includes this goodware; rerun `staticbench chaff build`")
			}
			if st.DryRun && !yes {
				fmt.Fprintf(w, "dry run: nothing changed. Rerun with --yes to remove %s.\n", st.Corpus)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&yes, "yes", false, "really remove (without it, only report)")
	c.Flags().BoolVar(&opts.DryRun, "dry-run", false, "only report what would be removed (the default without --yes)")
	c.Flags().BoolVar(&opts.KeepStore, "keep-store", false, "leave the orphaned samples' store files in place")
	c.Flags().BoolVar(&asJSON, "json", false, "print the summary as JSON")
	return c
}
