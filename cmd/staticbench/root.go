package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/index"
	"staticbench/internal/termsafe"
	"staticbench/internal/usererr"
)

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "staticbench",
		Short:         "Static malware triage and YARA-X rule writing",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	// "staticbench" alone is "staticbench open" with no file: the TUI on
	// the empty workbench.
	open := newOpenCmd()
	root.Args = cobra.NoArgs
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		open.SetContext(cmd.Context())
		open.SetOut(cmd.OutOrStdout())
		open.SetErr(cmd.ErrOrStderr())
		return open.RunE(open, nil)
	}
	root.AddCommand(newCorpusCmd(), newChaffCmd(), newRulesetCmd(), open,
		newEvidenceCmd(), newTriageCmd(), newQueueCmd(), newPrevalenceCmd(), newPivotCmd(), newRuleCmd(), newThemeCmd(), newKeysCmd(), newPluginCmd(), newLLMCmd(), newCacheCmd(), newIndexCmd(), newStorageCmd(), newVersionCmd(), newDoctorCmd(), newWorkerCmd())
	root.PersistentFlags().BoolVar(&verbose, "verbose", false, "after an error's sentence, print the Go error it came from")
	root.PersistentFlags().BoolVar(&rawOutput, "raw", false, "write a sample's text as it is, controls and all, not escaped (for a program that reads the bytes; never for a terminal)")
	sentences(root)
	return root
}

// verbose is --verbose: main prints the Go error under the sentence.
var verbose bool

// rawOutput is --raw: the CLI's output is not escaped (cliWriter).
var rawOutput bool

// sentences makes every command's error a sentence with a next step
// where its cause is a common one (internal/usererr): a
// missing file, a folder given for a file, an unknown corpus.
func sentences(c *cobra.Command) {
	if run := c.RunE; run != nil {
		c.RunE = func(cmd *cobra.Command, args []string) error {
			applyMemoryLimit()
			err := run(cmd, args)
			if err == nil {
				return nil
			}
			h := usererr.Hints{}
			h.Home, _ = config.Home()
			if errors.Is(err, index.ErrNotFound) {
				h.Corpora = corpusNames(cmd.Context())
			}
			return usererr.WrapWith(err, h)
		}
	}
	for _, sub := range c.Commands() {
		sentences(sub)
	}
}

// corpusNames are the home's corpora, for the sentence about one that
// is not there; none when the index cannot be read.
func corpusNames(ctx context.Context) []string {
	paths, err := config.Load()
	if err != nil {
		return nil
	}
	if _, err := os.Stat(paths.Index); err != nil {
		return nil
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		return nil
	}
	defer func() { _ = db.Close() }()
	cs, err := db.Corpora(ctx)
	if err != nil {
		return nil
	}
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.Name
	}
	return names
}

// openHome resolves the staticbench home, creates its directories and opens
// (migrating) index.db.
func openHome(ctx context.Context) (config.Paths, *index.DB, error) {
	paths, err := config.Load()
	if err != nil {
		return paths, nil, err
	}
	if err := paths.Ensure(); err != nil {
		return paths, nil, err
	}
	// An index from an older staticbench is upgraded when it is opened,
	// after a backup copy of the whole file: say so first, since for an
	// index of several GB that is minutes with nothing on screen.
	if from, to, size, ok := index.PendingUpgrade(ctx, paths.Index); ok {
		fmt.Fprintf(os.Stderr, "staticbench: upgrading the index (schema %d to %d). It is backed up first (%.1f GB) and compacted after, which can take a few minutes (3 for 8 GB)…\n",
			from, to, float64(size)/(1<<30))
	}
	db, err := index.Open(ctx, paths.Index)
	return paths, db, err
}

// writeJSON writes v as indented JSON, its controls escaped (termsafe.JSON).
func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(termsafe.JSON(b), '\n'))
	return err
}

// writeJSONLine writes v as one line of JSON, its controls escaped: one
// document per line.
func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(termsafe.JSON(b), '\n'))
	return err
}
