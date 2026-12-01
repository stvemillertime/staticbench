package main

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/usererr"
)

// newCorpusHealthCmd is `staticbench corpus health`:
// the line Settings draws under each corpus, for every corpus or the ones
// named. It opens index.db read-only and stats the store; nothing is
// written.
func newCorpusHealthCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "health [name...]",
		Short: "One health line per corpus: duplicates, shared samples, not analyzed, missing blobs, unparsed (read-only)",
		Long: `health prints one line per corpus (Settings draws the same line under each):

  duplicate paths     walked paths beyond the first that hold the same bytes
  in other corpora    samples another corpus holds too (which ones are listed)
  not analyzed        samples without a finished run of the yara-x or the
                      features slot: the next corpus analyze runs them
  missing from store  samples whose bytes are not in the store, or not at the
                      size the index has
  unparsed            samples no parser of staticbench reads (format unknown):
                      only YARA-X's byte-level evidence

index.db is opened read-only and one store file per sample is stat'ed;
nothing is written.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, err := config.Load()
			if err != nil {
				return err
			}
			if from, to, _, ok := index.PendingUpgrade(ctx, paths.Index); ok {
				return &usererr.Error{Msg: fmt.Sprintf("the index is schema %d and this staticbench reads %d: open the app once (or run any corpus command but health) to upgrade it, then ask again", from, to)}
			}
			db, err := index.OpenReadOnly(ctx, paths.Index)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			r, err := corpus.Health(ctx, db, corpus.ReadStore(paths.Store), corpus.HealthOptions{Slots: analyze.EngineNames})
			if err != nil {
				return err
			}
			if len(args) > 0 {
				var keep []index.CorpusHealth
				for _, name := range args {
					i := slices.IndexFunc(r.Corpora, func(h index.CorpusHealth) bool { return h.Name == name })
					if i < 0 {
						var have []string
						for _, h := range r.Corpora {
							have = append(have, h.Name)
						}
						return &usererr.Error{Msg: "no corpus " + strconv.Quote(name) + ": the corpora are " + strings.Join(have, ", ")}
					}
					keep = append(keep, r.Corpora[i])
				}
				r.Corpora = keep
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			printHealth(cmd.OutOrStdout(), r)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the counts as JSON")
	return c
}

func printHealth(w io.Writer, r corpus.HealthReport) {
	fmt.Fprintf(w, "corpus health: %s samples, %s in more than one corpus, %s missing from the store (counted in %v)\n",
		commas(r.Samples), commas(r.Multi), commas(r.Missing), r.Elapsed.Round(time.Millisecond))
	nameW := 0
	for _, h := range r.Corpora {
		nameW = max(nameW, len(h.Name))
	}
	for _, h := range r.Corpora {
		var parts []string
		for _, p := range h.Parts() {
			parts = append(parts, commas(p.N)+" "+p.Word)
		}
		files := "files"
		if h.Files == 1 {
			files = "file"
		}
		fmt.Fprintf(w, "  %-*s  %s %s · %s\n", nameW, h.Name, commas(h.Files), files, strings.Join(parts, " · "))
		if len(h.SharedWith) > 0 {
			others := make([]string, 0, len(h.SharedWith))
			for name := range h.SharedWith {
				others = append(others, name)
			}
			sort.Strings(others)
			for i, name := range others {
				others[i] = commas(h.SharedWith[name]) + " with " + name
			}
			fmt.Fprintf(w, "  %-*s  shared: %s\n", nameW, "", strings.Join(others, ", "))
		}
	}
}

// commas writes n with thousands separators.
func commas(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
