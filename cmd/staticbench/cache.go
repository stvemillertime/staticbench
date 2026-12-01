package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/recent"
)

// newCacheCmd is `staticbench cache`: the per-sample result cache.
func newCacheCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "cache", Short: "The per-sample result cache"}
	var dry, asJSON bool
	prune := &cobra.Command{
		Use:   "prune",
		Short: "Remove cached results nobody opens: old-format entries, and samples with no case file and not in recent",
		Long: `prune removes the result cache's entries that only a corpus pass wrote
or that this version cannot read: the old one-file-per-slot folders
(cache/<ab>/<sha256>/), temporary files a crash left, and the packs of
samples with no case file and not in recent.toml. Then the least
recently used packs go until the cache is under its cap (ui.toml's
cache_cap_mb, 2048 MiB when unset; Settings → Storage changes it).
Rule caches (cache/rules) and the agent's (cache/llm) are not touched.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			keep, err := openedSamples(paths)
			if err != nil {
				return err
			}
			ui, err := config.ReadUI(paths.UIPath())
			if err != nil {
				return err
			}
			c := engine.NewResultCache(paths.Cache)
			c.SetCap(ui.CacheCap())
			st, err := c.Prune(func(id evidence.BufferID) bool { return keep[id] }, dry)
			if err != nil {
				return err
			}
			var ev engine.EvictStats
			if !dry {
				if ev, err = c.Evict(c.CapBytes(), nil); err != nil {
					return err
				}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), map[string]any{"dry_run": dry, "prune": st, "evict": ev})
			}
			verb := "removed"
			if dry {
				verb = "would remove"
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%s %d old-format folders (%d files, %s), %d packs of samples nobody opened (%s), %d temporary files\n",
				verb, st.Legacy, st.LegacyFiles, gib(st.LegacyBytes), st.Packs, gib(st.PackBytes), st.Temp)
			if ev.Removed > 0 {
				fmt.Fprintf(out, "removed %d least recently used packs (%s) to stay under %s\n", ev.Removed, gib(ev.RemovedBytes), gib(c.CapBytes()))
			}
			fmt.Fprintf(out, "kept %d packs (%s)\n", st.Kept-ev.Removed, gib(st.KeptBytes-ev.RemovedBytes))
			return nil
		},
	}
	prune.Flags().BoolVar(&dry, "dry-run", false, "count, remove nothing")
	prune.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.AddCommand(prune)
	return cmd
}

// openedSamples are the samples the analyst has opened: a case file's,
// and recent.toml's.
func openedSamples(paths config.Paths) (map[evidence.BufferID]bool, error) {
	keep := map[evidence.BufferID]bool{}
	add := func(h string) {
		var id evidence.BufferID
		if len(h) == 64 {
			if _, err := hex.Decode(id[:], []byte(h)); err == nil {
				keep[id] = true
			}
		}
	}
	ents, err := os.ReadDir(paths.Cases)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, e := range ents {
		if h, ok := strings.CutSuffix(e.Name(), ".case"); ok {
			add(h)
		}
	}
	files, err := recent.Open(paths.Recent).Load()
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		add(f.SHA256)
	}
	return keep, nil
}

func gib(b int64) string { return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30)) }
