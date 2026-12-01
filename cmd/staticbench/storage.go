package main

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/index"
	"staticbench/internal/storage"
)

// newStorageCmd is `staticbench storage`: what
// each store of the home takes on disk, as Settings' STORAGE draws it.
// index.db is opened read-only (an index that needs an upgrade is only
// stat'ed); nothing is written.
func newStorageCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "storage",
		Short: "What each store of the home takes on disk: the index, its backups, the sample store, the cache, chaff (read-only)",
		Long: `storage prints the size of each store in the home, as Settings' STORAGE
section shows it: index.db (its free pages and WAL), the backups upgrades
left beside it, the sample store, the result cache (its packs against
ui.toml's cache_cap_mb, and the rest of cache/), the chaff builds, and
everything else. Sizes are the blocks taken on disk, as du counts them.

What can be done about them: staticbench index compact, index
remove-backup <name>, cache prune (or Settings → Storage).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			paths, err := config.Load()
			if err != nil {
				return err
			}
			ui, err := config.ReadUI(paths.UIPath())
			if err != nil {
				return err
			}
			var db *index.DB
			if _, _, _, pending := index.PendingUpgrade(ctx, paths.Index); !pending {
				if db, err = index.OpenReadOnly(ctx, paths.Index); err == nil {
					defer func() { _ = db.Close() }()
				} else {
					db = nil // no index yet, or one that cannot be read: stat'ed only
				}
			}
			r, err := storage.Measure(ctx, paths, db, ui.CacheCap())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), r)
			}
			printStorage(cmd.OutOrStdout(), r)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func printStorage(out io.Writer, r storage.Report) {
	line := func(name string, b int64, about string) {
		fmt.Fprintf(out, "%-14s %9s  %s\n", name, storage.Human(b), about)
	}
	switch {
	case r.Index.Path == "":
		line("index", 0, "no index.db yet")
	case r.IndexErr != "":
		line("index", r.Index.Bytes, "could not be read: "+r.IndexErr)
	default:
		about := fmt.Sprintf("%s, %.1f%% free pages", r.Index.Path, 100*r.Index.FreeShare())
		if r.Index.WALBytes > 0 {
			about += ", WAL " + index.GiB(r.Index.WALBytes)
		}
		line("index", r.Index.Bytes, about)
	}
	for _, b := range r.Backups {
		line("backup", b.Bytes, fmt.Sprintf("%s, schema %d, made %s (staticbench index remove-backup %s)", b.Name, b.Version, b.Made.Local().Format("2006-01-02 15:04"), b.Name))
	}
	line("sample store", r.Store.Bytes, fmt.Sprintf("%s, %s files", r.Store.Path, commas(r.Store.Files)))
	line("result cache", r.Cache.PackBytes, fmt.Sprintf("%d packs, under a cap of %s (ui.toml cache_cap_mb)", r.Cache.Packs, storage.Human(r.Cache.Cap)))
	line("cache, other", r.Cache.Other(), "compiled rules, wasm builds, the agent's replies, derived lists, stray files in "+r.Cache.Path)
	line("chaff", r.Chaff.Bytes, r.Chaff.Path)
	line("the rest", r.Rest.Bytes, "cases, rule sets, plugins, settings")
	fmt.Fprintf(out, "%-14s %9s  in %s", "total", storage.Human(r.Total()), r.Home)
	if r.DiskFree >= 0 {
		fmt.Fprintf(out, ", %s free on its volume", storage.Human(r.DiskFree))
	}
	fmt.Fprintf(out, " (measured in %s)\n", r.Elapsed.Round(time.Millisecond))
}
