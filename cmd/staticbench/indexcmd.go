package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/index"
)

// newIndexCmd is `staticbench index`: index.db itself, its size, its
// compaction and the backups migrations leave.
func newIndexCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "index", Short: "index.db: its size, compacting it, its backups, and re-sniffing its formats"}
	var asJSON bool

	status := &cobra.Command{
		Use:   "status",
		Short: "Show index.db's size, its free pages and the backups beside it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, db, err := openHome(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			st, err := db.Stats(cmd.Context())
			if err != nil {
				return err
			}
			bs, err := index.Backups(paths.Index)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), map[string]any{"index": st, "backups": bs})
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%s  %s, %.1f%% free pages (%s)", st.Path, index.GiB(st.Bytes), 100*st.FreeShare(), index.GiB(st.FreePages*st.PageSize))
			if st.WALBytes > 0 {
				fmt.Fprintf(out, ", WAL %s", index.GiB(st.WALBytes))
			}
			fmt.Fprintln(out)
			if st.FreeShare() > 0.10 {
				fmt.Fprintln(out, "  over 10% of its pages are free: staticbench index compact gives them back")
			}
			printBackups(cmd, bs)
			return nil
		},
	}
	status.Flags().BoolVar(&asJSON, "json", false, "print JSON")

	compact := &cobra.Command{
		Use:   "compact",
		Short: "Rewrite index.db without its free pages (VACUUM)",
		Long: `compact rewrites index.db without its free pages and with its tables in
order, which also makes cold pivots on common keys faster. It needs free
disk of up to twice the file, and says so first. Another staticbench
writing to the index waits until it is done; one reading goes on.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, db, err := openHome(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			st, err := db.Stats(cmd.Context())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "compacting %s (%s; needs up to %s free, %s free now)…\n",
				st.Path, index.GiB(st.Bytes), index.GiB(st.CompactNeeds()), index.GiB(st.DiskFree))
			start := time.Now()
			before, after, err := db.Compact(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), map[string]any{"before": before, "after": after, "seconds": time.Since(start).Seconds()})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "compacted %s → %s in %s\n", index.GiB(before.Bytes), index.GiB(after.Bytes), time.Since(start).Round(time.Second))
			return nil
		},
	}
	compact.Flags().BoolVar(&asJSON, "json", false, "print JSON")

	backups := &cobra.Command{
		Use:   "backups",
		Short: "List the copies of index.db that upgrades made",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			bs, err := index.Backups(paths.Index)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), bs)
			}
			printBackups(cmd, bs)
			return nil
		},
	}
	backups.Flags().BoolVar(&asJSON, "json", false, "print JSON")

	remove := &cobra.Command{
		Use:   "remove-backup <name>",
		Short: "Delete one backup of index.db, named as `index backups` lists it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			b, err := index.RemoveBackup(paths.Index, args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed %s (%s, schema %d, made %s)\n", b.Name, index.GiB(b.Bytes), b.Version, b.Made.Local().Format("2006-01-02 15:04"))
			return nil
		},
	}
	cmd.AddCommand(status, compact, backups, remove, newIndexResniffCmd())
	return cmd
}

func printBackups(cmd *cobra.Command, bs []index.Backup) {
	out := cmd.OutOrStdout()
	if len(bs) == 0 {
		fmt.Fprintln(out, "no backups")
		return
	}
	for _, b := range bs {
		fmt.Fprintf(out, "backup %s  %s, schema %d, made %s  (staticbench index remove-backup %s)\n",
			b.Name, index.GiB(b.Bytes), b.Version, b.Made.Local().Format("2006-01-02 15:04"), b.Name)
	}
}
