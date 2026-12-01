package main

import (
	"fmt"
	"os/exec"
	"runtime/debug"

	"github.com/spf13/cobra"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/index"
)

// buildInfo says which build a binary is: its YARA-X library and where
// module outputs come from, its index schema.
type buildInfo struct {
	Revision      string `json:"revision,omitempty"`
	Modified      bool   `json:"modified,omitempty"`
	GoVersion     string `json:"go"`
	YaraX         string `json:"yara_x"`
	ModuleOutputs string `json:"module_outputs"` // "capi" (the fork) or "yr dump"
	Fork          bool   `json:"fork"`
	YrDump        string `json:"yr,omitempty"` // the yr on PATH, for the stock build
	Schema        int    `json:"index_schema"`
}

func currentBuild() buildInfo {
	b := buildInfo{YaraX: yarax.Version, Fork: yarax.ForkBuild, ModuleOutputs: "yr dump", Schema: index.SchemaVersion()}
	if b.Fork {
		b.ModuleOutputs = "capi"
	} else if p, err := exec.LookPath("yr"); err == nil {
		b.YrDump = p
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		b.GoVersion = bi.GoVersion
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				b.Revision = s.Value
			case "vcs.modified":
				b.Modified = s.Value == "true"
			}
		}
	}
	return b
}

func newVersionCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "version",
		Short: "Say which build this is: its revision, its YARA-X library and where module outputs come from",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b := currentBuild()
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), b)
			}
			out := cmd.OutOrStdout()
			rev := b.Revision
			if len(rev) > 12 {
				rev = rev[:12]
			}
			if b.Modified {
				rev += " (modified)"
			}
			if rev == "" {
				rev = "unknown revision"
			}
			fmt.Fprintf(out, "staticbench %s, %s, index schema %d\n", rev, b.GoVersion, b.Schema)
			if b.Fork {
				fmt.Fprintf(out, "YARA-X %s, the C API fork (yrx_fork): module outputs by one C call per scan\n", b.YaraX)
			} else {
				where := "yr not on PATH"
				if b.YrDump != "" {
					where = b.YrDump
				}
				fmt.Fprintf(out, "YARA-X %s, stock: module outputs by a yr dump process per file (%s)\n", b.YaraX, where)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}
