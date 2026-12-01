package main

import (
	"cmp"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
)

// flossFlags are --floss and --floss-timeout (open, triage, evidence,
// queue): given, they win over ui.toml's [floss] for this run.
func flossFlags(c *cobra.Command, o *adapters.FLOSSOptions) {
	c.Flags().StringVar(&o.Binary, "floss", "floss", "FLOSS executable for strings deobfuscation: the one install of this run, over the installs Settings has on (ui.toml [floss])")
	c.Flags().DurationVar(&o.Timeout, "floss-timeout", adapters.DefaultFLOSSTimeout, "time limit for one FLOSS run, over Settings' (ui.toml [floss] timeout)")
}

// flossInstalls are the FLOSS installs a run uses, each a slot of its
// own: floss on PATH and every install ui.toml's
// [floss] names, less the ones switched off, with [floss]'s timeout and
// -L. floss on PATH is optional: when it is not there its row is n/a
// ("not installed"), not a gap. --floss and --floss-timeout win over them when they were given (or
// set to other than their defaults by a caller): --floss is then the one
// install of the run, an executable of the dialect its version says (no
// args template).
func flossInstalls(cmd *cobra.Command, flags adapters.FLOSSOptions, u config.UIFLOSS) []adapters.FLOSSOptions {
	base := adapters.FLOSSOptions{Timeout: u.TimeoutDur(), LargeFile: u.LargeFile}
	if flagGiven(cmd, "floss-timeout") || flags.Timeout > 0 && flags.Timeout != adapters.DefaultFLOSSTimeout {
		base.Timeout = flags.Timeout
	}
	if bin := flossFlag(cmd, flags); bin != "" {
		o := base
		o.Binary = bin
		return []adapters.FLOSSOptions{o}
	}
	var out []adapters.FLOSSOptions
	for _, in := range u.Installs {
		if in.Off {
			continue
		}
		o := base
		o.Name, o.Binary, o.Args = in.Name, in.Path, in.Args
		out = append(out, o)
	}
	if !u.PathOff {
		// "floss" on PATH, named floss: the analyst did not name it, so
		// when it is not there it is not installed (n/a), never a gap
		// that marks every file. An install they named, or --floss, is
		// missed when it is not there.
		o := base
		o.Optional = true
		out = append([]adapters.FLOSSOptions{o}, out...)
	}
	return out
}

// flossTimeout is how long a run's FLOSS installs may take between
// them: the sum of their limits, since with few scheduler workers they
// run one after another and the last must not be cut at the first's.
func flossTimeout(cmd *cobra.Command, flags adapters.FLOSSOptions, u config.UIFLOSS) time.Duration {
	d := time.Duration(0)
	for _, o := range flossInstalls(cmd, flags, u) {
		d += cmp.Or(o.Timeout, adapters.DefaultFLOSSTimeout)
	}
	return cmp.Or(d, adapters.DefaultFLOSSTimeout)
}

// flagGiven is whether cmd has the flag and it was given.
func flagGiven(cmd *cobra.Command, name string) bool {
	return cmd != nil && cmd.Flags().Lookup(name) != nil && cmd.Flags().Changed(name)
}

// flossFlag is --floss when it was given, "" otherwise: Settings says
// that it, not the install picked there, runs this session.
func flossFlag(cmd *cobra.Command, flags adapters.FLOSSOptions) string {
	if flagGiven(cmd, "floss") || flags.Binary != "" && flags.Binary != "floss" {
		return flags.Binary
	}
	return ""
}
