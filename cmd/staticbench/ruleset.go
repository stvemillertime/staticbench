package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"staticbench/internal/rulesets"
)

func newRulesetCmd() *cobra.Command {
	c := &cobra.Command{Use: "ruleset", Short: "Compile and index YARA-X rule sets"}
	c.AddCommand(newRulesetCompileCmd())
	return c
}

func newRulesetCompileCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "compile",
		Short: "Compile rule sets against the prelude (cached) and sync the index's rule tables",
		Long: `Compile prod, the rule set, and the drafts under <home>/rulesets, each into
its own YARA-X namespace, with prod/_global/prelude.yar ahead of the rules.
Import lines in rule files are stripped with a note. A set that imports or
uses a module that is not approved (console, vt, ...) is rejected, with the
file and line. Compiled rules are cached
by sha256 of the sources and the YARA-X version. The index's ruleset and rule
tables are then synced; postings change only on corpus reindex.

The prod rule set is created as a git repo holding the default prelude on
first use.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			paths, db, err := openHome(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			res, err := rulesets.CompileAndSync(ctx, db, paths.Rulesets, paths.Compiled)
			if err != nil && !errors.Is(err, rulesets.ErrCompileFailed) {
				return err
			}
			var perr error
			if asJSON {
				perr = writeJSON(cmd.OutOrStdout(), res)
			} else {
				perr = printCompile(cmd.OutOrStdout(), res)
			}
			return errors.Join(err, perr)
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	return c
}

func printCompile(w io.Writer, res rulesets.BuildResult) error {
	var b strings.Builder
	if res.Prod.RepoCreated {
		fmt.Fprintf(&b, "created the prod rule set repo at %s\n", res.Prod.Dir)
	}
	if res.Prod.WrotePrelude {
		fmt.Fprintf(&b, "wrote and committed the default prelude (%s)\n", rulesets.PreludeRel)
	}
	for _, r := range res.Rulesets {
		if len(r.Errors) > 0 {
			fmt.Fprintf(&b, "%s: compile failed, %d error(s)\n", r.Name, len(r.Errors))
		} else {
			how := fmt.Sprintf("compiled in %.0f ms", r.ElapsedMS)
			if r.Cached {
				how = fmt.Sprintf("cache hit in %.0f ms", r.ElapsedMS)
			}
			s := r.Sync
			fmt.Fprintf(&b, "%s (%s): %s, %d private, in %s; %s [%.12s]; index +%d ~%d -%d =%d\n",
				r.Name, r.Role, nOf(r.Rules, "rule"), r.Private, nOf(r.Files, "file"), how, r.CompiledHash,
				len(s.Added), len(s.Changed), len(s.Deleted), s.Unchanged)
		}
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "  note: %s\n", n)
		}
		for _, d := range r.Warnings {
			fmt.Fprintf(&b, "  warning: %s\n", d)
		}
		for _, d := range r.Errors {
			fmt.Fprintf(&b, "  error: %s\n", d)
		}
		if r.Sync != nil && r.Sync.OrphanPosted > 0 {
			fmt.Fprintf(&b, "  %d deleted rule(s) still have postings; corpus reindex drops them\n", r.Sync.OrphanPosted)
		}
	}
	if len(res.Rulesets) == 0 {
		b.WriteString("no rule sets\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
