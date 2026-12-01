package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/tui"
)

// newKeysCmd is "staticbench keys":
// every command's name and keys, which is what config.toml's [keys]
// takes, and what the [keys] that is there did.
func newKeysCmd() *cobra.Command {
	c := &cobra.Command{Use: "keys", Short: "List every command and its keys, as config.toml's [keys] names them"}
	c.AddCommand(newKeysListCmd())
	return c
}

func newKeysListCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "list",
		Short: "Print every command, its keys and what it does",
		Long: `Print every key binding: the command's name, its keys and what it does,
with config.toml's [keys] applied. A binding whose key you changed is
marked "yours", and the lines of [keys] that could not be used are listed
at the end with the reason.

To change a key, name the command under [keys] in config.toml:

  [keys]
  "cart.copy" = "f2"                # one key
  "cart.toggle" = ["c", "ctrl+t"]   # two keys
  "keys.sheet" = []                 # no key
  "diff.step" = { "] d" = "ctrl+j", "[ d" = "ctrl+k" }

A command with several bindings (diff.step: next and previous) is changed
one binding at a time, each named by the key it has in this list. A key is
written as this list writes it: ctrl+w, shift+tab, f2, G; a sequence has
spaces (g t). esc cannot be bound. The file is read when the app starts.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var entries []config.KeyEntry
			cfgPath := "config.toml"
			if paths, err := config.Load(); err == nil {
				cfgPath = paths.Config
				f, _, err := config.ReadFile(paths.Config)
				if err != nil {
					return err
				}
				entries = f.Keys
			}
			app, err := tui.New(tui.Options{Keys: entries})
			if err != nil {
				return err
			}
			type row struct {
				Command string   `json:"command"`
				Keys    []string `json:"keys"`
				Was     []string `json:"was,omitempty"`
				Title   string   `json:"title"`
			}
			type refused struct {
				Entry string `json:"entry"`
				Error string `json:"error"`
			}
			remaps := app.KeyRemaps()
			was := func(id tui.CommandID, keys []string) []string {
				for _, kr := range remaps {
					if kr.Err == "" && kr.Command == id && strings.Join(kr.Now, "\x00") == strings.Join(keys, "\x00") {
						return kr.Was
					}
				}
				return nil
			}
			var rows []row
			for _, c := range app.Registry().All() {
				for _, b := range c.Bindings {
					title := b.Title
					if title == "" {
						title = c.Title
					}
					keys := b.Keys
					if keys == nil {
						keys = []string{}
					}
					rows = append(rows, row{Command: string(c.ID), Keys: keys, Was: was(c.ID, b.Keys), Title: title})
				}
			}
			var bad []refused
			for _, kr := range remaps {
				if kr.Err != "" {
					bad = append(bad, refused{Entry: kr.Entry, Error: kr.Err})
				}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), struct {
					Bindings []row     `json:"bindings"`
					Refused  []refused `json:"refused"`
				}{rows, bad})
			}
			w := cmd.OutOrStdout()
			for _, r := range rows {
				keys := strings.Join(r.Keys, ", ")
				if keys == "" {
					keys = "(none)"
				}
				if r.Was != nil {
					keys += "  (yours; was " + strings.Join(r.Was, ", ") + ")"
				}
				fmt.Fprintf(w, "%-18s %-22s %s\n", r.Command, keys, r.Title)
			}
			for _, b := range bad {
				fmt.Fprintf(w, "\nrefused: [keys] %s: %s", b.Entry, b.Error)
			}
			if len(bad) > 0 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "\nkeys are changed under [keys] in %s (staticbench keys list --help)\n", cfgPath)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}
