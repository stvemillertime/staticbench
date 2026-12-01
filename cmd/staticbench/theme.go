package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/theme"
)

// newThemeCmd is "staticbench theme": the
// themes there are, and a built-in one written out as a file to start a
// theme of your own from.
func newThemeCmd() *cobra.Command {
	c := &cobra.Command{Use: "theme", Short: "List the color themes, or write one out as a file to edit"}
	c.AddCommand(newThemeListCmd(), newThemeExportCmd())
	return c
}

func newThemeListCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List the built-in themes and the theme files in <home>/themes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			type row struct {
				Name  string `json:"name"`
				About string `json:"about,omitempty"`
				File  bool   `json:"file"`
				Error string `json:"error,omitempty"`
			}
			var rows []row
			for _, e := range theme.List(paths.Themes) {
				r := row{Name: e.Name, About: e.About, File: e.File}
				if e.Err != nil {
					r.Error = e.Err.Error()
				}
				rows = append(rows, r)
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rows)
			}
			w := cmd.OutOrStdout()
			for _, r := range rows {
				kind, about := "built in", r.About
				if r.File {
					kind = "file"
				}
				if r.Error != "" {
					about = "cannot be used: " + r.Error
				}
				fmt.Fprintf(w, "%-16s %-8s  %s\n", r.Name, kind, about)
			}
			fmt.Fprintf(w, "\ntheme files are %s\n", filepath.Join(paths.Themes, "<name>.toml"))
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func newThemeExportCmd() *cobra.Command {
	var as string
	c := &cobra.Command{
		Use:   "export <theme>",
		Short: "Print a theme as a theme file, or save it under a new name with --as",
		Long: `Print a theme (built in, or a file) as TOML: every color it sets, by role.

With --as NAME the text is written to <home>/themes/NAME.toml, which makes
NAME a theme: pick it on the Settings screen or with "staticbench open
--theme NAME". Edit the colors you want; a role you delete from the file is
drawn in mocha's color. An existing file is never overwritten.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := config.Load()
			if err != nil {
				return err
			}
			th, err := theme.Load(paths.Themes, args[0])
			if err != nil {
				return err
			}
			th.Name = "" // the file's name is the theme's
			if as != "" && th.About == "" {
				th.About = "from " + args[0]
			}
			text, err := th.TOML()
			if err != nil {
				return err
			}
			if as == "" {
				_, err = cmd.OutOrStdout().Write(text)
				return err
			}
			if theme.IsBuiltin(as) {
				return fmt.Errorf("theme: %q is a built-in theme's name; pick another", as)
			}
			// The text must read back under the new name before it is kept.
			if _, err := theme.Parse(as, text); err != nil {
				return fmt.Errorf("theme: %w", err)
			}
			if !theme.ValidFileName(as) {
				return fmt.Errorf("theme: %q: a theme's name is lower-case letters, digits, - and _ (32 at most)", as)
			}
			if err := os.MkdirAll(paths.Themes, 0o700); err != nil {
				return err
			}
			path := filepath.Join(paths.Themes, as+".toml")
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("theme: %s is already there; it is not overwritten", path)
			}
			if err != nil {
				return err
			}
			if _, err := f.Write(text); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\nedit its colors, then pick %q on the Settings screen (or: staticbench open --theme %s)\n", path, as, as)
			return nil
		},
	}
	c.Flags().StringVar(&as, "as", "", "save as <home>/themes/NAME.toml")
	return c
}
