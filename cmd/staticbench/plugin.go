package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/llm/assist"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/xform"
)

// newPluginCmd is "staticbench plugin":
// the installed plugins, a check of one, and a
// new one to start from.
func newPluginCmd() *cobra.Command {
	c := &cobra.Command{Use: "plugin", Short: "List the installed plugins, check one, or start a new one",
		Long: `A plugin is a folder in <home>/plugins with a plugin.toml: a program of
your own (or somebody's) that adds a view, an engine or a transform and
talks to staticbench in JSON-RPC over its standard input and output.
docs/PLUGINS.md has the manifest, the protocol and the limits.

A plugin is started only after it is switched on, on the Settings screen
of the app. "plugin check" reads a plugin's folder and, for one that is
on (or with --run), starts it to see whether it answers.`}
	c.AddCommand(newPluginListCmd(), newPluginCheckCmd(), newPluginNewCmd(), newPluginDraftsCmd(), newPluginInstallDraftCmd())
	return c
}

// pluginHome is the plugins folder and the names switched on in ui.toml.
// wasmCache is where compiled wasm modules are kept between runs; ""
// when there is no home.
func wasmCache(paths config.Paths) string {
	if paths.Cache == "" {
		return ""
	}
	return filepath.Join(paths.Cache, "wasm")
}

// pluginsOn are the manifests of the plugins that are installed,
// usable and switched on.
func pluginsOn(list []plugin.Entry, on []string) []*plugin.Manifest {
	var out []*plugin.Manifest
	for _, e := range list {
		if e.Err == nil && slices.Contains(on, e.Name) {
			out = append(out, e.Manifest)
		}
	}
	return out
}

func pluginHome() (config.Paths, []string, error) {
	paths, err := config.Load()
	if err != nil {
		return paths, nil, err
	}
	ui, err := config.ReadUI(paths.UIPath())
	if err != nil {
		return paths, nil, err
	}
	return paths, ui.Plugins, nil
}

func newPluginListCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "list",
		Short: "List the plugins in <home>/plugins and whether each is switched on",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, on, err := pluginHome()
			if err != nil {
				return err
			}
			type row struct {
				Name    string `json:"name"`
				Version string `json:"version,omitempty"`
				Kind    string `json:"kind,omitempty"`
				Runtime string `json:"runtime,omitempty"`
				On      bool   `json:"on"`
				About   string `json:"about,omitempty"`
				Dir     string `json:"dir"`
				Error   string `json:"error,omitempty"`
			}
			rows := []row{}
			for _, e := range plugin.List(paths.Plugins) {
				r := row{Name: e.Name, Dir: e.Dir}
				if e.Err != nil {
					r.Error = e.Err.Error()
				} else {
					m := e.Manifest
					r.Version, r.Kind, r.Runtime, r.About, r.On = m.Version, string(m.Kind), string(m.Runtime), m.About, slices.Contains(on, e.Name)
				}
				rows = append(rows, r)
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), rows)
			}
			w := cmd.OutOrStdout()
			for _, r := range rows {
				if r.Error != "" {
					fmt.Fprintf(w, "%-20s cannot be used: %s\n", r.Name, r.Error)
					continue
				}
				state := "off"
				if r.On {
					state = "on"
				}
				fmt.Fprintf(w, "%-20s %-9s %-10s %-5s %-4s %s\n", r.Name, r.Version, r.Kind, r.Runtime, state, r.About)
			}
			if len(rows) == 0 {
				fmt.Fprintln(w, "no plugins installed")
			}
			fmt.Fprintf(w, "\nplugins are folders in %s; one is switched on or off on the Settings screen\n", paths.Plugins)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func newPluginCheckCmd() *cobra.Command {
	var run bool
	c := &cobra.Command{
		Use:   "check <name | folder>",
		Short: "Read a plugin's folder and say what is wrong with it; start it if it is on, or with --run",
		Long: `Check an installed plugin by name, or any plugin folder by its path (one
with a / in it, such as ./my-view): the plugin.toml, the program it names
and the limits it asks for.

A wasm transform's module is read and compiled, which runs none of it.
A program that is switched on is then started: staticbench shakes hands
with it and stops it, and prints what it answered or how it went wrong
(no answer in time, it exited, a message over the limit, output that is
not JSON-RPC). A plugin that is off is not started unless --run is
given: starting it runs its program. No sample is given to it either way.

The exit status is 1 when anything is wrong.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, on, err := pluginHome()
			if err != nil {
				return err
			}
			dir, installed := filepath.Join(paths.Plugins, args[0]), true
			if strings.ContainsAny(args[0], `/\`) || args[0] == "." {
				dir, installed = args[0], false
			} else if !plugin.ValidName(args[0]) {
				return fmt.Errorf("plugin: %q is not a plugin's name (lower-case letters, digits, - and _); a folder is given with a / in it, such as ./%s", args[0], args[0])
			}
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				if installed {
					return fmt.Errorf("plugin: no plugin %s: there is no folder %s", args[0], dir)
				}
				return fmt.Errorf("plugin: %s is not a folder", dir)
			}
			m, err := plugin.Load(dir)
			if err != nil {
				return fmt.Errorf("plugin: %s: %w", dir, err)
			}
			w := cmd.OutOrStdout()
			isOn := installed && slices.Contains(on, m.Name)
			fmt.Fprintf(w, "%s %s  (%s, %s)\n", m.Name, m.Version, m.Kind, m.Runtime)
			if m.About != "" {
				fmt.Fprintf(w, "  %s\n", m.About)
			}
			fmt.Fprintf(w, "  folder       %s\n", m.Dir)
			fmt.Fprintf(w, "  plugin.toml  ok\n")
			fmt.Fprintf(w, "  entry        %s\n", m.Entry)
			capNote := ""
			if !plugin.MemoryCapped {
				capNote = " (memory is not measured on this system, so only the time is held)"
			}
			fmt.Fprintf(w, "  limits       %d MB of memory, %s for one call%s\n", m.Limits.MemoryMB, m.Limits.Timeout(), capNote)
			switch {
			case !installed:
				fmt.Fprintf(w, "  installed    no: it is listed once the folder is %s\n", filepath.Join(paths.Plugins, m.Name))
			case isOn:
				fmt.Fprintln(w, "  switched on  yes")
			default:
				fmt.Fprintln(w, "  switched on  no (the Settings screen switches it on)")
			}
			if m.Kind == plugin.Transform {
				sp := xform.Spec(m)
				fmt.Fprintf(w, "  in a recipe  %s\n", sp.Usage())
			}
			if m.Kind == plugin.View {
				fmt.Fprintf(w, "  tab          %s, in Analysis (g Y shows it)\n", m.TabTitle())
				if len(m.View.Follows) > 0 {
					fmt.Fprintf(w, "  drawn again  when the %s moves\n", strings.Join(m.View.Follows, " or the "))
				}
				fmt.Fprintf(w, "  explains     %d of its words (plugin.toml's [[glossary]])\n", len(m.Glossary))
			}
			if m.Kind == plugin.Engine {
				fmt.Fprintf(w, "  evidence     %s<path>=<value>\n", plugin.KeyPrefix(m.Name))
				fmt.Fprintf(w, "  analyzes     %s\n", coversText(m.Engine))
				fmt.Fprintf(w, "  indexed by   staticbench corpus analyze --engine %s\n", plugin.Source(m.Name))
			}
			switch {
			case m.Runtime == plugin.WASM:
				// Compiling a module runs none of it, so it is not held to
				// the switch.
				ui, _ := config.ReadUI(paths.UIPath()) // its wasm memory cap; none is the default
				xf := xform.New(xform.Options{CacheDir: wasmCache(paths), WASMMemoryMB: ui.WASMMemoryMB})
				defer xf.Close()
				res, err := xf.Check(cmd.Context(), m)
				if err != nil {
					fmt.Fprintln(w, "  module       failed")
					return err
				}
				fmt.Fprintf(w, "  module       loads: a WASI command, compiled in %d ms (nothing of it was run)\n", res.Took.Round(time.Millisecond).Milliseconds())
				return nil
			case !isOn && !run:
				fmt.Fprintln(w, "  handshake    not run: the plugin is not switched on; --run starts its program for this check")
				return nil
			}
			res, err := plugin.Check(cmd.Context(), m, plugin.Options{})
			if err != nil {
				fmt.Fprintln(w, "  handshake    failed")
				return err
			}
			fmt.Fprintf(w, "  handshake    answers: api %s, %s %s, in %d ms\n", res.Hello.API, res.Hello.Name, res.Hello.Version, res.Took.Round(time.Millisecond).Milliseconds())
			return nil
		},
	}
	c.Flags().BoolVar(&run, "run", false, "start the plugin's program for the handshake even if it is not switched on")
	return c
}

func newPluginNewCmd() *cobra.Command {
	var into string
	var asWASM bool
	c := &cobra.Command{
		Use:   "new <view | engine | transform> [name]",
		Short: "Write a new Go plugin to start from: plugin.toml, main.go with the JSON-RPC boilerplate, go.mod",
		Long: `Write a plugin's folder: a plugin.toml, a main.go that shakes hands and
has the JSON-RPC 2.0 plumbing (standard library only), and a go.mod.

A view's main.go answers view.render and view.event (it draws a hex dump
of the start of the file, each offset a jump, until you write yours). An engine's main.go answers engine.analyze (it emits one evidence, the
file's first four bytes, until you write yours). A transform's main.go
answers transform.apply (it XORs with a key until you write yours), and
with --wasm it is a WASI command instead, built
with GOOS=wasip1 GOARCH=wasm: the input on standard input, the output on
standard output, and no file system or network.

The folder is <home>/plugins/<name>, so the plugin is installed where it
is written; --dir DIR writes DIR/<name> instead. An existing folder is
never written into. The name defaults to my-<kind>.

Go is one choice: any program that reads and writes JSON-RPC 2.0, one
message per line, on its standard input and output is a plugin
(docs/PLUGINS.md).`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := plugin.Kind(args[0])
			if !slices.Contains(plugin.Kinds(), kind) {
				return fmt.Errorf("plugin: %q is not a kind of plugin: view, engine or transform", args[0])
			}
			name := "my-" + args[0]
			if len(args) == 2 {
				name = args[1]
			}
			if !plugin.ValidName(name) {
				return fmt.Errorf("plugin: %q: a plugin's name is lower-case letters, digits, - and _ (32 at most)", name)
			}
			parent := into
			if parent == "" {
				paths, err := config.Load()
				if err != nil {
					return err
				}
				parent = paths.Plugins
				if err := os.MkdirAll(parent, 0o700); err != nil {
					return err
				}
			} else if st, err := os.Stat(parent); err != nil || !st.IsDir() {
				return fmt.Errorf("plugin: --dir %s is not a folder", parent)
			}
			dir, err := filepath.Abs(filepath.Join(parent, name))
			if err != nil {
				return err
			}
			rt := plugin.Exec
			if asWASM {
				rt = plugin.WASM
			}
			files, err := plugin.Scaffold(dir, kind, rt)
			if err != nil {
				return errors.New("plugin: " + err.Error())
			}
			w := cmd.OutOrStdout()
			for _, f := range files {
				fmt.Fprintln(w, "wrote", f)
			}
			check := name
			if into != "" {
				check = dir + string(filepath.Separator)
			}
			if asWASM {
				fmt.Fprintf(w, "\nbuild the module and see that it loads:\n  cd %s && GOOS=wasip1 GOARCH=wasm go build -o %s.wasm && staticbench plugin check %s\n", dir, name, check)
			} else {
				fmt.Fprintf(w, "\nbuild it and see that it answers:\n  cd %s && go build && staticbench plugin check %s --run\n", dir, check)
			}
			if kind == plugin.Transform && into == "" {
				fmt.Fprintf(w, "once it is on it is a step in a recipe (g X on a selection): plugin.%s(key=0x41)\n", name)
			}
			if into == "" {
				fmt.Fprintln(w, "then switch it on in the app: Settings (,), PLUGINS, Enter on its row")
			}
			return nil
		},
	}
	c.Flags().StringVar(&into, "dir", "", "write DIR/<name> instead of <home>/plugins/<name>")
	c.Flags().BoolVar(&asWASM, "wasm", false, "a transform as a WebAssembly module (a WASI command) instead of a program")
	return c
}

// coversText says which files an engine plugin is asked to analyze.
func coversText(c plugin.Covers) string {
	switch {
	case len(c.Formats) == 0 && len(c.Archs) == 0:
		return "every file"
	case len(c.Archs) == 0:
		return strings.Join(c.Formats, ", ") + " files"
	case len(c.Formats) == 0:
		return strings.Join(c.Archs, ", ") + " files of any format"
	}
	return strings.Join(c.Formats, ", ") + " files for " + strings.Join(c.Archs, ", ")
}

// The agent's plugin drafts: plugins/_drafts/<name>/, which
// discovery skips. They are listed, and one is installed (moved into
// plugins/, off); staticbench never builds or starts a draft.

func newPluginDraftsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "drafts",
		Short: "List the plugins the LLM agent drafted (plugins/_drafts): not installed, never built or started by staticbench",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, _, err := pluginHome()
			if err != nil {
				return err
			}
			dir := filepath.Join(paths.Plugins, assist.DraftsDir)
			w := cmd.OutOrStdout()
			ds := assist.Drafts(dir)
			for _, d := range ds {
				if d.Err != nil {
					fmt.Fprintf(w, "%-20s %d files, plugin.toml: %v\n", d.Name, d.Files, d.Err)
					continue
				}
				fmt.Fprintf(w, "%-20s %-10s %d files  %s\n", d.Name, d.Kind, d.Files, d.Dir)
			}
			if len(ds) == 0 {
				fmt.Fprintln(w, "no plugin drafts")
			}
			fmt.Fprintf(w, "\ndrafts are in %s; read one, build it, then: staticbench plugin install-draft <name>\n", dir)
			return nil
		},
	}
}

func newPluginInstallDraftCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install-draft <name>",
		Short: "Install a plugin the LLM agent drafted: move plugins/_drafts/<name> into plugins/, switched off",
		Long: `Moves the draft's folder into the plugins folder, where it is listed on
the Settings screen, off. Nothing is built or started: build it yourself
(go build in its folder), check it (staticbench plugin check <name> --run)
and switch it on in Settings. If ui.toml has the name switched on from an
earlier plugin, it is switched off first.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, on, err := pluginHome()
			if err != nil {
				return err
			}
			name := args[0]
			if slices.Contains(on, name) {
				ui, err := config.ReadUI(paths.UIPath())
				if err != nil {
					return err
				}
				ui.Plugins = slices.DeleteFunc(ui.Plugins, func(n string) bool { return n == name })
				if err := config.WriteUI(paths.UIPath(), ui); err != nil {
					return err
				}
			}
			dst, err := assist.Install(filepath.Join(paths.Plugins, assist.DraftsDir), paths.Plugins, name)
			if err != nil {
				return fmt.Errorf("plugin: %w", err)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "installed %s, off\n", dst)
			fmt.Fprintf(w, "build it and see that it answers:\n  cd %s && go build && staticbench plugin check %s --run\nthen switch it on in Settings (,), PLUGINS\n", dst, name)
			return nil
		},
	}
}
