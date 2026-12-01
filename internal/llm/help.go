package llm

import (
	"fmt"
	"slices"
	"strings"

	"staticbench/docs"
	"staticbench/internal/plugin"
)

// The help tasks. Rule help answers with drafted_rules, recipe help with
// proposed_recipes and plugin help with drafted_plugins; what they draft
// is checked by Agent.Verify (internal/llm/assist). Plugin help is given
// the scaffold of the kind asked for and the parts of docs/PLUGINS.md
// that kind needs, as reference blocks after the packet.

// HelpTasks are the help prompts, by the word the CLI and the TUI use.
var HelpTasks = map[string]string{
	"rule":   PromptRuleHelp,
	"recipe": PromptRecipeHelp,
	"plugin": PromptPluginHelp,
}

// IsHelp says whether task is a help task.
func IsHelp(task string) bool {
	return task == PromptRuleHelp || task == PromptRecipeHelp || task == PromptPluginHelp
}

// pluginSections are the parts of PLUGINS.md every kind needs, then each
// kind's own.
var (
	pluginSections = []string{
		"## Where a plugin lives",
		"## The manifest: plugin.toml",
		"## The wire",
		"## The environment",
		"## The handshake",
		"## Host methods: what a plugin may ask",
		"## What gets a plugin stopped",
	}
	pluginKindSections = map[string][]string{
		"engine":    {"### An engine: `engine.analyze`"},
		"view":      {"### A view: `view.render` and `view.event`"},
		"transform": {"### A transform: `transform.apply`", "### A transform as a WebAssembly module"},
	}
)

// PluginReference is what plugin help is given for kind: the scaffold
// staticbench would write for a plugin of that kind called my-plugin,
// and the parts of docs/PLUGINS.md the kind needs, by label.
func PluginReference(kind string) ([][2]string, error) {
	if kind == "" {
		kind = "engine"
	}
	if !slices.Contains(PluginKinds, kind) {
		return nil, fmt.Errorf("llm: %q is not a plugin kind (%s)", kind, strings.Join(PluginKinds, ", "))
	}
	files, err := plugin.ScaffoldFiles("my-plugin", plugin.Kind(kind), plugin.Exec)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
		out = append(out, [2]string{"scaffold: " + f, string(files[f])})
	}
	for _, h := range append(slices.Clone(pluginSections), pluginKindSections[kind]...) {
		if s := docs.Section(docs.Plugins, h); s != "" {
			out = append(out, [2]string{"docs/PLUGINS.md: " + strings.TrimLeft(h, "# "), s})
		}
	}
	return out, nil
}

// writePluginReference adds the plugin reference after the packet.
func writePluginReference(b *strings.Builder, f *Fence, kind string) {
	if kind == "" {
		kind = "engine"
	}
	ref, err := PluginReference(kind)
	if err != nil {
		fmt.Fprintf(b, "\nHost: no plugin reference: %v\n", err)
		return
	}
	art := "a"
	if kind == "engine" {
		art = "an"
	}
	fmt.Fprintf(b, "\nHost: the analyst wants %s %s plugin. The reference below is the host's own (the scaffold `staticbench plugin new %s my-plugin` writes, and the plugin contract); rename my-plugin to your plugin's name everywhere.\n", art, kind, kind)
	for _, r := range ref {
		b.WriteString(f.Block("reference: "+r[0], r[1]))
		b.WriteString("\n")
	}
}
