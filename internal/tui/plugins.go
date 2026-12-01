package tui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"staticbench/internal/plugin/xform"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/derive/transform"
	"staticbench/internal/plugin"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// Plugins on the Settings screen.
// The installed plugins are the folders in plugins/,
// read off the UI goroutine with the rest of the page. A plugin is
// somebody's program and is handed sample bytes, so it does nothing
// until its row is switched on (ui.toml's plugins); switching one on,
// its [check] and g l start it, shake hands and stop it, in a job,
// and the row says whether it answered or how it went wrong.

// A transform plugin that is on is the recipe step plugin.<name>:
// syncTransforms hands the plugins that are on to
// the runner (SettingsOptions.SetTransforms) whenever the switch or the
// folder changes, and from then on the recipe editor, the saved recipes
// and a derived buffer's lineage use the step as they use a built-in.
// The bytes menu and the palette have one "Transform: …" entry for each,
// which opens the editor with the step typed.

// An engine plugin that is on is an engine slot, plugin.<name>:
// syncTransforms hands the plugins that are on to
// the engine pool too (SettingsOptions.SetEngines), and the next file
// opened is analyzed by it. Its evidence is Evidence like any other:
// rows under FEATURES, prevalence badges once the corpora were analyzed
// with it, pivots. What it does wrong while analyzing is the row under
// FEATURES, the status line and the line under its row here.

// plugState is what the last check of a plugin found.
type plugState struct {
	checking bool
	ok       string
	err      string
}

type pluginCheckedMsg struct {
	Name string
	Res  plugin.CheckResult
	Err  error
}

func pluginCommands() []Command {
	return []Command{{
		ID: "plugins.check", Title: "Plugins: start each plugin that is switched on and say whether it answers",
		Bindings: []Binding{{Keys: []string{"g l"}, Short: "Check the plugins"}},
		Run:      (*App).cmdPluginsCheck, Keep: true,
	}}
}

// setBuild records build as the plugin's approved build, or forgets it
// for "". A switch-on with no build to record (the entry
// could not be read) is approved by its first check (approvedAt).
func (s *settingsState) setBuild(name, build string) {
	b := maps.Clone(s.ui.PluginBuilds)
	if b == nil {
		b = map[string]string{}
	}
	if s.approvedAt == nil {
		s.approvedAt = map[string]bool{}
	}
	delete(s.approvedAt, name)
	if build == "" {
		delete(b, name)
		if s.pluginOn(name) {
			s.approvedAt[name] = true
		}
	} else {
		b[name] = build
	}
	if len(b) == 0 {
		b = nil
	}
	s.ui.PluginBuilds = b
}

// buildLine is the line under a switched-on plugin's row that says which
// build of it was switched on: the build listed, the one
// recorded when it was switched on, and whether they differ. A plugin
// rebuilt since still runs (the development loop): the line says so.
func (s *settingsState) buildLine(e plugin.Entry) (string, theme.Role) {
	rec := s.ui.PluginBuilds[e.Name]
	switch {
	case e.Build == "":
		return "", theme.Dim
	case rec == "":
		return "build: " + shortBuild(e.Build) + " · switched on before builds were recorded: switch it off and on to approve this one", theme.Dim
	case rec != e.Build:
		return "build: rebuilt since it was switched on (" + shortBuild(rec) + ", now " + shortBuild(e.Build) + ") · switch it off and on to approve this one", theme.LintWarning
	}
	return "build: " + shortBuild(e.Build) + ", the one switched on", theme.Dim
}

// stepWASMMemory raises the wasm memory cap to the next step, and from
// the largest back to the smallest.
func (a *App) stepWASMMemory() {
	s := &a.set
	cur := xform.WASMMemoryCap(s.ui.WASMMemoryMB)
	i := slices.Index(xform.WASMMemorySteps, cur)
	next := xform.WASMMemorySteps[(i+1)%len(xform.WASMMemorySteps)]
	s.ui.WASMMemoryMB = next
	if next == xform.DefaultWASMMemoryMB {
		s.ui.WASMMemoryMB = 0
	}
	if f := s.opts.SetWASMMemory; f != nil {
		f(next)
	}
	a.status = fmt.Sprintf("a wasm transform may take at most %d MB of memory now (its plugin.toml's memory_mb, if lower)", next)
	if s.opts.SetWASMMemory == nil {
		a.status += " (after a restart)"
	}
	s.ver++
	a.saveUI()
}

// shortBuild is a build's sha256 as drawn: its first 12 digits.
func shortBuild(h string) string { return h[:min(len(h), 12)] }

// pluginOn reports whether the plugin is switched on.
func (s *settingsState) pluginOn(name string) bool { return slices.Contains(s.ui.Plugins, name) }

// prunePlugins drops the switched-on names that are no longer installed,
// so a folder that comes back under an old name is off until it is
// switched on again. It reports whether anything was dropped.
func (s *settingsState) prunePlugins() bool {
	kept := slices.DeleteFunc(slices.Clone(s.ui.Plugins), func(n string) bool {
		return !slices.ContainsFunc(s.plugins, func(e plugin.Entry) bool { return e.Name == n })
	})
	if len(kept) == len(s.ui.Plugins) {
		return false
	}
	s.ui.Plugins = kept
	return true
}

// syncTransforms tells the runner which plugins are on. It does not
// wait: a plugin that was switched off is stopped in the background.
func (a *App) syncTransforms() {
	s := &a.set
	if s.opts.SetTransforms == nil {
		return
	}
	var on []*plugin.Manifest
	for _, e := range s.plugins {
		if e.Err == nil && s.pluginOn(e.Name) {
			on = append(on, e.Manifest)
		}
	}
	s.opts.SetTransforms(on)
}

// syncEngines tells the engine pool which plugins are on. It does not
// wait. An engine that is on and cannot run (its keys are another's) has
// the reason under its row.
func (a *App) syncEngines() {
	s := &a.set
	if s.opts.SetEngines == nil {
		return
	}
	var on []*plugin.Manifest
	for _, e := range s.plugins {
		if e.Err == nil && s.pluginOn(e.Name) {
			on = append(on, e.Manifest)
		}
	}
	s.notRun = nil
	for _, err := range s.opts.SetEngines(on) {
		s.notRun = append(s.notRun, err.Error())
		a.status = err.Error()
	}
	s.ver++
}

// engineOn reports whether the engine plugin is on and analyzes files:
// there is an engine pool, and the plugin was not refused.
func (a *App) engineOn(e plugin.Entry) bool {
	s := &a.set
	if e.Manifest == nil || e.Manifest.Kind != plugin.Engine || !s.pluginOn(e.Name) || s.opts.SetEngines == nil {
		return false
	}
	return !slices.ContainsFunc(s.notRun, func(why string) bool { return strings.HasPrefix(why, "plugin "+e.Name+" ") })
}

// engineCovers says which files an engine plugin is asked to analyze.
func engineCovers(c plugin.Covers) string {
	switch {
	case len(c.Formats) == 0 && len(c.Archs) == 0:
		return "every file"
	case len(c.Archs) == 0:
		return strings.Join(c.Formats, ", ") + " files"
	case len(c.Formats) == 0:
		return strings.Join(c.Archs, ", ") + " files"
	}
	return strings.Join(c.Formats, ", ") + " files for " + strings.Join(c.Archs, ", ")
}

// pluginEngineFailed is an engine plugin's run that ended in an error:
// the sentence is the status line and the line under the plugin's row.
func (a *App) pluginEngineFailed(slot string, err error) {
	name, ok := strings.CutPrefix(slot, "plugin.")
	if !ok || err == nil || errors.Is(err, context.Canceled) {
		return
	}
	a.status = err.Error()
	if !strings.HasPrefix(a.status, "plugin ") {
		a.status = "plugin " + name + ": " + a.status
	}
	if a.set.pluginOn(name) {
		a.set.plug[name] = plugState{err: a.status}
		a.set.ver++
	}
}

// transformStep is the recipe step of a plugin that is on and whose
// transform is in the table, as the editor's usage line writes it.
func (a *App) transformStep(name string) (*transform.Spec, bool) {
	if !a.set.pluginOn(name) {
		return nil, false
	}
	return transform.Lookup(transform.PluginPrefix + name)
}

// transformLabel is what a plugin transform is called in the menu and
// the palette: the last part of its manifest's ui.menu, with the step's
// name, or the step's name alone.
func (a *App) transformLabel(sp *transform.Spec) string {
	name := strings.TrimPrefix(sp.Name, transform.PluginPrefix)
	if e, ok := a.pluginEntry(name); ok && e.Manifest != nil {
		menu := e.Manifest.UI.Menu
		if i := strings.LastIndex(menu, "/"); i >= 0 {
			menu = menu[i+1:]
		}
		if menu = strings.TrimSpace(menu); menu != "" && menu != name {
			return menu + " (" + sp.Name + ")"
		}
	}
	return sp.Name
}

// pluginTransforms are the plugin transforms a recipe can use now.
func (a *App) pluginTransforms() []*transform.Spec {
	var out []*transform.Spec
	for _, sp := range transform.Plugins() {
		if _, ok := a.transformStep(strings.TrimPrefix(sp.Name, transform.PluginPrefix)); ok {
			out = append(out, sp)
		}
	}
	return out
}

// pluginTransformMenuMax caps the plugin transforms a menu lists; the
// rest are in the palette and in the editor's list of steps.
const pluginTransformMenuMax = 4

// pluginTransformMenu is the bytes and Structure menus' plugin
// transforms: each opens the recipe editor with its step typed.
func (a *App) pluginTransformMenu() []menuSpec {
	if a.sampleTab == nil || a.buf == nil {
		return nil
	}
	var out []menuSpec
	for i, sp := range a.pluginTransforms() {
		if i == pluginTransformMenuMax {
			break
		}
		out = append(out, menuSpec{Title: "Transform: " + a.transformLabel(sp) + "…", Command: "recipe.edit", Args: Args{Text: stepText(sp)}})
	}
	return out
}

// pluginTransformEntries are the palette's plugin transforms.
func (a *App) pluginTransformEntries() []PaletteEntry {
	var out []PaletteEntry
	for _, sp := range a.pluginTransforms() {
		out = append(out, PaletteEntry{Command: "recipe.edit", Title: "Transform: " + a.transformLabel(sp) + " · " + sp.Usage() + " · " + sp.Help, Args: Args{Text: stepText(sp)}})
	}
	return out
}

func (a *App) pluginEntry(name string) (plugin.Entry, bool) {
	i := slices.IndexFunc(a.set.plugins, func(e plugin.Entry) bool { return e.Name == name })
	if i < 0 {
		return plugin.Entry{}, false
	}
	return a.set.plugins[i], true
}

// wrapWords breaks text into lines of w cells at most, at spaces.
func wrapWords(text string, w int) []string {
	var lines []string
	line := ""
	for word := range strings.FieldsSeq(text) {
		switch {
		case line == "":
			line = word
		case ansi.StringWidth(line)+1+ansi.StringWidth(word) > w:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// pluginRows is the PLUGINS section.
func (a *App) pluginRows() []setview.Row {
	s := &a.set
	dir := s.opts.Home.Plugins
	about := "  programs that add views, engines and transforms"
	if dir != "" {
		about += " · in " + tilde(dir)
	}
	rows := []setview.Row{{Segs: []setview.Seg{{Text: "PLUGINS", Role: theme.Title}, {Text: about, Role: theme.Dim}}}}
	note := func(text string) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + text, Role: theme.Dim}}})
	}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(ansi.Truncate(text, w-1, "…"), w), Role: role}
	}
	nameW := 10
	for _, e := range s.plugins {
		nameW = min(max(nameW, ansi.StringWidth(e.Name)+2), 26)
	}
	// under is a line below a plugin's row, in the name column's indent.
	under := func(what, text string, role theme.Role) {
		for _, l := range wrapWords(text, 76) {
			rows = append(rows, setview.Row{What: what, Segs: []setview.Seg{{Text: strings.Repeat(" ", nameW+3) + l, Role: role}}})
		}
	}
	switch {
	case dir == "":
		note("there is no staticbench home, so there is no plugins folder")
	case len(s.plugins) == 0:
		note("none installed: a plugin is a folder in " + tilde(dir) + " with a plugin.toml in it")
	default:
		rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   name", nameW+3, theme.Dim), cell("version", 10, theme.Dim), cell("adds", 11, theme.Dim),
			cell("runs as", 9, theme.Dim), cell("switched on", 13, theme.Dim), {Text: "what it is", Role: theme.Dim}}})
	}
	for _, e := range s.plugins {
		if e.Err != nil {
			// A folder that is not a plugin yet: listed with what is wrong,
			// and with nothing to switch.
			what := "plugin folder " + e.Name + " cannot be used: " + e.Err.Error()
			rows = append(rows, setview.Row{What: what, Segs: []setview.Seg{cell("   "+e.Name, nameW+3, theme.Dim), {Text: "cannot be used", Role: theme.LintError}}})
			under(what, e.Err.Error(), theme.LintError)
			continue
		}
		m := e.Manifest
		on, role := "no", theme.Dim
		if s.pluginOn(e.Name) {
			on, role = "yes", theme.TestPass
		}
		r := setview.Row{Act: "plugin:" + e.Name, What: "plugin " + e.Name + " · Enter switches it on or off",
			Segs: []setview.Seg{cell("   "+e.Name, nameW+3, theme.Text), cell(m.Version, 10, theme.Text), cell(string(m.Kind), 11, theme.Text),
				cell(string(m.Runtime), 9, theme.Text), cell(on, 13, role), {Text: m.About, Role: theme.Dim}}}
		if s.pluginOn(e.Name) {
			r.Right = []setview.Seg{{Text: "[check]", Role: theme.Button, Act: "plugcheck:" + e.Name}}
		}
		rows = append(rows, r)
		if s.pluginOn(e.Name) {
			if line, role := s.buildLine(e); line != "" {
				under("build: the sha256 of the plugin's program, and whether it is the one that was switched on", line, role)
			}
		}
		switch st := s.plug[e.Name]; {
		case st.checking && m.Runtime == plugin.WASM:
			under(r.What, "reading its module…", theme.Uncommon)
		case st.checking:
			under(r.What, "starting it to see whether it answers…", theme.Uncommon)
		case st.err != "":
			under(st.err, st.err, theme.LintError)
		case st.ok != "":
			under(r.What, st.ok, theme.TestPass)
		}
		if sp, ok := a.transformStep(e.Name); ok {
			under("in a recipe: "+sp.Usage()+" · g X on a selection opens the recipe editor", "in a recipe: "+sp.Usage(), theme.Dim)
		}
		for _, why := range s.notRun {
			if strings.HasPrefix(why, "plugin "+e.Name+" ") {
				under(why, why, theme.LintError)
			}
		}
		if title, isView := a.pv.titles[e.Name]; isView {
			what := "tab: this view is the tab " + title + " of Analysis, in every sample; it is started when the tab is first shown"
			line := "tab: " + title + " in Analysis (g Y)"
			if n := len(m.Glossary); n > 0 {
				line += fmt.Sprintf(" · explains %d of its words (hover, F1)", n)
			}
			under(what, line, theme.Dim)
			if title != m.TabTitle() {
				under(what, "its title "+m.TabTitle()+" is another tab's, so its tab is called "+title, theme.LintWarning)
			}
		} else if m.Kind == plugin.View && s.pluginOn(e.Name) && s.opts.Views == nil {
			under(r.What, "no view plugin runs in this staticbench: it is listed and not drawn", theme.Dim)
		}
		if a.engineOn(e) {
			what := "evidence: what this engine finds is listed under FEATURES in the Evidence panel, for " + engineCovers(m.Engine) + " opened from now on"
			under(what, "evidence: "+plugin.KeyPrefix(e.Name)+"… under FEATURES · analyzes "+engineCovers(m.Engine), theme.Dim)
			what = "to count it: until the corpora are analyzed with this engine its evidence has no counts and no pivot"
			under(what, "to count it: staticbench corpus analyze --engine "+plugin.Source(e.Name), theme.Dim)
		}
	}
	if dir != "" {
		mb := xform.WASMMemoryCap(s.ui.WASMMemoryMB)
		rows = append(rows, setview.Row{Act: "wasmmem", What: "wasm memory: the most memory one wasm transform may take, whatever its plugin.toml asks · Enter raises it (512 MB, 1, 2, 4 GB, then 512 again)",
			Segs: []setview.Seg{{Text: "   wasm memory  ", Role: theme.Dim}, {Text: fmt.Sprintf("%d MB", mb), Role: theme.Text},
				{Text: "  the most one wasm transform may take: it runs inside staticbench · Enter raises it", Role: theme.Dim}}})
		note("a plugin is somebody's program, and it is given bytes of your samples,")
		note("so it is started only while it is switched on: Enter on its row")
		note("a transform that is on is a step in a recipe: g X on a selection, then plugin.<name>")
		note("an engine that is on analyzes the next file you open")
		note("a view that is on is a tab of Analysis (g Y), started when the tab is first shown")
		note("to write one: staticbench plugin new view my-view  (docs/PLUGINS.md has the protocol)")
	}
	return rows
}

// pluginAct is Enter or a click on a plugin's row or its [check].
func (a *App) pluginAct(kind, name string) tea.Cmd {
	s := &a.set
	e, ok := a.pluginEntry(name)
	if !ok || e.Err != nil {
		a.status = "no plugin " + name + " that can be used"
		return nil
	}
	switch kind {
	case "plugcheck":
		if !s.pluginOn(name) {
			a.status = name + " is switched off: Enter on its row switches it on, and only then is it started"
			return nil
		}
		return a.checkPlugin(e)
	case "plugin":
		if i := slices.Index(s.ui.Plugins, name); i >= 0 {
			s.ui.Plugins = slices.Delete(slices.Clone(s.ui.Plugins), i, i+1)
			s.setBuild(name, "")
			delete(s.plug, name)
			a.status = name + " is switched off: it is not started"
			if e.Manifest.Kind == plugin.Transform {
				a.status = name + " is switched off: it is not started, and plugin." + name + " is no longer a step in recipes"
			}
			if e.Manifest.Kind == plugin.Engine {
				a.status = name + " is switched off: it is not started, and the files you open are no longer given to it"
			}
			if e.Manifest.Kind == plugin.View {
				a.status = name + " is switched off: it is not started, and its tab is gone from Analysis"
			}
			a.saveUI()
			a.syncTransforms()
			a.syncEngines()
			a.syncViews()
			return a.reloadRecipes(e)
		}
		s.ui.Plugins = append(slices.Clone(s.ui.Plugins), name)
		slices.Sort(s.ui.Plugins)
		s.setBuild(name, e.Build) // the build approved
		a.status = name + " is switched on: starting it to see whether it answers…"
		if e.Manifest.Runtime == plugin.WASM {
			a.status = name + " is switched on: reading its module…"
		}
		a.saveUI()
		a.syncTransforms()
		a.syncEngines()
		a.syncViews()
		return tea.Batch(a.checkPlugin(e), a.reloadRecipes(e))
	}
	return nil
}

// checkPlugin starts the plugin's check as a job, unless one is running.
func (a *App) checkPlugin(e plugin.Entry) tea.Cmd {
	s := &a.set
	if s.plug[e.Name].checking {
		return nil
	}
	s.plug[e.Name] = plugState{checking: true}
	s.ver++
	check, ctx, m := s.opts.PluginCheck, a.jobCtx(), e.Manifest
	if check == nil {
		check = func(ctx context.Context, m *plugin.Manifest) (plugin.CheckResult, error) {
			if m.Runtime == plugin.WASM { // no runner: nothing here runs a module
				return plugin.CheckResult{}, errors.New("plugin " + m.Name + ": " + plugin.ErrWASM.Error())
			}
			return plugin.Check(ctx, m, plugin.Options{})
		}
	}
	return func() tea.Msg {
		res, err := check(ctx, m)
		return pluginCheckedMsg{Name: m.Name, Res: res, Err: err}
	}
}

func (a *App) applyPluginChecked(m pluginCheckedMsg) {
	s := &a.set
	s.ver++
	if !s.pluginOn(m.Name) {
		delete(s.plug, m.Name) // switched off while the check ran
		return
	}
	if m.Err != nil {
		s.plug[m.Name] = plugState{err: m.Err.Error()}
		a.status = m.Err.Error()
		return
	}
	if b := m.Res.Build; b != "" {
		// The build that answered is the one the row shows; one switched
		// on while its entry could not be read is approved as it answers.
		for i := range s.plugins {
			if s.plugins[i].Name == m.Name {
				s.plugins[i].Build = b
			}
		}
		if s.ui.PluginBuilds[m.Name] == "" && s.approvedAt[m.Name] {
			s.setBuild(m.Name, b)
			a.saveUI()
		}
	}
	ok := fmt.Sprintf("answers: api %s, version %s, in %d ms", m.Res.Hello.API, m.Res.Hello.Version, m.Res.Took.Milliseconds())
	if e, found := a.pluginEntry(m.Name); found && e.Manifest != nil && e.Manifest.Runtime == plugin.WASM {
		// A module is not started: it was read and compiled, and none of
		// it ran.
		ok = fmt.Sprintf("loads: a WASI module, compiled in %d ms", m.Res.Took.Milliseconds())
	}
	s.plug[m.Name] = plugState{ok: ok}
	a.status = "plugin " + m.Name + " " + ok
	if sp, found := a.transformStep(m.Name); found {
		a.status += " · in a recipe (g X): " + sp.Usage()
	}
	if e, found := a.pluginEntry(m.Name); found && a.engineOn(e) {
		a.status += " · it analyzes the next file you open"
	}
	if title, found := a.pv.titles[m.Name]; found {
		a.status += " · its tab in Analysis is " + title + " (g Y)"
	}
}

// cmdPluginsCheck checks every plugin that is switched on.
func (a *App) cmdPluginsCheck(Args) tea.Cmd {
	var cmds []tea.Cmd
	n := 0
	for _, e := range a.set.plugins {
		if e.Err == nil && a.set.pluginOn(e.Name) {
			n++
			cmds = append(cmds, a.checkPlugin(e))
		}
	}
	if n == 0 {
		a.status = "no plugin is switched on: open Settings (,) and press Enter on a plugin's row"
		return nil
	}
	a.status = "starting " + plural(n, "plugin") + " to see whether each answers…"
	return tea.Batch(cmds...)
}
