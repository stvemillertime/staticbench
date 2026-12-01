package tui

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/derive"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/plugin/xform"
	setview "staticbench/internal/tui/views/settings"
)

// TestPluginTransformDoneWhen: a
// plugin transform runs in a recipe and its buffer is scanned and
// citable. An exec plugin and a wasm plugin are installed and off, and
// nothing of them is a step; switched on in Settings each is
// plugin.<name>, listed in the bytes menu, the palette and the editor;
// a recipe through both and the built-ins decodes the fixture's stage
// into the inner PE, which the engines scan, whose lineage names the
// steps, and whose cart item and rule metadata cite them; the recipe saves;
// a plugin's refusal is the step's error; and switched off the step is
// gone and the saved recipe with it.
func TestPluginTransformDoneWhen(t *testing.T) {
	var paths config.Paths
	var xf *xform.Set
	h := newRecipeHarnessWith(t, nil, func(o *Options, home string) {
		paths = config.PathsFor(home)
		plugintest.Install(t, paths.Plugins, "fx", "ok", plugintest.Manifest("fx", "transform", `about = "XORs with a key"`, plugintest.TransformParams, "[ui]", `menu = "Transform/Fake XOR"`))
		plugintest.InstallWASM(t, paths.Plugins, "wx", plugintest.WASMManifest("wx", `about = "XORs in a sandbox"`, plugintest.TransformParams))
		xf = xform.New(xform.Options{})
		o.Settings = SettingsOptions{UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), SweepEvery: -1,
			SetTransforms: func(on []*plugin.Manifest) { xf.Use(on) }, PluginCheck: xf.Check}
	})
	t.Cleanup(xf.Close)
	a, st := h.a, h.st
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 100}) // the whole Settings page
	parent := a.sampleTab
	const usage = "plugin.fx(key?, op?, salt?)"

	// Off: not a step, and not offered.
	h.selectStage()
	h.run("recipe.edit", Args{})
	typeDrain(a, "plugin.fx")
	if e := a.recipeEd; e.perr == nil || !strings.Contains(e.perr.Msg, `no transform plugin "fx" is switched on`) {
		t.Fatalf("a plugin that is off in the editor: %+v", e.perr)
	}
	pressRun(a, "esc")
	if n := len(a.pluginTransformEntries()) + len(a.pluginTransformMenu()); n != 0 {
		t.Errorf("%d entries for plugins that are off", n)
	}

	// On, in Settings: the exec one answers, the module loads, and each
	// row says how the step is written.
	clickTool(t, a, "⚙")
	h.settle()
	v := a.Panel(PanelCenter).view().(*setview.View)
	if !v.Select("plugin:fx") {
		t.Fatal("no fx row")
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "plugin fx answers: api 1, version 9.9.9") || !strings.HasSuffix(a.Status(), "in a recipe (g X): "+usage) {
		t.Errorf("fx switched on: %q", a.Status())
	}
	if !v.Select("plugin:wx") {
		t.Fatal("no wx row")
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "plugin wx loads: a WASI module, compiled in ") {
		t.Errorf("wx switched on: %q", a.Status())
	}
	a.Render()
	lines := plain(a)
	for _, want := range []string{"in a recipe: " + usage, "in a recipe: plugin.wx(key?, op?, salt?)", "loads: a WASI module, compiled in ", "answers: api 1",
		"a transform that is on is a step in a recipe: g X on a selection, then plugin.<name>"} {
		if !hasLine(lines, want) {
			t.Errorf("Settings has no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	for what, want := range map[string]string{"in a recipe:": "a step you can write in a recipe", "loads:": "None of it ran"} {
		if _, text := hoverOn(t, a, what, -1); !strings.Contains(text, want) {
			t.Errorf("hover on %q: %q", what, text)
		}
	}
	if ui, err := readUI(paths.UIPath()); err != nil || !slices.Equal(ui.Plugins, []string{"fx", "wx"}) {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}

	// The bytes menu has the transform, by its manifest's name; it opens
	// the editor with the step typed.
	clickTool(t, a, "Analysis")
	h.selectStage()
	h.run("menu.open", Args{})
	i := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "recipe.edit" && it.args.Text == "plugin.fx" })
	if i < 0 || a.menu.items[i].title != "Transform: Fake XOR (plugin.fx)…" || a.menu.items[i].off {
		t.Fatalf("menu: %+v", a.MenuItems())
	}
	if j := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.args.Text == "plugin.wx" }); j < 0 || a.menu.items[j].title != "Transform: plugin.wx…" {
		t.Errorf("menu has no wx: %+v", a.MenuItems())
	}
	pressRun(a, "esc")
	// The palette too.
	pressRun(a, "ctrl+p")
	typeDrain(a, "transform: fake")
	if it := a.palette.items[0]; it.Command != "recipe.edit" || it.Args.Text != "plugin.fx" || it.Title != "Transform: Fake XOR (plugin.fx) · "+usage+" · XORs with a key" {
		t.Fatalf("palette: %+v", a.palette.items[0])
	}
	pressRun(a, "enter")
	if r, open := a.RecipeEditorOpen(); !open || r != derive.Join(st.Off, st.Len, "plugin.fx") {
		t.Fatalf("the palette's entry: %q %v (%q)", r, open, a.Status())
	}
	a.Render()
	if screen := strings.Join(plain(a), "\n"); !strings.Contains(screen, usage+" · XORs with a key") ||
		!regexp.MustCompile(`key\? +number +XORed with every byte, 0 to 255`).MatchString(screen) {
		t.Errorf("the editor's usage line and the key's row:\n%s", screen)
	}

	// A recipe through the program, the module and the built-ins.
	tail := "plugin.fx(key=0x5a) | plugin.wx(key=0x5a) | " + st.Steps
	typeDrain(a, strings.TrimPrefix(tail, "plugin.fx"))
	a.Render()
	full := derive.Join(st.Off, st.Len, tail)
	e := a.recipeEd
	if r, _ := a.RecipeEditorOpen(); r != full || e.perr != nil || e.prev == nil || e.prev.gen != e.gen {
		t.Fatalf("typed %q, parse error %v, preview %+v", r, e.perr, e.prev)
	}
	if p := e.prev; len(p.steps) != 7 || p.err != "" || p.size != len(st.Inner) || p.format.Format != "pe" || p.steps[1].size != int(st.Len) || p.steps[2].size != int(st.Len) {
		t.Fatalf("preview: %+v", p)
	}
	// The stage's bytes differ after the first plugin and are back after
	// the second: both ran.
	if p := e.prev; p.steps[1].entropy == p.steps[0].entropy && p.steps[1].printable == p.steps[0].printable {
		t.Errorf("plugin.fx changed nothing: %+v", p.steps)
	}
	if screen := strings.Join(plain(a), "\n"); !strings.Contains(screen, "  2 plugin.fx(key=0x5a)") || !strings.Contains(screen, "  3 plugin.wx(key=0x5a)") {
		t.Errorf("the editor's steps:\n%s", screen)
	}

	// Enter: the derived buffer, scanned, with the steps as its lineage.
	pressRun(a, "enter")
	d := h.wantInner("enter in the editor")
	if a.Tabs() != 2 || d.buf.Lineage.Recipe != full || d.der.unscanned {
		t.Fatalf("derived tab: %d tabs, recipe %q, unscanned %v", a.Tabs(), d.buf.Lineage.Recipe, d.der.unscanned)
	}
	stage, ok := d.ev.Key("yara:prod/SB_Stage")
	if !ok || len(stage.Children) == 0 || len(stage.Children[0].Spans) == 0 {
		t.Fatalf("the buffer a plugin made was not scanned: %+v", stage)
	}
	if head := plain(a)[0]; !strings.Contains(head, " › plugin.fx(key=0x5a) › plugin.wx(key=0x5a) › ") {
		t.Errorf("header %q does not name the plugin steps", head)
	}
	if groups, _ := a.derivedGroups(parent); len(groups) != 1 || !groups[0].New["yara:prod/SB_Stage"] || !strings.HasSuffix(groups[0].Title, full) {
		t.Errorf("parent's groups: %+v", groups)
	}
	// Citable: a cart item in it is saved with the recipe, and a rule written
	// from it names the transform.
	a.focus = PanelCenter
	h.run("jump.to", Args{Offset: stage.Children[0].Spans[0].Offset, Length: stage.Children[0].Spans[0].Length, HasOffset: true})
	pressDrain(a, "c")
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	c, err := h.kases.Load(d.buf.ID)
	if err != nil || c == nil || len(c.Items) != 1 || len(c.Lineage) != 1 || c.Lineage[0].Recipe != full || c.Lineage[0].Parent.Offset != st.Off {
		t.Fatalf("case: %+v %v", c, err)
	}
	if tr := wizSample(d).Transform; tr != "from "+parent.buf.ID.String()+": "+full {
		t.Errorf("wizard transform: %q", tr)
	}
	h.closeDerived()

	// Closed, it is made again from the sidecar's recipe: lineage works
	// unchanged.
	a.focus = PanelEvidence
	parent.evPanel.Bottom()
	a.Render()
	h.run("jump.to", Args{Cursor: true})
	h.wantInner("reopen from the sidecar")
	h.closeDerived()

	// Saved, the recipe holds the plugin steps and applies again.
	h.selectStage()
	h.run("recipe.edit", Args{})
	typeDrain(a, tail)
	pressRun(a, "ctrl+s")
	typeDrain(a, "via-plugins")
	pressRun(a, "ctrl+s")
	if saved, ok := a.recipes.set.Get("via-plugins"); !ok || saved.Recipe != tail {
		t.Fatalf("saved: %+v (%q)", saved, a.Status())
	}
	if raw, _ := os.ReadFile(filepath.Join(h.recipes, "via-plugins.toml")); !strings.Contains(string(raw), "plugin.fx(key=0x5a) | plugin.wx(key=0x5a)") {
		t.Errorf("recipes/via-plugins.toml: %s", raw)
	}
	pressRun(a, "esc")
	h.selectStage()
	h.run("recipe.apply", Args{Name: "via-plugins"})
	h.wantInner("the saved recipe")
	h.closeDerived()

	// A plugin's refusal is the step's error in the editor, and the
	// module's too.
	for step, want := range map[string]string{`plugin.fx(op="fail")`: "these bytes are not in my format", `plugin.wx(op="fail")`: "these bytes are not in my format", "plugin.fx(key=256)": "over its most"} {
		h.selectStage()
		h.run("recipe.edit", Args{})
		typeDrain(a, step)
		if p := a.recipeEd.prev; p == nil || p.failed != 1 || !strings.Contains(p.err, want) {
			t.Errorf("%s: %+v", step, p)
		}
		pressRun(a, "esc")
	}

	// Switched off: no step, no entry, and the saved recipe is not read.
	clickTool(t, a, "⚙")
	h.settle()
	v = a.Panel(PanelCenter).view().(*setview.View)
	if !v.Select("plugin:fx") {
		t.Fatal("no fx row")
	}
	pressDrain(a, "enter")
	if a.Status() != "fx is switched off: it is not started, and plugin.fx is no longer a step in recipes" {
		t.Errorf("fx switched off: %q", a.Status())
	}
	if _, ok := a.recipes.set.Get("via-plugins"); ok {
		t.Error("the saved recipe with a step of a plugin that is off is still listed")
	}
	if es := a.pluginTransformEntries(); len(es) != 1 || es[0].Args.Text != "plugin.wx" {
		t.Errorf("palette entries with fx off: %+v", es)
	}
	clickTool(t, a, "Analysis")
	h.selectStage()
	pressRun(a, "g", ".")
	h.settle()
	if a.Tabs() != 1 || !strings.Contains(a.Status(), `no transform plugin "fx" is switched on`) {
		t.Errorf("the last recipe with fx off: %d tabs, %q", a.Tabs(), a.Status())
	}
	// The module alone still is one.
	h.selectStage()
	h.run("recipe.edit", Args{Text: "plugin.wx"})
	if p := a.recipeEd.prev; p == nil || p.err != "" || len(p.steps) != 2 {
		t.Errorf("plugin.wx with fx off: %+v", p)
	}
	pressRun(a, "esc")
}
