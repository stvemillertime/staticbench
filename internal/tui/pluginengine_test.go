package tui

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/engines"
	"staticbench/internal/plugin/plugintest"
	"staticbench/internal/rulesets"
	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/testdata/gen"
)

// TestPluginEngineDoneWhen: a plugin's
// evidence has a row, a badge and a pivot like any other. An engine
// plugin is installed and off, and a file that is opened is not given to
// it; switched on in Settings, its row says where its evidence goes and
// how it gets its counts; the corpora are analyzed with it (the pass
// `corpus analyze --engine plugin.my-eng` runs); the next file opened
// has its evidence under FEATURES, with the corpus counts on the badge,
// a pivot to the corpus samples that share the key, the span in the hex
// view and the plugin as its source in the Inspector; a second open of
// the file is the result cache's; a plugin that hangs is a sentence
// under FEATURES, in the status line and under its row, not a hang; and
// switched off it is not asked again.
func TestPluginEngineDoneWhen(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Four malware PEs, two goodware PEs and a goodware ELF, and three
	// PEs that are in no corpus: the files that are opened.
	pe := func(seed uint64) []byte {
		return gen.PE(gen.PE64, gen.Section(".rdata", gen.Variants(3000, 1, seed)[0]), gen.Imports("kernel32.dll", "Sleep"))
	}
	src := t.TempDir()
	write := func(dir string, i int, data []byte) string {
		p := filepath.Join(src, dir, fmt.Sprintf("f%02d", i))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for i := range 4 {
		write("mal", i, pe(uint64(100+i)))
	}
	for i := range 2 {
		write("good", i, pe(uint64(200+i)))
	}
	write("good", 9, gen.ELF(gen.ELF64, gen.Section(".rodata", gen.Random(700, 5))))
	var opened []string
	for i := range 4 {
		opened = append(opened, write("open", i, pe(uint64(300+i))))
	}
	for _, c := range []struct {
		name string
		pol  index.Polarity
	}{{"malware", index.Mal}, {"goodware", index.Good}} {
		dir := map[string]string{"malware": "mal", "goodware": "good"}[c.name]
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(src, dir), time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	prod := filepath.Join(paths.Rulesets, rulesets.ProdName)
	if _, err := rulesets.EnsureProd(ctx, prod); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(rs.Close)
	store, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}

	// The plugin, installed and off; the engine pool open builds.
	dir := plugintest.Install(t, paths.Plugins, "my-eng", "ok", plugintest.Manifest("my-eng", "engine", `about = "Finds magic numbers"`, "[limits]", "timeout_ms = 400"))
	plugs := engines.New(engines.Options{})
	t.Cleanup(plugs.Close)
	router, err := adapters.Default(rs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := plugs.Bind(router); err != nil {
		t.Fatal(err)
	}
	eng := &Engines{Router: router, Cache: engine.NewResultCache(paths.Cache), Lookup: db, SamplePath: store.Path}
	s, err := OpenSample(ctx, opened[0], Options{Theme: theme.MonoTheme(), Engines: eng, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, Plugins: plugin.List(paths.Plugins), SweepEvery: -1,
		SetEngines: func(on []*plugin.Manifest) []error {
			var errs []error
			for _, r := range plugs.Use(on) {
				errs = append(errs, r.Err)
			}
			return errs
		}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h := &recipeHarness{t: t, a: s.App, ch: make(chan tea.Msg, 4096)}
	a := h.a
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 100})
	s.Bus.Attach(chanSender(h.ch))
	h.settle()
	open := func(path string) {
		t.Helper()
		drain(a, a.openPath(path))
		h.settle()
		if a.sampleTab == nil || a.path != path {
			t.Fatalf("%s is not the open tab (%q)", path, a.Status())
		}
	}
	pluginKeys := func() []string {
		var ks []string
		for _, e := range a.ev.Kind(evidence.KindFeature) {
			if strings.HasPrefix(e.Key, "feature:plugin.") {
				ks = append(ks, e.Key)
			}
		}
		slices.Sort(ks)
		return ks
	}

	// Off: the file is not given to it, and it has no slot.
	if ks := pluginKeys(); len(ks) != 0 || slices.Contains(a.slots, "plugin.my-eng") {
		t.Fatalf("a plugin that is off analyzed the file: %v %v", ks, a.slots)
	}
	if _, err := os.Stat(filepath.Join(dir, "child")); err == nil {
		t.Fatal("the plugin left a file behind while off")
	}

	// On, in Settings.
	clickTool(t, a, "⚙")
	h.settle()
	v := a.Panel(PanelCenter).view().(*setview.View)
	if !v.Select("plugin:my-eng") {
		t.Fatal("no my-eng row")
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "plugin my-eng answers: api 1, version 9.9.9") || !strings.HasSuffix(a.Status(), "it analyzes the next file you open") {
		t.Errorf("switched on: %q", a.Status())
	}
	a.Render()
	lines := plain(a)
	for _, want := range []string{
		"   my-eng    0.1.0     engine     exec     yes          Finds magic numbers",
		"evidence: feature:plugin.my_eng.… under FEATURES · analyzes every file",
		"to count it: staticbench corpus analyze --engine plugin.my-eng",
		"an engine that is on analyzes the next file you open",
	} {
		if !hasLine(lines, want) {
			t.Errorf("Settings has no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	for what, want := range map[string]string{"evidence:": "listed under FEATURES in the Evidence panel", "to count it:": "come from the corpus index"} {
		if _, text := hoverOn(t, a, what, -1); !strings.Contains(text, want) {
			t.Errorf("hover on %q: %q", what, text)
		}
	}
	if ui, err := readUI(paths.UIPath()); err != nil || !slices.Equal(ui.Plugins, []string{"my-eng"}) {
		t.Errorf("ui.toml: %+v %v", ui, err)
	}
	if got := router.Slots(); !slices.Contains(got, "plugin.my-eng") {
		t.Fatalf("the router's slots: %v", got)
	}

	// Before the corpora are analyzed with it: rows, and counts of zero.
	clickTool(t, a, "Analysis")
	open(opened[1])
	data, _ := os.ReadFile(opened[1])
	magic := "feature:plugin.my_eng.magic=" + hex.EncodeToString(data[:4])
	if ks := pluginKeys(); len(ks) != 3 || ks[0] != magic {
		t.Fatalf("the plugin's evidence: %v (%q)", ks, a.Status())
	}
	if ent, _ := a.ev.Key(magic); !ent.Resolved || ent.Prevalence == nil || ent.Prevalence.MalFiles != 0 || ent.Prevalence.GoodFiles != 0 {
		t.Errorf("before the pass: prevalence %+v", ent.Prevalence)
	}

	// The pass corpus analyze --engine plugin.my-eng runs.
	ad, _ := plugs.Engine("my-eng")
	spec, err := analyze.PluginSpec(ad, ad.KeyPrefix())
	if err != nil {
		t.Fatal(err)
	}
	st, err := analyze.Run(ctx, db, paths, analyze.Options{Engines: []analyze.Spec{spec}, Cache: eng.Cache})
	if err != nil || !st.Finished || st.Analyzed != 7 || st.Runs["plugin.my-eng"].OK != 7 || st.Runs["plugin.my-eng"].Errors != 0 {
		t.Fatalf("the pass: %+v %+v %v", st, st.Runs["plugin.my-eng"], err)
	}

	// The next file: a row, a badge and a pivot.
	open(opened[2])
	ent, ok := a.ev.Key(magic)
	if !ok || !ent.Resolved || ent.Prevalence == nil || ent.Prevalence.MalFiles != 4 || ent.Prevalence.GoodFiles != 2 {
		t.Fatalf("after the pass: %v %+v", ok, ent)
	}
	if ent.Kind != evidence.KindFeature || ent.Source != "plugin.my-eng" || !slices.Equal(ent.Slots, []string{"plugin.my-eng"}) {
		t.Errorf("the entry: %+v", ent)
	}
	a.focus = PanelEvidence
	a.selectEvidence(magic)
	a.Render()
	row := ""
	for _, l := range evRows(a) {
		if strings.Contains(l, ".magic ") { // its path's end kept, the value cut in the middle
			row = l
		}
	}
	if !strings.Contains(row, "4m") || !strings.Contains(row, "2g") {
		t.Errorf("the row and its badge: %q in:\n%s", row, evText(a))
	}
	if off := int64(a.hexView.Cursor()); off != 0 {
		t.Errorf("selecting it left the hex cursor at %#x, not on its span", off)
	}
	screen := strings.Join(plain(a), "\n")
	for _, want := range []string{magic, " feature  plugin.my-eng"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the Inspector has no %q in:\n%s", want, screen)
		}
	}
	runQueued(a, "pivot.open", Args{Key: magic})
	a.Render()
	if r := a.pivotResult(a.sampleTab); r.Err != nil || r.Loading || len(r.Res.Rows) != 6 {
		t.Errorf("the pivot: %d rows (%v), want the six corpus PEs", len(r.Res.Rows), r.Err)
	}
	// The ELF's magic is another key, with one goodware file.
	elf := "feature:plugin.my_eng.magic=7f454c46"
	prev, err := db.Prevalence(ctx, []string{elf, magic})
	if err != nil || prev[elf].GoodFiles != 1 || prev[elf].MalFiles != 0 || prev[magic].MalFiles != 4 {
		t.Errorf("the index: %+v %v", prev, err)
	}

	// The same file again is the result cache's: the plugin is not asked.
	if err := os.WriteFile(filepath.Join(dir, "engine"), []byte("refuse"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.run("tab.close", Args{})
	open(opened[2])
	if es, _ := a.ev.Status("plugin.my-eng"); !es.Done || es.Err != nil || !es.Cached || len(pluginKeys()) != 3 {
		t.Errorf("the second open: %+v %v", es, pluginKeys())
	}

	// A plugin that hangs: a sentence where its evidence would be, in the
	// status line and under its row.
	_ = os.Remove(filepath.Join(dir, "engine"))
	plugintest.SetMode(t, dir, "hang-call")
	ad.Stop()
	t0 := time.Now()
	open(opened[3])
	const fault = "plugin my-eng did not answer engine.analyze within 400ms and was stopped"
	if es, _ := a.ev.Status("plugin.my-eng"); !es.Done || es.Err == nil || es.Err.Error() != fault {
		t.Fatalf("a hang: %+v", es)
	}
	if d := time.Since(t0); d > 15*time.Second {
		t.Errorf("a hang took %s", d)
	}
	if a.Status() != fault {
		t.Errorf("the status line: %q", a.Status())
	}
	a.Render()
	if !strings.Contains(evText(a), "plugin my-eng did not") { // the panel is 26 cells wide
		t.Errorf("the Evidence panel does not say it:\n%s", evText(a))
	}
	clickTool(t, a, "⚙")
	h.settle()
	a.Render()
	if !hasLine(plain(a), fault) {
		t.Errorf("Settings does not say it:\n%s", strings.Join(plain(a), "\n"))
	}

	// Off: the next file is not given to it.
	plugintest.SetMode(t, dir, "ok")
	v = a.Panel(PanelCenter).view().(*setview.View)
	if !v.Select("plugin:my-eng") {
		t.Fatal("no my-eng row")
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "my-eng is switched off: it is not started, and the files you open are no longer given to it") {
		t.Errorf("switched off: %q", a.Status())
	}
	if slices.Contains(router.Slots(), "plugin.my-eng") {
		t.Error("the slot is still routed")
	}
	clickTool(t, a, "Analysis")
	h.run("tab.close", Args{})
	open(opened[3])
	if _, heard := a.ev.Status("plugin.my-eng"); heard || len(pluginKeys()) != 0 {
		t.Errorf("after it was switched off: %v", pluginKeys())
	}
}
