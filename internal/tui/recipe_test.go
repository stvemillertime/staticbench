package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cases"
	"staticbench/internal/derive"
	"staticbench/internal/derive/transform"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/wizard"
	"staticbench/testdata/gen"
)

// recipeHarness is a staged fixture open in the shell with the real
// YARA-X engine pool, a case store, a sidecar store and a recipes
// directory.
type recipeHarness struct {
	t       *testing.T
	a       *App
	st      gen.Stage
	ch      chan tea.Msg
	recipes string
	kases   *cases.Store
}

func newRecipeHarness(t *testing.T, set *derive.Set) *recipeHarness {
	t.Helper()
	return newRecipeHarnessWith(t, set, nil)
}

// newRecipeHarnessWith is newRecipeHarness with the options changed by
// with before the sample opens; home is the harness's temporary home.
func newRecipeHarnessWith(t *testing.T, set *derive.Set, with func(o *Options, home string)) *recipeHarness {
	t.Helper()
	st := gen.Staged()
	// SB_Outer matches only the outer file; SB_Stage
	// matches only the decoded inner PE.
	eng := testEngines(t, fmt.Sprintf(`
rule SB_Outer { strings: $a = "STAGE-HEADER-16" condition: $a }
rule SB_Marker { strings: $a = %q condition: $a }
rule SB_Stage { strings: $a = %q condition: is_pe and $a and filesize < %d }`, gen.StageMarker, gen.StageMarker, len(st.Inner)+1))
	home := t.TempDir()
	h := &recipeHarness{t: t, st: st, recipes: filepath.Join(home, "recipes"), kases: cases.Open(filepath.Join(home, "cases"))}
	if set == nil {
		set = derive.NewSet()
	}
	p := filepath.Join(t.TempDir(), "outer.exe")
	if err := os.WriteFile(p, st.Outer, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Engines: eng, Cases: h.kases,
		Derived: derive.Open(filepath.Join(home, "cache")), Recipes: &Recipes{Set: set, Dir: h.recipes}}
	if with != nil {
		with(&opts, home)
	}
	s, err := OpenSample(context.Background(), p, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h.a = s.App
	h.a.Update(tea.WindowSizeMsg{Width: 140, Height: 44})
	h.ch = make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(h.ch))
	h.settle()
	return h
}

// typeDrain types s a key at a time, spaces as the space key, running the
// commands each key returns (the editor's preview).
func typeDrain(a *App, s string) {
	for _, r := range s {
		if r == ' ' {
			pressRun(a, "space")
			continue
		}
		pressRun(a, string(r))
	}
}

func (h *recipeHarness) settle() {
	h.t.Helper()
	deadline := time.After(30 * time.Second)
	for first := true; first || !h.a.Settled(); first = false {
		select {
		case m := <-h.ch:
			drain(h.a, func() tea.Msg { return m })
		case <-deadline:
			h.t.Fatal("did not settle")
		case <-time.After(50 * time.Millisecond):
		}
	}
	h.a.Render()
}

func (h *recipeHarness) run(id CommandID, args Args) {
	h.t.Helper()
	drain(h.a, h.a.Run(id, args))
	h.a.Render()
}

// selectStage selects the stage's bytes in the parent's hex view.
func (h *recipeHarness) selectStage() {
	h.t.Helper()
	h.run("tab.select", Args{View: 1})
	h.a.focus = PanelCenter
	h.run("jump.to", Args{Offset: h.st.Off, Length: h.st.Len, HasOffset: true})
	h.a.focus = PanelCenter
}

// wantInner checks that the active tab is the decoded inner PE, scanned.
func (h *recipeHarness) wantInner(how string) *sampleTab {
	h.t.Helper()
	h.settle()
	a := h.a
	d := a.sampleTab
	if !a.isDerived() || d.buf.ID != sha256.Sum256(h.st.Inner) || !bytes.Equal(d.buf.Data, h.st.Inner) {
		h.t.Fatalf("%s: tab %d of %d is not the inner PE (%q)", how, a.ActiveTab()+1, a.Tabs(), a.Status())
	}
	return d
}

// closeDerived closes the active derived tab and returns to the parent.
func (h *recipeHarness) closeDerived() {
	h.t.Helper()
	h.run("tab.close", Args{})
	if h.a.Tabs() != 1 {
		h.t.Fatalf("close: %d tabs", h.a.Tabs())
	}
}

// TestTransformsDoneWhen: slice | base64 |
// rc4(key=@…) | zlib on a generated fixture yields an embedded PE that
// auto-scan matches, and a saved recipe re-applies from the menu, the
// palette and a key. (Every transform's known answer and the fuzzed,
// capped decompressors are in internal/derive/transform.)
func TestTransformsDoneWhen(t *testing.T) {
	h := newRecipeHarness(t, nil)
	a, st := h.a, h.st
	parent := a.sampleTab
	if _, ok := parent.ev.Key("yara:prod/SB_Stage"); ok {
		t.Fatal("SB_Stage matches the outer file: the fixture cannot show what decoding adds")
	}
	if _, ok := parent.ev.Key("yara:prod/SB_Marker"); ok {
		t.Fatal("the marker is in the outer file as plain bytes")
	}

	// Nothing selected: the editor says what it needs, and so does Can.
	a.focus = PanelCenter
	for _, id := range []CommandID{"recipe.edit", "recipe.again", "recipe.apply", "derive.scan"} {
		if ok, why := a.Can(id, Args{}); ok || why == "" {
			t.Errorf("%s with nothing to act on: %v %q", id, ok, why)
		}
	}

	// 1. The editor on the stage: the leading slice is the selection, and
	// typing the steps previews each one.
	h.selectStage()
	h.run("recipe.edit", Args{})
	if r, open := a.RecipeEditorOpen(); !open || r != derive.SliceRecipe(st.Off, st.Len) {
		t.Fatalf("editor: %q %v (%q)", r, open, a.Status())
	}
	typeDrain(a, st.Steps)
	a.Render()
	full := derive.Join(st.Off, st.Len, st.Steps)
	e := a.recipeEd
	if r, _ := a.RecipeEditorOpen(); r != full || e.perr != nil || e.prev == nil || e.prev.gen != e.gen {
		t.Fatalf("typed %q, parse error %v, preview %+v", r, e.perr, e.prev)
	}
	if p := e.prev; len(p.steps) != 5 || p.err != "" || p.size != len(st.Inner) || p.format.Format != "pe" || !bytes.HasPrefix(p.head, []byte("MZ")) {
		t.Fatalf("preview: %+v", p)
	}
	// The stage after its header is Base64 text, all printable; decoded,
	// it is not; the last step is the whole inner PE.
	if s := e.prev.steps; s[1].printable != 1 || s[2].printable > 0.6 || s[2].entropy < 6 || s[4].size != len(st.Inner) {
		t.Errorf("step scores: %+v", s)
	}
	screen := strings.Join(plain(a), "\n")
	for _, w := range []string{"Recipe · " + shortID(parent), derive.SliceRecipe(st.Off, st.Len) + " |", "  5 zlib", "PE32+", "000000  4d 5a", "[enter] open", "[ctrl+s] save", "zlib · zlib (RFC 1950) decompress"} {
		if !strings.Contains(screen, w) {
			t.Errorf("the editor does not show %q", w)
		}
	}

	// 2. Enter opens the result as a derived buffer, and auto-scan matches
	// the rule that only the decoded PE satisfies.
	pressRun(a, "enter")
	d := h.wantInner("enter in the editor")
	if _, open := a.RecipeEditorOpen(); open {
		t.Error("the editor is still open")
	}
	if a.Tabs() != 2 || d.buf.Format.Format != "pe" || d.file == nil || d.buf.Lineage.Recipe != full {
		t.Fatalf("derived tab: %d tabs, %s, recipe %q", a.Tabs(), d.buf.Format.Format, d.buf.Lineage.Recipe)
	}
	if d.der.unscanned {
		t.Error("the buffer was not auto-scanned")
	}
	stage, ok := d.ev.Key("yara:prod/SB_Stage")
	if !ok || len(stage.Children) == 0 || len(stage.Children[0].Spans) == 0 {
		t.Fatalf("auto-scan did not match SB_Stage: %+v", stage)
	}
	if hit := stage.Children[0].Spans[0]; !bytes.Equal(st.Inner[hit.Offset:hit.End()], []byte(gen.StageMarker)) {
		t.Errorf("hit %+v is not the marker in the decoded PE", hit)
	}
	if !slices.ContainsFunc(d.ev.StringEntries(), func(e *session.Entry) bool { return e.Value == gen.StageMarker }) {
		t.Error("the derived buffer's strings do not hold the marker")
	}
	head := plain(a)[0]
	for _, w := range []string{"from " + shortID(parent) + " › slice(", " › base64 › rc4(key=@", " › zlib"} {
		if !strings.Contains(head, w) {
			t.Errorf("header %q has no %q", head, w)
		}
	}
	// The parent lists the hits under the buffer's group, new ones marked.
	groups, _ := a.derivedGroups(parent)
	if len(groups) != 1 || groups[0].Buffer != d.buf.ID || !groups[0].New["yara:prod/SB_Stage"] || !strings.HasSuffix(groups[0].Title, full) {
		t.Fatalf("parent's groups: %+v", groups)
	}
	// g p from the decoded buffer goes to the whole source span: decoded
	// bytes have no byte-for-byte source.
	a.focus = PanelCenter
	h.run("derive.source", Args{})
	if lo, hi, sel := parent.hexView.Selection(); a.sampleTab != parent || !sel || int64(lo) != st.Off || int64(hi) != st.Off+st.Len-1 {
		t.Errorf("source: tab %d, %#x..%#x %v", a.ActiveTab(), lo, hi, sel)
	}
	h.run("tab.select", Args{View: 2})

	// A cart item in the decoded buffer is saved with the recipe that made it,
	// so the report can say how the string was decoded.
	a.focus = PanelCenter
	h.run("jump.to", Args{Offset: stage.Children[0].Spans[0].Offset, Length: int64(len(gen.StageMarker)), HasOffset: true})
	pressDrain(a, "c")
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	c, err := h.kases.Load(d.buf.ID)
	if err != nil || c == nil || len(c.Items) != 1 || len(c.Lineage) != 1 || c.Lineage[0].Recipe != full || c.Lineage[0].Parent.Offset != st.Off {
		t.Fatalf("case: %+v %v", c, err)
	}
	// config-blob's metadata names the transform.
	if tr := wizSample(d).Transform; tr != "from "+parent.buf.ID.String()+": "+full {
		t.Errorf("wizard transform: %q", tr)
	}
	if wizSample(parent).Transform != "" {
		t.Error("a raw file has a transform")
	}
	h.closeDerived()

	// 3. Save the recipe from the editor: a name, Ctrl-S.
	h.selectStage()
	h.run("recipe.edit", Args{})
	typeDrain(a, st.Steps)
	pressRun(a, "ctrl+s")
	if !strings.Contains(a.Status(), "name the recipe") || a.recipeEd.field != recName {
		t.Errorf("save without a name: %q, field %d", a.Status(), a.recipeEd.field)
	}
	typeDrain(a, "stage-config")
	pressRun(a, "ctrl+s")
	saved, ok := a.recipes.set.Get("stage-config")
	if !ok || saved.Recipe != st.Steps || !saved.AutoScan || !strings.Contains(a.Status(), "saved recipes/stage-config.toml (g R or the menu applies it)") {
		t.Fatalf("saved: %+v (%q)", saved, a.Status())
	}
	onDisk := derive.LoadDir(h.recipes)
	if got, ok := onDisk.Get("stage-config"); !ok || got.Recipe != st.Steps || len(onDisk.Problems) != 0 {
		t.Fatalf("recipes/: %+v %v", got, onDisk.Problems)
	}
	if raw, _ := os.ReadFile(filepath.Join(h.recipes, "stage-config.toml")); bytes.Contains(raw, st.Outer[st.Off+16:st.Off+48]) {
		t.Error("the recipe file holds sample bytes")
	}
	pressRun(a, "esc")
	if _, open := a.RecipeEditorOpen(); open || a.Tabs() != 1 {
		t.Fatalf("esc: open %v, %d tabs", open, a.Tabs())
	}

	// 4a. Re-apply from the context menu: the saved recipe is listed by
	// name.
	h.selectStage()
	h.run("menu.open", Args{})
	i := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "recipe.apply" && it.args.Name == "stage-config" })
	if i < 0 || a.menu.items[i].title != "Apply recipe stage-config" || a.menu.items[i].off {
		t.Fatalf("menu: %+v", a.MenuItems())
	}
	drain(a, a.runMenuItem(i))
	h.wantInner("the menu")
	h.closeDerived()

	// 4b. From the palette: its entry, picked with Enter.
	h.selectStage()
	pressRun(a, "ctrl+p")
	typeDrain(a, "recipe: stage")
	if it := a.palette.items[0]; it.Command != "recipe.apply" || it.Args.Name != "stage-config" || !strings.HasPrefix(it.Title, "Recipe: stage-config · skip(16) | base64") {
		t.Fatalf("palette: %+v", a.palette.items[0])
	}
	pressRun(a, "enter")
	h.wantInner("the palette")
	h.closeDerived()

	// 4c. From keys: g R lists the saved recipes and Enter applies one…
	h.selectStage()
	pressRun(a, "g", "R")
	if a.palette == nil || a.palette.query != ":recipe " || len(a.palette.items) != 1 || a.palette.items[0].Args.Name != "stage-config" {
		t.Fatalf("g R: %+v", a.palette)
	}
	pressRun(a, "enter")
	h.wantInner("g R")
	h.closeDerived()
	// …and g . applies the last one again, to whatever is selected now.
	h.selectStage()
	pressRun(a, "g", ".")
	h.wantInner("g .")

	// The same recipe over the same span switches to its tab instead of
	// opening another.
	h.selectStage()
	pressRun(a, "g", ".")
	if a.Tabs() != 2 || a.ActiveTab() != 1 {
		t.Errorf("the same recipe twice: %d tabs, active %d", a.Tabs(), a.ActiveTab())
	}
	h.closeDerived()

	// A closed derived buffer is made again from the sidecar's recipe.
	a.focus = PanelEvidence
	parent.evPanel.Bottom()
	a.Render()
	if !strings.Contains(strings.Join(plain(a), "\n"), "closed · enter reopens") {
		t.Fatal("the closed derived buffer is not listed")
	}
	h.run("jump.to", Args{Cursor: true})
	h.wantInner("reopen from the sidecar")
	h.closeDerived()

	// 5. Applied to bytes it does not decode, the recipe says which step
	// failed and opens nothing.
	a.focus = PanelCenter
	h.run("jump.to", Args{Offset: 0, Length: 64, HasOffset: true})
	a.focus = PanelCenter
	pressRun(a, "g", ".")
	h.settle()
	if a.Tabs() != 1 || !strings.Contains(a.Status(), "derive: step 3 (base64)") {
		t.Errorf("a recipe that fails: %d tabs, %q", a.Tabs(), a.Status())
	}
}

// TestRecipeNoAutoScan: a recipe saved with scan off makes a buffer the
// engines do not touch until g S (configurable per
// recipe), and a recipe that names its own span needs no selection.
func TestRecipeNoAutoScan(t *testing.T) {
	st := gen.Staged()
	set := derive.NewSet()
	set.Put(&derive.Saved{ID: "quiet", Recipe: derive.Join(st.Off, st.Len, st.Steps), AutoScan: false})
	h := newRecipeHarness(t, set)
	a := h.a
	a.focus = PanelCenter
	if ok, why := a.Can("recipe.apply", Args{Name: "quiet"}); !ok {
		t.Fatalf("a recipe with its own slice needs no selection: %q", why)
	}
	if ok, why := a.Can("recipe.apply", Args{Name: "nope"}); ok || !strings.Contains(why, "no saved recipe") {
		t.Errorf("an unknown recipe: %v %q", ok, why)
	}
	h.run("recipe.apply", Args{Name: "quiet"})
	d := h.wantInner("a fixed recipe")
	if !d.der.unscanned || len(d.slots) != 0 || !strings.Contains(a.Status(), "not scanned (the recipe has scan off; g S scans)") {
		t.Fatalf("scan off: unscanned %v, slots %v, %q", d.der.unscanned, d.slots, a.Status())
	}
	if d.file == nil || d.file.Format != "pe" {
		t.Error("an unscanned buffer is still parsed")
	}
	groups, _ := a.derivedGroups(a.samples[0])
	if len(groups) != 1 || !strings.Contains(groups[0].Note, "not scanned") {
		t.Errorf("parent's group: %+v", groups)
	}
	// A recipe with its own span leaves nothing for g . to apply elsewhere.
	if ok, _ := a.Can("recipe.again", Args{}); ok {
		t.Error("g . applies after a fixed recipe")
	}
	// The bytes menu of an unscanned buffer offers the scan.
	a.focus = PanelCenter
	h.run("menu.open", Args{})
	if !slices.ContainsFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "derive.scan" && !it.off }) {
		t.Errorf("menu has no live scan item: %+v", a.MenuItems())
	}
	pressRun(a, "esc")
	pressRun(a, "g", "S")
	h.settle()
	if d.der.unscanned {
		t.Fatal("g S left it unscanned")
	}
	if _, ok := d.ev.Key("yara:prod/SB_Stage"); !ok {
		t.Errorf("g S did not scan: %q", a.Status())
	}
	if ok, why := a.Can("derive.scan", Args{}); ok || !strings.Contains(why, "scanned already") {
		t.Errorf("derive.scan twice: %v %q", ok, why)
	}
	if groups, _ = a.derivedGroups(a.samples[0]); !groups[0].New["yara:prod/SB_Stage"] {
		t.Errorf("parent's group after the scan: %+v", groups[0])
	}
	// Loaded into the editor, a fixed recipe shows its own span and steps.
	h.run("tab.select", Args{View: 1})
	h.run("recipe.edit", Args{Name: "quiet"})
	e := a.recipeEd
	if e == nil || e.off != st.Off || e.n != st.Len || e.text != st.Steps || e.name != "quiet" || e.scan || !e.fixed {
		t.Fatalf("editor on a saved recipe: %+v (%q)", e, a.Status())
	}
}

func TestRecipeEditorEditing(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	a.recipes.dir = t.TempDir()
	a.focus = PanelCenter
	a.Run("jump.to", Args{Offset: 0x40, Length: 0x20, HasOffset: true})
	a.focus = PanelCenter
	drain(a, a.Run("recipe.edit", Args{}))
	e := a.recipeEd
	if e == nil || e.off != 0x40 || e.n != 0x20 {
		t.Fatalf("editor: %+v (%q)", e, a.Status())
	}
	hintLine := func() string {
		t.Helper()
		a.Render()
		return plain(a)[e.rect.Y+3]
	}
	// Empty: the hint lists the transforms, and the preview is the slice.
	if l := hintLine(); !strings.Contains(l, "steps joined by | : xor add sub rol ror rc4 aes") {
		t.Errorf("empty hint: %q", l)
	}
	if e.prev == nil || len(e.prev.steps) != 1 || e.prev.size != 0x20 {
		t.Errorf("preview of the slice alone: %+v", e.prev)
	}
	// A parse error names its column in the typed text, not in the whole
	// recipe, and the preview waits.
	typeDrain(a, "xor(key=0x41) | frob")
	a.Render()
	if l := strings.Join(plain(a), "\n"); e.perr == nil || !strings.Contains(l, `column 17: no transform "frob"`) {
		t.Errorf("no parse error in the box (%v):\n%s", e.perr, l)
	}
	pressRun(a, "enter")
	if a.recipeEd == nil || !strings.Contains(a.Status(), `no transform "frob"`) {
		t.Errorf("enter on a recipe that does not parse: %q", a.Status())
	}
	// Editing in the middle: Home, Delete, typing, Left/Right, Backspace.
	pressRun(a, "backspace", "backspace", "backspace", "backspace")
	typeDrain(a, "reverse")
	pressRun(a, "home")
	typeDrain(a, "nibble | ")
	if e.text != "nibble | xor(key=0x41) | reverse" || e.cur != len("nibble | ") || e.perr != nil {
		t.Fatalf("text %q, cursor %d, %v", e.text, e.cur, e.perr)
	}
	if e.prev == nil || e.prev.gen != e.gen || len(e.prev.steps) != 4 || e.prev.err != "" {
		t.Fatalf("preview: %+v", e.prev)
	}
	// The preview is what the recipe makes.
	r, _ := derive.Parse(e.recipe())
	want, err := r.Apply(context.Background(), a.buf.Data)
	if err != nil || !bytes.Equal(e.prev.head, want[:min(len(want), recipeHead)]) || e.prev.size != len(want) {
		t.Errorf("preview head %x, want %x (%v)", e.prev.head, want, err)
	}
	// The hint follows the step under the cursor.
	pressRun(a, "right", "right", "right", "right")
	if l := hintLine(); !strings.Contains(l, "xor(key, rolling?) · XOR with a repeating key") {
		t.Errorf("hint in xor: %q", l)
	}
	pressRun(a, "delete", "delete", "delete")
	if e.text != "nibble | xor(=0x41) | reverse" || e.perr == nil {
		t.Errorf("delete: %q %v", e.text, e.perr)
	}
	typeDrain(a, "key")
	if e.text != "nibble | xor(key=0x41) | reverse" || e.perr != nil || e.prev.gen != e.gen {
		t.Errorf("retyped: %q %v", e.text, e.perr)
	}
	pressRun(a, "ctrl+u")
	if e.text != "" || e.cur != 0 {
		t.Errorf("ctrl+u: %q %d", e.text, e.cur)
	}
	// A step that fails is named, with the steps before it scored.
	typeDrain(a, "reverse | zlib | hex")
	a.Render()
	if p := e.prev; p == nil || p.failed != 2 || !strings.Contains(p.err, "zlib") || len(p.steps) != 3 {
		t.Fatalf("failing preview: %+v", e.prev)
	}
	if !strings.Contains(strings.Join(plain(a), "\n"), "  3 zlib: bad input: zlib") {
		t.Error("the failing step is not shown")
	}
	pressRun(a, "enter")
	if a.recipeEd == nil || !strings.Contains(a.Status(), "step 3 fails") {
		t.Errorf("enter on a failing recipe: %q", a.Status())
	}
	// Paste goes in at the cursor as one line.
	pressRun(a, "ctrl+u")
	_, cmd := a.Update(tea.PasteMsg{Content: "swap(4)\n"})
	drain(a, cmd)
	if e.text != "swap(4)" || e.prev == nil || e.prev.err != "" {
		t.Errorf("paste: %q %+v", e.text, e.prev)
	}
	// Fields: Tab moves, the scan toggle flips, a name takes no spaces.
	pressRun(a, "tab")
	typeDrain(a, "my recipe")
	pressRun(a, "tab", "space")
	if e.name != "my-recipe" || e.field != recScan || e.scan {
		t.Errorf("fields: name %q, field %d, scan %v", e.name, e.field, e.scan)
	}
	pressRun(a, "ctrl+s")
	s, ok := a.recipes.set.Get("my-recipe")
	if !ok || s.Recipe != "swap(4)" || s.AutoScan {
		t.Fatalf("saved: %+v (%q)", s, a.Status())
	}
	pressRun(a, "ctrl+s")
	if !strings.Contains(a.Status(), "replaced recipes/my-recipe.toml") {
		t.Errorf("saving again: %q", a.Status())
	}
	// Mouse: a click on the scan value flips it, on [esc] closes; a click
	// outside closes too.
	a.Render()
	clickHit := func(field int) {
		t.Helper()
		for _, h := range e.hits {
			if h.field == field {
				clickDrain(a, h.x0, h.y, tea.MouseLeft)
				a.Render()
				return
			}
		}
		t.Fatalf("no clickable cell for field %d", field)
	}
	clickHit(recScan)
	if !e.scan {
		t.Error("a click on scan did not flip it")
	}
	clickHit(-2) // [esc] cancel
	if a.recipeEd != nil {
		t.Error("a click on [esc] left the editor open")
	}
}

func TestRecipeEditorMouseAndSizes(t *testing.T) {
	for _, sz := range [][2]int{{24, 8}, {40, 12}, {60, 14}, {80, 22}, {98, 22}, {160, 48}} {
		a := newSampleApp(t, fixtureSample(), sz[0], sz[1], nil)
		a.focus = PanelCenter
		a.Run("jump.to", Args{Offset: 0x40, Length: 0x80, HasOffset: true})
		a.focus = PanelCenter
		drain(a, a.Run("recipe.edit", Args{}))
		if a.recipeEd == nil {
			t.Fatalf("%v: no editor (%q)", sz, a.Status())
		}
		typeDrain(a, "xor(key=0x41) | reverse | swap(4) | nibble | add(1) | sub(1) | rol(1) | ror(1) | take(0x40)")
		frame := plain(a)
		if len(frame) > sz[1] {
			t.Errorf("%v: %d lines", sz, len(frame))
		}
		for i, l := range frame {
			if w := ansi.StringWidth(l); w > sz[0] {
				t.Errorf("%v: line %d is %d wide: %q", sz, i, w, l)
			}
		}
		e := a.recipeEd
		if r := e.rect; r.X < 0 || r.Y < 0 || r.X+r.W > sz[0] {
			t.Errorf("%v: editor at %+v", sz, r)
		}
		if sz[1] >= 22 {
			if r := e.rect; r.Y+r.H > sz[1] {
				t.Errorf("%v: editor at %+v runs off the screen", sz, r)
			}
			// The last step is on screen whatever was cut above it.
			if !strings.Contains(strings.Join(frame, "\n"), " 10 take(0x40)") {
				t.Errorf("%v: the last step is not shown", sz)
			}
		}
		// A click in the line moves the cursor there.
		if sz[0] >= 98 {
			off := e.textOff // the line is scrolled when it is longer than the box
			clickDrain(a, e.textX+3, e.textY, tea.MouseLeft)
			if e.cur != off+3 || e.field != recRecipe {
				t.Errorf("%v: click in the line: cursor %d, scrolled by %d", sz, e.cur, off)
			}
		}
		// A click outside closes it and runs nothing.
		clickDrain(a, 0, sz[1]-1, tea.MouseLeft)
		if a.recipeEd != nil || a.Tabs() != 1 {
			t.Errorf("%v: click outside: open %v, %d tabs", sz, a.recipeEd != nil, a.Tabs())
		}
	}
}

// TestRecipeParity: each recipe command has its key, its palette entry
// and a menu item, with a reason when it cannot run.
func TestRecipeParity(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	a.focus = PanelCenter
	for id, key := range map[CommandID]string{"recipe.edit": "g X", "recipe.apply": "g R", "recipe.again": "g .", "derive.scan": "g S"} {
		act, ok := a.Keymap().Lookup(key)
		if !ok || act.Command != id {
			t.Errorf("%s: key %q resolves to %+v", id, key, act)
		}
		if !slices.ContainsFunc(a.Registry().Palette(), func(e PaletteEntry) bool { return e.Command == id }) {
			t.Errorf("%s: no palette entry", id)
		}
		inMenu := false
		for _, specs := range menuTable {
			inMenu = inMenu || slices.ContainsFunc(specs, func(s menuSpec) bool { return s.Command == id && s.Key == key })
		}
		if !inMenu {
			t.Errorf("%s: no menu item", id)
		}
		if cmdCan[id] == nil {
			t.Errorf("%s: no check in cmdCan", id)
		}
	}
	// With no recipes saved the list says how to make one, in Can and in
	// the palette.
	if ok, why := a.Can("recipe.apply", Args{}); ok || !strings.Contains(why, "Ctrl-S saves one") {
		t.Errorf("recipe.apply with none saved: %v %q", ok, why)
	}
	press(a, ":")
	typeDrain(a, "recipe ")
	if its := a.palette.items; len(its) != 1 || its[0].runnable || !strings.Contains(its[0].Title, "none saved yet") {
		t.Errorf(":recipe with none saved: %+v", a.palette.items)
	}
	press(a, "esc")
	// With some, ":recipe" narrows by name and ":recipe edit" loads one.
	a.recipes.set.Put(&derive.Saved{ID: "alpha", Recipe: "base64 | zlib", AutoScan: true})
	a.recipes.set.Put(&derive.Saved{ID: "beta", Recipe: "xor(key=0x41)", AutoScan: true})
	press(a, ":")
	typeDrain(a, "recipe bet")
	if its := a.palette.items; len(its) != 1 || its[0].Args.Name != "beta" || its[0].Command != "recipe.apply" {
		t.Errorf(":recipe bet: %+v", a.palette.items)
	}
	press(a, "esc", ":")
	typeDrain(a, "recipe edit alpha")
	if its := a.palette.items; len(its) != 1 || its[0].Command != "recipe.edit" || its[0].Args.Name != "alpha" {
		t.Fatalf(":recipe edit alpha: %+v", a.palette.items)
	}
	// Without a selection the entry is greyed with the reason.
	if ok, why := a.paletteCheck(&a.palette.items[0]); ok || !strings.Contains(why, "select bytes first") {
		t.Errorf("edit with no selection: %v %q", ok, why)
	}
	press(a, "esc")
	a.Run("jump.to", Args{Offset: 0x40, Length: 0x20, HasOffset: true})
	a.focus = PanelCenter
	press(a, ":")
	typeDrain(a, "recipe edit alpha")
	pressRun(a, "enter")
	if e := a.recipeEd; e == nil || e.text != "base64 | zlib" || e.name != "alpha" || e.off != 0x40 || e.fixed {
		t.Fatalf("editor from :recipe edit: %+v (%q)", a.recipeEd, a.Status())
	}
	pressRun(a, "esc")
	// The menu lists at most recipeMenuMax by name; the rest are behind
	// "Apply a saved recipe…".
	for i := range 6 {
		a.recipes.set.Put(&derive.Saved{ID: fmt.Sprintf("more%d", i), Recipe: "reverse", AutoScan: true})
	}
	a.focus = PanelCenter
	a.Run("menu.open", Args{})
	n := 0
	for _, it := range a.menu.items {
		if it.cmd == "recipe.apply" && it.args.Name != "" {
			n++
		}
	}
	if n != recipeMenuMax {
		t.Errorf("menu lists %d recipes by name", n)
	}
}

// TestConfigBlobTransformMeta: a config-blob rule drafted in a derived
// buffer carries the transform in its metadata, and no other template
// does.
func TestConfigBlobTransformMeta(t *testing.T) {
	sm := wizard.Sample{SHA256: sha256.Sum256([]byte("derived")), Size: 512, Format: "unknown",
		Transform: `from 3f9a: slice(0x13600,0x400) | rc4(key="k\"ey") | zlib`}
	d := wizard.New(nil, sm, wizard.DefaultSetup("analyst"), "2026-11-15")
	d.Template = wizard.ConfigBlob
	r := d.Sync()
	if !strings.Contains(r.Text, `transform = "from 3f9a: slice(0x13600,0x400) | rc4(key=\"k\\\"ey\") | zlib"`) {
		t.Errorf("config-blob rule has no transform metadata:\n%s", r.Text)
	}
	d.Template = wizard.StringsNofM
	if r = d.Sync(); strings.Contains(r.Text, "transform") {
		t.Errorf("strings-n-of-m keeps the transform:\n%s", r.Text)
	}
	d.Template = wizard.ConfigBlob
	d.Sample.Transform = ""
	if r = d.Sync(); strings.Contains(r.Text, "transform") {
		t.Errorf("a raw file's config-blob rule has a transform:\n%s", r.Text)
	}
}

// TestRecipeEditorParams: what a step takes is on the screen while it is
// being typed, a row a parameter, the one being written marked, and a
// parse error does not take its place.
func TestRecipeEditorParams(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	a.recipes.dir = t.TempDir()
	a.focus = PanelCenter
	a.Run("jump.to", Args{Offset: 0x40, Length: 0x20, HasOffset: true})
	a.focus = PanelCenter
	drain(a, a.Run("recipe.edit", Args{}))
	e := a.recipeEd
	rows := func() []string {
		t.Helper()
		a.Render()
		return plain(a)[e.rect.Y+3 : e.rect.Y+e.rect.H]
	}
	row := func(has string) string {
		t.Helper()
		for _, l := range rows() {
			if strings.Contains(l, has) {
				return l
			}
		}
		t.Fatalf("no row with %q:\n%s", has, strings.Join(rows(), "\n"))
		return ""
	}
	// The name alone: every parameter has a row, none is marked, and the
	// error says what is missing.
	typeDrain(a, "aes")
	for _, want := range []string{"key ", "iv? ", "mode? ", "pad? ", "aad? "} {
		if l := row("    " + want); strings.Contains(l, "▸") {
			t.Errorf("%q is marked before the bracket: %q", want, l)
		}
	}
	if l := row("    key "); !strings.Contains(l, `0x… "text" @offset+len`) || !strings.Contains(l, "16, 24 or 32 bytes") {
		t.Errorf("key's row: %q", l)
	}
	if l := row("    mode? "); !strings.Contains(l, "cbc | ecb | ctr | gcm") {
		t.Errorf("mode's row: %q", l)
	}
	row("aes needs key")
	if l := rows()[0]; !strings.Contains(l, "aes(key, iv?, mode?, pad?, aad?) · AES decrypt") {
		t.Errorf("the step's line with a parse error: %q", l)
	}
	// By position, by name, inside a "text" and after the bracket closes.
	for _, c := range []struct{ typed, marked string }{
		{"(", "key"},
		{"0x00112233445566778899aabbccddeeff, ", "iv?"},
		{"mode=", "mode?"},
		{"ecb, aad=\"a,b)", "aad?"},
		{"\")", ""},
	} {
		typeDrain(a, c.typed)
		n := 0
		for _, l := range rows() {
			if strings.Contains(l, "▸") {
				n++
				if !strings.Contains(l, "▸ "+c.marked+" ") {
					t.Errorf("after %q: marked %q, want %s", e.text, l, c.marked)
				}
			}
		}
		if want := min(len(c.marked), 1); n != want {
			t.Errorf("after %q: %d rows marked, want %d", e.text, n, want)
		}
	}
	if e.perr != nil {
		t.Errorf("%q: %v", e.text, e.perr)
	}
	// A step that takes nothing has no rows, and the box is no taller.
	pressRun(a, "ctrl+u")
	typeDrain(a, "reverse")
	h := e.rect.H
	pressRun(a, "ctrl+u")
	typeDrain(a, "aes(key=0x00112233445566778899aabbccddeeff, mode=ecb)")
	a.Render()
	if e.rect.H != h+5 {
		t.Errorf("box of %d rows with aes, %d with reverse", e.rect.H, h)
	}
	// A screen too short for the rows still gets the recipe and the buttons.
	a.Update(tea.WindowSizeMsg{Width: 120, Height: 14})
	if l := strings.Join(rows(), "\n"); !strings.Contains(l, "[enter] open") {
		t.Errorf("no buttons at 14 rows:\n%s", l)
	}
}

// TestStepText: a menu types a step up to where its first value goes.
func TestStepText(t *testing.T) {
	for name, want := range map[string]string{"rc4": "rc4(key=", "base64": "base64", "reverse": "reverse", "add": "add(value="} {
		sp, ok := transform.Lookup(name)
		if !ok || stepText(sp) != want {
			t.Errorf("%s: %q, want %q", name, stepText(sp), want)
		}
	}
}

func TestGoldenRecipeEditor(t *testing.T) {
	goldenScenario(t, "recipe_editor", func(a *App) {
		a.focus = PanelCenter
		a.Run("jump.to", Args{Offset: 0x40, Length: 0x80, HasOffset: true})
		a.focus = PanelCenter
		drain(a, a.Run("recipe.edit", Args{}))
		typeDrain(a, "xor(key=0x41) | reverse | take(0x30)")
	})
}
