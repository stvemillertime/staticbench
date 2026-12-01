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

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cases"
	"staticbench/internal/derive"
	"staticbench/internal/derive/brute"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// newXorHarness is an XORed fixture open in the shell with the real
// YARA-X engine pool, a case store and a sidecar store. SB_Stage matches
// only the decoded inner PE.
func newXorHarness(t *testing.T, st gen.XORStage) *recipeHarness {
	t.Helper()
	eng := testEngines(t, fmt.Sprintf(`
rule SB_Stage { strings: $a = %q condition: is_pe and $a and filesize < %d }`, gen.StageMarker, len(st.Inner)+1))
	home := t.TempDir()
	h := &recipeHarness{t: t, recipes: filepath.Join(home, "recipes"), kases: cases.Open(filepath.Join(home, "cases"))}
	p := filepath.Join(t.TempDir(), "outer.exe")
	if err := os.WriteFile(p, st.Outer, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, Cases: h.kases,
		Derived: derive.Open(filepath.Join(home, "cache")), Recipes: &Recipes{Set: derive.NewSet(), Dir: h.recipes}})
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

// selectSpan selects [off, off+n) in the hex view.
func selectSpan(h *recipeHarness, off, n int64) {
	h.t.Helper()
	h.run("tab.select", Args{View: 1})
	h.a.focus = PanelCenter
	h.run("jump.to", Args{Offset: off, Length: n, HasOffset: true})
	h.a.focus = PanelCenter
}

func frameHas(a *App, s string) bool { return strings.Contains(ansi.Strip(a.Render()), s) }

// rowsHave reports whether the frame has s when the space between the
// words of a row does not count: the Structures view sets a row's parts
// in columns, as wide as the rows of its group need.
func rowsHave(frame, s string) bool {
	squash := func(s string) string {
		lines := strings.Split(s, "\n")
		for i, l := range lines {
			lines[i] = strings.Join(strings.Fields(l), " ")
		}
		return strings.Join(lines, "\n")
	}
	return strings.Contains(squash(frame), squash(s))
}

// TestXorBruteDoneWhen: the top-10 list
// ranks the right key first on a single-byte and a 4-byte fixture, Enter
// makes a derived buffer with the XOR recipe recorded, and the
// whole-file scan cart items the XOR'd PE as a carving candidate.
func TestXorBruteDoneWhen(t *testing.T) {
	for _, key := range [][]byte{{0x5a}, {0xde, 0xad, 0xbe, 0xef}} {
		t.Run(fmt.Sprintf("key %x", key), func(t *testing.T) {
			st := gen.XORed(key)
			h := newXorHarness(t, st)
			a := h.a
			parent := a.sampleTab
			if _, ok := parent.ev.Key("yara:prod/SB_Stage"); ok {
				t.Fatal("SB_Stage matches the outer file: the fixture cannot show what decoding adds")
			}
			recipe := fmt.Sprintf("slice(%#x,%#x) | xor(key=0x%x)", st.Off, st.Len, key)

			// Nothing selected: the command says what it needs, and so does Can.
			a.focus = PanelCenter
			if ok, why := a.Can("xor.brute", Args{}); ok || !strings.Contains(why, "select bytes first") {
				t.Errorf("Can with one byte under the cursor: %v %q", ok, why)
			}
			h.run("xor.brute", Args{})
			if _, open := a.XORList(); open {
				t.Fatal("the list opened with nothing selected")
			}

			// 1. The brute force over the encoded stage: ten rows, the right
			// key first, with what its output has going for it.
			selectSpan(h, st.Off, st.Len)
			pressRun(a, "g", "B")
			rows, open := a.XORList()
			if !open || rows != brute.Top {
				t.Fatalf("g B: open %v, %d rows (%q)", open, rows, a.Status())
			}
			best := a.xor.candidates()[0]
			if !bytes.Equal(best.Key, key) {
				t.Fatalf("the list ranks %x first, want %x", best.Key, key)
			}
			if best.Magic != "MZ" || !slices.Contains(best.Known, "This program cannot be run in DOS mode") || !slices.Equal(best.Rules, []string{"SB_Stage"}) {
				t.Errorf("the best key's output: %+v", best)
			}
			for _, want := range []string{"XOR brute force", fmt.Sprintf("0x%x", key), "+SB_Stage", fmt.Sprintf("xor(key=0x%x)", key), "MZ..", "[enter] open as derived buffer"} {
				if !frameHas(a, want) {
					t.Errorf("the list does not show %q:\n%s", want, ansi.Strip(a.Render()))
				}
			}
			if !strings.Contains(a.Status(), fmt.Sprintf("best key 0x%x", key)) {
				t.Errorf("status %q", a.Status())
			}
			// Tab narrows the list to the key's own mode, where it is first too.
			mode := xorSingle
			if len(key) > 1 {
				mode = xorMulti
			}
			for a.xor.mode != mode {
				pressRun(a, "tab")
			}
			if cs := a.xor.candidates(); len(cs) == 0 || !bytes.Equal(cs[0].Key, key) || !frameHas(a, xorModeNames[mode]) {
				t.Errorf("mode %s: %d rows", xorModeNames[mode], len(cs))
			}

			// 2. Enter: the output as a derived buffer, the XOR recipe
			// recorded as its lineage and scanned like a file.
			pressRun(a, "enter")
			h.settle()
			d := a.sampleTab
			if _, open := a.XORList(); open || !a.isDerived() || d.buf.ID != sha256.Sum256(st.Inner) || !bytes.Equal(d.buf.Data, st.Inner) {
				t.Fatalf("enter: tab %d of %d is not the inner PE (%q)", a.ActiveTab()+1, a.Tabs(), a.Status())
			}
			if d.buf.Lineage == nil || d.buf.Lineage.Recipe != recipe || d.buf.Parent.Offset != st.Off || d.buf.Parent.Length != st.Len {
				t.Errorf("lineage %+v, parent %+v, want %q", d.buf.Lineage, d.buf.Parent, recipe)
			}
			if len(d.der.lineage) != 1 || d.der.lineage[0].Recipe != recipe || d.cs.kase == nil || len(d.cs.kase.Lineage) != 1 || d.cs.kase.Lineage[0].Recipe != recipe {
				t.Errorf("the case's lineage: %+v", d.der.lineage)
			}
			if !strings.Contains(d.lineageLabel(), fmt.Sprintf("› xor(key=0x%x)", key)) {
				t.Errorf("header lineage %q", d.lineageLabel())
			}
			if _, ok := d.ev.Key("yara:prod/SB_Stage"); !ok {
				t.Error("auto-scan did not find SB_Stage in the decoded buffer")
			}
			if nodes := parent.der.known; len(nodes) != 1 || nodes[0].Recipe != recipe {
				t.Errorf("the parent's derived buffers: %+v", nodes)
			}
			// g . applies the same key to another span.
			if a.recipes.last.tail != fmt.Sprintf("xor(key=0x%x)", key) {
				t.Errorf("last recipe %q", a.recipes.last.tail)
			}
			h.closeDerived()

			// 3. The whole-file scan: the XOR'd PE is a carving candidate,
			// with the span and the key that decode it.
			pressRun(a, "g", "Z")
			h.settle()
			rows, open = a.XORList()
			if !open || rows != 1 || !parent.xs.scanned || len(parent.xs.hits) != 1 {
				t.Fatalf("g Z: open %v, %d rows, hits %+v (%q)", open, rows, parent.xs.hits, a.Status())
			}
			hit := parent.xs.hits[0]
			if hit.Kind != brute.KindPE || hit.Offset != st.Off || hit.Length != int64(len(st.Inner)) || !bytes.Equal(hit.Key, key) {
				t.Fatalf("carving candidate %+v, want the PE at %#x+%#x with key %x", hit, st.Off, len(st.Inner), key)
			}
			if want := fmt.Sprintf("1 carving candidate, the first a PE at %#x with key 0x%x", st.Off, key); !strings.Contains(a.Status(), want) {
				t.Errorf("status %q, want %q in it", a.Status(), want)
			}
			for _, want := range []string{"XOR-encoded PEs", "PE image: the DOS and PE headers decode", recipe, "a carving candidate"} {
				if !frameHas(a, want) {
					t.Errorf("the scan list does not show %q:\n%s", want, ansi.Strip(a.Render()))
				}
			}
			// Enter opens the candidate decoded: the same inner PE.
			pressRun(a, "enter")
			h.settle()
			if d := a.sampleTab; !a.isDerived() || !bytes.Equal(d.buf.Data, st.Inner) || d.buf.Lineage.Recipe != recipe {
				t.Fatalf("enter on the candidate: %q", a.Status())
			}
			h.closeDerived()
			// The tab keeps its candidates: g Z lists them again at once.
			if cmd := a.Run("xor.scan", Args{}); cmd != nil {
				t.Error("a scanned tab scans again")
			}
			if rows, open := a.XORList(); !open || rows != 1 {
				t.Errorf("g Z again: open %v, %d rows", open, rows)
			}
			pressRun(a, "esc")
			if _, open := a.XORList(); open {
				t.Error("esc left the list open")
			}
		})
	}
}

// TestXorListInput: the list by keyboard and mouse, and every way to the
// two commands.
func TestXorListInput(t *testing.T) {
	st := gen.XORed([]byte{0x5a})
	h := newXorHarness(t, st)
	a := h.a

	// Keys, the menu and the palette all reach both commands.
	keys := a.Keymap()
	for id, key := range map[CommandID]string{"xor.brute": "g B", "xor.scan": "g Z"} {
		if act, ok := keys.Lookup(key); !ok || act.Command != id {
			t.Errorf("%s: %q resolves to %+v", id, key, act)
		}
	}
	selectSpan(h, st.Off, st.Len)
	h.run("menu.open", Args{})
	for _, id := range []CommandID{"xor.brute", "xor.scan"} {
		i := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.cmd == id })
		if i < 0 || a.menu.items[i].off {
			t.Fatalf("menu: no live %s in %+v", id, a.MenuItems())
		}
	}
	i := slices.IndexFunc(a.menu.items, func(it menuItem) bool { return it.cmd == "xor.brute" })
	drain(a, a.runMenuItem(i))
	if rows, open := a.XORList(); !open || rows != brute.Top || a.menu != nil {
		t.Fatalf("the menu: open %v, %d rows", open, rows)
	}

	// j/k and G/g move, a click on a row selects it.
	pressRun(a, "j", "j", "k")
	if a.xor.cur != 1 {
		t.Errorf("j j k: row %d", a.xor.cur)
	}
	pressRun(a, "G")
	if a.xor.cur != brute.Top-1 {
		t.Errorf("G: row %d", a.xor.cur)
	}
	a.Render()
	clickDrain(a, a.xor.rect.X+6, a.xor.rowY+3, tea.MouseLeft)
	if a.xor == nil || a.xor.cur != 3 {
		t.Fatalf("click on the fourth row: %+v", a.xor)
	}
	// The mode button steps the modes; a click on the selected row opens it.
	a.Render()
	b := a.xor.btns[slices.IndexFunc(a.xor.btns, func(h editorHit) bool { return h.field == xorBtnMode })]
	clickDrain(a, b.x0, b.y, tea.MouseLeft)
	if a.xor.mode != xorSingle || a.xor.cur != 0 {
		t.Errorf("mode button: mode %d, row %d", a.xor.mode, a.xor.cur)
	}
	a.Render()
	clickDrain(a, a.xor.rect.X+6, a.xor.rowY, tea.MouseLeft)
	h.settle()
	if !a.isDerived() || !bytes.Equal(a.buf.Data, st.Inner) {
		t.Fatalf("click on the selected row: %q", a.Status())
	}
	h.closeDerived()

	// The open button does the same (the buffer is made again: its tab
	// was closed).
	selectSpan(h, st.Off, st.Len)
	h.run("xor.brute", Args{})
	a.Render()
	b = a.xor.btns[slices.IndexFunc(a.xor.btns, func(h editorHit) bool { return h.field == xorBtnOpen })]
	clickDrain(a, b.x0, b.y, tea.MouseLeft)
	h.settle()
	if !a.isDerived() || !bytes.Equal(a.buf.Data, st.Inner) {
		t.Fatalf("the open button: %q", a.Status())
	}
	h.closeDerived()

	// e loads the key into the recipe editor, where steps can follow it.
	selectSpan(h, st.Off, st.Len)
	h.run("xor.brute", Args{})
	pressRun(a, "e")
	if text, open := a.RecipeEditorOpen(); !open || a.xor != nil || text != fmt.Sprintf("slice(%#x,%#x) | xor(key=0x5a)", st.Off, st.Len) {
		t.Fatalf("e: editor %v %q", open, text)
	}
	if p := a.recipeEd.prev; p == nil || p.err != "" || p.format.Format != "pe" {
		t.Errorf("the editor's preview: %+v", p)
	}
	pressRun(a, "esc")

	// A click outside closes the list, and so does switching tabs.
	h.run("xor.brute", Args{})
	clickDrain(a, 0, a.h-1, tea.MouseLeft)
	if _, open := a.XORList(); open {
		t.Error("a click outside left the list open")
	}

	// The palette runs the scan.
	pressRun(a, "ctrl+p")
	typeDrain(a, "xor-encoded")
	if it := a.palette.items[0]; it.Command != "xor.scan" {
		t.Fatalf("palette: %+v", a.palette.items[0])
	}
	pressRun(a, "enter")
	h.settle()
	if rows, open := a.XORList(); !open || rows != 1 {
		t.Fatalf("the palette's scan: open %v, %d rows (%q)", open, rows, a.Status())
	}
	pressRun(a, "q")

	// The list fits small terminals.
	for _, sz := range [][2]int{{20, 6}, {40, 12}, {80, 22}, {98, 22}, {160, 48}} {
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		selectSpan(h, st.Off, st.Len)
		for _, id := range []CommandID{"xor.brute", "xor.scan"} {
			h.run(id, Args{})
			if _, open := a.XORList(); !open {
				t.Fatalf("%v %s: not open (%q)", sz, id, a.Status())
			}
			frame := plain(a)
			if len(frame) > sz[1] {
				t.Errorf("%v %s: %d lines", sz, id, len(frame))
			}
			for i, l := range frame {
				if w := ansi.StringWidth(l); w > sz[0] {
					t.Errorf("%v %s: line %d is %d wide", sz, id, i, w)
				}
			}
			pressRun(a, "j", "enter") // any row opens without a panic, or says why not
			h.settle()
			if a.isDerived() {
				h.closeDerived()
			}
			pressRun(a, "esc")
		}
	}
}

// TestXorNoEngine: without a YARA-X engine the brute force still ranks
// by what it can see, and a file with nothing XOR-encoded in it has no
// candidates.
func TestXorNoEngine(t *testing.T) {
	text := []byte(strings.Repeat("the quick brown fox jumps over the lazy dog and then rests in the shade of the tree. ", 12))
	enc := gen.XOR(text, []byte{0x91})
	data := gen.PE(gen.PE64, gen.Seed(4), gen.Section(".ndata", enc))
	a := newSampleApp(t, data, 140, 44, nil)
	a.focus = PanelCenter
	drain(a, a.Run("jump.to", Args{Offset: int64(bytes.Index(data, enc)), Length: int64(len(text)), HasOffset: true}))
	a.focus = PanelCenter
	drain(a, a.Run("xor.brute", Args{}))
	if rows, open := a.XORList(); !open || rows != brute.Top {
		t.Fatalf("open %v, %d rows (%q)", open, rows, a.Status())
	}
	if best := a.xor.candidates()[0]; !bytes.Equal(best.Key, []byte{0x91}) || len(best.Rules) != 0 {
		t.Errorf("best %+v", best)
	}
	if !frameHas(a, "the quick brown fox") {
		t.Errorf("no preview:\n%s", ansi.Strip(a.Render()))
	}
	press(a, "esc")

	drain(a, a.Run("xor.scan", Args{}))
	if _, open := a.XORList(); open || !strings.Contains(a.Status(), "no XOR-encoded PE") || !a.xs.scanned {
		t.Errorf("scan of a file with none: open %v, %q", open, a.Status())
	}
	drain(a, a.Run("xor.scan", Args{}))
	if _, open := a.XORList(); open || !strings.Contains(a.Status(), "no XOR-encoded PE") {
		t.Errorf("again: %q", a.Status())
	}
}
