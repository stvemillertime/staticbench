package tui

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// fakeRules serves rule sources from a map and counts calls.
type fakeRules struct {
	src   map[string]string
	calls atomic.Int32
}

func (f *fakeRules) read(set, name string) (cart.RuleSource, error) {
	f.calls.Add(1)
	if s, ok := f.src[set+"/"+name]; ok {
		return cart.RuleSource{Text: s, File: "t.yar", Line: 1}, nil
	}
	return cart.RuleSource{}, os.ErrNotExist
}

func hasLine(lines []string, s string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, s) })
}

func itemOf(t *testing.T, a *App, id evidence.CartID) cart.Item {
	t.Helper()
	for _, it := range a.CartItems() {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("%v not in the cart: %+v", id, a.CartItems())
	return cart.Item{}
}

// evFeature puts the Evidence panel's cursor on its first feature row,
// gives the panel the keys and returns the row's key.
func evFeature(t *testing.T, a *App) string {
	t.Helper()
	for !strings.HasPrefix(a.sel.key, "feature:") {
		before := a.sel.key
		press(a, "n")
		if a.sel.key == before {
			t.Fatal("no feature row in Evidence")
		}
	}
	press(a, "ctrl+w", "h")
	return a.sel.key
}

// TestCart: c puts evidence, a string, a long and a short hex selection
// and a feature in the cart; the long selection gets its region:sel key
// from a command; C, a click on the tray and the palette show the Cart
// view with each item's YARA-X; a rule's match is refused; y copies; c in
// the Cart view takes an item out; f on the keyed selection finds its
// cart item; the key is saved in the case.
func TestCart(t *testing.T) {
	data := fixtureSample()
	a := newEvidenceApp(t, data, 98, 22, nil)
	st := withCases(t, a)
	rules := &fakeRules{src: map[string]string{"prod/SB_Loader": "rule SB_Loader {\n  condition: true\n}"}}
	a.ruleSource = rules.read

	// The Evidence panel's cursor on SB_Loader: a rule's match does not
	// go in the cart, by the key or with rows marked. y still copies the
	// rule's text.
	press(a, "n", "n", "ctrl+w", "h")
	pressDrain(a, "c")
	if a.cartCount() != 0 || a.Status() != noRuleInCart {
		t.Fatalf("c on a rule's match: %d in the cart (%q)", a.cartCount(), a.Status())
	}
	pressDrain(a, "y")
	pressDrain(a, "y") // the source is read by a command: the second y has it
	if !strings.Contains(a.Status(), "copied rule SB_Loader") {
		t.Errorf("y on a rule's match: %q", a.Status())
	}
	// A feature row: c adds it.
	fkey := evFeature(t, a)
	pressDrain(a, "c")
	f1 := itemByID(t, a, 1)
	if f1.Key != fkey {
		t.Fatalf("c on evidence: %+v, want %s", f1, fkey)
	}
	if it := itemOf(t, a, 1); it.Kind != cart.KindFeature || it.Snippet == "" {
		t.Errorf("feature item %+v", it)
	}
	// A string: $s1.
	press(a, "ctrl+w", "l", "2", "j", "j", "j")
	pressDrain(a, "c")
	if it := itemOf(t, a, 2); it.Snippet != `$s1 = "krnl32.dll" ascii` {
		t.Errorf("string item %+v", it)
	}
	// A 300-byte selection: a blob, hashed by a command into region:sel.
	press(a, "1")
	a.Run("jump.to", Args{Offset: 0x400, Length: 300, HasOffset: true})
	_, c := a.Update(keyMsg("c"))
	if it := itemOf(t, a, 3); it.Pending != "hashing…" {
		t.Errorf("blob before hashing: %+v", it)
	}
	drain(a, c)
	sel := evidence.SelectionKey(data[0x400 : 0x400+300]).String()
	if f3 := itemByID(t, a, 3); f3.Key != sel || f3.Span == nil || f3.Span.Length != 300 {
		t.Fatalf("selection key %+v, want %s", f3, sel)
	}
	if it := itemOf(t, a, 3); it.Kind != cart.KindBlob || !strings.HasPrefix(it.Snippet, "hash.sha256(0x400, 300) == ") {
		t.Errorf("blob item %+v", it)
	}
	// e on the same selection edits F-0003's note (Find matches the keyed item).
	press(a, "e")
	if id, _ := a.EditorOpen(); id != 3 || len(a.CaseItems()) != 3 {
		t.Errorf("e on a keyed selection: editor %v, %d items", id, len(a.CaseItems()))
	}
	press(a, "esc")
	// An 8-byte selection: $h1, its exact bytes.
	press(a, "v")
	a.Run("jump.to", Args{Offset: 0x408, Length: 8, HasOffset: true})
	pressDrain(a, "c")
	if it := itemOf(t, a, 4); it.Snippet != "$h1 = "+cart.HexPattern(data[0x408:0x410]) {
		t.Errorf("hex item %+v", it)
	}
	// A feature through the Inspector: pe.imphash() == "…".
	var imp string
	for _, e := range a.ev.Kind(evidence.KindFeature) {
		if strings.HasPrefix(e.Key, "feature:pe.imphash=") {
			imp = e.Key
		}
	}
	if imp == "" {
		t.Fatal("fixture has no imphash feature")
	}
	a.Run("jump.to", Args{Key: imp})
	drain(a, a.Run("cart.toggle", Args{Panel: PanelInspector}))
	if it := itemOf(t, a, 5); !strings.HasPrefix(it.Snippet, `pe.imphash() == "`) {
		t.Errorf("feature item %+v", it)
	}
	// c on a string puts it in; c again takes it out.
	press(a, "2", "j", "j")
	pressDrain(a, "c")
	if _, ok := a.cs.kase.Item(6); !ok || a.cartCount() != 6 {
		t.Errorf("c on a string: %d in the cart (%q)", a.cartCount(), a.status)
	}
	pressDrain(a, "c")
	if _, ok := a.cs.kase.Item(6); ok || !strings.Contains(a.status, "F-0006 out of the cart") {
		t.Errorf("c on a cart item did not delete it: %q", a.status)
	}

	// The tray: "Cart 5: …"; a click shows the Cart view.
	tray := plain(a)[a.h-2]
	if !strings.Contains(tray, "Cart 5: base_of_code, $s1 krnl32.dll") {
		t.Errorf("tray %q", tray)
	}
	click(a, a.cartBt.x0+1, a.h-2)
	if a.panels[PanelEvidence].view() != views.View(a.CartView()) || a.focus != PanelEvidence || a.CartView() == nil {
		t.Fatal("tray click did not show the Cart view")
	}
	wideCart(t, a, 60)
	lines := plain(a)
	for _, want := range []string{"CART · fixture.dll · 5 items", "STRINGS · 2", `F-0002 $s1 = "krnl32.dll" ascii`,
		"CONDITIONS · 3", "F-0001 "} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// y copies the item under the cursor.
	v := a.CartView()
	v.SelectItem(views.CartRef{ID: 2})
	if c := a.Run("cart.copy", Args{}); c == nil || !strings.Contains(a.status, `copied $s1 = "krnl32.dll" ascii`) {
		t.Errorf("y: %q", a.status)
	}
	// Right-click on an item: the cart item's menu.
	cr, _ := a.layout.Rect(PanelEvidence) // the Cart pane
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "F-0002 $s1") })
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseRight})
	a.Render()
	open, items := a.MenuOpen()
	if !open || !slices.Equal(items[:8], []string{"Jump to target", "Copy as YARA-X", "Edit note…", "Add to the rule shown (the marked items, or this one)", "Mark or unmark", "Remove from cart", "Clear the cart (ctrl+z undoes it)", "Back"}) || a.menu.title != "cart item F-0002" {
		t.Fatalf("cart item menu %v %v %q", open, items, a.menu.title)
	}
	press(a, "esc")
	// c in the Cart view takes the item out: it is deleted.
	pressDrain(a, "c")
	if _, ok := a.cs.kase.Item(2); ok {
		t.Errorf("c in the Cart view left F-0002: %q", a.status)
	}
	if len(a.CartItems()) != 4 {
		t.Errorf("%d items after c", len(a.CartItems()))
	}
	// C and the palette reach the view too.
	press(a, "1", "C")
	if a.panels[PanelEvidence].view() != views.View(a.CartView()) || a.focus != PanelEvidence {
		t.Error("C did not show the Cart view")
	}
	press(a, "1")
	a.Run("palette.open", Args{})
	typeText(a, "show the detection")
	press(a, "enter")
	if a.panels[PanelEvidence].view() != views.View(a.CartView()) || a.focus != PanelEvidence {
		t.Error("the palette did not show the Cart view")
	}

	// y outside the cart renders without adding: a string row.
	press(a, "2", "j", "j", "j", "j")
	n := len(a.CaseItems())
	if c := a.Run("cart.copy", Args{}); c == nil || !strings.HasPrefix(a.status, "copied $s1 = ") || len(a.CaseItems()) != n {
		t.Errorf("y on a string: %q, %d items", a.status, len(a.CaseItems()))
	}

	// The selection's key and the purposes are in the saved case.
	drain(a, a.saveCase(a.sampleTab))
	saved, err := st.Load(a.buf.ID)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := saved.Item(3); !ok || f.Key != sel {
		t.Errorf("saved F-0003 %+v", f)
	}
	if rules.calls.Load() != 1 {
		t.Errorf("rule source read %d times", rules.calls.Load())
	}
}

// TestCartOpenDeferred: a case whose cart has an unhashed selection item
// opens with it not hashed until the first frame has painted; afterwards
// it lands. A rule copy saved by an older staticbench (a rule's match
// could be carted) is left out when the case is read, and no rule
// source is read for it.
func TestCartOpenDeferred(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	data := fixtureSample()
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	id := evidence.BufferID(sha256.Sum256(data))
	st := cases.Open(filepath.Join(t.TempDir(), "cases"))
	now := time.Unix(1_700_000_000, 0)
	kase := cases.New(id, now)
	kase.Add(evidence.CartItem{Span: &evidence.Span{BufferID: id, Offset: 0x400, Length: 512, Label: "selection"}}, now)
	kase.Add(evidence.CartItem{Key: "yara:prod/SB_Fixture"}, now)
	if err := st.Save(kase, 1); err != nil {
		t.Fatal(err)
	}
	rules := &fakeRules{src: map[string]string{"prod/SB_Fixture": "rule SB_Fixture { condition: true }"}}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme(), Engines: eng, Cases: st, RuleSource: rules.read})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	run := func(c tea.Cmd) { // as Bubble Tea does: commands run off the UI goroutine
		var walk func(tea.Cmd)
		walk = func(c tea.Cmd) {
			if c == nil {
				return
			}
			go func() {
				switch m := c().(type) {
				case nil:
				case tea.BatchMsg:
					for _, cc := range m {
						walk(cc)
					}
				default:
					ch <- m
				}
			}()
		}
		walk(c)
	}
	_, c := a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	run(c)
	sel := evidence.SelectionKey(data[0x400 : 0x400+512]).String()
	painted, keyAfter := false, false
	done := func() bool {
		f, _ := a.cs.kase.Item(1)
		return a.Settled() && f.Key == sel
	}
	deadline := time.After(20 * time.Second)
	for !done() {
		select {
		case m := <-ch:
			switch m.(type) {
			case firstPaintMsg:
				if len(a.hashing) != 0 || len(a.rules) != 0 || rules.calls.Load() != 0 {
					t.Errorf("cart work before the first paint: %d hashing, %d rules, %d reads", len(a.hashing), len(a.rules), rules.calls.Load())
				}
				if !strings.Contains(plain(a)[a.h-2], "Cart 1 │") {
					t.Errorf("first frame's tray %q", plain(a)[a.h-2])
				}
				painted = true
			case selKeyMsg:
				keyAfter = painted
			}
			_, c := a.Update(m)
			run(c)
			_ = a.View()
		case <-deadline:
			t.Fatalf("the cart did not settle: %+v", a.CartItems())
		}
	}
	if !keyAfter {
		t.Error("the selection was hashed before the first paint")
	}
	if it := itemOf(t, a, 1); it.Kind != cart.KindBlob || it.Snippet == "" {
		t.Errorf("blob item %+v", it)
	}
	if _, ok := a.cs.kase.Item(2); ok || a.cartCount() != 1 || rules.calls.Load() != 0 {
		t.Errorf("the saved rule copy: in the cart %v, %d items, %d source reads", ok, a.cartCount(), rules.calls.Load())
	}
	if !strings.Contains(plain(a)[a.h-2], "Cart 1: blob 512 B") || strings.Contains(plain(a)[a.h-2], "SB_Fixture") {
		t.Errorf("tray after the paint %q", plain(a)[a.h-2])
	}
}

func TestGoldenCart(t *testing.T) {
	// The Cart view: a feature from Evidence, a string, a short and a
	// long selection, a feature, a capa-less note, the tray's summary.
	goldenEvidence(t, "cart", func(a *App) {
		withCases(t, a)
		evFeature(t, a)
		pressDrain(a, "c")
		press(a, "ctrl+w", "l", "2", "j", "j", "j")
		pressDrain(a, "c")
		press(a, "1")
		a.Run("jump.to", Args{Offset: 0x400, Length: 300, HasOffset: true})
		pressDrain(a, "c")
		press(a, "v")
		a.Run("jump.to", Args{Offset: 0x408, Length: 8, HasOffset: true})
		pressDrain(a, "c", "e")
		typeText(a, "loader tag")
		press(a, "enter", "v", "C", "G", "space")
	})
}
