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

	"staticbench/internal/cases"
	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// derivedFixture is an outer PE whose .ndata section holds a whole inner
// PE (with a marker string) and whose .pad section holds raw x86-64 code
// and filler. Nothing in it runs: it is built by testdata/gen and only
// mapped, sliced and scanned.
func derivedFixture() (outer, inner, code []byte) {
	inner = gen.PE(gen.PE64, gen.DLL, gen.Seed(9),
		gen.Section(".rdata", gen.Strings([]string{"inner-marker-4F1C77A2", "second inner string"}, nil).Data))
	code = gen.CodeX64(256, 3)
	pad := append(slices.Clone(code), bytes.Repeat([]byte{0xA5}, 4096)...)
	outer = gen.PE(gen.PE64, gen.Seed(11),
		gen.Section(".ndata", inner),
		gen.Section(".pad", pad))
	return outer, inner, code
}

// TestDerivedDoneWhen: a Hex selection opens
// as a derived buffer with its own hex, strings and YARA-X hits; its hits
// show in the parent's Evidence panel under a buffer group; jump-to works
// from both sides; a cart item in the derived buffer stores the source span
// and the recipe in the case.
func TestDerivedDoneWhen(t *testing.T) {
	outer, inner, code := derivedFixture()
	innerOff := int64(bytes.Index(outer, inner))
	codeOff := int64(bytes.Index(outer, code))
	if innerOff < 0 || codeOff < 0 || len(outer) < 2*len(inner) {
		t.Fatalf("fixture: inner @%d, code @%d, %d/%d bytes", innerOff, codeOff, len(inner), len(outer))
	}
	eng := testEngines(t, fmt.Sprintf(`
rule SB_Marker { strings: $a = "inner-marker-4F1C77A2" condition: $a }
rule SB_Stage { strings: $a = "inner-marker-4F1C77A2" condition: is_pe and $a and filesize < %d }`, len(inner)+1))
	home := t.TempDir()
	kases, sidecars := cases.Open(filepath.Join(home, "cases")), derive.Open(filepath.Join(home, "cache"))
	p := filepath.Join(t.TempDir(), "outer.exe")
	if err := os.WriteFile(p, outer, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, Cases: kases, Derived: sidecars})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 140, Height: 44})
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	settle := func() {
		t.Helper()
		deadline := time.After(30 * time.Second)
		for first := true; first || !a.Settled(); first = false {
			select {
			case m := <-ch:
				drain(a, func() tea.Msg { return m })
			case <-deadline:
				t.Fatal("did not settle")
			case <-time.After(50 * time.Millisecond):
			}
		}
		a.Render()
	}
	run := func(id CommandID, args Args) {
		t.Helper()
		drain(a, a.Run(id, args))
		a.Render()
	}
	settle()
	parent := a.sampleTab
	if _, ok := parent.ev.Key("yara:prod/SB_Stage"); ok {
		t.Fatal("SB_Stage matches the parent: the fixture cannot show what the derived buffer adds")
	}

	// Nothing selected: the command says what it needs, and so does Can.
	a.focus = PanelCenter
	if ok, why := a.Can("derive.open", Args{}); ok || !strings.Contains(why, "select bytes first") {
		t.Errorf("Can without a selection: %v %q", ok, why)
	}
	if ok, why := a.Can("derive.source", Args{}); ok || !strings.Contains(why, "not a derived buffer") {
		t.Errorf("derive.source in a raw file: %v %q", ok, why)
	}

	// 1. A Hex selection opens as a derived buffer in a new tab.
	run("jump.to", Args{Offset: innerOff, Length: int64(len(inner)), HasOffset: true})
	a.focus = PanelCenter
	run("derive.open", Args{})
	settle()
	if a.Tabs() != 2 || a.ActiveTab() != 1 || !a.isDerived() {
		t.Fatalf("tabs %d, active %d, derived %v: %q", a.Tabs(), a.ActiveTab(), a.isDerived(), a.Status())
	}
	d := a.sampleTab
	if d.buf.ID != sha256.Sum256(inner) || !bytes.Equal(d.buf.Data, inner) || d.buf.Format.Format != "pe" {
		t.Errorf("derived buffer: %s %s, %d bytes", d.buf.ID, d.buf.Format.Format, d.buf.Size)
	}
	want := evidence.Span{BufferID: parent.buf.ID, Offset: innerOff, Length: int64(len(inner))}
	if *d.buf.Parent != want || d.buf.Lineage.Recipe != derive.SliceRecipe(innerOff, int64(len(inner))) {
		t.Errorf("lineage: %+v %+v", d.buf.Parent, d.buf.Lineage)
	}
	// Its own hex, strings, structure and YARA-X hits.
	if d.hexView == parent.hexView || d.file == nil || d.file.Format != "pe" {
		t.Errorf("no views or native parse of its own: file %+v", d.file)
	}
	if !slices.ContainsFunc(d.ev.StringEntries(), func(e *session.Entry) bool { return e.Value == "inner-marker-4F1C77A2" }) {
		t.Error("the derived buffer's strings do not hold the marker")
	}
	stage, ok := d.ev.Key("yara:prod/SB_Stage")
	if !ok || len(stage.Children) == 0 || len(stage.Children[0].Spans) == 0 {
		t.Fatalf("SB_Stage in the derived buffer: %+v", stage)
	}
	hit := stage.Children[0].Spans[0]
	if hit.BufferID != d.buf.ID || !bytes.Equal(inner[hit.Offset:hit.End()], []byte("inner-marker-4F1C77A2")) {
		t.Errorf("hit span %+v is not in the derived buffer's own offsets", hit)
	}
	head := plain(a)[0]
	for _, w := range []string{"from " + shortID(parent) + " › slice(", "not in the corpus"} {
		if !strings.Contains(head, w) {
			t.Errorf("header %q has no %q", head, w)
		}
	}

	// 2. The parent's Evidence panel lists the hits under a buffer group.
	run("tab.select", Args{View: 1})
	groups, _ := a.derivedGroups(parent)
	if len(groups) != 1 || groups[0].Buffer != d.buf.ID || len(groups[0].Entries) != 2 ||
		!groups[0].New["yara:prod/SB_Stage"] || groups[0].New["yara:prod/SB_Marker"] {
		t.Fatalf("groups: %+v", groups)
	}
	a.focus = PanelEvidence
	parent.evPanel.Bottom()
	a.Render()
	screen := strings.Join(plain(a), "\n")
	for _, w := range []string{"DERIVED " + shortID(d), "2 found · 1 new here", "+SB_Stage"} {
		if !strings.Contains(screen, w) {
			t.Errorf("parent's Evidence panel has no %q", w)
		}
	}
	if id, key, ok := parent.evPanel.CursorDerived(); !ok || id != d.buf.ID || key == "" {
		t.Fatalf("cursor on a derived row: %v %q %v", id, key, ok)
	}
	if _, isKey := parent.evPanel.CursorKey(); isKey {
		t.Error("a derived row is not the parent's own evidence")
	}

	// 3. Jump-to from the parent's group row lands on that evidence in
	// the derived buffer…
	_, key, _ := parent.evPanel.CursorDerived()
	run("jump.to", Args{Cursor: true})
	if a.sampleTab != d || a.selEntry() == nil || a.selEntry().Key != key {
		t.Fatalf("enter on a group row: tab %d, selection %+v", a.ActiveTab(), a.selEntry())
	}
	if int64(d.hexView.Cursor()) != hit.Offset {
		t.Errorf("derived cursor %#x, want %#x", d.hexView.Cursor(), hit.Offset)
	}
	// …and from the derived buffer back to the exact source bytes.
	a.focus = PanelCenter
	run("derive.source", Args{})
	if a.sampleTab != parent || int64(parent.hexView.Cursor()) != innerOff+hit.Offset {
		t.Errorf("source jump: tab %d, cursor %#x, want %#x", a.ActiveTab(), parent.hexView.Cursor(), innerOff+hit.Offset)
	}
	// g p on the group row in the parent selects the whole source span.
	a.focus = PanelEvidence
	run("derive.source", Args{})
	if lo, hi, sel := parent.hexView.Selection(); !sel || int64(lo) != innerOff || int64(hi) != innerOff+int64(len(inner))-1 {
		t.Errorf("source span selection: %#x..%#x %v", lo, hi, sel)
	}
	// Back returns across the tabs.
	run("tab.select", Args{View: 2})

	// 4. A cart item in the derived buffer is saved with the source span
	// and the recipe.
	a.focus = PanelCenter
	run("jump.to", Args{Offset: hit.Offset, Length: hit.Length, HasOffset: true})
	pressDrain(a, "c")
	if len(a.CaseItems()) != 1 {
		t.Fatalf("cart items in the derived buffer: %d (%q)", len(a.CaseItems()), a.Status())
	}
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	c, err := kases.Load(d.buf.ID)
	if err != nil || c == nil {
		t.Fatalf("derived case: %v %v", c, err)
	}
	if len(c.Items) != 1 || c.Items[0].Span == nil || c.Items[0].Span.BufferID != d.buf.ID || c.Items[0].Span.Offset != hit.Offset {
		t.Errorf("item: %+v", c.Items)
	}
	if len(c.Lineage) != 1 || c.Lineage[0].Buffer != d.buf.ID || c.Lineage[0].Parent != want ||
		c.Lineage[0].Recipe != derive.SliceRecipe(innerOff, int64(len(inner))) {
		t.Errorf("case lineage: %+v", c.Lineage)
	}

	// The sidecar remembers the derived buffer without its bytes, and a
	// closed one is made again from its recipe.
	nodes, err := sidecars.Load(parent.buf.ID)
	if err != nil || len(nodes) != 1 || nodes[0].ID != d.buf.ID {
		t.Fatalf("sidecar: %+v %v", nodes, err)
	}
	if raw, _ := os.ReadFile(sidecars.Path(parent.buf.ID)); bytes.Contains(raw, []byte("inner-marker")) {
		t.Error("the sidecar holds sample bytes")
	}
	run("tab.close", Args{})
	if a.Tabs() != 1 || a.sampleTab != parent {
		t.Fatalf("close: %d tabs", a.Tabs())
	}
	a.focus = PanelEvidence
	parent.evPanel.Bottom()
	a.Render()
	if !strings.Contains(strings.Join(plain(a), "\n"), "closed · enter reopens") {
		t.Error("the closed derived buffer is not listed")
	}
	run("jump.to", Args{Cursor: true})
	settle()
	if a.Tabs() != 2 || a.buf.ID != d.buf.ID || len(a.CaseItems()) != 1 {
		t.Fatalf("reopen: %d tabs, %s, %d items (%q)", a.Tabs(), shortID(a.sampleTab), len(a.CaseItems()), a.Status())
	}
	// The same span again switches to its tab instead of opening a third.
	run("tab.select", Args{View: 1})
	a.focus = PanelCenter
	run("jump.to", Args{Offset: innerOff, Length: int64(len(inner)), HasOffset: true})
	run("derive.open", Args{})
	if a.Tabs() != 2 || a.ActiveTab() != 1 {
		t.Errorf("same span twice: %d tabs, active %d", a.Tabs(), a.ActiveTab())
	}

	// 5. Raw bytes: no native parse, so no architecture until A picks one.
	run("tab.select", Args{View: 1})
	a.focus = PanelCenter
	run("jump.to", Args{Offset: codeOff, Length: int64(len(code)), HasOffset: true})
	run("derive.open", Args{})
	settle()
	raw := a.sampleTab
	if a.Tabs() != 3 || !raw.isDerived() || raw.file != nil {
		t.Fatalf("raw slice: %d tabs, file %v (%q)", a.Tabs(), raw.file, a.Status())
	}
	if ok, _ := a.Can("dis.range", Args{}); ok {
		t.Error("dis.range applies before an architecture is chosen")
	}
	run("dis.arch", Args{Step: 1})
	run("dis.arch", Args{Step: 1})
	if raw.der.rawArch != "x86_64" || !strings.Contains(plain(a)[0], "as x86-64") {
		t.Fatalf("arch %q, header %q", raw.der.rawArch, plain(a)[0])
	}
	run("jump.to", Args{Offset: 0, HasOffset: true})
	a.focus = PanelCenter
	run("dis.range", Args{})
	settle()
	if raw.dis.view == nil || raw.dis.view.Listing() == nil || len(raw.dis.view.Listing().Lines) < 8 {
		t.Fatalf("no listing for the raw slice: %q", a.Status())
	}
	if l := raw.dis.view.Listing(); l.Arch != "x86_64" || l.Lines[0].Addr != 0 {
		t.Errorf("listing: %s, first address %#x", l.Arch, l.Lines[0].Addr)
	}
	// A parsed file keeps its own architecture.
	run("tab.select", Args{View: 1})
	if ok, why := a.Can("dis.arch", Args{}); ok || !strings.Contains(why, "native parse") {
		t.Errorf("dis.arch on a parsed PE: %v %q", ok, why)
	}

	// 6. A buffer of 64 bytes or fewer is shown but not scanned.
	a.focus = PanelCenter
	run("jump.to", Args{Offset: codeOff, Length: 64, HasOffset: true})
	run("derive.open", Args{})
	if a.Tabs() != 4 || !strings.Contains(a.Status(), "not scanned") || len(a.slots) != 0 {
		t.Errorf("tiny slice: %d tabs, %q, slots %v", a.Tabs(), a.Status(), a.slots)
	}
	settle()
}
