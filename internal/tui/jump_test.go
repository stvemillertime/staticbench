package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/evidence"
	"staticbench/internal/jump"
	"staticbench/internal/parsers"
	"staticbench/internal/publish"
	"staticbench/internal/publish/entry"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views/dis"
	libview "staticbench/internal/tui/views/library"
	"staticbench/internal/tui/views/strs"
)

// jumpApp is the evidence fixture with the jump prompt open (its index
// built) and the query typed.
func jumpApp(t *testing.T, w, h int, query string) *App {
	t.Helper()
	a := newEvidenceApp(t, fixtureSample(), w, h, nil)
	openJumpTyped(t, a, query)
	return a
}

func openJumpTyped(t *testing.T, a *App, query string) {
	t.Helper()
	pressDrain(a, "ctrl+k")
	if a.jump == nil || a.jump.ix == nil {
		t.Fatalf("ctrl+k: prompt %v", a.jump != nil)
	}
	for _, r := range query {
		k := string(r)
		if r == ' ' {
			k = "space"
		}
		pressDrain(a, k)
	}
}

// jumpRowText is row i as drawn: kind and name.
func jumpRowText(a *App, i int) string {
	p := a.jump
	if i < len(p.gotos) {
		return "go " + p.gotos[i].Title
	}
	e := p.ix.At(p.f.Hits[i-len(p.gotos)].I)
	return e.Kind.String() + " " + e.Name
}

func TestJumpKinds(t *testing.T) {
	a := jumpApp(t, 160, 48, "")
	p := a.jump
	for k, want := range map[jump.Kind]int{jump.Section: 3, jump.Symbol: 2, jump.String: 13} {
		if p.ix.Counts[k] != want {
			t.Errorf("%s: %d entries, want %d", k, p.ix.Counts[k], want)
		}
	}
	if p.ix.Counts[jump.Evidence] == 0 {
		t.Error("no evidence entries")
	}
	// Strings are not listed twice: as ev too.
	for i := range int32(p.ix.Len()) {
		if e := p.ix.At(i); e.Kind == jump.Evidence && strings.HasPrefix(e.Ref, "string:") {
			t.Errorf("a string as evidence: %q", e.Name)
		}
	}
	// The empty query lists every kind in order, sections first.
	if got := jumpRowText(a, 0); got != "sec .text" {
		t.Errorf("first row %q", got)
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"Jump to anything", "all ", "sec 3", "str 13", "Enter shows it in Hex", "Tab: next kind"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
}

func TestJumpSection(t *testing.T) {
	a := jumpApp(t, 160, 48, ".rda")
	if got := jumpRowText(a, 0); got != "sec .rdata" {
		t.Fatalf("first row %q (then %q)", got, jumpRowText(a, 1))
	}
	pressDrain(a, "enter")
	if a.jump != nil {
		t.Fatal("Enter left the prompt open")
	}
	s, _ := a.file.Section(".rdata")
	if a.hexView.Cursor() != int(s.Offset) {
		t.Errorf("hex cursor %#x, want %#x", a.hexView.Cursor(), s.Offset)
	}
	if lo, hi, ok := a.hexView.Selection(); !ok || int64(lo) != s.Offset || int64(hi) != s.Offset+s.Size-1 {
		t.Errorf("selection %#x-%#x %v, want the section", lo, hi, ok)
	}
	// It is a jump: Back returns.
	pressDrain(a, "ctrl+o")
	if a.hexView.Cursor() != 0 {
		t.Errorf("after Back the cursor is %#x", a.hexView.Cursor())
	}
}

func TestJumpStringToStringsView(t *testing.T) {
	a := jumpApp(t, 160, 48, "krnl")
	if got := jumpRowText(a, 0); got != "str krnl32.dll" {
		t.Fatalf("first row %q", got)
	}
	pressDrain(a, "enter")
	sv, ok := a.panels[PanelCenter].view().(*strs.View)
	if !ok {
		t.Fatalf("center shows %s", a.panels[PanelCenter].view().Name())
	}
	key, _ := sv.CursorKey()
	if e, _ := a.ev.Key(key); e == nil || e.Value != "krnl32.dll" {
		t.Errorf("Strings cursor on %q", key)
	}
	if a.focus != PanelCenter || !strings.Contains(a.Status(), "0x408") {
		t.Errorf("focus %s, status %q", a.focus, a.Status())
	}
}

// A string the Strings view's filter hides is selected in Evidence and
// shown in Hex instead.
func TestJumpStringHidden(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	for range 6 { // the minimum length chip up past "krnl32.dll"
		a.strView.StepMinLen(1)
	}
	openJumpTyped(t, a, "krnl")
	pressDrain(a, "enter")
	if a.hexView.Cursor() != 0x408 || !strings.Contains(a.Status(), "filter hides it") {
		t.Errorf("hex cursor %#x, status %q", a.hexView.Cursor(), a.Status())
	}
}

func TestJumpEvidence(t *testing.T) {
	a := jumpApp(t, 160, 48, "sb_loader")
	if got := jumpRowText(a, 0); got != "ev yara:prod/SB_Loader" {
		t.Fatalf("first row %q", got)
	}
	if !strings.Contains(strings.Join(plain(a), "\n"), "Enter selects it in Evidence") {
		t.Error("the foot does not say what Enter does")
	}
	pressDrain(a, "enter")
	if key, ok := a.evPanel.CursorKey(); !ok || key != "yara:prod/SB_Loader" {
		t.Errorf("Evidence cursor on %q", key)
	}
}

func TestJumpFunction(t *testing.T) {
	data := fnFixture()
	a := newSampleApp(t, data, 160, 48, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	a.Update(funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}})
	openJumpTyped(t, a, "fn:")
	if a.jump.f.Total == 0 {
		t.Fatalf("no functions: %v", a.jump.ix.Counts)
	}
	e := a.jump.ix.At(a.jump.f.Hits[0].I)
	pressDrain(a, "enter")
	v, ok := a.panels[PanelCenter].view().(*dis.View)
	if !ok || v.Function() == nil || v.Function().Func.Start != e.VA {
		t.Fatalf("center %s, status %q", a.panels[PanelCenter].view().Name(), a.Status())
	}
}

func TestJumpRule(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.lib.data = &publish.Library{Entries: []publish.Entry{
		{Rule: "Alpha_One", Where: entry.Published},
		{Rule: "Qak_Loader_A", Where: entry.Draft},
	}}
	a.lib.loaded = true
	a.lib.ver++
	openJumpTyped(t, a, "qakload")
	if got := jumpRowText(a, 0); got != "rule Qak_Loader_A" {
		t.Fatalf("first row %q", got)
	}
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "draft") {
		t.Errorf("no detail:\n%s", frame)
	}
	pressDrain(a, "enter")
	lv, ok := a.panels[PanelCenter].view().(*libview.View)
	if !ok {
		t.Fatalf("center %s", a.panels[PanelCenter].view().Name())
	}
	if e, ok := lv.CursorEntry(); !ok || e.Rule != "Qak_Loader_A" {
		t.Errorf("Library cursor on %+v", e)
	}
}

func TestJumpRecentFile(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	p := filepath.Join(t.TempDir(), "other.bin")
	if err := os.WriteFile(p, fnFixture(), 0o600); err != nil {
		t.Fatal(err)
	}
	a.recents = []RecentFile{{Path: p, Format: "PE32+"}}
	openJumpTyped(t, a, "other")
	if got := jumpRowText(a, 0); got != "file other.bin" {
		t.Fatalf("first row %q", got)
	}
	pressDrain(a, "enter")
	if len(a.samples) != 2 || a.path != p {
		t.Fatalf("%d tabs, path %q (status %q)", len(a.samples), a.path, a.Status())
	}
}

// An offset typed adds goto's row on top; ":" is goto's own; rva: too.
func TestJumpGoto(t *testing.T) {
	a := jumpApp(t, 160, 48, "0x408")
	if got := jumpRowText(a, 0); got != "go goto 0x408" {
		t.Fatalf("first row %q", got)
	}
	pressDrain(a, "enter")
	if a.hexView.Cursor() != 0x408 {
		t.Errorf("hex cursor %#x", a.hexView.Cursor())
	}
	a = jumpApp(t, 160, 48, ":sec:.idata")
	if len(a.jump.gotos) != 1 || len(a.jump.f.Hits) != 0 || !strings.HasPrefix(a.jump.gotos[0].Title, "sec .idata") {
		t.Errorf(":sec: rows %d goto, %d hits", len(a.jump.gotos), len(a.jump.f.Hits))
	}
	a = jumpApp(t, 160, 48, "rva:zz")
	if len(a.jump.gotos) != 1 || a.jump.gotos[0].runnable {
		t.Errorf("rva:zz: %+v", a.jump.gotos)
	}
}

// Tab steps the kind chip; a typed prefix picks one too.
func TestJumpKindChips(t *testing.T) {
	a := jumpApp(t, 160, 48, "")
	pressDrain(a, "tab")
	if k, all := a.jump.kindNow(); all || k != jump.Section || a.jump.f.Total != 3 {
		t.Errorf("after Tab: %s %v, %d", k, all, a.jump.f.Total)
	}
	pressDrain(a, "shift+tab", "shift+tab")
	if k, all := a.jump.kindNow(); all || k != jump.String || a.jump.f.Total != 13 {
		t.Errorf("after Shift-Tab twice: %s %v, %d", k, all, a.jump.f.Total)
	}
	for _, r := range "sym:" {
		pressDrain(a, string(r))
	}
	if k, _ := a.jump.kindNow(); k != jump.Symbol || a.jump.f.Total != 2 {
		t.Errorf("sym: %s, %d", k, a.jump.f.Total)
	}
	// Tab drops the typed prefix for the chip.
	pressDrain(a, "tab")
	if k, _ := a.jump.kindNow(); a.jump.query != "" || k != jump.Evidence {
		t.Errorf("Tab after sym: query %q kind %s", a.jump.query, k)
	}
}

func TestJumpMouse(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	lines := plain(a)
	tray := lines[len(lines)-2]
	x := strings.Index(tray, "[ctrl+k] jump")
	if x < 0 {
		t.Fatalf("tray %q", tray)
	}
	clickDrain(a, len([]rune(tray[:x]))+1, len(lines)-2, tea.MouseLeft)
	if a.jump == nil {
		t.Fatal("the tray button did not open the prompt")
	}
	a.Render()
	// A chip.
	c := a.jump.chips[1] // sec
	clickDrain(a, c.x0, a.jump.chipY, tea.MouseLeft)
	if k, all := a.jump.kindNow(); all || k != jump.Section {
		t.Fatalf("chip click: %s %v", k, all)
	}
	a.Render()
	// The wheel moves the selection; a click on a row runs it.
	a.Update(tea.MouseWheelMsg{X: a.jump.rect.X + 5, Y: a.jump.chipY + 2, Button: tea.MouseWheelDown})
	if a.jump.sel == 0 {
		t.Error("the wheel did not move")
	}
	clickDrain(a, a.jump.rect.X+10, a.jump.chipY+2, tea.MouseLeft) // the second row: .rdata
	s, _ := a.file.Section(".rdata")
	if a.jump != nil || a.hexView.Cursor() != int(s.Offset) {
		t.Errorf("row click: open %v, cursor %#x", a.jump != nil, a.hexView.Cursor())
	}
	// A click outside closes it.
	pressDrain(a, "ctrl+k")
	a.Render()
	clickDrain(a, 0, 1, tea.MouseLeft)
	if a.jump != nil {
		t.Error("a click outside left it open")
	}
}

// The palette has it (and ctrl+k there carries the letters over); every
// context menu's GO group has it.
func TestJumpFromPaletteAndMenu(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	pressDrain(a, "ctrl+p")
	for _, r := range "jump to anything" {
		k := string(r)
		if r == ' ' {
			k = "space"
		}
		pressDrain(a, k)
	}
	if len(a.palette.items) == 0 || a.palette.items[0].Command != "jump.any" {
		t.Fatalf("palette: %+v", a.palette.items)
	}
	pressDrain(a, "enter")
	if a.jump == nil {
		t.Fatal("the palette entry did not open the prompt")
	}
	pressDrain(a, "esc")
	pressDrain(a, "ctrl+p", "k", "r", "n", "l", "ctrl+k")
	if a.palette != nil || a.jump == nil || a.jump.query != "krnl" || jumpRowText(a, 0) != "str krnl32.dll" {
		t.Fatalf("ctrl+k in the palette: palette %v, jump %+v", a.palette != nil, a.jump)
	}
	pressDrain(a, "ctrl+k") // closes it again
	if a.jump != nil {
		t.Fatal("ctrl+k did not close the prompt")
	}
	a.Update(tea.MouseClickMsg{X: 40, Y: 8, Button: tea.MouseRight})
	a.Update(tea.MouseReleaseMsg{X: 40, Y: 8, Button: tea.MouseRight})
	it := menuIt(t, a, "Jump to anything…")
	if it.Key != "ctrl+k" || it.Off || it.Group != groupGo {
		t.Fatalf("menu item %+v", it)
	}
	clickDrain(a, it.X, it.Y, tea.MouseLeft)
	if a.jump == nil {
		t.Fatal("the menu item did not open the prompt")
	}
}

// The index is made again when the evidence changes while the prompt is
// open, and the list follows.
func TestJumpRebuilds(t *testing.T) {
	a := jumpApp(t, 160, 48, "zebra")
	if a.jump.f.Total != 0 {
		t.Fatalf("zebra matched before it was there")
	}
	ix := a.jump.ix
	e := evidence.New(evidence.StringKey("zebra_marker"), "strings", "zebra_marker")
	e.Spans = []evidence.Span{{BufferID: a.buf.ID, Offset: 0x10, Length: 12}}
	_, c := a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: "strings", Seq: 99, Evidence: []evidence.Evidence{e}})
	drain(a, c)
	if a.jump.ix == ix || a.jump.f.Total != 1 || jumpRowText(a, 0) != "str zebra_marker" {
		t.Errorf("after a new string: same index %v, %d found", a.jump.ix == ix, a.jump.f.Total)
	}
}

// Hover explains the prompt's own words, not the sample's names; F1
// explains the prompt.
func TestJumpExplain(t *testing.T) {
	a := jumpApp(t, 160, 48, "")
	lines := plain(a)
	y := a.jump.chipY + 1
	x := strings.Index(lines[y], "sec ")
	if title, text, ok := a.jumpExplainAt(len([]rune(lines[y][:x])), y); !ok || title != "sec" || !strings.Contains(text, "section") {
		t.Errorf("hover over sec: %q %q %v", title, text, ok)
	}
	nx := strings.Index(lines[y], ".text")
	if title, _, ok := a.jumpExplainAt(len([]rune(lines[y][:nx])), y); ok {
		t.Errorf("hover over the name explained %q", title)
	}
	cx := strings.Index(lines[a.jump.chipY], "str 13")
	if title, _, ok := a.jumpExplainAt(len([]rune(lines[a.jump.chipY][:cx])), a.jump.chipY); !ok || title != "str" {
		t.Errorf("hover over the str chip: %q", title)
	}
	pressDrain(a, "f1")
	if open, _ := a.Explain(); !open || !strings.Contains(strings.Join(plain(a), "\n"), "finds what you name") {
		t.Errorf("F1: open %v", open)
	}
	pressDrain(a, "esc")
	if a.jump == nil {
		t.Error("Esc on the Explain page closed the prompt too")
	}
}

// TestGlossaryJumpOnScreen: every Jump term is drawn by some state of the
// prompt.
func TestGlossaryJumpOnScreen(t *testing.T) {
	var frames []string
	shot := func(a *App) { frames = append(frames, strings.Join(plain(a), "\n")) }
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.lib.data = &publish.Library{Entries: []publish.Entry{
		{Rule: "R1", Where: entry.Published}, {Rule: "R2", Where: entry.Draft}, {Rule: "R3", Where: entry.Off},
	}}
	a.lib.loaded = true
	a.lib.ver++
	a.recents = []RecentFile{{Path: "/tmp/x.bin"}}
	pressDrain(a, "ctrl+k")
	for range int(jump.NumKinds) + 1 {
		shot(a)
		pressDrain(a, "tab")
	}
	for _, q := range []string{"0x40", "zzzz"} {
		pressDrain(a, "ctrl+u")
		for _, r := range q {
			pressDrain(a, string(r))
		}
		shot(a)
	}
	a.jump.ix.Strings = 1 << 20 // as if the build had stopped at its cap
	shot(a)
	// The first frame of a tab whose index is not built yet.
	b := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	b.Update(keyMsg("ctrl+k"))
	shot(b)
	b.jumpIx = jump.NewIndex(nil, 0)
	b.jump.ix = nil
	b.jumpSync()
	b.jumpSync()
	shot(b)
	all := strings.Join(frames, "\n")
	for _, g := range glossary {
		if g.scope != "Jump" {
			continue
		}
		for _, term := range g.terms {
			if term == "Jump to anything" || strings.HasPrefix(term, "Enter ") && term != "Enter shows it in Hex" {
				continue // the title and the other Enter words: TestJumpRule and the rest draw them
			}
			if !strings.Contains(all, term) {
				t.Errorf("Jump: %q is never drawn", term)
			}
		}
	}
}

// Hostile names in every kind's rows are drawn as escapes, never raw.
func TestJumpHostileNames(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	h := hostileText("Z")
	e := evidence.New(evidence.StringKey("s"+h), "strings", "s"+h)
	e.Spans = []evidence.Span{{BufferID: a.buf.ID, Offset: 0x10, Length: 4}}
	k, _ := evidence.YaraKey("prod", "R")
	ev := evidence.New(k, "prod", "R")
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: "strings", Seq: 99, Evidence: []evidence.Evidence{e}})
	a.lib.data = &publish.Library{Entries: []publish.Entry{{Rule: "r" + h, Where: entry.Draft}}}
	a.lib.loaded = true
	a.lib.ver++
	a.recents = []RecentFile{{Path: "/tmp/d" + h + "/n" + h}}
	_ = ev
	var problems []string
	cleaned = func(id, _ string) { problems = append(problems, "Clean changed "+id) }
	defer func() { cleaned = nil }()
	pressDrain(a, "ctrl+k")
	a.Update(tea.PasteMsg{Content: "z" + h})
	pressDrain(a, "ctrl+u")
	for range int(jump.NumKinds) + 1 {
		problems = append(problems, frameProblems(a.Render())...)
		pressDrain(a, "tab")
	}
	pressDrain(a, "z") // every hostile name has a Z
	problems = append(problems, frameProblems(a.Render())...)
	if a.jump.f.Total < 3 {
		t.Errorf("the hostile entries were not found: %d", a.jump.f.Total)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, `\x1b`) || !strings.Contains(frame, `\u009b`) {
		t.Errorf("the escapes are not shown:\n%s", frame)
	}
}

func TestGoldenJumpAny(t *testing.T) {
	goldenEvidence(t, "jumpany", func(a *App) { pressDrain(a, "ctrl+k") })
	goldenEvidence(t, "jumpany_query", func(a *App) { pressDrain(a, "ctrl+k", "d", "l", "l") })
}

// TestJumpSizes: the prompt fits every terminal, down to the smallest.
func TestJumpSizes(t *testing.T) {
	for _, sz := range [][2]int{{20, 6}, {57, 9}, {80, 22}, {98, 22}, {300, 80}} {
		a := newEvidenceApp(t, fixtureSample(), sz[0], sz[1], nil)
		openJumpTyped(t, a, "dll")
		lines := plain(a)
		if len(lines) != sz[1] {
			t.Errorf("%v: %d lines", sz, len(lines))
		}
		for i, l := range lines {
			if w := ansi.StringWidth(l); w > sz[0] {
				t.Errorf("%v line %d is %d wide: %q", sz, i, w, l)
			}
		}
		pressDrain(a, "down", "pgdown", "pgup", "up", "enter")
	}
}
