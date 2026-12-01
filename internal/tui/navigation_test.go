package tui

import (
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
	uv "github.com/charmbracelet/ultraviolet"

	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/structure"
	"staticbench/testdata/gen"
)

// decodeKey runs raw terminal bytes through Bubble Tea v2's own input
// decoder (ultraviolet's EventDecoder, which tea.Program uses) and returns
// the message the App would get.
func decodeKey(t *testing.T, raw string) tea.Msg {
	t.Helper()
	var d uv.EventDecoder
	n, ev := d.Decode([]byte(raw))
	if n != len(raw) {
		t.Fatalf("%q: decoded %d of %d bytes", raw, n, len(raw))
	}
	switch e := ev.(type) {
	case uv.KeyPressEvent:
		return tea.KeyPressMsg(e)
	case uv.MouseClickEvent:
		return tea.MouseClickMsg(e)
	}
	t.Fatalf("%q decoded as %T", raw, ev)
	return nil
}

// TestKeyDisambiguation pins what the real library reports:
// a legacy terminal sends 0x09 for both
// Tab and Ctrl-I, which decodes as "tab" (match.step); with the kitty
// keyboard protocol or xterm's modifyOtherKeys (both of which Bubble Tea
// v2 requests at startup), Ctrl-I is "ctrl+i" (history forward). Ctrl-O
// is distinct either way, the Alt-arrow fallbacks decode as "alt+left" /
// "alt+right", and SGR mouse buttons 8 and 9 as backward / forward.
func TestKeyDisambiguation(t *testing.T) {
	keys := map[string]string{
		"\t":             "tab",
		"\x1b[9u":        "tab",       // kitty Tab
		"\x1b[105;5u":    "ctrl+i",    // kitty Ctrl-I
		"\x1b[27;5;105~": "ctrl+i",    // modifyOtherKeys Ctrl-I
		"\x1b[Z":         "shift+tab", // legacy back-tab
		"\x0f":           "ctrl+o",
		"\x1b[1;3D":      "alt+left",
		"\x1b[1;3C":      "alt+right",
	}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	for raw, want := range keys {
		m, ok := decodeKey(t, raw).(tea.KeyPressMsg)
		if !ok || m.String() != want {
			t.Errorf("%q decodes as %v, want %q", raw, m, want)
			continue
		}
		act, bound := a.Keymap().Lookup(want)
		wantCmd := map[string]CommandID{"tab": "match.step", "shift+tab": "match.step"}[want]
		if wantCmd == "" {
			wantCmd = "history.walk"
		}
		if !bound || act.Command != wantCmd {
			t.Errorf("%q is bound to %+v, want %s", want, act, wantCmd)
		}
	}
	for raw, want := range map[string]tea.MouseButton{"\x1b[<128;10;5M": tea.MouseBackward, "\x1b[<129;10;5M": tea.MouseForward} {
		if m, ok := decodeKey(t, raw).(tea.MouseClickMsg); !ok || m.Button != want {
			t.Errorf("%q decodes as %v", raw, m)
		}
	}

	// The palette and menus show "] ]" for forward, which every terminal
	// sends, until the terminal says it tells Ctrl-I from Tab.
	press(a, "ctrl+p", "f", "o", "r", "w", "a", "r", "d")
	if s := ansiPlain(a); !strings.Contains(s, "] ]") || strings.Contains(s, "ctrl+i") {
		t.Errorf("legacy terminal: palette shows\n%s", s)
	}
	press(a, "esc")
	a.Update(tea.KeyboardEnhancementsMsg{Flags: 1})
	press(a, "ctrl+p", "f", "o", "r", "w", "a", "r", "d")
	if s := ansiPlain(a); !strings.Contains(s, "ctrl+i") {
		t.Errorf("kitty terminal: palette shows\n%s", s)
	}
}

// TestHistory: n, n, Tab and a goto each push; Ctrl-O walks back through
// the selection, match and offset, Alt-Right forward; moving by hand
// before walking back keeps the spot; a new jump drops the forward
// entries; the mouse buttons walk too.
func TestHistory(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	k32 := int(spansOf(a.buf, "krnl32.dll", "")[0].Offset)
	gpa := int(spansOf(a.buf, "GetProcAddress", "")[0].Offset)
	press(a, "ctrl+o")
	if a.Status() != "no jumps yet" {
		t.Errorf("empty history: %q", a.Status())
	}
	press(a, "n", "n") // SB_Condition (file-level: a selection, no move), SB_Loader at $s1
	press(a, "tab")    // $s2
	press(a, ":", "0", "x", "1", "0", "enter")
	wantCursor(t, a, 0x10)
	// start → SB_Condition selected → SB_Loader $s1 → $s2 → 0x10: selecting
	// evidence is a jump even when there are no bytes to go to.
	if n := a.hist.Len(); n != 5 {
		t.Fatalf("history has %d entries: %+v", n, a.hist.locs)
	}
	press(a, "ctrl+o")
	wantCursor(t, a, gpa)
	if selKey(a) != "yara:prod/SB_Loader" || a.sel.match != 1 || a.Panel(PanelCenter).Active != 0 {
		t.Errorf("back to $s2: key %q match %d", selKey(a), a.sel.match)
	}
	press(a, "alt+left")
	wantCursor(t, a, k32)
	if a.sel.match != 0 {
		t.Errorf("back to $s1: match %d", a.sel.match)
	}
	if key, ok := cursorRow(a, PanelEvidence); !ok || key != "yara:prod/SB_Loader" {
		t.Errorf("the Evidence panel's cursor did not follow: %q", key)
	}
	press(a, "ctrl+o")
	wantCursor(t, a, 0)
	if selKey(a) != "yara:prod/SB_Condition" {
		t.Errorf("back to SB_Condition: %q", selKey(a))
	}
	press(a, "ctrl+o")
	if selKey(a) != "" {
		t.Errorf("back to the start: %q", selKey(a))
	}
	press(a, "ctrl+o")
	if a.Status() != "at the oldest jump" {
		t.Errorf("oldest: %q", a.Status())
	}
	press(a, "alt+right", "alt+right", "alt+right", "alt+right")
	wantCursor(t, a, 0x10)
	press(a, "alt+right")
	if a.Status() != "at the newest jump" {
		t.Errorf("newest: %q", a.Status())
	}

	// Move by hand, walk back, walk forward: the hand-made spot is kept.
	press(a, "j", "j")
	wantCursor(t, a, 0x20)
	press(a, "ctrl+o")
	wantCursor(t, a, 0x10)
	press(a, "alt+right")
	wantCursor(t, a, 0x20)

	// Back twice, then a new jump: the forward entries are gone.
	press(a, "ctrl+o", "ctrl+o")
	wantCursor(t, a, gpa)
	press(a, ":", "0", "x", "4", "0", "enter")
	press(a, "alt+right")
	if a.Status() != "at the newest jump" {
		t.Errorf("forward after a new jump: %q", a.Status())
	}

	// Mouse back and forward buttons.
	a.Update(tea.MouseClickMsg{X: 50, Y: 10, Button: tea.MouseBackward})
	wantCursor(t, a, gpa)
	a.Update(tea.MouseClickMsg{X: 50, Y: 10, Button: tea.MouseForward})
	wantCursor(t, a, 0x40)

	// The menu's Go group has Back, and Forward greyed until there is one.
	press(a, "g", "m")
	if open, _ := a.MenuOpen(); !open || menuIt(t, a, "Back").Off || !menuIt(t, a, "Forward").Off {
		t.Errorf("menu items %+v", a.MenuItems())
	}
	press(a, "esc")

	// Enter on a Structure node is a jump too.
	n := a.hist.Len()
	press(a, "3", "j", "j", "j", "j", "j", "enter") // the .rdata section node
	// Two entries: the spot it left (the Struct view, the section's feature
	// selected by the cursor, not a jump) and the section's bytes.
	if a.hist.Len() != n+2 || !a.Hex().Selecting() {
		t.Errorf("Structure Enter: %d entries (had %d)", a.hist.Len(), n)
	}
	press(a, "ctrl+o")
	wantCursor(t, a, 0x40)
	if a.Panel(PanelCenter).Active != 2 || a.Hex().Selecting() {
		t.Errorf("back from a Structure jump: view %d selecting %v", a.Panel(PanelCenter).Active, a.Hex().Selecting())
	}
}

// cursorRow is the evidence key under a list panel's cursor.
func cursorRow(a *App, id layout.ID) (string, bool) {
	if ec, ok := a.Panel(id).view().(views.EvidenceCursor); ok {
		return ec.CursorKey()
	}
	return "", false
}

// TestGotoTargets: rva:, va:, sym:, sec: and ev: resolve through the
// structure job's native parse and the store; they need the parse.
func TestGotoTargets(t *testing.T) {
	data := fixtureSample()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	rdata, ok := f.Section(".rdata")
	if !ok {
		t.Fatal("fixture has no .rdata")
	}
	var va obj.Symbol
	for _, s := range f.Symbols {
		if s.Name == "VirtualAlloc" {
			va = s
		}
	}
	if va.Offset <= 0 {
		t.Fatalf("fixture import VirtualAlloc has no IAT offset: %+v", va)
	}
	a := newEvidenceApp(t, data, 98, 22, nil)

	gotoRun := func(q string, wantTitle string) {
		t.Helper()
		press(a, "esc", ":")
		for _, r := range q {
			press(a, string(r))
		}
		it := a.palette.items[0]
		if !it.runnable || !strings.Contains(it.Title, wantTitle) {
			t.Fatalf("%q: first item %q (runnable %v)", q, it.Title, it.runnable)
		}
		press(a, "enter")
	}
	// rva: is relative to the image base; va: is absolute. Both hex.
	rvaHex := strings.TrimPrefix(hexStr(rdata.Addr-f.ImageBase+8), "0x")
	gotoRun("rva:"+rvaHex, ".rdata")
	wantCursor(t, a, int(rdata.Offset+8))
	gotoRun("va:"+hexStr(rdata.Addr+16), "→ "+hexStr(uint64(rdata.Offset+16)))
	wantCursor(t, a, int(rdata.Offset+16))
	gotoRun("sym:virtuala", "kernel32.dll!VirtualAlloc")
	wantCursor(t, a, int(va.Offset))
	gotoRun("sec:.rdata", "sec .rdata")
	if lo, hi, sel := a.Hex().Selection(); !sel || int64(lo) != rdata.Offset || int64(hi-lo+1) != rdata.Size {
		t.Errorf("sec: selection %#x..%#x %v", lo, hi, sel)
	}
	gotoRun("ev:sb_loader", "ev yara:prod/SB_Loader")
	if selKey(a) != "yara:prod/SB_Loader" || a.sel.match != 0 {
		t.Errorf("ev: selected %q match %d", selKey(a), a.sel.match)
	}
	wantCursor(t, a, int(spansOf(a.buf, "krnl32.dll", "")[0].Offset))
	if k, _ := a.evPanel.CursorKey(); k != "yara:prod/SB_Loader" {
		t.Errorf("ev: the Evidence panel's cursor is on %q", k)
	}
	if a.hist.Len() != 6 { // start + five jumps
		t.Errorf("history: %d entries", a.hist.Len())
	}

	// Hints: unmapped addresses, unknown names, no parse yet.
	hint := func(q, want string) {
		t.Helper()
		press(a, "esc", ":")
		for _, r := range q {
			press(a, string(r))
		}
		if it := a.palette.items[0]; it.runnable || !strings.Contains(it.Title, want) {
			t.Errorf("%q: %q, want a hint with %q", q, it.Title, want)
		}
	}
	hint("va:dead0000", "not backed by file bytes")
	hint("va:xyz", "not a hex address")
	hint("sym:nosuchsym", "no symbol matches")
	hint("sec:.nope", "no section matches")
	hint("ev:nosuchkey", "no evidence key matches")
	hint("", "rva:")
	a.file = nil
	a.structView.SetTree(nil, "parsing…")
	hint("rva:10", "parsing")
	press(a, "esc")
}

func hexStr(v uint64) string { return fmt.Sprintf("%#x", v) }

// TestBreadcrumbs: the trail follows the selection and the cursor; a
// click on a crumb jumps there (and is a history entry); "g u" goes up
// one level.
func TestBreadcrumbs(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	id := "fixture.dll" // the root crumb is the file
	if got := a.Crumbs(); !slices.Equal(got, []string{id, "0x0"}) {
		t.Errorf("at open: %q", got)
	}
	k32 := int(spansOf(a.buf, "krnl32.dll", "")[0].Offset)
	press(a, "n", "n", "tab")
	if got := a.Crumbs(); !slices.Equal(got, []string{id, "SB_Loader", "$s2", hexStr(uint64(spansOf(a.buf, "GetProcAddress", "")[0].Offset))}) {
		t.Errorf("on $s2: %q", got)
	}
	// Click "SB_Loader": back to its first match.
	r, _ := a.Layout().Rect(PanelCenter)
	c := a.crumbs[1]
	n := a.hist.Len()
	click(a, r.X+c.x0, r.Y+1)
	wantCursor(t, a, k32)
	if a.hist.Len() != n+1 || a.sel.match != 0 {
		t.Errorf("crumb click: %d entries (had %d), match %d", a.hist.Len(), n, a.sel.match)
	}
	// Move off the match; g u goes back to it.
	press(a, "j", "j")
	press(a, "g", "u")
	wantCursor(t, a, k32)
	// The sample crumb drops the selection and goes to the start; then the
	// section shows.
	click(a, r.X+a.crumbs[0].x0, r.Y+1)
	wantCursor(t, a, 0)
	if selKey(a) != "" {
		t.Errorf("sample crumb kept %q", selKey(a))
	}
	press(a, ":", "0", "x", "4", "1", "0", "enter")
	if got := a.Crumbs(); !slices.Equal(got, []string{id, ".rdata", "0x410"}) {
		t.Errorf("in .rdata: %q", got)
	}
	press(a, "g", "u")
	f, _ := parsers.Parse(a.buf.Data)
	rd, _ := f.Section(".rdata")
	wantCursor(t, a, int(rd.Offset))
}

// addFixtureTab opens data as another tab of a, fed with native strings
// and its structure tree as the open path would.
func addFixtureTab(t *testing.T, a *App, data []byte, path string) *sampleTab {
	t.Helper()
	buf := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	buf.Format = format.Sniff(data)
	tab := a.addTab(buf, false, path)
	feedEngine(t, a, buf, adapters.NewStrx())
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := structure.Build(f, data, adapters.FoldPath)
	if err != nil {
		t.Fatal(err)
	}
	a.Update(structureMsg{ID: buf.ID, Root: root, File: f})
	a.Render()
	return tab
}

func secondSample() []byte {
	return gen.PE(gen.PE32, gen.Seed(9),
		gen.Section(".data", gen.Strings([]string{"second-sample-marker", "advapi32.dll"}, nil).Data),
		gen.Imports("advapi32.dll", "RegOpenKeyExA"))
}

// TestSampleTabs: each tab has its own store, selection and history; gt /
// gT, a header click and the palette ("#") switch; batches reach their
// tab while another is active; prevalence reaches every tab.
func TestSampleTabs(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	first := a.sampleTab
	press(a, "n", "n")
	press(a, "g", "t")
	if a.Status() == "" || !strings.Contains(a.Status(), "one sample") {
		t.Errorf("gt with one sample: %q", a.Status())
	}
	second := addFixtureTab(t, a, secondSample(), "/samples/second.exe")
	if a.Tabs() != 2 || a.sampleTab != second || a.ActiveTab() != 1 {
		t.Fatalf("tabs %d active %d", a.Tabs(), a.ActiveTab())
	}
	if selKey(a) != "" || a.hist.Len() != 0 || a.ev == first.ev {
		t.Error("the new tab shares state with the first")
	}
	if !strings.Contains(strings.Join(plain(a), "\n"), "second.exe") {
		t.Error("header does not name the active sample")
	}
	press(a, "g", "t")
	if a.sampleTab != first || selKey(a) != "yara:prod/SB_Loader" {
		t.Errorf("gt wraps to the first tab with its selection: %q", selKey(a))
	}
	press(a, "g", "T")
	if a.sampleTab != second {
		t.Error("gT")
	}
	// A batch for the inactive first tab lands in its store.
	n := first.ev.Len()
	a.Update(stringBatch(first.buf.ID, "late-string-for-tab-one"))
	if first.ev.Len() != n+1 || second.ev.Len() == first.ev.Len() {
		t.Errorf("batch routing: first %d (was %d)", first.ev.Len(), n)
	}
	// Prevalence reaches every tab that has the key.
	key := "yara:prod/SB_Loader"
	a.Update(bus.PrevalenceBatch{Keys: []string{key}, Results: map[string]evidence.Prevalence{key: {MalFiles: 99}}})
	if e, _ := first.ev.Key(key); e.Prevalence == nil || e.Prevalence.MalFiles != 99 {
		t.Errorf("prevalence for the inactive tab: %+v", e.Prevalence)
	}
	// Header click on tab 1.
	a.Render()
	s := a.sampleSpans[0]
	click(a, s.x0, 0)
	if a.sampleTab != first {
		t.Error("header click did not switch")
	}
	// Palette: "#" lists the samples.
	press(a, "ctrl+p", "#")
	if len(a.palette.items) != 2 || !strings.Contains(a.palette.items[1].Title, "second.exe") {
		t.Fatalf("# entries: %+v", a.palette.items)
	}
	press(a, "down", "enter")
	if a.sampleTab != second {
		t.Error("palette did not switch")
	}
	// History is per tab: walking back in the second tab stays there.
	press(a, ":", "0", "x", "2", "0", "enter", "ctrl+o")
	if a.sampleTab != second || a.Hex().Cursor() != 0 {
		t.Errorf("history walk in tab 2: tab %d cursor %#x", a.ActiveTab(), a.Hex().Cursor())
	}
	// The panel menu offers the next sample tab.
	press(a, "g", "m")
	if _, items := a.MenuOpen(); !slices.Contains(items, "Next sample tab") {
		t.Errorf("menu %v", items)
	}
	press(a, "esc")
}

// TestOpenSamples opens several generated files in one session: one tab
// each, an engine group per tab, duplicates skipped.
func TestOpenSamples(t *testing.T) {
	dir := t.TempDir()
	p1, p2, p3 := filepath.Join(dir, "a.dll"), filepath.Join(dir, "b.exe"), filepath.Join(dir, "a-copy.dll")
	for p, d := range map[string][]byte{p1: fixtureSample(), p2: secondSample(), p3: fixtureSample()} {
		if err := os.WriteFile(p, d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenSamples(context.Background(), []string{p1, p2, p3}, Options{Theme: theme.MonoTheme()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	if a.Tabs() != 2 || len(s.Buffers) != 2 || a.ActiveTab() != 0 || !strings.Contains(a.Status(), "a-copy.dll") {
		t.Fatalf("tabs %d buffers %d active %d status %q", a.Tabs(), len(s.Buffers), a.ActiveTab(), a.Status())
	}
	if a.samples[0].group == nil || a.samples[1].group == nil || a.samples[0].group == a.samples[1].group {
		t.Error("each tab needs its own scheduler group")
	}
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	deadline := time.After(30 * time.Second)
	for !a.Settled() {
		select {
		case m := <-ch:
			a.Update(m)
		case <-deadline:
			t.Fatal("did not settle")
		}
	}
	for i, tab := range a.samples {
		if tab.file == nil || tab.ev.Len() == 0 {
			t.Errorf("tab %d: file %v, %d evidence", i, tab.file != nil, tab.ev.Len())
		}
	}
	// No path: the empty workbench, where Open… and the library still work.
	e, err := OpenSamples(context.Background(), nil, Options{Theme: theme.MonoTheme()})
	if err != nil {
		t.Fatalf("no paths: %v", err)
	}
	defer func() { _ = e.Close() }()
	e.App.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	if out := strings.Join(plain(e.App), "\n"); !strings.Contains(out, "no sample open") || !strings.Contains(out, "click Open…") {
		t.Errorf("empty workbench:\n%s", out)
	}
	if ok, why := e.App.Can("file.open", Args{}); !ok {
		t.Errorf("Open… cannot run with no sample: %s", why)
	}
}

// TestFLOSSGlobalTarget: a decoded string whose GLOBAL address maps into
// the file gets a jump target in the Inspector's match list (Tab reaches
// it) with no span: nothing is highlighted there.
func TestFLOSSGlobalTarget(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	id := a.buf.ID
	e := evidence.New(evidence.StringValueKey(evidence.EncASCII, "decoded-in-place"), "floss", "decoded-in-place")
	e.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded",
		Meta: map[string]string{"decoder": "0x180001000", "decoded_at": "0x180001010", "address": "0x180003000",
			"address_type": "global", adapters.MetaAddressOffset: "0x500"},
		Spans: []evidence.Span{{BufferID: id, Offset: 0x210, Length: 1, Label: "decoded by 0x180001000"}}}}
	a.Update(bus.EvidenceBatch{Buffer: id, Engine: adapters.SlotStrings, Evidence: []evidence.Evidence{e}})
	press(a, ":")
	for _, r := range "ev:decoded-in" {
		press(a, string(r))
	}
	press(a, "enter")
	ms := a.selMatches()
	if len(ms) != 2 || !ms[1].Target || ms[1].Span.Offset != 0x500 || !strings.Contains(ms[1].Label, "global 0x180003000") {
		t.Fatalf("matches %+v", ms)
	}
	press(a, "tab")
	wantCursor(t, a, 0x500)
	if r, ok := a.Hex().Mark(0x500); ok && r != theme.Mark {
		t.Errorf("the GLOBAL target is highlighted as evidence (%v)", r)
	}
	if !strings.Contains(ansiPlain(a), "→0x500") {
		t.Errorf("Inspector does not show the target:\n%s", ansiPlain(a))
	}
}
