package tui

import (
	"context"
	"slices"
	"staticbench/internal/profile"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

func selKey(a *App) string { return a.sel.key }

// TestEvidenceStepAndMatches: n/N walk the Evidence panel's order, a
// file-level rule says it has no bytes, Tab and Shift-Tab cycle the
// matches, and the hex view paints the selected rule's spans in its role
// and other rules' matches as underlines.
func TestEvidenceStepAndMatches(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	press(a, "n")
	if selKey(a) != "yara:prod/SB_Condition" || !strings.Contains(a.Status(), "file-level") {
		t.Fatalf("n: sel %q status %q", selKey(a), a.Status())
	}
	press(a, "tab")
	if !strings.Contains(a.Status(), "file-level") {
		t.Errorf("tab on a file-level rule: %q", a.Status())
	}
	press(a, "n")
	if selKey(a) != "yara:prod/SB_Loader" {
		t.Fatalf("n n: %q", selKey(a))
	}
	k32, gpa := int(spansOf(a.buf, "krnl32.dll", "")[0].Offset), int(spansOf(a.buf, "GetProcAddress", "")[0].Offset)
	wantCursor(t, a, k32)
	if a.Panel(PanelCenter).Active != 0 || a.Hex().Selecting() {
		t.Error("evidence jump should show hex without a byte selection")
	}
	a.Render()
	for _, off := range []int{k32 + 1, gpa + 3} {
		if r, ok := a.Hex().Mark(off); !ok || r != theme.Yara {
			t.Errorf("byte %#x: mark %v %v, want yara", off, r, ok)
		}
	}
	press(a, "tab")
	wantCursor(t, a, gpa)
	if !strings.HasPrefix(a.Status(), "match 2/2") {
		t.Errorf("tab status %q", a.Status())
	}
	press(a, "tab")
	wantCursor(t, a, k32) // wraps
	press(a, "shift+tab")
	wantCursor(t, a, gpa)
	// SB_Stale matches "cmd.exe": while SB_Loader is selected it is drawn
	// as an underline mark.
	cmd := int(spansOf(a.buf, "cmd.exe", "")[0].Offset)
	if r, ok := a.Hex().Mark(cmd); !ok || r != theme.Mark {
		t.Errorf("other rule's match: mark %v %v, want the underline mark", r, ok)
	}
	press(a, "N")
	if selKey(a) != "yara:prod/SB_Condition" {
		t.Errorf("N: %q", selKey(a))
	}
	press(a, "N") // wraps to the last evidence (a string)
	if e := a.selEntry(); e == nil || e.Kind != evidence.KindString {
		t.Errorf("N wraps to %q", selKey(a))
	}
}

// TestEvidencePanelFold: Space on a header folds the section; "+N more"
// expands; a click on a header folds; Enter on a row jumps.
func TestEvidencePanelFold(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, c)
	press(a, "ctrl+w", "h")
	before := a.evPanel.Rows()
	press(a, "space")                 // the YARA-X header
	if a.evPanel.Rows() != before-3 { // its three rules
		t.Errorf("fold: %d rows, want %d", a.evPanel.Rows(), before-3)
	}
	er, _ := a.Layout().Rect(PanelEvidence)
	click(a, er.X+3, er.Y+2) // the folded header (under the search row): unfold
	if a.evPanel.Rows() != before {
		t.Errorf("click unfold: %d rows", a.evPanel.Rows())
	}
	// Find the FEATURES "+N more" row and open it.
	press(a, "g", "g")
	found := false
	for range before {
		press(a, "j")
		if cursorLine(a, PanelEvidence, "more") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no +N more row")
	}
	press(a, "enter")
	if a.evPanel.Rows() <= before {
		t.Errorf("+N more did not expand: %d rows", a.evPanel.Rows())
	}
	// Enter on SB_Loader jumps.
	press(a, "g", "g", "j", "j", "enter")
	if selKey(a) != "yara:prod/SB_Loader" || a.Focus() != PanelEvidence {
		t.Errorf("enter: sel %q focus %s", selKey(a), a.Focus())
	}
	wantCursor(t, a, int(spansOf(a.buf, "krnl32.dll", "")[0].Offset))
	// Fold is unavailable where nothing folds.
	press(a, "ctrl+w", "l", "space")
	if !strings.Contains(a.Status(), "not available") {
		t.Errorf("space in hex: %q", a.Status())
	}
}

// cursorLine reports whether panel id's highlighted cursor row (drawn in
// the cursor role) contains s.
func cursorLine(a *App, id layout.ID, s string) bool {
	tk := theme.Resolve(theme.MonoTheme())
	open, _ := tk.SGR(theme.Cursor)
	out := a.panels[id].view().Render(views.Context{W: 26, H: 17, Focused: true, Tokens: tk})
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, open) && strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// TestInspector: the Inspector follows the cursor, lists the matches, and
// a click on a match goes to it.
func TestInspector(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, c)
	press(a, "ctrl+w", "h", "j", "j") // SB_Loader, by cursor alone
	if selKey(a) != "yara:prod/SB_Loader" {
		t.Fatalf("cursor did not select: %q", selKey(a))
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{" yara  SB_Loader · prod", "PREVALENCE ─", "mal  5 / ", "good 0 / ", "author=sb", "MATCHES 2", "$s2 2/2 @0x416"} {
		if !strings.Contains(frame, want) {
			t.Errorf("inspector lacks %q:\n%s", want, frame)
		}
	}
	ir, _ := a.Layout().Rect(PanelInspector)
	for y, l := range plain(a) {
		if strings.Contains(l, "$s2 2/2") {
			c.t = c.t.Add(time.Second)
			click(a, ir.X+3, y)
			break
		}
	}
	wantCursor(t, a, int(spansOf(a.buf, "GetProcAddress", "")[0].Offset))
	if a.sel.match != 1 {
		t.Errorf("match %d", a.sel.match)
	}
	// The stale rule says so.
	press(a, "ctrl+w", "h", "ctrl+w", "h", "j")
	if !strings.Contains(strings.Join(plain(a), "\n"), "~ rule changed") {
		t.Error("stale rule not explained")
	}
}

// TestContextMenu: right-click builds a menu for the object under the
// pointer; items that cannot run are greyed with the reason; keys and clicks run items; Esc
// or a click outside closes it; Shift-F10 and "g m" open it by keyboard.
func TestContextMenu(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newEvidenceApp(t, fixtureSample(), 98, 22, c)
	er, _ := a.Layout().Rect(PanelEvidence)
	rclick := func(x, y int) {
		c.t = c.t.Add(time.Second)
		a.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseRight})
		a.Render()
	}
	rclick(er.X+4, er.Y+3) // SB_Condition: file-level (under the search row and the heading)
	open, items := a.MenuOpen()
	if jump := menuIt(t, a, "Jump to first match"); !open || !jump.Off || !strings.Contains(jump.Why, "file-level") || menuIt(t, a, "Next evidence").Off {
		t.Fatalf("SB_Condition menu: %v %v %+v", open, items, jump)
	}
	press(a, "esc")
	if open, _ := a.MenuOpen(); open {
		t.Fatal("esc did not close")
	}
	rclick(er.X+4, er.Y+4) // SB_Loader
	_, items = a.MenuOpen()
	if !slices.Contains(items, "Jump to first match") || !slices.Contains(items, "Next match") {
		t.Fatalf("SB_Loader menu: %v", items)
	}
	press(a, "enter") // the first item: jump
	wantCursor(t, a, int(spansOf(a.buf, "krnl32.dll", "")[0].Offset))
	if open, _ := a.MenuOpen(); open {
		t.Error("menu stayed open")
	}
	// Click an item: Next match.
	rclick(er.X+4, er.Y+4)
	next := menuIt(t, a, "Next match")
	c.t = c.t.Add(time.Second)
	click(a, next.X, next.Y)
	wantCursor(t, a, int(spansOf(a.buf, "GetProcAddress", "")[0].Offset))
	// Outside click closes without acting.
	rclick(er.X+4, er.Y+4)
	c.t = c.t.Add(time.Second)
	click(a, 0, 0) // the blank top-left cell: the menu is as wide as the screen here
	if open, _ := a.MenuOpen(); open {
		t.Error("outside click did not close")
	}
	// Hex: byte items.
	x, y := hexCell(t, a, a.Hex().Cursor()+1, false)
	rclick(x, y)
	_, items = a.MenuOpen()
	if !slices.Contains(items, "Copy offset") || !slices.Contains(items, "Next match of selected evidence") {
		t.Errorf("hex menu: %v", items)
	}
	for range slices.Index(items, "Start or clear a selection") {
		press(a, "j")
	}
	press(a, "enter")
	if !a.Hex().Selecting() {
		t.Error("menu item did not start a selection")
	}
	// Keyboard: Shift-F10 and "g m" open the focused panel's menu.
	for _, keys := range [][]string{{"shift+f10"}, {"g", "m"}} {
		press(a, keys...)
		if open, _ := a.MenuOpen(); !open {
			t.Errorf("%v did not open the menu", keys)
		}
		press(a, "esc")
	}
	// The title row gives the panel's items.
	rclick(er.X+3, er.Y)
	if _, items := a.MenuOpen(); !slices.Contains(items, "Zoom panel") {
		t.Errorf("title menu: %v", items)
	}
	press(a, "esc")
}

// TestStructureView: the tree has sections, imports and features with
// keys the store holds; Enter on a section selects its bytes; Space and
// left/right fold; a node with a key selects it for the Inspector.
func TestStructureView(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	press(a, "3")
	sv := a.structView
	frame := strings.Join(plain(a), "\n")
	// The format's regions are rows of the tree (card C-21): no regions
	// node; a section's region is its section row.
	for _, want := range []string{"▾ sections (3)", ".rdata", "kernel32.dll", "VirtualAlloc", "▸ features", "headers"} {
		if !strings.Contains(frame, want) {
			t.Errorf("structure lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "regions (") {
		t.Errorf("structure still has a regions node:\n%s", frame)
	}
	// root, entry, image base, headers, sections, .text, .rdata
	press(a, "j", "j", "j", "j", "j", "j")
	if k, ok := sv.InspectKey(); !ok || k != "feature:pe.sections.name=.rdata" {
		t.Errorf("rdata key %q %v", k, ok)
	}
	if selKey(a) != "feature:pe.sections.name=.rdata" {
		t.Errorf("Inspector did not follow: %q", selKey(a))
	}
	press(a, "enter")
	if lo, hi, ok := a.Hex().Selection(); !ok || lo != 0x400 || hi != 0x5ff {
		t.Errorf("section bytes %#x..%#x %v", lo, hi, ok)
	}
	press(a, "3", "k", "k", "space") // fold "sections (3)"
	n := sv.Rows()
	press(a, "l")
	if sv.Rows() != n+3 {
		t.Errorf("right did not unfold: %d -> %d", n, sv.Rows())
	}
	press(a, "h")
	if sv.Rows() != n {
		t.Errorf("left did not fold: %d", sv.Rows())
	}
}

// fakeIndex answers prevalence and generations, counting calls.
type fakeIndex struct {
	mu    sync.Mutex
	gen   int64
	mal   int
	calls int
}

func (f *fakeIndex) Prevalence(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	out := map[string]evidence.Prevalence{}
	for _, k := range keys {
		out[k] = evidence.Prevalence{MalFiles: f.mal, MalTotal: 10, GoodTotal: 10, Gen: f.gen}
	}
	return out, nil
}

func (f *fakeIndex) LatestGeneration(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen, nil
}

// TestGenerationPoll: a moved index generation re-resolves every indexed
// key.
func TestGenerationPoll(t *testing.T) {
	idx := &fakeIndex{gen: 1, mal: 2}
	data := fixtureSample()
	buf, closeBuf := memBuffer(data)
	defer closeBuf()
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Buffer: buf, Engines: &Engines{Lookup: idx}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	b := bus.New(context.Background())
	ch := make(chan tea.Msg, 64)
	b.Attach(chanSender(ch))
	a.eng = startEngines(context.Background(), &Engines{Router: StringsOnly().Router, Lookup: idx}, b, nil)
	defer func() { b.Close(); a.eng.stop(a.samples) }()
	a.gen = a.eng.baseline()
	if a.gen != 1 || a.Init() == nil {
		t.Fatalf("baseline %d, init %v", a.gen, a.Init() != nil)
	}
	feedYara(a, buf)
	waitPrev := func(mal int) {
		t.Helper()
		pump(t, a, ch, func() bool {
			e, ok := a.Evidence().Key("yara:prod/SB_Loader")
			return ok && e.Resolved && e.Prevalence.MalFiles == mal
		})
	}
	waitPrev(2)
	// Same generation: nothing re-resolved.
	calls := idx.calls
	a.Update(generationMsg{Gen: 1})
	if a.status != "" && strings.Contains(a.status, "refreshing") {
		t.Error("unchanged generation re-resolved")
	}
	// The poll's cmd asks the index and schedules the next tick.
	if cmd := a.pollGeneration(); cmd == nil {
		t.Fatal("no poll cmd")
	}
	idx.mu.Lock()
	idx.gen, idx.mal = 2, 7
	idx.mu.Unlock()
	a.Update(generationMsg{Gen: 2})
	waitPrev(7)
	if idx.calls <= calls || a.gen != 2 {
		t.Errorf("calls %d -> %d, gen %d", calls, idx.calls, a.gen)
	}
}

// TestBadges: the compact badge and its roles.
func TestBadges(t *testing.T) {
	for _, tc := range []struct {
		p     *evidence.Prevalence
		text  string
		role  theme.Role
		stale bool
	}{
		{nil, "…", theme.Dim, false},
		// Default thresholds: rare is under 0.1% of goodware
		// and at most 0.5% of malware; only under 0.1% of goodware is
		// uncommon; the rest common. Totals are 1,000 / 4,000.
		{&evidence.Prevalence{MalFiles: 5, MalTotal: 1000, GoodTotal: 4000}, "5m 0g", theme.Rare, false},
		{&evidence.Prevalence{MalFiles: 41, MalTotal: 1000, GoodTotal: 4000}, "41m 0g", theme.Uncommon, false},
		{&evidence.Prevalence{MalFiles: 88, GoodFiles: 2, MalTotal: 1000, GoodTotal: 4000}, "88m 2g", theme.Uncommon, false},
		{&evidence.Prevalence{MalFiles: 88, GoodFiles: 4, MalTotal: 1000, GoodTotal: 4000}, "88m 4g", theme.Common, false},
		{&evidence.Prevalence{MalFiles: 3100, GoodFiles: 410, MalTotal: 9000, GoodTotal: 4000}, "3.1km 410g", theme.Common, false},
		{&evidence.Prevalence{MalFiles: 19000, Stale: true, MalTotal: 50000, GoodTotal: 4000}, "19km 0g", theme.Uncommon, true},
		{&evidence.Prevalence{MalFiles: 5}, "5m 0g", theme.Uncommon, false}, // an empty malware corpus: not rare
	} {
		text, role, stale := views.Badge(tc.p)
		if text != tc.text || role != tc.role || stale != tc.stale {
			t.Errorf("Badge(%+v) = %q %v %v, want %q %v %v", tc.p, text, role, stale, tc.text, tc.role, tc.stale)
		}
	}
	// A profile's thresholds move the colour.
	p := &evidence.Prevalence{MalFiles: 41, MalTotal: 1000, GoodTotal: 4000}
	if _, role, _ := views.BadgeIn(p, profile.Thresholds{RareGoodPct: 0.1, RareMalPct: 5}); role != theme.Rare {
		t.Errorf("rare_mal_pct 5: %v", role)
	}
	if _, role, _ := views.BadgeIn(p, profile.Thresholds{RareGoodPct: 0, RareMalPct: 5}); role != theme.Common {
		t.Errorf("rare_good_pct 0: %v", role)
	}
}
