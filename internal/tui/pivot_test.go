package tui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/sidepane"
	"staticbench/testdata/gen"
)

// fakePivotDB answers pivots from a table and counts the queries.
type fakePivotDB struct {
	noLookup
	res    map[string]index.PivotResult
	calls  int
	byKey  map[string]int
	counts int // TimeCounts queries (timepivot_test.go)
}

func (f *fakePivotDB) Pivot(_ context.Context, key string, _ index.PivotOptions) (index.PivotResult, error) {
	f.calls++
	if f.byKey == nil {
		f.byKey = map[string]int{}
	}
	f.byKey[key]++
	r := f.res[key]
	r.Key = key
	if r.Rows == nil {
		r.Rows = []index.PivotRow{}
	}
	return r, nil
}

// SharedEvidence says each sample shares 3 keys for every unit of its
// row number, capped by the keys asked about.
func (f *fakePivotDB) SharedEvidence(_ context.Context, keys []string, ids []int64) (map[int64]int, error) {
	out := map[int64]int{}
	for _, id := range ids {
		out[id] = min(3*int(id), len(keys))
	}
	return out, nil
}

// thirdSample is a third corpus file for the open tests.
func thirdSample() []byte {
	return gen.PE(gen.PE32, gen.Seed(11),
		gen.Section(".data", gen.Strings([]string{"third-sample-marker"}, nil).Data),
		gen.Imports("user32.dll", "MessageBoxA"))
}

// pivotWorld is the fixture app with an index that pivots SB_Loader to
// six corpus samples (two of them real files in a temporary store) and
// the open sample itself.
type pivotWorld struct {
	a     *App
	db    *fakePivotDB
	store string
	key   string
	real  []evidence.BufferID // second, third: files in the store
}

func digestsOf(t testing.TB, data []byte) buffer.Digests {
	t.Helper()
	d, err := buffer.ComputeDigests(context.Background(), data, true)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newPivotWorld(t testing.TB, w, h int) *pivotWorld {
	t.Helper()
	pw := &pivotWorld{db: &fakePivotDB{res: map[string]index.PivotResult{}}, store: t.TempDir()}
	k, _ := evidence.YaraKey("prod", "SB_Loader")
	pw.key = k.String()
	self := fixtureSample()
	var rows []index.PivotRow
	add := func(data []byte, mal, good bool, seen int64, onDisk bool) {
		d := digestsOf(t, data)
		if onDisk {
			if err := os.WriteFile(filepath.Join(pw.store, d.SHA256.String()), data, 0o400); err != nil {
				t.Fatal(err)
			}
			pw.real = append(pw.real, d.SHA256)
		}
		corpora := []string{}
		if mal {
			corpora = append(corpora, "malware")
		}
		if good {
			corpora = append(corpora, "goodware")
		}
		rows = append(rows, index.PivotRow{SHA256: d.SHA256, Size: int64(len(data)), Format: "pe", TLSH: d.TLSH,
			Built: seen, Mal: mal, Good: good, Corpora: corpora, Source: "x/" + d.SHA256.String()[:6]})
	}
	// A near copy of the open sample (small TLSH distance) and unrelated ones.
	near := slices.Clone(self)
	for i := 0x300; i < 0x340; i++ {
		near[i] ^= 0x5a
	}
	add(secondSample(), true, false, 1_708_300_800, true) // 2024-02-19
	add(near, true, false, 1_709_337_600, false)          // 2024-03-02
	add(thirdSample(), true, false, 1_712_707_200, true)  // 2024-04-10
	add(self, true, false, 0, false)
	add(gen.PE(gen.PE32, gen.Seed(21)), true, false, 1_700_000_000, false)
	add(gen.PE(gen.PE32, gen.Seed(22)), false, true, 1_600_000_000, false)
	pw.db.res[pw.key] = index.PivotResult{Total: len(rows), Rows: rows}
	pw.a = newFixtureAppWith(t, self, w, h, nil, true, &Engines{Lookup: pw.db,
		SamplePath: func(id evidence.BufferID) string { return filepath.Join(pw.store, id.String()) }})
	d := digestsOf(t, self)
	pw.a.Update(bus.DigestsMsg{DigestResult: buffer.DigestResult{ID: pw.a.buf.ID, Digests: d}})
	pw.a.Render()
	return pw
}

// drain runs cmd and everything it leads to, feeding each message to the
// App as the Bubble Tea runtime would, on this goroutine.
func drain(a *App, cmd tea.Cmd) {
	queue := []tea.Cmd{cmd}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch m := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, m...)
		default:
			_, next := a.Update(m)
			queue = append(queue, next)
		}
	}
	a.Render()
}

// pressDrain is press with each key's commands run.
func pressDrain(a *App, keys ...string) {
	for _, k := range keys {
		_, c := a.Update(keyMsg(k))
		drain(a, c)
	}
}

// clickDrain is click with the commands run.
func clickDrain(a *App, x, y int, b tea.MouseButton) {
	_, c := a.Update(tea.MouseClickMsg{X: x, Y: y, Button: b})
	drain(a, c)
	_, c = a.Update(tea.MouseReleaseMsg{X: x, Y: y, Button: b})
	drain(a, c)
}

// lineWith is the first screen row whose Evidence panel column holds s.
func lineWith(a *App, s string) int {
	r, _ := a.layout.Rect(PanelEvidence)
	for i, l := range plain(a) {
		if rs := []rune(l); len(rs) >= r.X+r.W && strings.Contains(string(rs[r.X:r.X+r.W]), s) {
			return i
		}
	}
	return -1
}

// onPivotList: the pivot list of the Inspector pane has the keys.
func onPivotList(a *App) bool {
	return a.pivotView != nil && a.focus == PanelInspector && a.panels[PanelInspector].view() == views.View(a.pivotView)
}

// listLine is the screen cell where line n of the pivot list starts in
// the Inspector pane (0 is its head).
func listLine(a *App, n int) (x, y int) {
	r, _ := a.layout.Rect(PanelInspector)
	return r.X + 1, r.Y + a.bodyTop(PanelInspector) + a.side.Top(sidepane.List) + n
}

// sampleLine is the screen row of the list's sample i.
func sampleLine(t *testing.T, a *App, i int) int {
	t.Helper()
	y, ok := rowY(a, PanelInspector, a.pivotView, i)
	if !ok {
		t.Fatalf("sample row %d is not on the screen", i)
	}
	return y
}

// widePane makes the Inspector pane wide enough for every column of the
// pivot list (the built-in width is 26 cells; an analyst drags it out).
func widePane(a *App) { paneWidth(a, 72) }

// paneWidth makes the Inspector pane w cells wide.
func paneWidth(a *App, w int) {
	r, _ := a.layout.Rect(PanelInspector)
	a.layout.Grow(PanelInspector, layout.Horizontal, w-r.W)
	a.Render()
}

// runeIndex is strings.Index in screen cells of a plain line.
func runeIndex(line, sub string) int {
	i := strings.Index(line, sub)
	if i < 0 {
		return -1
	}
	return len([]rune(line[:i]))
}

func (pw *pivotWorld) pivotView(t *testing.T) *pivot.View {
	t.Helper()
	if pw.a.pivotView == nil {
		t.Fatal("no Pivot view")
	}
	return pw.a.pivotView
}

// TestPivotListFollows: selecting SB_Loader queries its pivot once (off
// the UI goroutine) and the Inspector pane's list shows every sample
// that has it, the open one marked, newest build first. It follows the
// selection: nothing is pinned, and no key was pressed for it.
func TestPivotListFollows(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "n", "n")
	if a.sel.key != pw.key {
		t.Fatalf("selected %q", a.sel.key)
	}
	if pw.db.calls != 1 {
		t.Fatalf("%d pivot queries", pw.db.calls)
	}
	v := pw.pivotView(t)
	if a.pinned() || a.listKey(a.sampleTab) != pw.key || v.Rows() != 6 || a.Focus() == PanelInspector {
		t.Fatalf("pinned %v, list key %q, rows %d, focus %s", a.pinned(), a.listKey(a.sampleTab), v.Rows(), a.Focus())
	}
	if a.panels[PanelCenter].view().Name() != "Hex" {
		t.Errorf("the center shows %s: a selection's list must not take it", a.panels[PanelCenter].view().Name())
	}
	text := inspectorText(a)
	for _, want := range []string{pivot.ChipFollow, "5 mal / 0 good", "2024-04-10 00:00:00 UTC", "(this)", "MATCHES 2"} {
		if !strings.Contains(text, want) {
			t.Errorf("Inspector pane lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "pivot (5 mal)") {
		t.Errorf("the five-row preview is still drawn:\n%s", text)
	}
	if c, desc := v.Sort(); c != pivot.ColSeen || !desc {
		t.Errorf("sort %v desc %v, want the build time, newest first", c, desc)
	}
	// Selecting it again does not query it again.
	pressDrain(a, "n", "N")
	if pw.db.byKey[pw.key] != 1 {
		t.Errorf("%d pivot queries after reselecting", pw.db.calls)
	}
	// Another selection: the list is its samples, or says why it has none.
	pressDrain(a, "N")
	if a.sel.key == pw.key || a.listKey(a.sampleTab) == pw.key {
		t.Errorf("the list did not follow the selection to %q", a.sel.key)
	}
}

// TestPivotView: p pins the pivot list of the Inspector pane on the
// selected key and gives it the keys, with every sample, "(this)" on
// the open one, and one query in all. The center keeps its view. Zoomed
// (z), the list has every column; s and a click on a column title sort.
// g N and the head's chip unpin and pin. The strings refusal.
func TestPivotView(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	pressDrain(a, "n", "n", "p")
	v := pw.pivotView(t)
	if !onPivotList(a) || !a.pinned() || a.pivotKey != pw.key || v.Rows() != 6 {
		t.Fatalf("focus %s, view %T, pinned %v on %q, rows %d", a.Focus(), a.panels[a.Focus()].view(), a.pinned(), a.pivotKey, v.Rows())
	}
	if got := a.panels[PanelCenter].view().Name(); got != "Hex" {
		t.Errorf("p took the center: it shows %s", got)
	}
	if pw.db.calls != 1 {
		t.Errorf("%d queries: the selection's result should be reused", pw.db.calls)
	}
	// The pane as it is: the chip and the counts, the key under them, a
	// sample's time under its hash.
	text := inspectorText(a)
	for _, want := range []string{pivot.ChipPinned + " 5 mal / 0 good", " " + pw.key, "(this)", "2024-02-19 00:00:00 UTC", "sha256", "pol"} {
		if !strings.Contains(text, want) {
			t.Errorf("the pane's list lacks %q:\n%s", want, text)
		}
	}
	// Zoomed, it has the room for every column.
	pressDrain(a, "z")
	frame := ansiPlain(a)
	for _, want := range []string{pivot.ChipPinned + " 5 mal / 0 good", " pivot from: " + pw.key, "(this)", "2024-02", "built▾", "tlsh", "size", "all 6"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the zoomed list lacks %q:\n%s", want, frame)
		}
	}
	pressDrain(a, "s")
	if c, desc := v.Sort(); c != pivot.ColSize || desc {
		t.Errorf("s: sort %v %v", c, desc)
	}
	// Clicking the tlsh title sorts by it; again flips it.
	x0, y := listLine(a, 2)
	x := x0 + runeIndex(string([]rune(plain(a)[y])[x0:]), "tlsh")
	click(a, x, y)
	if c, desc := v.Sort(); c != pivot.ColTLSH || desc {
		t.Errorf("click: sort %v %v", c, desc)
	}
	click(a, x, y)
	if c, desc := v.Sort(); c != pivot.ColTLSH || !desc {
		t.Errorf("second click: sort %v %v", c, desc)
	}
	pressDrain(a, "z")
	// g N: the list follows the selection again; the chip pins it back.
	pressDrain(a, "g", "N")
	if a.pinned() || !strings.Contains(a.Status(), "follows the selected evidence") || !strings.Contains(inspectorText(a), pivot.ChipFollow) {
		t.Errorf("g N: pinned %v, status %q", a.pinned(), a.Status())
	}
	cx, cy := listLine(a, 0)
	clickDrain(a, cx+1, cy, tea.MouseLeft)
	if !a.pinned() || a.pivotKey != pw.key {
		t.Errorf("a click on the chip: pinned %v on %q (%q)", a.pinned(), a.pivotKey, a.Status())
	}
	if !slices.ContainsFunc(a.reg.Palette(), func(e PaletteEntry) bool { return e.Command == "pivot.pin" && slices.Contains(e.Keys, "g N") }) {
		t.Error("pivot.pin is not in the palette")
	}
	// Pinned, the list stays while other evidence is selected.
	press(a, "ctrl+w", "h")
	pressDrain(a, "N")
	if a.sel.key == pw.key || a.listKey(a.sampleTab) != pw.key {
		t.Errorf("pinned on %q, selected %q, the list shows %q", pw.key, a.sel.key, a.listKey(a.sampleTab))
	}
	// A string does not pivot.
	for a.selEntry() == nil || a.selEntry().Kind != evidence.KindString {
		press(a, "n")
	}
	pressDrain(a, "p")
	if !strings.Contains(a.Status(), "strings do not pivot") {
		t.Errorf("string pivot: %q", a.Status())
	}
}

// TestPivotOpen: Enter opens a pivot sample in place (async: the mapping
// happens in the command, not in Update), Ctrl-O returns to the pivot
// and Alt-Right forward again; O opens one in a new tab; a missing store
// file fails with a status; the sample already open is switched to.
func TestPivotOpen(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	first := a.buf.ID
	pressDrain(a, "n", "n", "p")
	v := pw.pivotView(t)
	goTo := func(id evidence.BufferID) {
		t.Helper()
		press(a, "g", "g")
		for i := 0; i < v.Rows(); i++ {
			if got, _ := v.CursorSample(); got == id {
				return
			}
			press(a, "j")
		}
		t.Fatalf("no row for %s", id)
	}
	second, third := pw.real[0], pw.real[1]
	goTo(second)
	_, cmd := a.Update(keyMsg("enter"))
	if cmd == nil || a.buf.ID != first {
		t.Fatal("Enter must return the open as a command and leave the sample alone until it lands")
	}
	drain(a, cmd)
	if a.buf.ID != second || a.Tabs() != 1 || len(a.parked) != 1 {
		t.Fatalf("in place: buf %s tabs %d parked %d status %q", a.buf.ID, a.Tabs(), len(a.parked), a.Status())
	}
	if !strings.Contains(a.Status(), "in place") {
		t.Errorf("status %q", a.Status())
	}
	pressDrain(a, "ctrl+o")
	if a.buf.ID != first || a.pivotView != v || a.pivotKey != pw.key {
		t.Fatalf("back: buf %s, pinned on %q", a.buf.ID, a.pivotKey)
	}
	if !onPivotList(a) {
		t.Fatalf("back: the keys are in %s, not the list they were in", a.focus)
	}
	pressDrain(a, "alt+right")
	if a.buf.ID != second {
		t.Fatalf("forward: %s (%q)", a.buf.ID, a.Status())
	}
	pressDrain(a, "ctrl+o")

	goTo(third)
	pressDrain(a, "O")
	if a.Tabs() != 2 || a.ActiveTab() != 1 || a.buf.ID != third {
		t.Fatalf("O: tabs %d active %d", a.Tabs(), a.ActiveTab())
	}
	pressDrain(a, "g", "T")
	goTo(third)
	pressDrain(a, "O")
	if a.ActiveTab() != 1 || !strings.Contains(a.Status(), "already open in tab 2") {
		t.Errorf("reopen: active %d %q", a.ActiveTab(), a.Status())
	}
	pressDrain(a, "g", "T")
	// The parked sample comes back for O without a second mapping.
	goTo(second)
	opened := len(a.opened)
	pressDrain(a, "O")
	if a.Tabs() != 3 || a.buf.ID != second || len(a.opened) != opened || len(a.samples[0].parked) != 0 {
		t.Errorf("parked to tab: tabs %d opened %d→%d", a.Tabs(), opened, len(a.opened))
	}
	pressDrain(a, "g", "t")
	// A row whose store file is missing.
	press(a, "g", "g")
	for {
		id, _ := v.CursorSample()
		if id != first && id != second && id != third {
			break
		}
		press(a, "j")
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "open ") || !strings.Contains(a.Status(), "no such file") {
		t.Errorf("missing file: %q", a.Status())
	}
	goTo(first)
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "is the open sample") {
		t.Errorf("self: %q", a.Status())
	}
	for _, b := range a.opened {
		_ = b.Close()
	}
}

// TestPivotMouseAndMenu: a click on a badge pivots (a click on the label
// does not), a middle click opens a row in a new tab, and the context
// menus carry Pivot and the sample items.
func TestPivotMouseAndMenu(t *testing.T) {
	pw := newPivotWorld(t, 160, 48)
	a := pw.a
	y := lineWith(a, "SB_Loader")
	if y < 0 {
		t.Fatal("no SB_Loader row")
	}
	r, _ := a.layout.Rect(PanelEvidence)
	clickDrain(a, r.X+3, y, tea.MouseLeft)
	if a.pivotKey != "" {
		t.Fatal("a click on the label pivoted")
	}
	clickDrain(a, r.X+r.W-2, y, tea.MouseLeft)
	if a.pivotKey != pw.key || !onPivotList(a) {
		t.Fatalf("badge click did not pivot (%q)", a.Status())
	}
	if len(a.hist.locs) == 0 || a.hist.locs[len(a.hist.locs)-1].pivot != pw.key {
		t.Error("the pivot is not a history entry")
	}
	// Right-click a pivot row.
	cr, _ := a.layout.Rect(PanelInspector)
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: sampleLine(t, a, 1), Button: tea.MouseRight})
	open, items := a.MenuOpen()
	if !open || len(items) < 4 || !slices.Equal(items[:4], []string{"Open", "Open in new tab", "Copy hash", "Cycle sort"}) {
		t.Errorf("sample menu %v %v", open, items)
	}
	press(a, "esc")
	// Middle-click a real row: a new tab.
	press(a, "g", "g")
	v := a.pivotView
	for i := 0; i < v.Rows(); i++ {
		if id, _ := v.CursorSample(); id == pw.real[0] {
			break
		}
		press(a, "j")
	}
	cur := 0
	for i := 0; i < v.Rows(); i++ {
		if id, _ := v.RangeKey(i); id == pw.real[0] {
			cur = i
		}
	}
	clickDrain(a, cr.X+8, sampleLine(t, a, cur), tea.MouseMiddle)
	if a.Tabs() != 2 || a.buf.ID != pw.real[0] {
		t.Errorf("middle click: tabs %d (%q)", a.Tabs(), a.Status())
	}
	// The evidence menu has Pivot.
	press(a, "g", "t", "ctrl+w", "h")
	y = lineWith(a, "SB_Loader")
	a.Update(tea.MouseClickMsg{X: r.X + 3, Y: y, Button: tea.MouseRight})
	if _, items := a.MenuOpen(); !slices.Contains(items, "Pivot (who else has this)") {
		t.Errorf("evidence menu %v", items)
	}
	for _, b := range a.opened {
		_ = b.Close()
	}
}

// TestPivotGenerationRefresh: a new index generation drops cached
// pivots and asks again for the one on screen.
func TestPivotGenerationRefresh(t *testing.T) {
	pw := newPivotWorld(t, 98, 22)
	a := pw.a
	pressDrain(a, "n", "n", "p")
	before := pw.db.calls
	_, c := a.Update(generationMsg{Gen: a.gen + 1})
	drain(a, c)
	if pw.db.calls != before+1 || a.pivotView.Rows() != 6 {
		t.Errorf("calls %d→%d rows %d", before, pw.db.calls, a.pivotView.Rows())
	}
}

func TestGoldenPivot(t *testing.T) {
	for _, sz := range goldenSizes {
		pw := newPivotWorld(t, sz[0], sz[1])
		pressDrain(pw.a, "n", "n")
		checkGolden(t, "pivot_inspector", sz[0], sz[1], pw.a.Render())
		pressDrain(pw.a, "p", "j")
		checkGolden(t, "pivot", sz[0], sz[1], pw.a.Render())
	}
}

// TestPivotOpenSession drives an async open through a real Session: the
// command maps the store file, the message adds the tab, and its digests,
// structure and engines run on the bus like a tab opened from the CLI.
// The Session unmaps it on close.
func TestPivotOpenSession(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	store := t.TempDir()
	data := secondSample()
	d := digestsOf(t, data)
	if err := os.WriteFile(filepath.Join(store, d.SHA256.String()), data, 0o400); err != nil {
		t.Fatal(err)
	}
	eng.SamplePath = func(id evidence.BufferID) string { return filepath.Join(store, id.String()) }
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a := s.App
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	cmd := a.openSample(d.SHA256, true)
	if cmd == nil {
		t.Fatalf("no open command (%q)", a.Status())
	}
	a.Update(cmd())
	if a.Tabs() != 2 || a.buf.ID != d.SHA256 || len(a.opened) != 1 {
		t.Fatalf("tabs %d (%q)", a.Tabs(), a.Status())
	}
	pump(t, a, ch, a.Settled)
	if a.file == nil || a.digests == nil || a.ev.Len() == 0 {
		t.Errorf("new tab: parse %v digests %v evidence %d", a.file != nil, a.digests != nil, a.ev.Len())
	}
}

// TestOpenSampleKeySession: a sample opened with a key (the library's
// Enter and O) keeps that key selected after its engines start, in a new
// tab and in place; starting the engines used to clear it.
func TestOpenSampleKeySession(t *testing.T) {
	for _, newTab := range []bool{true, false} {
		eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
		store := t.TempDir()
		data := secondSample()
		d := digestsOf(t, data)
		if err := os.WriteFile(filepath.Join(store, d.SHA256.String()), data, 0o400); err != nil {
			t.Fatal(err)
		}
		eng.SamplePath = func(id evidence.BufferID) string { return filepath.Join(store, id.String()) }
		p := filepath.Join(t.TempDir(), "s.dll")
		if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
		if err != nil {
			t.Fatal(err)
		}
		a := s.App
		ch := make(chan tea.Msg, 1024)
		s.Bus.Attach(chanSender(ch))
		a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
		const key = "yara:prod/SB_Fixture"
		cmd := a.openSampleKey(d.SHA256, newTab, key)
		if cmd == nil {
			t.Fatalf("newTab %v: no open command (%q)", newTab, a.Status())
		}
		a.Update(cmd())
		if a.buf.ID != d.SHA256 || a.sel.key != key {
			t.Fatalf("newTab %v: buf %v, key %q (%q)", newTab, a.buf.ID, a.sel.key, a.Status())
		}
		pump(t, a, ch, a.Settled)
		if a.sel.key != key {
			t.Errorf("newTab %v: after the engines, key %q", newTab, a.sel.key)
		}
		_ = s.Close()
	}
}
