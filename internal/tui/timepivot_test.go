package tui

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/structure"
	"staticbench/testdata/gen"
)

// tStamp is the build time the time-pivot fixture's PE header says:
// 2024-02-15 15:52:25 UTC.
const tStamp = 1708012345

// stamped is data with its PE header's TimeDateStamp set (the generator
// writes 0, so a sample's hash does not move with the clock).
func stamped(data []byte, unix uint32) []byte {
	out := slices.Clone(data)
	lfanew := binary.LittleEndian.Uint32(out[0x3c:])
	binary.LittleEndian.PutUint32(out[lfanew+8:], unix)
	return out
}

// PivotTime answers the fake index's time pivots from its table, by term.
func (f *fakePivotDB) PivotTime(_ context.Context, at, window int64, _ index.PivotOptions) (index.PivotResult, error) {
	key := index.TimeTerm(at, window)
	f.calls++
	if f.byKey == nil {
		f.byKey = map[string]int{}
	}
	f.byKey[key]++
	r := f.res[key]
	r.Key, r.Time = key, true
	if r.Rows == nil {
		r.Rows = []index.PivotRow{}
	}
	return r, nil
}

// TimeCounts counts the same table.
func (f *fakePivotDB) TimeCounts(_ context.Context, at int64) (index.TimeCounts, error) {
	f.counts++
	return index.TimeCounts{Exact: f.res[index.TimeTerm(at, 0)].Total, Day: f.res[index.TimeTerm(at, index.DayWindow)].Total}, nil
}

// timeWorld is a fixture whose PE header has a real build time, with an
// index holding two samples at that second and four within a day.
func timeWorld(t testing.TB, w, h int, stamp uint32) (*App, *fakePivotDB, string) {
	t.Helper()
	db := &fakePivotDB{res: map[string]index.PivotResult{}}
	store := t.TempDir()
	self := stamped(fixtureSample(), stamp)
	row := func(seed int, mal bool, field string, delta int64) index.PivotRow {
		d := digestsOf(t, gen.PE(gen.PE32, gen.Seed(uint64(seed)))) //nolint:gosec // small
		c := []string{"goodware"}
		if mal {
			c = []string{"malware"}
		}
		return index.PivotRow{SHA256: d.SHA256, Size: 2048, Format: "pe", TLSH: d.TLSH, Built: tStamp + delta, Mal: mal, Good: !mal,
			Corpora: c, Source: "x/" + d.SHA256.String()[:6], Field: field, At: tStamp + delta, Delta: delta}
	}
	exact := []index.PivotRow{row(31, true, "pe.timestamp", 0), row(32, true, "pe.export_timestamp", 0)}
	day := append(slices.Clone(exact), row(33, true, "pe.timestamp", -3*3600-12*60-5),
		row(34, false, "pe.signatures.countersignatures.sign_time", 86400))
	db.res[index.TimeTerm(tStamp, 0)] = index.PivotResult{Total: len(exact), Rows: exact}
	db.res[index.TimeTerm(tStamp, index.DayWindow)] = index.PivotResult{Total: len(day), Rows: day, Skipped: 1}
	a := newFixtureAppWith(t, self, w, h, nil, true, &Engines{Lookup: db,
		SamplePath: func(id evidence.BufferID) string { return filepath.Join(store, id.String()) }})
	key := ""
	for _, e := range a.ev.All() {
		if strings.HasPrefix(e.Key, "feature:pe.timestamp=") {
			key = e.Key
		}
	}
	if key == "" {
		t.Fatal("the fixture has no pe.timestamp feature")
	}
	a.selectKey(key)
	if !a.evPanel.SelectKey(key) { // the Evidence list unfolds to it
		t.Fatal("the Evidence panel has no timestamp row")
	}
	_, cmd := a.Update(bus.DigestsMsg{DigestResult: buffer.DigestResult{ID: a.buf.ID, Digests: digestsOf(t, self)}})
	drain(a, cmd) // the Inspector's counts are asked for and answered
	return a, db, key
}

// TestTimePivots is the time pivots in the TUI: p on a timestamp opens
// the pick of its three pivots, = and ~ run the first two, the Pivot
// view names the field that matched and how far off it is, and the
// Inspector has the time in full, its unix seconds and the three counts.
func TestTimePivots(t *testing.T) {
	a, db, key := timeWorld(t, 160, 48, tStamp)
	if key != "feature:pe.timestamp=2024-02" {
		t.Fatalf("key %q", key)
	}
	// The Evidence row and the Inspector say the time in full.
	frame := ansiPlain(a)
	// (The panels are 24 cells wide here: a time has its own row, whole.)
	for _, want := range []string{" 2024-02-15", "│time ", " 2024-02-15 15:52:25 UTC", "│unix ", " 1708012345 · 0x65ce3339",
		"TIME PIVOTS (p)", "exact 2 samples", "±24h 4 samples"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	if db.counts != 1 {
		t.Errorf("%d count queries", db.counts)
	}

	// p: the pick, not a pivot.
	pressDrain(a, "p")
	open, items := a.MenuOpen()
	if !open || !slices.Equal(items, []string{"This exact second, in any field", "Within 24 hours of it, in any field", "The same month, in this field"}) {
		t.Fatalf("pick %v %v (%q)", open, items, a.Status())
	}
	if a.pivotKey != "" {
		t.Fatalf("p pivoted at once: %q", a.pivotKey)
	}
	// Enter on its first row: the exact second.
	pressDrain(a, "enter")
	if a.pivotKey != "time:1708012345" || !onPivotList(a) {
		t.Fatalf("exact: %q (%q)", a.pivotKey, a.Status())
	}
	// The pane as it is: a row's distance and field are under its hash.
	if text := inspectorText(a); !strings.Contains(text, pivot.ChipPinned+" 2 mal / 0 good") || !strings.Contains(text, " = ") {
		t.Errorf("the pane's time pivot:\n%s", text)
	}
	pressDrain(a, "z") // zoomed: every column, and the head whole
	frame = ansiPlain(a)
	for _, want := range []string{"pivot from: 2024-02-15 15:52:25 UTC (1708012345) exactly", "field", "Δ", "pe.export_timestamp", "2 mal / 0 good"} {
		if !strings.Contains(frame, want) {
			t.Errorf("exact pivot lacks %q:\n%s", want, frame)
		}
	}
	if len(a.hist.locs) == 0 || a.hist.locs[len(a.hist.locs)-1].pivot != "time:1708012345" {
		t.Error("the time pivot is not a history entry")
	}

	// ~ from anywhere the timestamp is selected: within a day.
	pressDrain(a, "~")
	if a.pivotKey != "time:1708012345±86400" {
		t.Fatalf("day: %q (%q)", a.pivotKey, a.Status())
	}
	frame = ansiPlain(a)
	for _, want := range []string{"±24h", "-03:12:05", "+1d 00:00:00", "…signatures.sign_time", "left out: 1 second that more than 1,000 samples have"} {
		if !strings.Contains(frame, want) {
			t.Errorf("day pivot lacks %q:\n%s", want, frame)
		}
	}
	// = goes back to the exact one; each was asked once.
	pressDrain(a, "=")
	if a.pivotKey != "time:1708012345" || db.byKey["time:1708012345"] != 1 || db.byKey["time:1708012345±86400"] != 1 {
		t.Errorf("=: %q, queries %v", a.pivotKey, db.byKey)
	}

	// The pick's third row is the month's pivot, as p was before.
	pressDrain(a, "z")
	a.focus = PanelEvidence
	pressDrain(a, "p", "j", "j", "enter")
	if a.pivotKey != key {
		t.Errorf("same month: %q (%q)", a.pivotKey, a.Status())
	}

	// The menu's COMPARE group has the three in place of its one Pivot
	// item, and the palette runs them.
	a.selectKey(key)
	its := a.menuItems(PanelEvidence, panelMenu)
	var titles []string
	for _, it := range its {
		if strings.HasPrefix(it.title, "Pivot") && !strings.Contains(it.title, "∩") && !strings.Contains(it.title, "∪") {
			titles = append(titles, it.title)
			if it.off {
				t.Errorf("%s is off: %s", it.title, it.why)
			}
		}
	}
	if !slices.Equal(titles, []string{"Pivot: this exact second, any field", "Pivot: within 24 hours, any field", "Pivot: same month, this field"}) {
		t.Errorf("menu: %v", titles)
	}
	if cmd := a.Run("pivot.time", Args{Name: "day", Key: "time:1700000000"}); cmd != nil {
		drain(a, cmd)
	}
	if a.pivotKey != "time:1700000000±86400" {
		t.Errorf("palette: %q (%q)", a.pivotKey, a.Status())
	}
	// & and | take a time term too (the fake index combines nothing, so
	// the command is asked only whether it takes the key).
	a.Run("pivot.compose", Args{Name: "and", Key: "time:1708012345"})
	if strings.Contains(a.Status(), "not an evidence key") {
		t.Errorf("compose refuses a time term: %q", a.Status())
	}
	// The Structure view's features branch has the time in full.
	f, err := parsers.Parse(a.buf.Data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := structure.Build(f, a.buf.Data, adapters.FoldPath)
	if err != nil {
		t.Fatal(err)
	}
	leaves := 0
	var walk func(n *structure.Node)
	walk = func(n *structure.Node) {
		if n.Key == key && len(n.Children) == 0 {
			leaves++
			if n.Label != "2024-02-15 15:52:25 UTC" && !slices.Contains(n.Cells, "2024-02-15 15:52:25 UTC") {
				t.Errorf("Structure's pe.timestamp row is not the time in full: %q %v", n.Label, n.Cells)
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	if leaves == 0 {
		t.Error("Structure has no pe.timestamp row")
	}
	if _, ok := a.reg.Get("pivot.time"); !ok {
		t.Error("pivot.time is not a command")
	}
}

// TestTimePivotJunk: a timestamp that is not a time (the generator's 0,
// Delphi's constant) is never pivoted on, and everything says why.
func TestTimePivotJunk(t *testing.T) {
	for stamp, why := range map[uint32]string{0: "zero", evidence.DelphiTime: "Delphi"} {
		a, db, key := timeWorld(t, 160, 48, stamp)
		for _, k := range []string{"=", "~"} {
			pressDrain(a, k)
			if a.pivotKey != "" || !strings.Contains(a.Status(), "never pivoted on") || !strings.Contains(a.Status(), why) {
				t.Errorf("%d %s: pivot %q, status %q", stamp, k, a.pivotKey, a.Status())
			}
		}
		for k := range db.byKey {
			if strings.HasPrefix(k, "time:") {
				t.Errorf("%d: junk was asked of the index: %s", stamp, k)
			}
		}
		if db.counts != 0 {
			t.Errorf("%d: junk was counted (%d queries)", stamp, db.counts)
		}
		frame := ansiPlain(a)
		for _, want := range []string{"not a time:", "exact, ±24h: never"} {
			if !strings.Contains(frame, want) {
				t.Errorf("%d: Inspector lacks %q:\n%s", stamp, want, frame)
			}
		}
		// The pick still opens: its two time rows are off, the month's is not.
		pressDrain(a, "p")
		if open, _ := a.MenuOpen(); !open || !a.menu.items[0].off || !a.menu.items[1].off || a.menu.items[2].off ||
			!strings.Contains(a.menu.items[0].why, why) {
			t.Errorf("%d: pick %+v", stamp, a.menu)
		}
		pressDrain(a, "j", "j", "enter")
		if a.pivotKey != key {
			t.Errorf("%d: the month's pivot: %q (%q)", stamp, a.pivotKey, a.Status())
		}
	}
}

// TestTimePivotMouse: a right-click on a timestamp's row lists its three
// pivots, and a click on its badge is the month's pivot as before.
func TestTimePivotMouse(t *testing.T) {
	a, _, key := timeWorld(t, 160, 48, tStamp)
	y := lineWith(a, " 2024-02-15")
	if y < 0 {
		t.Fatalf("no timestamp row:\n%s", ansiPlain(a))
	}
	r, _ := a.layout.Rect(PanelEvidence)
	a.Update(tea.MouseClickMsg{X: r.X + 3, Y: y, Button: tea.MouseRight})
	_, items := a.MenuOpen()
	i := slices.Index(items, "Pivot: this exact second, any field")
	if i < 0 || slices.Contains(items, "Pivot (who else has this)") {
		t.Fatalf("row menu: %v", items)
	}
	drain(a, a.runMenuItem(i))
	if a.pivotKey != "time:1708012345" {
		t.Errorf("menu item: %q (%q)", a.pivotKey, a.Status())
	}
	clickDrain(a, r.X+r.W-2, y, tea.MouseLeft)
	if a.pivotKey != key {
		t.Errorf("badge click: %q (%q)", a.pivotKey, a.Status())
	}
}

func TestGoldenTimePivot(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _, _ := timeWorld(t, sz[0], sz[1], tStamp)
		pressDrain(a, "p")
		checkGolden(t, "menu_pivot_time", sz[0], sz[1], a.Render())
		pressDrain(a, "j", "enter")
		checkGolden(t, "pivot_time", sz[0], sz[1], a.Render())
	}
}

// TestTimePivotGlossary: the words the time pivots draw are explained.
func TestTimePivotGlossary(t *testing.T) {
	want := map[string][]string{
		"Pivot":     {"field", "Δ", "=", "exactly", "±24h", "left out", "built"},
		"Inspector": {"time", "unix", "not a time", "more in", "TIME PIVOTS (p)", "exact", "±24h", "same month"},
	}
	for scope, terms := range want {
		for _, term := range terms {
			if !slices.ContainsFunc(glossary, func(g gloss) bool { return g.scope == scope && slices.Contains(g.terms, term) }) {
				t.Errorf("%s: %q has no glossary entry", scope, term)
			}
		}
	}
	a, _, _ := timeWorld(t, 160, 48, tStamp)
	widePane(a)
	pressDrain(a, "~")
	frame := ansiPlain(a)
	for _, term := range []string{"field", "Δ", "±24h", "left out"} {
		if !strings.Contains(frame, term) {
			t.Errorf("%q is explained but not drawn", term)
		}
	}
}
