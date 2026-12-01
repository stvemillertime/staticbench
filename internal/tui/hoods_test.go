package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/cart"
	"staticbench/internal/chaff"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	hoodview "staticbench/internal/tui/views/hoods"
	"staticbench/testdata/gen"
)

// newHoodApp opens gen.HoodPE with its evidence, feeds the funcmap and
// xrefs jobs as the bus would, and gives every string a chaff verdict:
// "kernel32.dll" is goodware chaff, the rest are kept.
func newHoodApp(t *testing.T) (*App, gen.HoodInfo) {
	t.Helper()
	data, in := gen.HoodPE()
	a := newEvidenceApp(t, data, 160, 48, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	var scores []chaff.Score
	for _, e := range a.ev.StringEntries() {
		keys = append(keys, e.Key)
		sc := chaff.Score{Verdict: chaff.Kept}
		if e.Value == "kernel32.dll" {
			sc = chaff.Score{Verdict: chaff.ExactHit, Files: 412}
		}
		scores = append(scores, sc)
	}
	a.Update(bus.ChaffVerdicts{Buffer: a.buf.ID, Keys: keys, Scores: scores})
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}}
	a.Update(fm)
	a.Update(scanXrefs(context.Background(), fm, data, a.file))
	a.Render()
	if a.hood.set == nil {
		t.Fatal("no neighborhoods")
	}
	return a, in
}

func hoodView(t *testing.T, a *App) *hoodview.View {
	t.Helper()
	v, ok := a.panels[PanelCenter].view().(*hoodview.View)
	if !ok {
		t.Fatalf("center shows %T", a.panels[PanelCenter].view())
	}
	return v
}

func hoodItems(a *App, tag string) []cart.Item {
	var out []cart.Item
	for _, it := range a.cartItems(a.sampleTab) {
		if it.Hood == tag {
			out = append(out, it)
		}
	}
	return out
}

// loaderTag is Loader's neighborhood tag; Loader is the entry point.
func loaderTag(in gen.HoodInfo) string { return "fn entry @" + fmtHex(in.Loader) }

// A ranked interesting-functions list,
// and a function's neighborhood goes to the cart as one set.
func TestHoodDoneWhen(t *testing.T) {
	a, in := newHoodApp(t)
	// Data tables are region Evidence now.
	var table *evidence.Evidence
	for _, e := range a.ev.Kind(evidence.KindRegion) {
		if strings.HasPrefix(e.Key, "region:table:") {
			table = &e.Evidence
		}
	}
	if table == nil || table.Source != "xrefs" || table.Value != "strings[3]" || len(table.Spans) != 1 {
		t.Fatalf("table evidence %+v", table)
	}

	pressDrain(a, "g", "i")
	v := hoodView(t, a)
	// Every function is listed: the three that score, then the one that
	// does not.
	if a.focus != PanelCenter || v.Rows() != 4 || a.hood.set.Len() != 4 {
		t.Fatalf("focus %s, %d rows; status %q", a.focus, v.Rows(), a.Status())
	}
	f, ok := v.CursorFunc()
	if !ok || f.VA != in.Loader {
		t.Fatalf("first row %+v, want Loader", f)
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"functions", "4 · 3 score", "5 rare str", "VirtualAllocEx", "neighborhood of " + f.Label,
		"http://gate.example/x.php", "rare", "inject", "strings[3]", "cfg_alpha_1"} {
		if !strings.Contains(frame, want) {
			t.Errorf("Fns view lacks %q:\n%s", want, frame)
		}
	}
	// Dull's only string is chaff: it ranks last of those that score, on
	// its import. The function after it scores nothing and is listed.
	v.Bottom()
	if f, _ := v.CursorFunc(); f.VA == in.Dull || f.VA == in.Loader {
		t.Errorf("last row %+v, want the function that does not score", f)
	}
	if _, has := a.hood.rank.scores[hoodRef{-1, func() uint64 { f, _ := v.CursorFunc(); return f.VA }()}]; has {
		t.Error("the last row has a score")
	}
	v.Move(0, -1)
	if f, _ := v.CursorFunc(); f.VA != in.Dull {
		t.Errorf("last scored row %+v, want Dull", f)
	}
	v.Top()

	// g n: the set goes to the cart.
	pressDrain(a, "g", "n")
	items := hoodItems(a, loaderTag(in))
	var strs, conds, hexes int
	for _, it := range items {
		switch it.Kind {
		case cart.KindString:
			strs++
		case cart.KindFeature:
			conds++
			if !strings.HasPrefix(it.Snippet, "pe.imports(") {
				t.Errorf("import %q", it.Snippet)
			}
		case cart.KindHex:
			hexes++
			if it.Snippet != "$h1 = { A5 19 3C 7B }" {
				t.Errorf("constant %q", it.Snippet)
			}
		}
	}
	if strs != 5 || conds != 2 || hexes != 1 || len(items) != 8 {
		t.Fatalf("cart %d strings, %d conditions, %d hex of %d: %+v; status %q", strs, conds, hexes, len(items), items, a.Status())
	}
	if !strings.Contains(a.Status(), "one set") {
		t.Errorf("status %q", a.Status())
	}
	pressDrain(a, "C")
	wideCart(t, a, 100)
	if fr := strings.Join(plain(a), "\n"); !strings.Contains(fr, "1 neighborhood") || !strings.Contains(fr, loaderTag(in)) {
		t.Errorf("cart view:\n%s", fr)
	}
	// Again: nothing new.
	n := len(a.cs.kase.Items)
	a.showHoods(a.sampleTab)
	pressDrain(a, "g", "n")
	if len(a.cs.kase.Items) != n || !strings.Contains(a.Status(), "0 new, 8 already in it") {
		t.Errorf("%d → %d items; status %q", n, len(a.cs.kase.Items), a.Status())
	}
	// Enter opens the function, as a history entry.
	pressDrain(a, "enter")
	if g := disView(t, a).Function(); g == nil || g.Func.Start != in.Loader {
		t.Fatalf("enter opened %+v", g)
	}
	if a.hist.at == 0 {
		t.Error("opening a function from the list is not a history entry")
	}
}

// The wizard says when the rule's items come from one function,
// and cart items them as weaker when they are scattered.
func TestHoodWizardHint(t *testing.T) {
	a, in := newHoodApp(t)
	pressDrain(a, "g", "i", "g", "n", "W")
	st := a.wizViewState(a.sampleTab)
	if !strings.Contains(st.Hood, "one function") || st.HoodWeak {
		t.Fatalf("hint %q weak %v", st.Hood, st.HoodWeak)
	}
	if fr := strings.Join(plain(a), "\n"); !strings.Contains(fr, "one function: the") {
		t.Errorf("wizard lacks the hint:\n%s", fr)
	}
	// A string only Dull references scatters the rule.
	k := evidence.StringValueKey(evidence.EncASCII, "kernel32.dll").String()
	a.cs.kase.Add(evidence.CartItem{Key: k}, a.now())
	a.caseChanged(a.sampleTab)
	a.Render()
	if st = a.wizViewState(a.sampleTab); st.HoodWeak {
		t.Errorf("an item the rule does not use scattered it: %q", st.Hood)
	}
	// A rule of Loader's URL and Dull's string is scattered.
	b, _ := newHoodApp(t)
	for _, s := range []string{"http://gate.example/x.php", "kernel32.dll"} {
		b.cs.kase.Add(evidence.CartItem{Key: evidence.StringValueKey(evidence.EncASCII, s).String()}, b.now())
	}
	b.caseChanged(b.sampleTab)
	pressDrain(b, "W")
	st = b.wizViewState(b.sampleTab)
	if !st.HoodWeak || !strings.Contains(st.Hood, "scattered") || !strings.Contains(st.Hood, "sub_"+strings.TrimPrefix(fmtHex(in.Dull), "0x")) {
		t.Errorf("scattered hint %q weak %v", st.Hood, st.HoodWeak)
	}
	oneColumn(b)
	if fr := strings.Join(plain(b), "\n"); !strings.Contains(fr, "a weaker rule") {
		t.Errorf("wizard lacks the warning:\n%s", fr)
	}
}

// Input parity: the row menu, a double click, the sort header, the
// function view's and the hex view's g n, and the palette.
func TestHoodMouseMenuPalette(t *testing.T) {
	a, in := newHoodApp(t)
	pressDrain(a, "g", "i")
	cr, _ := a.layout.Rect(PanelCenter)
	row := -1
	cfg := "sub_" + strings.TrimPrefix(fmtHex(in.Cfg), "0x")
	for i, l := range plain(a) {
		if rs := []rune(l); len(rs) >= cr.X+cr.W && strings.Contains(string(rs[cr.X:cr.X+cr.W]), cfg) && !strings.Contains(l, "neighborhood of") {
			row = i
			break
		}
	}
	if row < 0 {
		t.Fatalf("no row for %s:\n%s", cfg, strings.Join(plain(a), "\n"))
	}
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseRight})
	a.Render()
	fr := strings.Join(plain(a), "\n")
	for _, want := range []string{"Add neighborhood to cart", "Disassemble function", "Cycle sort"} {
		if !strings.Contains(fr, want) {
			t.Errorf("row menu lacks %q:\n%s", want, fr)
		}
	}
	press(a, "esc")
	if f, _ := hoodView(t, a).CursorFunc(); f.VA != in.Cfg {
		t.Fatalf("right-click put the cursor on %+v", f)
	}
	// The sort header.
	hdr := -1
	chipX := 0
	for i, l := range plain(a) {
		if j := strings.Index(l, "[sort: "); j >= 0 {
			hdr, chipX = i, len([]rune(l[:j]))
		}
	}
	clickDrain(a, chipX+1, hdr, tea.MouseLeft) // the sort chip
	if got := hoodView(t, a).SortOrder(); got != "address" {
		t.Errorf("header click: sort %s", got)
	}
	// A double click opens the row's function.
	for i, l := range plain(a) {
		if rs := []rune(l); len(rs) >= cr.X+cr.W && strings.Contains(string(rs[cr.X:cr.X+cr.W]), cfg) && !strings.Contains(l, "neighborhood of") {
			row = i
			break
		}
	}
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
	_, c := a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
	drain(a, c)
	_, c = a.Update(tea.MouseReleaseMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
	drain(a, c)
	if g := disView(t, a).Function(); g == nil || g.Func.Start != in.Cfg {
		t.Fatalf("double click opened %+v", g)
	}
	// In the function view, g n takes the function shown; the
	// instruction menu has it too.
	press(a, "g", "m")
	if fr := strings.Join(plain(a), "\n"); !strings.Contains(fr, "Add neighborhood to cart") {
		t.Errorf("instruction menu:\n%s", fr)
	}
	press(a, "esc")
	pressDrain(a, "g", "n")
	cfgTag := "fn " + cfg + " @" + fmtHex(in.Cfg)
	if items := hoodItems(a, cfgTag); len(items) != 2 || items[0].Kind != cart.KindString || items[1].Kind != cart.KindFeature {
		t.Errorf("Cfg's set %+v; status %q", items, a.Status())
	}
	// In Hex, g n takes the function holding the cursor.
	s := textSection(t, a.file)
	a.cmdJump(Args{HasOffset: true, Offset: s.Offset + int64(in.Dull-in.Text) + 2, Length: 1})
	a.focus = PanelCenter
	pressDrain(a, "g", "n")
	dullTag := "fn sub_" + strings.TrimPrefix(fmtHex(in.Dull), "0x") + " @" + fmtHex(in.Dull)
	if items := hoodItems(a, dullTag); len(items) != 1 || items[0].Kind != cart.KindFeature || !strings.Contains(a.Status(), "1 goodware string") {
		t.Errorf("Dull's set %+v; status %q", items, a.Status())
	}
	// The palette lists both.
	for _, id := range []CommandID{"hood.list", "hood.cart"} {
		found := false
		for _, e := range a.Registry().Palette() {
			found = found || e.Command == id
		}
		if !found {
			t.Errorf("%s not in the palette", id)
		}
	}
	if !hasHoods(a, PanelCenter) {
		t.Error("hasHoods")
	}
}

// Before the xref scan lands the list says so; without a native parse
// there is nothing to rank; g n without a function says how to pick one.
func TestHoodStates(t *testing.T) {
	data, _ := gen.HoodPE()
	a := newEvidenceApp(t, data, 120, 40, nil)
	pressDrain(a, "g", "i")
	if st := a.hoodViewState(a.sampleTab); !strings.Contains(st.Note, "scanning") && !strings.Contains(st.Note, "no native parse") {
		t.Errorf("before the scan: %q", st.Note)
	}
	pressDrain(a, "g", "n")
	if !strings.Contains(a.Status(), "still running") && !strings.Contains(a.Status(), "g n adds") {
		t.Errorf("g n before the scan: %q", a.Status())
	}
	b, _ := newHoodApp(t)
	b.focus = PanelEvidence
	pressDrain(b, "g", "n")
	if !strings.Contains(b.Status(), "g n adds a function's neighborhood") {
		t.Errorf("g n with no function: %q", b.Status())
	}
	_ = views.ObjFunc
}

// The interesting-functions list at both golden sizes: the ranked rows
// and the neighborhood of the first.
func TestGoldenHoods(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _ := newHoodApp(t)
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		pressDrain(a, "g", "i")
		checkGolden(t, "hoods", sz[0], sz[1], a.Render())
	}
}

// TestFuncUses: the function view starts with what the function uses (the
// strings and imports the Functions list ranked it by), the rare strings
// first, each with the instruction that uses it; the cursor walks the
// rows and Enter, or a click, goes to that instruction; the instructions
// that use a string are marked in the gutter, and ] u, [ u and ] U step
// through them (the list said a function had rare strings
// and the analyst could not find them in the function).
func TestFuncUses(t *testing.T) {
	a, _ := newHoodApp(t)
	a.Update(tea.WindowSizeMsg{Width: 130, Height: 30})
	pressDrain(a, "g", "i")
	// The Functions list counts the rare strings in a column of their own.
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "src      rare  str  imp  why") || !strings.Contains(frame, ".pdata      5    5    2") {
		t.Errorf("the Functions list lacks the rare and str columns:\n%s", frame)
	}
	pressDrain(a, "enter")
	lines := plain(a)
	frame := strings.Join(lines, "\n")
	for _, want := range []string{"USES · 5 strings (5 rare), 2 imports, 1 table", `★ str  "Mozilla/4.0 (sbgen)"  rare  → 140001007`,
		"imp  WININET.dll!InternetOpenA  net  → 14000100e", `★ str  "cfg_alpha_1"  rare (via table)  → 140001023`,
		"★ 140001007", "5 strings, 5 rare (★) · ] u steps", "more · space lists them all"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the function view lacks %q:\n%s", want, frame)
		}
	}
	v := a.dis.view
	if ln, ok := v.Cursor(); !ok || ln.Addr != 0x140001000 {
		t.Fatalf("the function opened with the cursor at %#x, %v", ln.Addr, ok)
	}
	// The rare strings are the first uses.
	if us := v.Uses(); len(us) != 8 || !us[0].Rare || !us[4].Rare || us[5].Rare {
		t.Errorf("uses %+v", us)
	}
	// Up from the first instruction is the uses list; Enter on a use goes
	// to its instruction.
	press(a, "g", "g")
	if u, _, ok := v.CursorUse(); !ok || !u.Rare {
		t.Fatalf("g g is not on the first use: %+v %v", u, ok)
	}
	press(a, "j")
	u, _, _ := v.CursorUse()
	pressDrain(a, "enter")
	if ln, ok := v.Cursor(); !ok || !u.Has || ln.Addr != u.VA {
		t.Errorf("Enter on %q left the cursor at %#x, want %#x", u.Text, ln.Addr, u.VA)
	}
	// Space unfolds the list, and again folds it.
	n := v.Rows()
	press(a, "space")
	if !v.UsesOpen() || v.Rows() <= n {
		t.Errorf("space did not unfold the uses: %d rows, then %d", n, v.Rows())
	}
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "imp  KERNEL32.dll!VirtualAllocEx  inject  → 140001014") {
		t.Errorf("the unfolded uses lack the last import:\n%s", frame)
	}
	press(a, "space")
	if v.UsesOpen() || v.Rows() != n {
		t.Errorf("space did not fold the uses again: %d rows, want %d", v.Rows(), n)
	}
	// ] u steps through the instructions that use a string, and wraps.
	v.Seek(0x140001000)
	var got []uint64
	for range 3 {
		press(a, "]", "u")
		ln, _ := v.Cursor()
		got = append(got, ln.Addr)
	}
	if !slices.Equal(got, []uint64{0x140001007, 0x140001000, 0x140001007}) || !strings.Contains(a.Status(), "rare string") {
		t.Errorf("] u went to %#x (%q)", got, a.Status())
	}
	press(a, "[", "U")
	if ln, _ := v.Cursor(); ln.Addr != 0x140001000 {
		t.Errorf("[ U went to %#x", ln.Addr)
	}
	// A click on a use goes to its instruction.
	lines = plain(a)
	y := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, `"Mozilla/4.0 (sbgen)"  rare`) })
	x := strings.Index(lines[y], `"Mozilla`)
	clickDrain(a, len([]rune(lines[y][:x]))+2, y, tea.MouseLeft)
	if ln, ok := v.Cursor(); !ok || ln.Addr != 0x140001007 {
		t.Errorf("a click on the use left the cursor at %#x", ln.Addr)
	}
	// The menu of an instruction has the step.
	press(a, "g", "m")
	if _, items := a.MenuOpen(); !slices.Contains(items, "Next string the code uses") {
		t.Errorf("the menu lacks the step: %v", items)
	}
	press(a, "esc")
}

// A fat Mach-O's functions are listed together, so each row says whose
// slice it is.
func TestHoodRowsNameTheSlice(t *testing.T) {
	data := gen.Fat(gen.MachO(gen.X86_64, gen.Section(".text", codeX64)), gen.MachO(gen.ARM64, gen.Section(".text", codeARM64)))
	a := newEvidenceApp(t, data, 160, 48, nil)
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.BuildFuncMaps(context.Background(), data, a.file)}
	a.Update(fm)
	a.Update(scanXrefs(context.Background(), fm, data, a.file))
	a.Render()
	// A rule hit at the start of each slice's code ranks its function.
	batch := bus.EvidenceBatch{Buffer: a.buf.ID, Engine: "yarax"}
	for i, sl := range a.file.Slices {
		if s, ok := sl.Section("__text"); ok {
			batch.Evidence = append(batch.Evidence, evidence.Evidence{Key: fmt.Sprintf("yara:test/SB_Slice%d", i), Kind: evidence.KindYaraRule,
				Value: fmt.Sprintf("SB_Slice%d", i), Spans: []evidence.Span{{BufferID: a.buf.ID, Offset: s.Offset, Length: 4}}})
		}
	}
	a.Update(batch)
	rows := a.hoodRanking(a.sampleTab).rows
	arches := map[string]bool{}
	for _, r := range rows {
		arch, _, _ := strings.Cut(r.Why, ":") // a function nothing scored has its slice alone
		if r.Func.Slice < 0 || arch != a.file.Slices[r.Func.Slice].Arch {
			t.Errorf("row %+v does not name its slice", r)
		}
		arches[arch] = true
	}
	if !arches["x86_64"] || !arches["arm64"] {
		t.Errorf("rows from %v, want both slices", arches)
	}
}

// A .NET assembly: Functions lists its IL methods with a
// note in place of the ranking; Enter and a double click show a method's
// IL in Hex, the right-click menu's first item does too; g d inside the
// IL refuses to decode it as x86, and Dis and Xrefs say why.
func TestManagedCodeViews(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	a := newSampleApp(t, data, 140, 44, nil)
	pressDrain(a, "g", "i")
	fr := strings.Join(plain(a), "\n")
	for _, want := range []string{"methods (IL)", "5 methods", "Sb.Gen.Program::Main  (entry point)", "→ user32.dll!MessageBoxW", "no IL decoder"} {
		if !strings.Contains(fr, want) {
			t.Errorf("no %q in\n%s", want, fr)
		}
	}
	v := hoodView(t, a)
	if !v.IL() || v.Rows() != 5 {
		t.Fatalf("IL %v, rows %d", v.IL(), v.Rows())
	}
	mainIL := info.Bodies["Program.Main"] + 1
	pressDrain(a, "enter")
	if got := int64(a.hexView.Cursor()); got != mainIL {
		t.Errorf("Enter: hex at %#x, want %#x", got, mainIL)
	}
	// The second row (Run, fat): a double click.
	pressDrain(a, "g", "i")
	cr, _ := a.layout.Rect(PanelCenter)
	row := -1
	for i, l := range plain(a) {
		if strings.Contains(l, "Sb.Gen.Program::Run") {
			row = i
		}
	}
	if row < 0 {
		t.Fatalf("no Run row:\n%s", strings.Join(plain(a), "\n"))
	}
	for range 2 {
		_, c := a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
		drain(a, c)
		_, c = a.Update(tea.MouseReleaseMsg{X: cr.X + 4, Y: row, Button: tea.MouseLeft})
		drain(a, c)
	}
	if got := int64(a.hexView.Cursor()); got != info.Bodies["Program.Run"]+12 {
		t.Errorf("double click: hex at %#x, want %#x", got, info.Bodies["Program.Run"]+12)
	}
	// The right-click menu is a structure leaf's: Jump to bytes first.
	pressDrain(a, "g", "i")
	a.Update(tea.MouseClickMsg{X: cr.X + 4, Y: row, Button: tea.MouseRight})
	a.Render()
	if fr := strings.Join(plain(a), "\n"); !strings.Contains(fr, "Jump to bytes") {
		t.Errorf("row menu:\n%s", fr)
	}
	press(a, "esc")
	// g d on the IL: refused, with the reason.
	a.cmdJump(Args{HasOffset: true, Offset: mainIL, Length: 1})
	a.focus = PanelCenter
	pressDrain(a, "g", "d")
	if !strings.Contains(a.Status(), "IL bytecode") || !strings.Contains(a.Status(), "Sb.Gen.Program::Main") {
		t.Errorf("g d on IL: %q", a.Status())
	}
	if msg := a.disView().Message(); !strings.Contains(msg, ".NET assembly") {
		t.Errorf("Dis says %q", msg)
	}
	if st := a.xrefTab(); !strings.Contains(st.Note, ".NET assembly") {
		t.Errorf("Xrefs note %q", st.Note)
	}
}
