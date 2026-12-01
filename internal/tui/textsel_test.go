package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// Text is selected and copied the same way in every view,
// page, overlay and bar, because the selection reads the frame.

// regionRows is the rows of region r in the frame, as the text a copy of
// them should give (worked out here from the plain frame, a rune a cell).
func regionRows(a *App, r layout.Rect, y0, y1 int) []string {
	frame := plain(a)
	var rows []string
	for y := y0; y <= y1; y++ {
		rs := []rune(frame[y])
		rows = append(rows, string(rs[min(r.X, len(rs)):min(r.X+r.W, len(rs))]))
	}
	return textLines(rows)
}

// textRows finds two rows of r, one under the other, that both have text
// (or one row twice when there is no such pair).
func textRows(t *testing.T, a *App, r layout.Rect) (int, int) {
	t.Helper()
	one := -1
	for y := r.Y; y < r.Y+r.H; y++ {
		if len(regionRows(a, r, y, y)) == 0 {
			continue
		}
		if one < 0 {
			one = y
		}
		if y+1 < r.Y+r.H && len(regionRows(a, r, y+1, y+1)) == 1 {
			return y, y + 1
		}
	}
	if one < 0 {
		t.Fatalf("no text in the region %+v", r)
	}
	return one, one
}

func mouse(a *App, msg tea.Msg) tea.Cmd {
	_, c := a.Update(msg)
	a.Render()
	return c
}

// dragCopy drags from (x0, y0) to (x1, y1), copies the selection the
// drag leaves held with y, and returns what was copied.
func dragCopy(a *App, x0, y0, x1, y1 int, mod tea.KeyMod) ([]string, tea.Cmd) {
	a.copied = nil
	mouse(a, tea.MouseClickMsg{X: x0, Y: y0, Button: tea.MouseLeft, Mod: mod})
	mouse(a, tea.MouseMotionMsg{X: x1, Y: y1, Button: tea.MouseLeft, Mod: mod})
	c := mouse(a, tea.MouseReleaseMsg{X: x1, Y: y1, Button: tea.MouseLeft, Mod: mod})
	if a.tsel != nil && a.tsel.held {
		c = mouse(a, keyMsg("y"))
	}
	return a.copied, c
}

// checkKeys selects two rows of the region the keys start in and copies
// them: ctrl+t, to the row, v, j, y.
func checkKeys(t *testing.T, a *App, name string, want layout.Rect) {
	t.Helper()
	a.copied = nil
	press(a, "ctrl+t")
	s := a.tsel
	if s == nil || !s.keys {
		t.Errorf("%s: ctrl+t started no selection", name)
		return
	}
	if s.region != want {
		t.Errorf("%s: ctrl+t is in %+v, want %+v", name, s.region, want)
	}
	y0, y1 := textRows(t, a, s.region)
	exp := regionRows(a, s.region, y0, y1)
	press(a, "g")
	for range y0 - s.region.Y {
		press(a, "j")
	}
	if !strings.Contains(a.Render(), "\x1b[") {
		t.Errorf("%s: the selection is not drawn", name)
	}
	press(a, "v")
	for range y1 - y0 {
		press(a, "j")
	}
	_, c := a.Update(keyMsg("y"))
	a.Render()
	if c == nil || !slices.Equal(a.copied, exp) || a.tsel != nil {
		t.Errorf("%s: the keys copied %q, want %q (cmd %v)", name, a.copied, exp, c != nil)
	}
	for _, l := range a.copied {
		if rs := []rune(l); strings.Contains(l, "\x1b") || strings.ContainsRune("│┌└╭╰", rs[0]) || isBoxRune(rs[len(rs)-1]) {
			t.Errorf("%s: colour or a border in %q", name, l)
		}
	}
}

// checkDrag drags over two rows of region r and wants their text.
func checkDrag(t *testing.T, a *App, name string, r layout.Rect, mod tea.KeyMod) {
	t.Helper()
	y0, y1 := textRows(t, a, r)
	a.copied = nil
	x := r.X + min(2, r.W-1)
	mouse(a, tea.MouseClickMsg{X: x, Y: y0, Button: tea.MouseLeft, Mod: mod})
	mouse(a, tea.MouseMotionMsg{X: r.X + r.W - 1, Y: y1, Button: tea.MouseLeft, Mod: mod})
	exp := regionRows(a, r, y0, y1) // the press may have moved a cursor
	if y0 == y1 {
		exp = nil // along one row: its cells, checked by TestTextSelOneRow
	}
	mouse(a, tea.MouseReleaseMsg{X: r.X + r.W - 1, Y: y1, Button: tea.MouseLeft, Mod: mod})
	if a.tsel == nil || !a.tsel.held || a.copied != nil {
		t.Errorf("%s: after the release the selection is not held (copied %q)", name, a.copied)
		return
	}
	c := mouse(a, keyMsg("y"))
	if c == nil || len(a.copied) == 0 || (exp != nil && !slices.Equal(a.copied, exp)) {
		t.Errorf("%s: y copied %q, want %q (cmd %v)", name, a.copied, exp, c != nil)
	}
	if a.tsel != nil {
		t.Errorf("%s: the selection is still there after y", name)
	}
}

// TestTextSelEverywhere: every view of the center panel, every page, both
// side panels and every bar, by a drag and by the keys; every overlay by
// the keys.
func TestTextSelEverywhere(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	body := func(id layout.ID) layout.Rect {
		r, ok := a.panelRegion(id)
		if !ok {
			t.Fatalf("no body for panel %s", id)
		}
		return r
	}
	panel := func(name string, id layout.ID) {
		t.Helper()
		a.focus = id
		a.Render()
		mod := tea.KeyMod(0)
		if _, ok := a.panels[id].view().(views.Selecter); ok {
			mod = tea.ModAlt // a plain drag selects bytes or marks rows there
		}
		checkDrag(t, a, name+" (drag)", body(id), mod)
		a.focus = id
		a.Render()
		checkKeys(t, a, name+" (keys)", body(id))
	}

	// Every view of the center panel. The list is the panel's own, so a
	// view that is added is tried.
	n := len(a.panels[PanelCenter].Views)
	if n < 3 {
		t.Fatalf("the center panel has %d views", n)
	}
	for i := range n {
		a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
		a.Render()
		panel("view "+a.panels[PanelCenter].view().Name(), PanelCenter)
	}
	// The pages.
	for _, id := range []CommandID{"cart.list", "wizard.open", "library.open", "settings.open"} {
		a.Run(id, Args{})
		a.Render()
		panel("page "+string(id), PanelCenter)
	}
	// The Status page and the Detail pane beside it.
	a.Run("status.page", Args{})
	a.Render()
	panel("page status.page", PanelCenter)
	panel("Detail", PanelInspector)
	// The side panels.
	a.Run("analysis.open", Args{})
	a.Render()
	panel("Evidence", PanelEvidence)
	panel("Inspector", PanelInspector)

	// The bars: a drag along the row copies its cells.
	rows := []int{0, a.h - 2, a.h - 1}
	if a.toolbarOn() {
		rows = append(rows, headerRows)
	}
	if a.hintOn() {
		rows = append(rows, a.hintRow())
	}
	for _, y := range rows {
		a.status = "a line of status to copy"
		a.Render()
		line := []rune(plain(a)[y])
		want := strings.TrimSpace(string(line[1:13]))
		got, c := dragCopy(a, 1, y, 12, y, 0)
		if c == nil || len(got) != 1 || got[0] != want {
			t.Errorf("bar row %d: copied %q, want %q", y, got, want)
		}
	}

	// The overlays, with the keys: ctrl+t is read before the overlay's own
	// keys, the selection is in its box, and it is still open afterwards.
	overlays := []struct {
		name string
		open func()
		up   func() bool
	}{
		{"palette", func() { press(a, "ctrl+p") }, func() bool { return a.palette != nil }},
		{"cheat sheet", func() { a.Run("keys.sheet", Args{}) }, func() bool { return a.sheet != nil }},
		{"history list", func() {
			a.Run("jump.to", Args{HasOffset: true, Offset: 16})
			a.Run("jump.to", Args{HasOffset: true, Offset: 32})
			a.Run("history.list", Args{})
		}, func() bool { return a.histList != nil }},
		{"open picker", func() { a.Run("file.open", Args{}) }, func() bool { return a.picker != nil }},
		{"menu", func() { a.Run("menu.open", Args{}) }, func() bool { return a.menu != nil }},
		{"explain", func() { a.Run("explain.view", Args{}) }, func() bool { return a.explain != nil }},
		{"recipe editor", func() { press(a, "v", "l", "l", "l"); a.Run("recipe.edit", Args{}) }, func() bool { return a.recipeEd != nil }},
		{"xor list", func() { press(a, "v", "l", "l", "l"); a.Run("xor.brute", Args{}) }, func() bool { return a.xor != nil }},
	}
	for _, o := range overlays {
		a = newSampleApp(t, fixtureSample(), 140, 40, nil) // a drag on a bar may have pressed a button
		a.focus = PanelCenter
		o.open()
		a.Render()
		if !o.up() {
			t.Errorf("%s did not open: %s", o.name, a.Status())
			continue
		}
		if a.front.Empty() {
			t.Errorf("%s: no overlay in front", o.name)
		}
		checkKeys(t, a, o.name, a.front)
		if !o.up() {
			t.Errorf("%s closed under the selection", o.name)
		}
		press(a, "esc")
		a.Render()
		if o.up() {
			press(a, "esc")
		}
	}
}

// TestTextSelStaysInside: a drag that leaves the panel it began in copies
// that panel's lines only.
func TestTextSelStaysInside(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, _ := a.panelRegion(PanelEvidence)
	y0, y1 := textRows(t, a, r)
	mouse(a, tea.MouseClickMsg{X: r.X + 1, Y: y0, Button: tea.MouseLeft})
	mouse(a, tea.MouseMotionMsg{X: a.w - 2, Y: y1, Button: tea.MouseLeft})
	exp := regionRows(a, r, y0, y1)
	mouse(a, tea.MouseReleaseMsg{X: a.w - 2, Y: y1, Button: tea.MouseLeft})
	mouse(a, keyMsg("y"))
	if !slices.Equal(a.copied, exp) {
		t.Fatalf("copied %q, want %q", a.copied, exp)
	}
	for _, l := range a.copied {
		if len([]rune(l)) > r.W {
			t.Errorf("%q is wider than the panel (%d)", l, r.W)
		}
	}
	if !strings.HasPrefix(a.Status(), "copied") {
		t.Errorf("status %q", a.Status())
	}
}

// TestTextSelOneRow: along one row the copy is the cells dragged over,
// either way.
func TestTextSelOneRow(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, _ := a.panelRegion(PanelEvidence)
	y, _ := textRows(t, a, r)
	y += 3 // past the search row (a click there types) and the heading: a string's row
	mouse(a, tea.MouseClickMsg{X: r.X + 3, Y: y, Button: tea.MouseLeft})
	a.Render()
	line := []rune(plain(a)[y])
	want := strings.TrimSpace(string(line[r.X+3 : r.X+10]))
	if got, _ := dragCopy(a, r.X+3, y, r.X+9, y, 0); len(got) != 1 || got[0] != want {
		t.Errorf("left to right: %q, want %q", got, want)
	}
	if got, _ := dragCopy(a, r.X+9, y, r.X+3, y, 0); len(got) != 1 || got[0] != want {
		t.Errorf("right to left: %q, want %q", got, want)
	}
	// A click that does not move copies nothing.
	a.copied = nil
	click(a, r.X+3, y)
	if a.copied != nil || a.tsel != nil {
		t.Errorf("a click copied %q", a.copied)
	}
}

// TestTextSelKeepsDrags: in Hex a plain drag still selects bytes, and a
// border still resizes; alt makes the drag text.
func TestTextSelKeepsDrags(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})
	a.focus = PanelCenter
	a.Render()
	sel, ok := a.panels[PanelCenter].view().(views.Selecter)
	if !ok {
		t.Fatalf("view 1 (%s) does not select bytes", a.panels[PanelCenter].view().Name())
	}
	r, _ := a.panelRegion(PanelCenter)
	x := r.X + 12 // in the hex columns
	if got, _ := dragCopy(a, x, r.Y+2, x+9, r.Y+3, 0); got != nil || !sel.Selecting() {
		t.Errorf("a plain drag in Hex copied %q (selecting bytes: %v)", got, sel.Selecting())
	}
	if got, _ := dragCopy(a, x, r.Y+2, x+9, r.Y+3, tea.ModAlt); len(got) != 2 {
		t.Errorf("alt+drag in Hex copied %q, want two lines", got)
	}
	// The border between the Evidence panel and the center.
	ev, _ := a.layout.Rect(PanelEvidence)
	w := ev.W
	if got, _ := dragCopy(a, ev.X+ev.W-1, ev.Y+ev.H-2, ev.X+ev.W+4, ev.Y+ev.H-2, 0); got != nil {
		t.Errorf("a drag on a border copied %q", got)
	}
	if now, _ := a.layout.Rect(PanelEvidence); now.W == w {
		t.Errorf("the border did not move (width %d)", w)
	}
}

// TestTextSelWhileTyping: ctrl+t while text is typed starts the selection
// and types nothing, and the keys of the selection are not typed either.
func TestTextSelWhileTyping(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	a.focus = PanelEvidence
	press(a, "/", "a")
	if a.filter == nil {
		t.Fatal("/ did not start the filter")
	}
	before := a.filter.v.Filter()
	press(a, "ctrl+t", "j", "v", "k")
	if a.tsel == nil || a.filter == nil || a.filter.v.Filter() != before {
		t.Fatalf("selecting over the filter: sel %v, filter %v (was %q)", a.tsel != nil, a.filter != nil, before)
	}
	press(a, "esc")
	if a.tsel != nil || a.filter == nil {
		t.Errorf("esc: sel %v, filter %v", a.tsel != nil, a.filter != nil)
	}
	// ctrl+t again leaves, too.
	press(a, "ctrl+t", "ctrl+t")
	if a.tsel != nil {
		t.Error("ctrl+t a second time did not leave")
	}
}

// TestTextSelExplainBox: a drag over the Explain box copies from it, and
// a click on it still closes it.
func TestTextSelExplainBox(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	a.Run("explain.view", Args{})
	a.Render()
	r := a.front
	y0, y1 := textRows(t, a, r)
	if y0 == y1 {
		t.Fatal("the Explain box has one row of text")
	}
	got, _ := dragCopy(a, r.X+3, y0, r.X+6, y1, 0)
	if len(got) != 2 || a.explain == nil {
		t.Fatalf("drag over Explain: copied %q, open %v", got, a.explain != nil)
	}
	click(a, r.X+3, y0)
	if a.explain != nil {
		t.Error("a click on the Explain box did not close it")
	}
}

// TestCopyLineNoCursor: K where the view draws no cursor row starts the
// selection there, and K again copies the row.
func TestCopyLineNoCursor(t *testing.T) {
	a := newApp(t, 140, 40) // no sample: no view has a cursor row
	a.focus = PanelCenter
	a.Render()
	if _, cur := a.panelLines(PanelCenter); cur >= 0 {
		t.Skip("the empty center view draws a cursor row")
	}
	press(a, "K")
	if a.tsel == nil || !a.tsel.keys {
		t.Fatalf("K with no cursor row: status %q", a.Status())
	}
	r := a.tsel.region
	y, _ := textRows(t, a, r)
	for range y - r.Y {
		press(a, "j")
	}
	exp := regionRows(a, r, y, y)
	press(a, "K")
	if !slices.Equal(a.copied, exp) {
		t.Errorf("copied %q, want %q", a.copied, exp)
	}
}

func TestTextLines(t *testing.T) {
	got := textLines([]string{
		"┌──────────┐",
		"│▸ rule a {  │",
		"│    $s1     │",
		"│  }         ",
		"│            │",
		"└──────────┘",
	})
	want := []string{"rule a {", "  $s1", "}"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A dragged selection stays until it is copied, as plain
// text or as CSV, by a key or from the right-click menu.

// evidenceRows finds n entry rows of the Evidence panel one under the
// other: their screen rows.
func evidenceRows(t *testing.T, a *App, n int) (layout.Rect, int) {
	t.Helper()
	r, _ := a.panelRegion(PanelEvidence)
	tb, ok := a.panels[PanelEvidence].view().(views.Tabler)
	if !ok {
		t.Fatal("the Evidence panel is not a views.Tabler")
	}
	run := 0
	for y := r.Y; y < r.Y+r.H; y++ {
		if _, ok := tb.FieldsAt(views.Point{Y: y - r.Y}); ok {
			if run++; run == n {
				return r, y - n + 1
			}
		} else {
			run = 0
		}
	}
	t.Fatalf("no %d evidence rows in a run", n)
	return r, 0
}

func drag(a *App, x0, y0, x1, y1 int) {
	mouse(a, tea.MouseClickMsg{X: x0, Y: y0, Button: tea.MouseLeft})
	mouse(a, tea.MouseMotionMsg{X: x1, Y: y1, Button: tea.MouseLeft})
	mouse(a, tea.MouseReleaseMsg{X: x1, Y: y1, Button: tea.MouseLeft})
}

// TestTextSelHeld: after the release the selection is still there and
// still drawn, nothing is copied yet, and the status line says how to
// copy it; esc drops it; a left click drops it.
func TestTextSelHeld(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, y := evidenceRows(t, a, 2)
	a.copied = nil
	drag(a, r.X+1, y, r.X+r.W-1, y+1)
	if a.tsel == nil || !a.tsel.held || a.copied != nil {
		t.Fatalf("after the release: sel %+v, copied %q", a.tsel, a.copied)
	}
	sel, _ := a.tk.SGR(theme.Selection)
	if frame := a.Render(); sel == "" || !strings.Contains(strings.Split(frame, "\n")[y], sel) {
		t.Error("the held selection is not drawn")
	}
	if !strings.Contains(a.Status(), "c copy as CSV") {
		t.Errorf("status %q", a.Status())
	}
	press(a, "esc")
	if a.tsel != nil || a.copied != nil {
		t.Errorf("esc: sel %v, copied %q", a.tsel != nil, a.copied)
	}
	drag(a, r.X+1, y, r.X+r.W-1, y+1)
	click(a, r.X+1, y)
	if a.tsel != nil {
		t.Error("a left click did not drop the selection")
	}
	// A key that is not the selection's runs, and drops it.
	drag(a, r.X+1, y, r.X+r.W-1, y+1)
	press(a, "z")
	if a.tsel != nil {
		t.Error("z did not drop the selection")
	}
}

// TestTextSelRightClickKeeps: a right-click on the selection opens a menu
// with its copies and leaves the selection; its items copy it.
func TestTextSelRightClickKeeps(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, y := evidenceRows(t, a, 3)
	for _, tc := range []struct {
		item string
		csv  bool
	}{{"Copy selection as plain text", false}, {"Copy selection as CSV", true}} {
		a.copied = nil
		drag(a, r.X+1, y, r.X+r.W-1, y+2)
		want := a.tsel.snap.text
		mouse(a, tea.MouseClickMsg{X: r.X + 2, Y: y + 1, Button: tea.MouseRight})
		mouse(a, tea.MouseReleaseMsg{X: r.X + 2, Y: y + 1, Button: tea.MouseRight})
		if a.menu == nil || a.tsel == nil {
			t.Fatalf("right-click: menu %v, sel %v", a.menu != nil, a.tsel != nil)
		}
		at := -1
		for i, it := range a.menu.items {
			if it.title == tc.item {
				at = i
			}
		}
		if at < 0 {
			t.Fatalf("the menu lacks %q", tc.item)
		}
		if !strings.Contains(a.Render(), tc.item) {
			t.Errorf("%q is not drawn", tc.item)
		}
		it := a.menu.items[at]
		c := mouse(a, tea.MouseClickMsg{X: it.rect.X + 1, Y: it.rect.Y, Button: tea.MouseLeft})
		mouse(a, tea.MouseReleaseMsg{X: it.rect.X + 1, Y: it.rect.Y, Button: tea.MouseLeft})
		if c == nil || a.tsel != nil || a.menu != nil {
			t.Fatalf("%s: cmd %v, sel %v, menu %v (%s)", tc.item, c != nil, a.tsel != nil, a.menu != nil, a.Status())
		}
		if tc.csv {
			if len(a.copied) != 4 || !strings.HasPrefix(a.copied[0], "section,kind,value,key") {
				t.Errorf("CSV: %q", a.copied)
			}
		} else if !slices.Equal(a.copied, want) {
			t.Errorf("text: %q, want %q", a.copied, want)
		}
	}
}

// TestTextSelCopyCSV: c on Evidence rows copies their records whole,
// under a heading: the keys are there, and nothing is cut.
func TestTextSelCopyCSV(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, y := evidenceRows(t, a, 3)
	tb := a.panels[PanelEvidence].view().(views.Tabler)
	var keys []string
	for i := range 3 {
		f, _ := tb.FieldsAt(views.Point{Y: y + i - r.Y})
		keys = append(keys, f[3])
	}
	drag(a, r.X+1, y, r.X+r.W-1, y+2)
	press(a, "c")
	if len(a.copied) != 4 || a.copied[0] != strings.Join(tb.Columns(), ",") {
		t.Fatalf("copied %q", a.copied)
	}
	for i, k := range keys {
		if !strings.Contains(a.copied[i+1], k) || strings.Contains(a.copied[i+1], "…") {
			t.Errorf("row %d: %q lacks %q, or is cut", i, a.copied[i+1], k)
		}
	}
	if !strings.Contains(a.Status(), "3 rows as CSV") {
		t.Errorf("status %q", a.Status())
	}
	// The palette's command copies a held selection too.
	drag(a, r.X+1, y, r.X+r.W-1, y+2)
	a.copied = nil
	a.Run("copy.selection", Args{Name: "csv"})
	if len(a.copied) != 4 {
		t.Errorf("copy.selection csv: %q", a.copied)
	}
	if ok, _ := a.Can("copy.selection", Args{}); ok {
		t.Error("copy.selection can run with nothing selected")
	}
}

// TestTextSelCSVFallback: where the view has no records, CSV cells are
// the runs of text the screen drew with gaps of two blanks or more, and
// a cell with a comma or a quote is quoted.
func TestTextSelCSVFallback(t *testing.T) {
	if got := splitCells("  offset    kind  len   string with one blank"); !slices.Equal(got, []string{"offset", "kind", "len", "string with one blank"}) {
		t.Errorf("splitCells: %q", got)
	}
	got := toCSV([][]string{{"a", "b,c", `say "hi"`}})
	if want := "a,\"b,c\",\"say \"\"hi\"\"\"\n"; got != want {
		t.Errorf("toCSV: %q, want %q", got, want)
	}
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	a.focus = PanelInspector
	a.Render()
	r, _ := a.panelRegion(PanelInspector)
	y0, y1 := textRows(t, a, r)
	drag(a, r.X+1, y0, r.X+r.W-1, y1)
	want := a.tsel.snap.text
	press(a, "c")
	if len(a.copied) != len(want) {
		t.Fatalf("copied %q from %q", a.copied, want)
	}
	for i, l := range want {
		if exp := strings.TrimSuffix(toCSV([][]string{splitCells(l)}), "\n"); a.copied[i] != exp {
			t.Errorf("row %d: %q, want %q", i, a.copied[i], exp)
		}
	}
}

// TestClipNative: every copy also goes to the system clipboard tool.
func TestClipNative(t *testing.T) {
	var got []string
	was := nativeCopy
	nativeCopy = func(s string) tea.Cmd {
		got = append(got, s)
		return func() tea.Msg { return nil }
	}
	defer func() { nativeCopy = was }()
	a := newSampleApp(t, fixtureSample(), 140, 40, nil)
	r, y := evidenceRows(t, a, 2)
	drag(a, r.X+1, y, r.X+r.W-1, y+1)
	if c := mouse(a, keyMsg("y")); c == nil || len(got) != 1 || got[0] != strings.Join(a.copied, "\n") {
		t.Errorf("native copy got %q, copied %q", got, a.copied)
	}
	mouse(a, clipErrMsg{err: "pbcopy: broken"})
	if !strings.Contains(a.Status(), "pbcopy: broken") {
		t.Errorf("status %q", a.Status())
	}
}
