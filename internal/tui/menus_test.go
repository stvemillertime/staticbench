package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/testdata/gen"
)

// menuIt is the open menu's item with the title.
func menuIt(t *testing.T, a *App, title string) MenuItem {
	t.Helper()
	a.Render()
	for _, it := range a.MenuItems() {
		if it.Title == title {
			return it
		}
	}
	t.Fatalf("no menu item %q in %+v", title, a.MenuItems())
	return MenuItem{}
}

// TestCanTable: every check names a registered command, and every menu
// item's command is registered.
func TestCanTable(t *testing.T) {
	a := newApp(t, 98, 22)
	for id := range cmdCan {
		if _, ok := a.Registry().Get(id); !ok {
			t.Errorf("cmdCan: %s is not a command", id)
		}
	}
	specs := append(append(append([]menuSpec(nil), panelMenu...), profileMenu...), searchMenu...)
	for _, items := range menuTable {
		specs = append(specs, items...)
	}
	for _, sp := range specs {
		if _, ok := a.Registry().Get(sp.Command); !ok {
			t.Errorf("menu item %q: %s is not a command", sp.Title, sp.Command)
		}
	}
	// With no sample, a check gives a reason and never panics.
	for id := range cmdCan {
		if ok, why := a.Can(id, Args{Step: 1}); !ok && why == "" {
			t.Errorf("%s: off without a reason", id)
		}
	}
}

// fixedItems are the titles of the Go, Rule and Panel groups.
func fixedItems(a *App) []string {
	var out []string
	for _, it := range a.MenuItems() {
		if it.Group != groupObject {
			out = append(out, it.Title)
		}
	}
	return out
}

// TestMenuLayout: every menu is the object's items, then the same Go,
// Rule and Panel groups; items that cannot run are greyed with the reason
// and do not run; the menu and the toolbar give the same reason.
func TestMenuLayout(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	// 48 rows: the right column scrolls in fewer since
	// the COMPARE group was added.
	a := newEvidenceApp(t, fixtureSample(), 120, 48, c)
	withCases(t, a)
	er, _ := a.Layout().Rect(PanelEvidence)
	rclick := func(x, y int) {
		c.t = c.t.Add(time.Second)
		a.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseRight})
		a.Render()
	}
	var want []string
	for _, sp := range panelMenu {
		if sp.Show == nil || sp.Show(a, PanelEvidence) {
			want = append(want, sp.Title)
		}
	}

	// The Evidence row, the hex byte and a panel title: one right column.
	rclick(er.X+4, er.Y+5)
	if got := fixedItems(a); !slices.Equal(got, want) {
		t.Errorf("evidence menu's fixed items %v", got)
	}
	frame := strings.Join(plain(a), "\n")
	for _, head := range []string{"EVIDENCE", " │ GO", "COMPARE", "RULE", "PANEL", menuKeys} {
		if !strings.Contains(frame, head) {
			t.Errorf("no %q in the menu:\n%s", head, frame)
		}
	}
	if it := menuIt(t, a, "Next filter"); it.Group != groupObject {
		t.Errorf("profile items are not the Evidence view's own: %+v", it)
	}
	press(a, "esc")
	x, y := hexCell(t, a, a.Hex().Cursor()+1, false)
	rclick(x, y)
	if got := fixedItems(a); !slices.Equal(got, want) {
		t.Errorf("hex menu's fixed items %v", got)
	}
	if _, items := a.MenuOpen(); slices.Contains(items, "Switch filter profile…") {
		t.Error("the hex menu has profile items")
	}

	// Greyed, with the toolbar's reason.
	for title, label := range map[string]string{"Back": "◂ Back", "Forward": "Fwd ▸", "History list…": "History"} {
		it, b := menuIt(t, a, title), toolBt(t, a, label)
		if !it.Off || it.Why == "" || it.Why != b.Why {
			t.Errorf("%s: off=%v why=%q, toolbar %q", title, it.Off, it.Why, b.Why)
		}
	}
	if it := menuIt(t, a, "Next sample tab"); !it.Off || it.Why != "only one sample is open" {
		t.Errorf("Next sample tab: %+v", it)
	}
	for _, title := range []string{"Open file…", "Close sample tab", "Rule wizard", "Rules (every rule)", "Zoom panel", "Keys for this view", "Add to cart"} {
		if it := menuIt(t, a, title); it.Off {
			t.Errorf("%s is off: %q", title, it.Why)
		}
	}

	// A greyed item: Enter and a click say why and leave the menu open;
	// the reason line shows it while it is selected.
	fwd := menuIt(t, a, "Forward")
	c.t = c.t.Add(time.Second)
	click(a, fwd.X, fwd.Y)
	if open, _ := a.MenuOpen(); !open || a.Status() != "Forward: "+fwd.Why {
		t.Errorf("click on a greyed item: open=%v status %q", open, a.Status())
	}
	if !hasLine(plain(a), "· Forward: "+fwd.Why) {
		t.Errorf("no reason line:\n%s", strings.Join(plain(a), "\n"))
	}
	press(a, "enter")
	if open, _ := a.MenuOpen(); !open {
		t.Error("Enter on a greyed item closed the menu")
	}

	// h/l change column; j/k walk the flat order.
	a.menu.sel = 0
	a.Render()
	press(a, "l")
	if it := a.menu.items[a.menu.sel]; it.group == groupObject {
		t.Errorf("l stayed on %q", it.title)
	}
	press(a, "h")
	if it := a.menu.items[a.menu.sel]; it.group != groupObject {
		t.Errorf("h stayed on %q", it.title)
	}
	a.menu.sel = 0
	press(a, "k")
	if it := a.menu.items[a.menu.sel]; it.title != "Keys for this view" {
		t.Errorf("k from the first item: %q", it.title)
	}
	// Keys for this view runs from the menu.
	press(a, "enter")
	if open, _ := a.MenuOpen(); open || a.sheet == nil {
		t.Errorf("Keys for this view: menu open=%v sheet=%v", open, a.sheet != nil)
	}
	press(a, "esc")

	// A panel title has no object: the column says so.
	rclick(er.X+3, er.Y)
	if got := fixedItems(a); !slices.Equal(got, want) {
		t.Errorf("title menu's fixed items %v", got)
	}
	press(a, "esc")
}

// TestMenuSizes: the menu stays on screen at every size, stacks its
// columns when two do not fit, scrolls with the selection, and every
// item can be reached and clicked.
func TestMenuSizes(t *testing.T) {
	for _, sz := range [][2]int{{160, 48}, {98, 22}, {80, 24}, {60, 14}, {40, 12}, {24, 8}} {
		a := newEvidenceApp(t, fixtureSample(), sz[0], sz[1], nil)
		a.focus = PanelCenter
		press(a, "g", "m")
		a.Render()
		if a.menu == nil {
			t.Fatalf("%v: no menu", sz)
		}
		r := a.menu.rect
		if r.X < 0 || r.Y < 0 || r.X+r.W > sz[0] || r.Y+r.H > sz[1] {
			t.Errorf("%v: menu at %+v leaves the screen", sz, r)
		}
		if two := len(a.menu.grid) == 2; two != (sz[0] >= 80) {
			t.Errorf("%v: %d columns", sz, len(a.menu.grid))
		}
		n := len(a.menu.items)
		for i := range n {
			a.Render()
			it := a.MenuItems()[a.menu.sel]
			if it.X < 0 || it.Y <= r.Y || it.Y >= r.Y+r.H-3 || it.X <= r.X || it.X >= r.X+r.W-1 {
				t.Errorf("%v: selected item %d %q is drawn at %d,%d outside %+v", sz, i, it.Title, it.X, it.Y, r)
			}
			if row := plain(a)[it.Y]; !strings.Contains(row, "▸") {
				t.Errorf("%v: item %d %q: no cursor on its row %q", sz, i, it.Title, row)
			}
			press(a, "j")
		}
		if a.menu.sel != 0 {
			t.Errorf("%v: j did not wrap: %d", sz, a.menu.sel)
		}
		// The last item, scrolled to and clicked.
		press(a, "k")
		a.Render()
		last := a.MenuItems()[n-1]
		click(a, last.X, last.Y)
		if a.menu != nil || a.sheet == nil {
			t.Errorf("%v: click on %q did not open the sheet", sz, last.Title)
		}
	}
}

// TestMenuNotAsWideAsItsTitle: the menu of a long
// string is the width of the menu of a short one. Its title is the
// string, and the menu was made as wide as the screen to fit it.
func TestMenuNotAsWideAsItsTitle(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	long := strings.Repeat("0123456789abcdef", 125) // 2,000 characters
	blob := gen.Strings([]string{"a short string", long}, nil)
	data := gen.PE(gen.PE64, gen.DLL, gen.Seed(7), gen.Section(".rdata", blob.Data))
	a := newSampleApp(t, data, 160, 48, c)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	width := func(val string) (int, string) {
		t.Helper()
		sv.Top()
		for i := 0; i < sv.Rows(); i++ {
			if e := a.selEntry(); e != nil && e.Value == val {
				break
			}
			press(a, "j")
		}
		if e := a.selEntry(); e == nil || e.Value != val {
			t.Fatalf("no row for the %d-character string", len(val))
		}
		press(a, "shift+f10")
		lines := plain(a)
		if a.menu == nil {
			t.Fatal("no menu")
		}
		r := a.menu.rect
		title := string([]rune(lines[r.Y])[r.X : r.X+r.W])
		press(a, "esc")
		return r.W, title
	}
	short, _ := width("a short string")
	wide, title := width(long)
	if wide != short {
		t.Errorf("the long string's menu is %d cells wide, the short one's %d (the screen is 160):\n%s", wide, short, title)
	}
	if !strings.Contains(title, "0123456789") || !strings.Contains(title, "…") {
		t.Errorf("its title is not the string, cut: %q", title)
	}
}
