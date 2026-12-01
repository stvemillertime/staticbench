package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"staticbench/internal/cases"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/placeholder"
)

// shortView is a view with a short form, as Strings, Structures and
// Functions have.
type shortView struct {
	*placeholder.View
	short string
}

func (v shortView) Short() string { return v.short }

// The tab strip spells the views' names out with space between them, and
// in a narrower panel steps down only as far as it has to: short forms
// for the tabs that are not active, then the bare separator, then the
// tabs after the active one leave from the right, then those before it
// from the left, counted in a ›N chip. The active tab is always in full.
func TestTabStrip(t *testing.T) {
	mk := func(name, short string) views.View {
		v := placeholder.New(name, "")
		if short == "" {
			return v
		}
		return shortView{v, short}
	}
	p := &Panel{ID: PanelCenter, Base: 4, Views: []views.View{
		mk("Hex", ""), mk("Strings", "Str"), mk("Structures", "Struct"), mk("Functions", "Fns"), mk("Dis", ""), mk("Pivot", "")}}
	for _, c := range []struct {
		active, room int
		want         string
	}{
		{2, 80, "Hex │ Strings │ Structures │ Functions │ Dis │ Pivot"},
		{2, 52, "Hex │ Strings │ Structures │ Functions │ Dis │ Pivot"},
		{2, 51, "Hex │ Str │ Structures │ Fns │ Dis │ Pivot"},
		{4, 40, "Hex │ Str │ Struct │ Fns │ Dis │ Pivot"}, // 38 and the active Dis's " ×"
		{4, 39, "Hex│Str│Struct│Fns│Dis│Pivot"},
		{0, 22, "Hex│Str│Struct│Fns ›2"}, // the tabs after the active one leave from the right, counted in the chip
		{5, 22, "Fns│Dis│Pivot ›3"},      // then the ones before it, from the left
		{3, 22, "Struct│Functions ›4"},   // both sides
		{5, 7, "Pivot ›5"},               // the active tab is always drawn (the frame drops a chip with no room)
	} {
		p.Active = c.active
		labels, sep, first, last, _, _ := tabStrip(p, p.shown(), c.room)
		got := strings.Join(labels[first:last+1], sep)
		if n := first + len(labels) - 1 - last; n > 0 {
			got += fmt.Sprintf(" %s%d", tabMoreMark, n)
		}
		if got != c.want {
			t.Errorf("active %d in %d cells: %q, want %q", c.active, c.room, got, c.want)
		}
	}
}

// The strip in the frame: the names in full where they fit, a click on
// a name picks that view at every step down, and the views of the
// panel's own are all drawn or counted.
func TestTabNames(t *testing.T) {
	for _, w := range []int{98, 160, 200} {
		a := newEvidenceApp(t, fixtureSample(), w, 22, &clock{t: time.Unix(1_000_000, 0)})
		p := a.Panel(PanelCenter)
		r, _ := a.layout.Rect(PanelCenter)
		edge := func() string { return string([]rune(plain(a)[r.Y])[r.X : r.X+r.W]) }
		clickName := func(name string) {
			t.Helper()
			i := strings.Index(edge(), name)
			if i < 0 {
				t.Fatalf("%d columns: no %q in %q", w, name, edge())
			}
			click(a, r.X+len([]rune(edge()[:i])), r.Y)
		}
		switch w {
		case 160, 200:
			if !strings.Contains(edge(), "─ Hex │ Strings │ Structures │ Functions │ Dis │ Xrefs ┃ compare Common │ Diff ─") {
				t.Fatalf("%d columns: edge %q", w, edge())
			}
		case 98:
			if !strings.Contains(edge(), "─ Hex│Str│Struct│Fns│Dis│Xr┃Com│Diff ─") {
				t.Fatalf("%d columns: edge %q", w, edge())
			}
		}
		for _, c := range [][2]string{{"Struct", "Structures"}, {"Fns", "Functions"}, {"Str", "Strings"}, {"Hex", "Hex"}} {
			if w > 98 {
				c[0] = c[1]
			}
			clickName(c[0])
			if got := p.view().Name(); got != c[1] || !strings.Contains(edge(), c[1]) {
				t.Errorf("%d columns: a click on %q shows %s (edge %q)", w, c[0], got, edge())
			}
		}
	}
}

// TestTabStripOverflow: at 36 columns the strip has
// no room for the eight views; the ›N chip at its right end counts the
// cut ones, and a click on it, g > and the palette list them, and picking
// one shows it. The chip is explained on hover.
func TestTabStripOverflow(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 36, 22, &clock{t: time.Unix(1_000_000, 0)})
	p := a.Panel(PanelCenter)
	r, _ := a.layout.Rect(PanelCenter)
	edge := func() string { return string([]rune(plain(a)[r.Y])[r.X : r.X+r.W]) }
	m, ok := a.tabMore[PanelCenter]
	if !ok || len(m.cut) == 0 {
		t.Fatalf("no chip: edge %q", edge())
	}
	chip := fmt.Sprintf("%s%d", tabMoreMark, len(m.cut))
	if !strings.Contains(edge(), chip+" ─") {
		t.Fatalf("edge %q lacks %q", edge(), chip)
	}
	var cut []string
	for _, i := range m.cut {
		cut = append(cut, p.Views[i].Name())
		if strings.Contains(edge(), p.Views[i].Name()) {
			t.Errorf("%s is cut but drawn: %q", p.Views[i].Name(), edge())
		}
	}
	if len(cut)+strings.Count(edge(), "│")+strings.Count(edge(), "┃")+1 != 8 {
		t.Errorf("cut %q, edge %q: not all eight views drawn or counted", cut, edge())
	}
	// Hover explains it.
	if title, text, ok := a.explainAt(r.X+m.span.x0, r.Y); !ok || title != tabMoreMark || !strings.Contains(text, "g >") {
		t.Errorf("hover on the chip: %q %q %v", title, text, ok)
	}
	// A click lists the cut tabs.
	click(a, r.X+m.span.x0, r.Y)
	if a.menu == nil {
		t.Fatalf("a click on the chip opened no menu (%q)", a.Status())
	}
	var listed []string
	for _, it := range a.menu.items {
		listed = append(listed, it.title)
	}
	if strings.Join(listed, ",") != strings.Join(cut, ",") {
		t.Errorf("menu %q, cut %q", listed, cut)
	}
	// Picking the last one shows it; it is then drawn, and the chip still
	// counts the ones with no room.
	last := cut[len(cut)-1]
	a.runMenuItem(len(a.menu.items) - 1)
	if p.view().Name() != last || !strings.Contains(edge(), last) || !strings.Contains(edge(), tabMoreMark) {
		t.Errorf("picked %s: center %s, edge %q", last, p.view().Name(), edge())
	}
	// g > opens the same menu.
	press(a, "g", ">")
	if a.menu == nil || a.menu.head != "TABS" {
		t.Fatalf("g >: menu %v (%q)", a.menu, a.Status())
	}
	press(a, "esc")
	// The palette has the command.
	found := false
	for _, e := range a.Registry().Palette() {
		found = found || e.Command == "view.more"
	}
	if !found {
		t.Error("view.more is not in the palette")
	}
	// A wide panel draws them all and has no chip.
	b := newEvidenceApp(t, fixtureSample(), 200, 22, &clock{t: time.Unix(1_000_000, 0)})
	b.Render()
	if _, ok := b.tabMore[PanelCenter]; ok {
		t.Error("200 columns: a chip")
	}
	b.Run("view.more", Args{})
	if b.menu != nil || !strings.Contains(b.Status(), "in its tab strip") {
		t.Errorf("view.more with nothing cut: %q", b.Status())
	}
}

// A case saved before the views were renamed names them "Str", "Struct"
// and "Fns": its locations still land on the view.
func TestViewAlias(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, &clock{t: time.Unix(1_000_000, 0)})
	p := a.Panel(PanelCenter)
	for old, now := range map[string]string{"Str": "Strings", "Struct": "Structures", "Fns": "Functions", "Hex": "Hex", "Strings": "Strings"} {
		l := a.fromCaseLoc(cases.Location{View: old, Match: -1})
		if l.view < 0 || l.view >= len(p.Views) || p.Views[l.view].Name() != now || l.viewName != now {
			t.Errorf("saved view %q: view %d (%q), want %s", old, l.view, l.viewName, now)
		}
		if got := a.toCaseLoc(l).View; got != now {
			t.Errorf("saved view %q is saved again as %q", old, got)
		}
	}
}
