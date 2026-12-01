package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/views"
)

// searchRowText is the center panel's search row as drawn.
func searchRowText(a *App) string {
	r, _ := a.layout.Rect(PanelCenter)
	return string([]rune(plain(a)[r.Y+a.searchRow(PanelCenter)])[r.X+1 : r.X+r.W-1])
}

// TestAnalysisSearch: each of the Analysis page's
// eight views has the search row above it, "/" types into the view's own
// search with the focus staying in the center, Enter keeps it, Esc and
// "\ s" clear it, a click on the row types and one on [clear] empties,
// and each view keeps its own text.
func TestAnalysisSearch(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("panel.focus", Args{Panel: PanelCenter})
	p := a.panels[PanelCenter]
	if len(p.Views) < 8 {
		t.Fatalf("%d views", len(p.Views))
	}
	for i, v := range p.Views[:8] {
		name := v.Name()
		a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
		a.Run("panel.focus", Args{Panel: PanelCenter})
		a.Render()
		s, ok := v.(views.Searcher)
		if !ok || !a.hasSearchBar(PanelCenter) {
			t.Errorf("%s: no search row (a Searcher: %v)", name, ok)
			continue
		}
		if row := searchRowText(a); !strings.HasPrefix(row, "/ search") {
			t.Errorf("%s: the idle row is %q", name, row)
		}
		press(a, "/")
		if a.filter == nil || a.Focus() != PanelCenter || a.filter.v != views.Filterer(s) {
			t.Fatalf("%s: / did not start this view's search (focus %s)", name, a.Focus())
		}
		typeText(a, "zq zq") // q is a key elsewhere; nothing holds this
		// [clear] is the row's last thing, but for a view's own switch
		// after it (Strings: [wrap lines]).
		end, endW := views.ClearLabel, 0
		if sb, ok := s.(views.SearchButtoner); ok {
			for _, b := range sb.SearchButtons() {
				end, endW = end+" "+b.Label, endW+len([]rune(b.Label))+1
			}
		}
		if row := searchRowText(a); s.Filter() != "zq zq" || !strings.HasPrefix(row, "/ zq zq▏") || !strings.HasSuffix(strings.TrimRight(row, " "), end) {
			t.Errorf("%s: typed %q, row %q", name, s.Filter(), row)
		}
		if c := s.SearchCount(); c.Shown != 0 {
			t.Errorf("%s: %q lists %+v", name, s.Filter(), c)
		}
		_, isFinder := v.(views.Finder)
		keep := "enter"
		if isFinder {
			keep = "tab" // Enter steps in a view that finds
			press(a, "enter", "up")
			if a.filter == nil || !strings.Contains(a.Status(), "no match") {
				t.Errorf("%s: Enter with no match: typing %v, %q", name, a.filter != nil, a.Status())
			}
		}
		press(a, keep)
		if row := searchRowText(a); a.filter != nil || s.Filter() != "zq zq" || strings.Contains(row, "▏") || !strings.HasPrefix(row, "/ zq zq") {
			t.Errorf("%s: %s: typing %v, %q, row %q", name, keep, a.filter != nil, s.Filter(), row)
		}
		// The other views' searches are their own.
		for j, o := range p.Views[:8] {
			if j > i && o.(views.Searcher).Filter() != "" {
				t.Errorf("%s's search is %s's too", name, o.Name())
			}
		}
		press(a, "/", "esc")
		if s.Filter() != "" || a.filter != nil {
			t.Errorf("%s: Esc left %q", name, s.Filter())
		}
		// A click on the row types; a click on [clear] empties; a paste
		// lands in it; "\ s" clears.
		r, _ := a.layout.Rect(PanelCenter)
		y := r.Y + a.searchRow(PanelCenter)
		click(a, r.X+5, y)
		if a.filter == nil || a.filter.v != views.Filterer(s) {
			t.Fatalf("%s: a click on the row did not start the search", name)
		}
		a.Update(tea.PasteMsg{Content: "zzpasted\nsecond line"}) // a paste is one line, as in the palette
		a.Render()
		if s.Filter() != "zzpasted second line" {
			t.Errorf("%s: pasted %q", name, s.Filter())
		}
		click(a, r.X+r.W-3-endW, y) // [clear] ends at the row's last cell, or before the view's switch
		if s.Filter() != "" || a.filter != nil {
			t.Errorf("%s: [clear] left %q (typing %v)", name, s.Filter(), a.filter != nil)
		}
		press(a, "/")
		typeText(a, "zz")
		press(a, keep)
		press(a, "\\", "s")
		if s.Filter() != "" || a.Status() != "search cleared" {
			t.Errorf("%s: \\ s left %q (%q)", name, s.Filter(), a.Status())
		}
		if ok, why := a.Can("evidence.search.clear", Args{Panel: PanelCenter}); ok || why != "the search is empty" {
			t.Errorf("%s: clear with nothing to clear: %v %q", name, ok, why)
		}
		// The menu has the row's actions.
		a.openMenu(PanelCenter, nil, r.X+4, r.Y+6)
		_, items := a.MenuOpen()
		for _, want := range []string{"Search this view (type to find)…", "Clear the search"} {
			if !strings.Contains(strings.Join(items, "\n"), want) {
				t.Errorf("%s: no %q in the menu", name, want)
			}
		}
		if has := strings.Contains(strings.Join(items, "\n"), "Next match of the search"); has != isFinder {
			t.Errorf("%s: Next match in the menu: %v, a finder: %v", name, has, isFinder)
		}
		press(a, "esc")
	}
	// The Evidence panel's search is still its own.
	if a.evPanel.Filter() != "" {
		t.Errorf("the Evidence panel's search: %q", a.evPanel.Filter())
	}
}

// TestSearchNarrowsStrings: the Strings view lists what holds every
// word, counts it on the row, and says when nothing does.
func TestSearchNarrowsStrings(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("view.select", Args{Panel: PanelCenter, View: 2})
	a.Run("panel.focus", Args{Panel: PanelCenter})
	a.Render()
	sv := a.panels[PanelCenter].view().(interface{ Rows() int })
	all := sv.Rows()
	press(a, "/")
	typeText(a, "DLL krnl")
	frame := strings.Join(plain(a), "\n")
	if sv.Rows() != 1 || !strings.Contains(searchRowText(a), "1 of 13") || !strings.Contains(frame, `"krnl32.dll"`) {
		t.Errorf("DLL krnl: %d rows of %d, row %q", sv.Rows(), all, searchRowText(a))
	}
	typeText(a, "x")
	if frame = strings.Join(plain(a), "\n"); sv.Rows() != 0 || !strings.Contains(frame, views.NothingFound) {
		t.Errorf("nothing found:\n%s", frame)
	}
	press(a, "esc")
	if sv.Rows() != all {
		t.Errorf("Esc: %d rows of %d", sv.Rows(), all)
	}
}

// TestSearchFindsInHex: Hex keeps its rows and steps through the
// matches: Enter and Up while typing, f and F after, each a jump the
// history goes back over.
func TestSearchFindsInHex(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("view.select", Args{Panel: PanelCenter, View: 1})
	a.Run("panel.focus", Args{Panel: PanelCenter})
	a.Render()
	if row := searchRowText(a); !strings.HasPrefix(row, "/ search: text, or bytes as {4d 5a}") {
		t.Errorf("the idle row over Hex: %q", row)
	}
	if ok, why := a.Can("search.step", Args{Panel: PanelCenter}); ok || !strings.Contains(why, "nothing is searched") {
		t.Errorf("f with no search: %v %q", ok, why)
	}
	press(a, "/")
	typeText(a, "dll")
	settleJobs(a)
	a.Render()
	offs, _ := a.Hex().Found()
	if len(offs) < 2 {
		t.Fatalf("dll: found %v", offs)
	}
	if row := searchRowText(a); !strings.Contains(row, " found") || a.Hex().Cursor() != int(offs[0]) {
		t.Errorf("typing: row %q, cursor %#x, want %#x", row, a.Hex().Cursor(), offs[0])
	}
	press(a, "enter")
	if a.filter == nil || a.Hex().Cursor() != int(offs[1]) {
		t.Errorf("Enter: typing %v, cursor %#x, want %#x", a.filter != nil, a.Hex().Cursor(), offs[1])
	}
	press(a, "up")
	if a.Hex().Cursor() != int(offs[0]) {
		t.Errorf("Up: cursor %#x, want %#x", a.Hex().Cursor(), offs[0])
	}
	press(a, "tab")
	if a.filter != nil || a.Hex().Filter() != "dll" {
		t.Fatalf("Tab: typing %v, %q", a.filter != nil, a.Hex().Filter())
	}
	press(a, "f")
	if a.Hex().Cursor() != int(offs[1]) {
		t.Errorf("f: cursor %#x, want %#x", a.Hex().Cursor(), offs[1])
	}
	press(a, "F")
	if a.Hex().Cursor() != int(offs[0]) {
		t.Errorf("F: cursor %#x, want %#x", a.Hex().Cursor(), offs[0])
	}
	pressDrain(a, "ctrl+o")
	if a.Hex().Cursor() != int(offs[1]) {
		t.Errorf("ctrl+o after F: cursor %#x, want %#x (%q)", a.Hex().Cursor(), offs[1], a.Status())
	}
	// Bytes.
	press(a, "/", "ctrl+u")
	typeText(a, "{4d 5a")
	settleJobs(a)
	a.Render()
	if offs, lens := a.Hex().Found(); len(offs) == 0 || offs[0] != 0 || lens[0] != 2 {
		t.Errorf("{4d 5a: found %v %v", offs, lens)
	}
	// f in a view that lists says why it does nothing.
	press(a, "tab")
	a.Run("view.select", Args{Panel: PanelCenter, View: 2})
	if ok, why := a.Can("search.step", Args{Panel: PanelCenter}); ok || !strings.Contains(why, "only Hex and Dis") {
		t.Errorf("f in Strings: %v %q", ok, why)
	}
}

// TestSearchGlossary: every word of the search row has its entry, and
// every entry of the row's scope is drawn.
func TestSearchGlossary(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("panel.focus", Args{Panel: PanelCenter})
	var frames []string
	shot := func() { frames = append(frames, searchRowText(a)) }
	shot() // Hex, idle
	r, _ := a.layout.Rect(PanelCenter)
	if got := a.scopesAt(r.X+4, r.Y+a.searchRow(PanelCenter)); len(got) != 1 || got[0] != "search" {
		t.Errorf("the row's scope: %v", got)
	}
	press(a, "/")
	typeText(a, "dll")
	settleJobs(a)
	shot() // "n found [clear]"
	frames = append(frames, views.SearchCount{Busy: true}.String())
	press(a, "tab")
	a.Run("view.select", Args{Panel: PanelCenter, View: 2})
	a.Render()
	shot() // Strings, idle
	press(a, "/")
	typeText(a, "dll")
	shot() // "n of m"
	all := strings.Join(frames, "\n")
	n := 0
	for _, g := range glossary {
		if g.scope != "search" {
			continue
		}
		n++
		for _, term := range g.terms {
			if !strings.Contains(all, term) {
				t.Errorf("the search row never draws %q:\n%s", term, all)
			}
		}
	}
	if n == 0 {
		t.Error("no glossary entries for the search row")
	}
}
