package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// The Analysis page's search row: the last row
// above a view's own, under the breadcrumbs and the compare bar. It is
// the Evidence panel's search row (views.SearchLine) for the view showing:
// "/" (or a click on it, the menus, the palette) types into it, and the
// view lists only the rows that hold every word typed. Hex and Dis keep
// their rows and step through the matches instead (views.Finder). Each
// view has a text of its own, kept while its tab is.

// searcher is the view panel id's search row searches, or nil.
func (a *App) searcher(id layout.ID) views.Searcher {
	p := a.panels[id]
	if id != PanelCenter || p == nil || a.buf == nil || p.onPage() {
		return nil
	}
	s, _ := p.view().(views.Searcher)
	return s
}

// hasSearchBar reports whether panel id draws the search row: the center
// panel on the Analysis page, a view that can be searched showing, and
// room for the row and the view's own.
func (a *App) hasSearchBar(id layout.ID) bool {
	if a.searcher(id) == nil {
		return false
	}
	r, ok := a.layout.Rect(id)
	return ok && r.H >= 8
}

// searchRow is the panel row of the search row: the last one above the
// view's content.
func (a *App) searchRow(id layout.ID) int { return a.bodyTop(id) - 1 }

// searchLine draws the search row for an inner width w and records where
// its [clear] is (panel columns).
func (a *App) searchLine(w int) string {
	s := a.searcher(PanelCenter)
	if s == nil {
		return ""
	}
	hint := ""
	if h, ok := s.(views.SearchHinter); ok {
		hint = h.SearchHint()
	}
	editing := a.filter != nil && a.filter.v == views.Filterer(s)
	// The view's own switch is the row's last thing: the search has the
	// row less it. A narrow row has its short label, and one with no room
	// for the search beside that has no switch (its key and the palette
	// still have it).
	a.searchBtns = a.searchBtns[:0]
	btn := ""
	if sb, ok := s.(views.SearchButtoner); ok {
		// From the row's end: the last button is the one a narrow row
		// keeps.
		wide := w >= searchBtnWide
		bs := sb.SearchButtons()
		for i := len(bs) - 1; i >= 0; i-- {
			label := bs[i].Label
			if !wide {
				label = bs[i].Short
			}
			n := ansi.StringWidth(label)
			if n == 0 || w-n-1 < searchBtnRoom {
				break
			}
			btn = " " + a.tk.Render(bs[i].Role, label) + btn
			a.searchBtns = append(a.searchBtns, searchBtn{x0: w - n + 1, x1: w + 1, zone: bs[i].Zone}) // the left border
			w -= n + 1
		}
	}
	var b strings.Builder
	x0, x1 := views.SearchLine(&b, a.tk, w, hint, s.Filter(), editing, s.SearchCount().String())
	a.searchClear = [2]int{0, 0}
	if x1 > x0 {
		a.searchClear = [2]int{x0 + 1, x1 + 1} // the left border
	}
	return b.String() + btn
}

// searchBtnWide is the row width from which a view's buttons have their
// long labels, and searchBtnRoom the least the search keeps beside them.
const searchBtnWide, searchBtnRoom = 48, 20

// searchBtn is one of the view's own buttons on the search row
// (views.SearchButtoner) in the center panel's last frame: its columns
// and the zone a click on it is.
type searchBtn struct {
	x0, x1 int
	zone   views.Zone
}

// searchPress is a click on the search row at panel column x: [clear]
// empties the search, one of the view's buttons does what it says,
// anywhere else types into it.
func (a *App) searchPress(id layout.ID, x int) tea.Cmd {
	for _, b := range a.searchBtns {
		if x >= b.x0 && x < b.x1 {
			return a.Run(mouseCommandZone(Click, TargetContent, b.zone), Args{Panel: id})
		}
	}
	if x >= a.searchClear[0] && x < a.searchClear[1] {
		return a.Run("evidence.search.clear", Args{Panel: id})
	}
	return a.Run("view.filter", Args{Panel: id})
}
