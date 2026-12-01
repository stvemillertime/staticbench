package tui

import (
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// The typed search: the Evidence panel is long, and the
// analyst asked to search it. "/" (or a click on the panel's first row,
// the menus, the palette) starts typing; the list narrows with each
// letter to the entries whose text holds every word typed. Enter keeps
// the text and returns to the list, Esc clears it. In the Evidence panel
// it is the search of the whole panel and is called that: a filter there
// is a section's own. The text is the view's
// (views.Filterer); this is the typing.

// filterEdit is the filter being typed.
type filterEdit struct {
	panel layout.ID
	v     views.Filterer
}

func filterCommands() []Command {
	return []Command{{
		ID: "view.filter", Title: "Search this view (an Analysis view, the Evidence panel, the Library): type to list only what contains the text",
		Bindings: []Binding{{Keys: []string{"/"}, Short: "Search this view"}},
		Run:      (*App).cmdFilter, Keep: true,
	}, {
		ID: "search.step", Title: "Search: go to the next match (Hex, Dis)",
		Bindings: []Binding{
			{Keys: []string{"f"}, Short: "Next match of the search", Args: Args{Step: 1}},
			{Keys: []string{"F"}, Short: "Previous match of the search", Args: Args{Step: -1}},
		},
		Run: (*App).cmdSearchStep, Keep: true,
	}}
}

// filterTarget is the list "/" filters: the target panel's when it can
// be filtered, else the Evidence panel's.
func (a *App) filterTarget(args Args) (layout.ID, views.Filterer, bool) {
	for _, id := range []layout.ID{a.target(args), PanelEvidence} {
		if p := a.panels[id]; p != nil {
			if f, ok := p.view().(views.Filterer); ok {
				if r, vis := a.layout.Rect(id); vis && !r.Empty() {
					return id, f, true
				}
			}
		}
	}
	return "", nil, false
}

func canFilter(a *App, args Args) (bool, string) {
	// The Library is filtered with no file open; the
	// Evidence panel needs one.
	if _, _, ok := a.filterTarget(args); !ok {
		if a.buf == nil {
			return false, noSample
		}
		return false, "no list to filter is on screen"
	}
	return true, ""
}

func (a *App) cmdFilter(args Args) tea.Cmd {
	id, f, ok := a.filterTarget(args)
	if !ok {
		a.status = "no list to filter is on screen"
		return nil
	}
	a.keys.Reset()
	a.focus = id
	f.SetFilter(f.Filter(), true)
	a.filter = &filterEdit{panel: id, v: f}
	a.status = "search: type to narrow the list · Enter keeps it · Esc clears it"
	if _, ok := f.(views.Finder); ok {
		a.status = "search: type to find · Enter next · Up previous · Tab keeps it · Esc clears it"
	}
	return nil
}

// finder is the view "f" and "F" step through: the target panel's, when
// it finds (Hex, Dis).
func (a *App) finder(args Args) views.Finder {
	p := a.panels[a.target(args)]
	if p == nil {
		return nil
	}
	f, _ := p.view().(views.Finder)
	return f
}

func canSearchStep(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	f := a.finder(args)
	switch {
	case f == nil:
		return false, "this view lists what a search finds: only Hex and Dis step through it"
	case f.Filter() == "":
		return false, "nothing is searched: / types a search"
	}
	return true, ""
}

// cmdSearchStep goes to the next match of the view's search (Step -1:
// the previous one).
func (a *App) cmdSearchStep(args Args) tea.Cmd {
	if ok, why := canSearchStep(a, args); !ok {
		a.status = why
		return nil
	}
	a.findStep(a.finder(args), args.Step)
	return nil
}

// findStep steps f's search and says what it found.
func (a *App) findStep(f views.Finder, dir int) {
	if dir == 0 {
		dir = 1
	}
	before := a.here()
	switch c := f.SearchCount(); {
	case c.Busy:
		a.status = "still searching…"
	case !f.FindStep(dir):
		a.status = "no match for " + strconv.Quote(f.Filter())
	default:
		a.status = ""
		a.recordJump(before) // a step is a jump: ctrl+o goes back
	}
}

// filterKey is a key while the filter is typed.
func (a *App) filterKey(k tea.KeyPressMsg) tea.Cmd {
	f := a.filter
	text := f.v.Filter()
	done := func(keep bool) {
		if !keep {
			text = ""
		}
		f.v.SetFilter(text, false)
		a.filter = nil
		a.status = ""
		if text != "" {
			a.status = "search " + `"` + text + `"` + " · / edits it · / then Esc clears it"
		}
	}
	s := k.String()
	if fd, ok := f.v.(views.Finder); ok { // Hex, Dis: the keys step, the typing goes on
		switch s {
		case "enter", "down":
			a.findStep(fd, 1)
			return nil
		case "up":
			a.findStep(fd, -1)
			return nil
		}
	}
	switch s {
	case "enter", "down", "tab":
		done(true)
	case "esc":
		done(false)
	case "backspace":
		if r := []rune(text); len(r) > 0 {
			f.v.SetFilter(string(r[:len(r)-1]), true)
		}
	case "space":
		f.v.SetFilter(text+" ", true)
	case "ctrl+u":
		f.v.SetFilter("", true)
	case "ctrl+w":
		f.v.SetFilter(strings.TrimRight(text[:strings.LastIndex(strings.TrimRight(text, " "), " ")+1], " "), true)
	default:
		if t := k.Text; t != "" {
			f.v.SetFilter(text+t, true)
		}
	}
	return nil
}

// endFilter stops the typing, keeping what was typed (a click elsewhere).
func (a *App) endFilter() {
	if a.filter != nil {
		a.filter.v.SetFilter(a.filter.v.Filter(), false)
		a.filter = nil
	}
}
