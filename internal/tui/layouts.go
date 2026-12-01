package tui

import (
	"maps"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui/layout"
)

// The layout. There is one, triage (layout.Triage): Evidence, the center
// and the Inspector side by side. Dragging a border changes it on screen,
// and ui.toml keeps the sizes (config.UI.LayoutSizes): under "triage",
// under "triage@rules" for the borders with the Cart pane on
// (cartpane.go) and under "triage@status" for those with the Detail
// pane on (statuspane.go). panels.reset puts them all back where the
// layout has them.

func layoutCommands() []Command {
	return []Command{
		{
			ID: "panels.reset", Title: "Panels: put the borders back where they started",
			Bindings: []Binding{{Keys: []string{"ctrl+w 0"}, Short: "Reset the borders"}},
			Run:      (*App).cmdPanelsReset, Keep: true,
		},
	}
}

// startLayout puts ui.toml's dragged borders on the layout.
func (a *App) startLayout() {
	if sz, ok := a.set.ui.LayoutSizes[layout.Name]; ok {
		layout.SetSizes(a.layout.Root, sz) // sizes of another tree change nothing
	}
}

// cmdPanelsReset is panels.reset: the borders go back where the layout
// has them, the Cart pane's too, and ui.toml forgets the dragged ones.
func (a *App) cmdPanelsReset(Args) tea.Cmd {
	s := &a.set
	_, dragged := s.ui.LayoutSizes[layout.Name]
	_, draggedCart := s.ui.LayoutSizes[layout.Name+cartSizesKey]
	if _, draggedStat := s.ui.LayoutSizes[layout.Name+statSizesKey]; draggedStat {
		draggedCart = true // a side pane's borders, as the Cart pane's are
	}
	if dragged || draggedCart {
		s.ui.LayoutSizes = maps.Clone(s.ui.LayoutSizes)
		delete(s.ui.LayoutSizes, layout.Name)
		delete(s.ui.LayoutSizes, layout.Name+cartSizesKey)
		delete(s.ui.LayoutSizes, layout.Name+statSizesKey)
	}
	a.layout = layout.New(layout.Triage())
	a.cartPane, a.statPane = false, false // the tree has the layout's own borders: fitFolds puts a side pane's on
	a.drag = nil
	a.sizesDirty = false
	if a.w > 0 {
		a.relayout()
	}
	a.status = "the borders are back where they started"
	if dragged || draggedCart {
		a.saveUI()
	}
	return nil
}

// keepSizes remembers the borders on screen in ui.toml's state. write
// also writes the file: a drag writes once, on release.
func (a *App) keepSizes(write bool) {
	s := &a.set
	sz := layout.Sizes(a.layout.Root)
	key := a.sizesKey()
	if slices.Equal(s.ui.LayoutSizes[key], sz) {
		return
	}
	s.ui.LayoutSizes = maps.Clone(s.ui.LayoutSizes)
	if s.ui.LayoutSizes == nil {
		s.ui.LayoutSizes = map[string][]float64{}
	}
	s.ui.LayoutSizes[key] = sz
	a.sizesDirty = true
	if write {
		a.flushSizes()
	}
}

// flushSizes writes ui.toml when the borders changed since it was
// written.
func (a *App) flushSizes() {
	if !a.sizesDirty {
		return
	}
	a.sizesDirty = false
	a.saveUI()
}
