package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/views"
)

// The App as a shell for its features (ADR 0002). A feature controller
// gets the shell, not the App: the services every feature shares (the
// status line, the command queue, the clock, the session's context, the
// index generation, the tabs, what the center panel shows). It owns its
// own state, and its messages are routed to it by owner (featureMsg)
// instead of being cases of App.update.

// shell is the services a feature controller uses.
type shell interface {
	// setStatus sets the status line.
	setStatus(s string)
	// queue runs cmd after this Update, off the UI goroutine.
	queue(cmd tea.Cmd)
	// clock is now.
	clock() time.Time
	// jobCtx is the session's context, for the App's own jobs.
	jobCtx() context.Context
	// indexGen is the index generation the stores' prevalence is from.
	indexGen() int64
	// tabOf is the tab whose sample is id (active or not), or nil.
	tabOf(id evidence.BufferID) *sampleTab
	// allTabs is every sample tab.
	allTabs() []*sampleTab
	// active is the tab on screen, or nil.
	active() *sampleTab
	// centerShows reports whether the center panel shows v.
	centerShows(v views.View) bool
}

func (a *App) setStatus(s string) { a.status = s }
func (a *App) queue(cmd tea.Cmd)  { a.queued = append(a.queued, cmd) }
func (a *App) clock() time.Time   { return a.now() }
func (a *App) indexGen() int64    { return a.gen }
func (a *App) active() *sampleTab { return a.sampleTab }
func (a *App) centerShows(v views.View) bool {
	p := a.panels[PanelCenter]
	return p != nil && v != nil && p.view() == v
}

// featureID names a feature controller.
type featureID uint8

const (
	featFinder featureID = iota + 1
)

// featureMsg is a message a feature controller owns: App.update hands it
// to the owner's handle, so a feature's messages are not cases of the
// App's type switch (TestFeatureMessagesAreRouted).
type featureMsg interface {
	feature() featureID
}

// feature is a controller that handles its own messages.
type feature interface {
	handle(msg tea.Msg) tea.Cmd
}

// route hands msg to its owner; ok is false when msg has none.
func (a *App) route(msg tea.Msg) (tea.Cmd, bool) {
	fm, ok := msg.(featureMsg)
	if !ok {
		return nil, false
	}
	f := a.features[fm.feature()]
	if f == nil {
		return nil, true // the owner is not built in this App: dropped
	}
	return f.handle(msg), true
}

// reconciler is one want* step after an Update: it starts the work the
// App's state now asks for (a pivot, a finder run, a probe). Registered
// in order (reconcilers) and gated: none runs after a message that
// changed none of their inputs (quiet).
type reconciler struct {
	name string
	run  func(a *App)
}

// reconcilers run in this order after every Update that is not quiet.
var reconcilers = []reconciler{
	{"good-os", (*App).wantGoodOS},
	{"pivot", (*App).wantPivot},
	{"time-counts", (*App).wantTimeCounts},
	{"pivot-shared", (*App).wantPivotShared},
	{"finder", (*App).wantFinder},
	{"diff", (*App).wantDiff},
	{"probes", (*App).wantProbes},
	{"wizard", (*App).wantWizard},
	{"plugin-view", (*App).wantPluginView},
	{"theme-preview", (*App).wantThemePreview},
	{"agent-probe", (*App).wantAgentProbe},
	{"agent-page", (*App).agentGone},
	{"ledger", (*App).wantLedger},
}

// quietMsg reports whether the last update could not change a
// reconciler's input: a mouse move with no button and no drag only moves
// the hover (ADR 0002 step 4: R3 found every reconciler running on every
// mouse move). The App sets hoverOnly in motion.
func (a *App) quiet() bool { return a.hoverOnly }
