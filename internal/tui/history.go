package tui

import (
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/hex"
	"staticbench/internal/tui/views/sidepane"
)

// Navigation history: every
// jump pushes the location it left and the one it reached onto the tab's
// stack; Ctrl-O / Alt-Left (or the mouse back button) walk back and
// Ctrl-I / Alt-Right (or the forward button) walk forward. A jump is any
// command registered with Jump set: jump.to (goto, Enter on evidence, a
// Structure node or a string, a double-click), evidence.step (n / N),
// match.step (Tab), crumb.jump, pivot.open (p), and opening a pivot
// sample in place (applyOpened records the switch; the entry's buffer is
// the parked sample, which restore swaps back in).
//
// The stack is per tab, as each sample tab has its own history and its
// case saves it. The walk follows the session's trail
// (below), which also holds the switches of tab.

// maxHistory caps a tab's stack; the oldest entries drop first.
const maxHistory = 200

// location is one entry of the history: where the tab's center view was
// and what evidence was selected.
type location struct {
	buffer evidence.BufferID // the tab's buffer (derived buffers arrive in M3)
	view   int               // the center panel's active view
	hex    hex.Pos           // cursor, selection and viewport
	key    string            // selected evidence, "" for none
	match  int               // its current match, -1 before the first
	pivot  string            // the key the pivot list is pinned on, "" while it follows the selection
	list   bool              // the pivot list has the keys
	// viewName is the center view's name. A location loaded from a case
	// (a saved history entry) may name a view this session does not have
	// (a plugin's that is off): then view is -1.
	viewName string
	// dis is the function view's function, cursor and hit when it is the
	// active center view; zero otherwise.
	dis disLoc
}

// same reports whether two locations are the same place: the viewport
// alone does not make a new location.
func (l location) same(o location) bool {
	l.hex.Top, o.hex.Top = 0, 0
	if !l.hex.Selecting {
		l.hex.Anchor = 0
	}
	if !o.hex.Selecting {
		o.hex.Anchor = 0
	}
	return l == o
}

// history is a tab's jump stack: locs[at] is the current entry.
type history struct {
	locs []location
	at   int
}

// push records a jump from one location to another, dropping the forward
// entries (as a browser does after going back and following a link).
func (h *history) push(from, to location) {
	if len(h.locs) > 0 {
		h.locs = h.locs[:h.at+1]
	}
	if n := len(h.locs); n == 0 || !h.locs[n-1].same(from) {
		h.locs = append(h.locs, from)
	}
	if !h.locs[len(h.locs)-1].same(to) {
		h.locs = append(h.locs, to)
	}
	if over := len(h.locs) - maxHistory; over > 0 {
		h.locs = append(h.locs[:0], h.locs[over:]...)
	}
	h.at = len(h.locs) - 1
}

// Len and Pos report the stack size and the current entry (tests, the
// status bar).
func (h *history) Len() int { return len(h.locs) }

// here is the active tab's current location.
func (a *App) here() location { return a.loc(a.listHasKeys(a.sampleTab)) }

// listHasKeys reports whether the keys are in t's pivot list (t is the
// tab on screen, or the one an in-place open is parking).
func (a *App) listHasKeys(t *sampleTab) bool {
	if t == nil || t.pivotView == nil {
		return false
	}
	return t.side != nil && a.focus == PanelInspector && t.side.Focus() == sidepane.List
}

// loc is tab t's current location; list says whether the keys are in
// its pivot list (App.listHasKeys).
func (t *sampleTab) loc(list bool) location {
	l := location{match: -1, list: list}
	if t.buf == nil {
		return l
	}
	l.buffer, l.key, l.match = t.buf.ID, t.sel.key, t.sel.match
	if p := t.panels[PanelCenter]; p != nil {
		l.view = p.Active
		l.viewName = t.viewName(p.Active)
		l.pivot = t.pivotKey // "" while the list follows the selection
	}
	if t.hexView != nil {
		l.hex = t.hexView.Pos()
	}
	l.dis = t.disLocOf()
	return l
}

// restore puts the active tab back at l: the center view, the hex
// position and the selected evidence and match (the Evidence panel's
// cursor follows when it lists the key), and the function view's function
// and cursor. A function no longer shown comes back through a descent job
// (from the cache when it is there), which the returned command runs when
// there is no bus.
func (a *App) restore(l location) tea.Cmd {
	if a.buf != nil && l.buffer != a.buf.ID {
		k := parkedIndex(a.sampleTab, l.buffer)
		if k < 0 {
			return nil // moved to a tab of its own since (O on a parked sample)
		}
		a.unpark(k)
	}
	// The pivot list's pin is part of where the analyst was: the key it
	// was pinned on, or none (it followed the selection). A code pivot is
	// its scan's and stays.
	if l.pivot != a.pivotKey && !a.pivotCode {
		a.pinPivot(l.pivot)
	}
	// The keys were in the list there, or they were not: back from a
	// pivot they return to the views the analyst came from.
	switch {
	case l.list:
		a.focusPivot()
	case a.listHasKeys(a.sampleTab):
		a.focus = PanelCenter
	}
	// Cart, Wizard and Library were pages of their own (a location
	// saved in a case then): they are parts of Rules.
	switch l.viewName {
	case "Pivot":
		// The Pivot tab was a view of the center (a location saved in a
		// case then): the list is in the Inspector pane now.
		a.focusPivot()
		l.viewName = ""
	case "Cart":
		a.showCart()
		l.viewName = "Rules"
	case "Wizard", "Library":
		a.showLibrary()
		l.viewName = "Rules"
	}
	if p := a.panels[PanelCenter]; p != nil {
		view := l.view
		if l.viewName != "" && a.viewName(view) != l.viewName { // a saved location: find the view by name
			view = slices.IndexFunc(p.Views, func(v views.View) bool { return v.Name() == l.viewName })
		}
		if view >= 0 && view < len(p.Views) {
			p.Active = view
		}
	}
	if a.hexView != nil {
		a.hexView.SetPos(l.hex)
	}
	if l.key != a.sel.key {
		a.sel = selection{key: l.key, match: -1}
	}
	if l.key != "" && a.evPanel != nil {
		a.evPanel.SelectKey(l.key)
	}
	a.sel.match = -1
	if l.match >= 0 && l.match < len(a.selMatches()) {
		a.sel.match = l.match
	}
	if isRegionKey(l.key) && l.viewName == "Structures" && a.structView != nil {
		a.structView.SelectRegion(l.key) // a region's Structures row
	}
	return a.restoreDis(l.dis)
}

// recordJump wraps a jump command: when it moved the tab, the move is
// pushed onto the tab's history and the session's trail.
func (a *App) recordJump(before location) {
	if a.buf == nil {
		return
	}
	if after := a.here(); !after.same(before) {
		a.hist.push(before, after)
		a.trailPush(before, after)
		a.historyChanged(a.sampleTab)
	}
}

// The trail is the session's jump list across sample tabs:
// every recorded jump and every switch of tab, in the order they were
// made, so Back from a sample opened in a new tab returns to the tab and
// the spot it was opened from. Each tab keeps its own stack as before
// (it is what the case saves); the trail is what Ctrl-O / Ctrl-I walk.
// Under the trail's first entry, Back goes on into the active tab's own
// stack (the history its case brought), and App.under counts those steps
// so Forward comes back up.

// trailPush records a move in the trail.
func (a *App) trailPush(before, after location) {
	a.jumps.push(before, after)
	a.under = 0
}

// tabJump records a switch of sample tab made since before was taken.
func (a *App) tabJump(before location) {
	var none evidence.BufferID
	if a.buf == nil || before.buffer == none {
		return
	}
	if after := a.here(); !after.same(before) {
		a.trailPush(before, after)
	}
}

// tabHolding is the index of the tab showing buffer id or holding it
// parked, or -1.
func (a *App) tabHolding(id evidence.BufferID) int {
	return slices.IndexFunc(a.samples, func(t *sampleTab) bool {
		return t.buf != nil && (t.buf.ID == id || parkedIndex(t, id) >= 0)
	})
}

// goTrail shows trail entry l: its tab, then the location in it. The
// tab's own stack follows when it holds the same place.
func (a *App) goTrail(l location) (tea.Cmd, bool) {
	i := a.tabHolding(l.buffer)
	if i < 0 {
		return nil, false
	}
	if i != a.cur {
		a.switchTab(i)
	}
	cmd := a.restore(l)
	for j := len(a.hist.locs) - 1; j >= 0; j-- {
		if a.hist.locs[j].same(l) {
			a.hist.at = j
			break
		}
	}
	return cmd, true
}

// rebuffer renames buffer from to to in the stack: a provisional ID is
// replaced by the sha256 once the file is hashed.
func (h *history) rebuffer(from, to evidence.BufferID) {
	for i := range h.locs {
		if h.locs[i].buffer == from {
			h.locs[i].buffer = to
		}
	}
}

// forget drops the entries of the buffers gone reports (a closed tab's),
// keeping the current entry's place.
func (h *history) forget(gone func(evidence.BufferID) bool) {
	out, at := h.locs[:0], 0
	for i, l := range h.locs {
		if gone(l.buffer) || len(out) > 0 && out[len(out)-1].same(l) {
			continue
		}
		out = append(out, l)
		if i <= h.at {
			at = len(out) - 1
		}
	}
	h.locs, h.at = out, at
}

// walkTab steps the active tab's own stack and reports whether it moved.
func (a *App) walkTab(step int) (tea.Cmd, bool) {
	h := &a.hist
	here := a.here()
	if step < 0 {
		if len(h.locs) == 0 {
			a.status = "no jumps yet"
			return nil, false
		}
		// Leaving a spot reached by moving (not jumping) from the newest
		// entry: keep it, so forward comes back here.
		if h.at == len(h.locs)-1 && !h.locs[h.at].same(here) {
			h.push(here, here)
		}
		if h.at == 0 {
			a.status = "at the oldest jump"
			return nil, false
		}
		h.at--
	} else {
		if h.at >= len(h.locs)-1 {
			a.status = "at the newest jump"
			return nil, false
		}
		h.at++
	}
	l := h.locs[h.at]
	cmd := a.restore(l)
	a.status = walkStatus(step, h.at, len(h.locs), l)
	return cmd, true
}

func walkStatus(step, at, n int, l location) string {
	dir := "back"
	if step > 0 {
		dir = "forward"
	}
	if l.dis.fn != 0 {
		return fmt.Sprintf("%s %d/%d fn %#x @%#x", dir, at+1, n, l.dis.fn, l.dis.cur)
	}
	return fmt.Sprintf("%s %d/%d @%#x", dir, at+1, n, l.hex.Cur)
}

// cmdHistory walks the trail (Ctrl-O / Ctrl-I, Alt-Left / Alt-Right, the
// mouse back and forward buttons, the toolbar, the panel menu), changing
// sample tab when the entry is in another one.
func (a *App) cmdHistory(args Args) tea.Cmd {
	if a.buf == nil || args.Step == 0 {
		return nil
	}
	h := &a.jumps
	if len(h.locs) == 0 { // no jump this session: the tab's saved history
		cmd, _ := a.walkTab(args.Step)
		return cmd
	}
	if args.Step > 0 {
		if a.under > 0 {
			cmd, ok := a.walkTab(1)
			if ok {
				a.under--
			} else {
				a.under = 0
			}
			return cmd
		}
		if h.at >= len(h.locs)-1 {
			a.status = "at the newest jump"
			return nil
		}
		h.at++
		return a.showTrail(1)
	}
	here := a.here()
	if a.under == 0 {
		if h.at == len(h.locs)-1 && !h.locs[h.at].same(here) {
			h.push(here, here)
			if t := &a.hist; len(t.locs) > 0 && t.at == len(t.locs)-1 && !t.locs[t.at].same(here) {
				t.push(here, here)
			}
		}
		if h.at > 0 {
			h.at--
			return a.showTrail(-1)
		}
	}
	// Under the trail: the history this tab's case brought.
	cmd, ok := a.walkTab(-1)
	if ok {
		a.under++
	}
	return cmd
}

// showTrail goes to the trail's current entry after a step.
func (a *App) showTrail(step int) tea.Cmd {
	h := &a.jumps
	l, was := h.locs[h.at], a.cur
	cmd, ok := a.goTrail(l)
	if !ok {
		a.status = "that sample is no longer open"
		return nil
	}
	a.status = walkStatus(step, h.at, len(h.locs), l)
	if a.cur != was {
		a.status += fmt.Sprintf(" · sample %d/%d %s", a.cur+1, len(a.samples), a.tabName(a.sampleTab))
	}
	return cmd
}

// canBack and canForward gate Back and Forward (the toolbar, the panel
// menu).
func canBack(a *App, _ layout.ID) bool {
	if a.buf == nil {
		return false
	}
	if h := &a.jumps; len(h.locs) > 0 && a.under == 0 && (h.at > 0 || !h.locs[h.at].same(a.here())) {
		return true
	}
	h := &a.hist
	return len(h.locs) > 0 && (h.at > 0 || !h.locs[h.at].same(a.here()))
}

func canForward(a *App, _ layout.ID) bool {
	if a.buf == nil {
		return false
	}
	if len(a.jumps.locs) == 0 {
		return a.hist.at < len(a.hist.locs)-1
	}
	return a.under > 0 || a.jumps.at < len(a.jumps.locs)-1
}

// viewAlias is the name a view has now for the name an older case
// holds: the Strings, Structures and Functions views were
// "Str", "Struct" and "Fns". Any other name is returned as it is.
func viewAlias(name string) string {
	switch name {
	case "Str":
		return "Strings"
	case "Struct":
		return "Structures"
	case "Fns":
		return "Functions"
	case "Piv":
		return "Pivot"
	case "Xr":
		return "Xrefs"
	case "Com":
		return "Common"
	}
	return name
}
