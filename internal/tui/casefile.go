package tui

import (
	"errors"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/tui/views"
)

// The case and the cart's items.
// Each sample has a case, cases/<sha256>.case, holding its cart
// items and navigation history. It is loaded when the sample opens
// (before the UI starts for the CLI open; inside the open's tea.Cmd for
// a pivot sample; after the sha256 lands for a provisional one) and
// written by a tea.Cmd after every change to the cart, every
// histSaveEvery jumps, and once more when the program exits (FlushCases,
// after the UI goroutine has stopped). The cart's own code is cart.go.

// histSaveEvery is how many recorded jumps make a case worth writing
// even with no change to the cart.
const histSaveEvery = 20

// Messages of the case lifecycle.
type (
	// caseLoadedMsg is a case read off the UI goroutine (a provisional
	// sample once its sha256 is known).
	caseLoadedMsg struct {
		ID   evidence.BufferID
		Case *cases.Case
		Err  error
	}
	// caseSavedMsg reports a write.
	caseSavedMsg struct {
		ID  evidence.BufferID
		Seq uint64
		Err error
	}
)

// caseState is a tab's case and its bookkeeping.
type caseState struct {
	kase   *cases.Case // nil until loaded
	ready  bool        // loaded, or there was nothing to load
	noSave string      // why changes are not written ("" = they are)
	ver    uint64      // bumps on every change, for the Cart and the Inspector
	seq    uint64      // write sequence
	dirty  bool        // changes not yet written
	// queued is the seq of a write queued as a tea.Cmd whose caseSavedMsg
	// has not come back (0: none). saveCase clears dirty when it queues
	// the write, so FlushCases writes a queued case too: a command the
	// program never ran (at quit, or a test's driver) loses nothing.
	queued uint64
	jumps  int // jumps recorded since the last write
	// savedHist is the history the case brought that the tab's live stack
	// does not hold: a sample opened in place keeps the tab's history (so
	// Ctrl-O returns to the parked sample) and its own saved entries are
	// written back ahead of the new ones.
	savedHist []cases.Location

	keys    map[string][]int // an item's key → indexes into kase.Items
	keysVer uint64           // ver keys was built at
}

// --- loading ---

// loadCase reads sample's case from store. Not on the UI goroutine:
// OpenSamples calls it before the program starts, the async open and the
// provisional path from a tea.Cmd.
func loadCase(store *cases.Store, id evidence.BufferID) (*cases.Case, error) {
	if store == nil {
		return nil, nil
	}
	return store.Load(id)
}

// loadCaseCmd loads a tab's case in a tea.Cmd.
func (a *App) loadCaseCmd(id evidence.BufferID) tea.Cmd {
	store := a.cases
	if store == nil {
		return nil
	}
	return func() tea.Msg {
		c, err := loadCase(store, id)
		return caseLoadedMsg{ID: id, Case: c, Err: err}
	}
}

// applyCase installs a loaded case in t. With inPlace the tab keeps its
// live history (an in-place open) and the case's entries are kept to be
// written back. A case that cannot be read is never overwritten: the tab
// gets an empty one and says its changes are not saved.
func (a *App) applyCase(t *sampleTab, c *cases.Case, err error, inPlace bool) {
	if t.buf == nil || t.provisional {
		return
	}
	cs := &t.cs
	cs.ready, cs.noSave = true, ""
	if a.cases == nil {
		cs.noSave = "no staticbench home"
	}
	switch {
	case errors.Is(err, cases.ErrNewer):
		cs.noSave = "case from a newer staticbench: not loaded, changes not saved"
		c = nil
	case err != nil:
		cs.noSave = "case not loaded (" + err.Error() + "): changes not saved"
		c = nil
	}
	if c == nil {
		c = cases.New(t.buf.ID, a.now())
	}
	// A case saved when a rule's match could be carted (a "rule copy"):
	// the cart holds none now, so those items are left out. The file
	// keeps them until the case is next saved.
	dropped := 0
	for i := len(c.Items) - 1; i >= 0; i-- {
		if yaraKey(c.Items[i].Key) && c.Remove(c.Items[i].ID, a.now()) {
			dropped++
		}
	}
	if dropped > 0 && cs.noSave == "" && t == a.sampleTab {
		a.status = pluralIrr(dropped, "rule copy", "rule copies") + " left out of the cart: a rule's match is no longer carted (g G shows a rule in Rules)"
	}
	cs.kase = c
	cs.ver++
	if inPlace {
		cs.savedHist = slices.Clone(c.History.Entries)
	} else {
		t.hist = history{}
		for _, l := range c.History.Entries {
			t.hist.locs = append(t.hist.locs, t.fromCaseLoc(l))
		}
		t.hist.at = min(max(c.History.At, 0), max(len(t.hist.locs)-1, 0))
	}
	if cs.noSave != "" && a.cases != nil && t == a.sampleTab {
		a.status = cs.noSave
	}
	// The cart's open-time work (hashing selection cart items) waits for
	// the first frame.
	a.whenPainted(func() { a.cartSync(t) })
}

func (a *App) applyCaseLoaded(m caseLoadedMsg) {
	if t := a.tabWith(m.ID); t != nil && !t.cs.ready {
		a.applyCase(t, m.Case, m.Err, false)
	}
}

// --- locations ---

// viewName is the center view at index i, "" when there is none.
func (t *sampleTab) viewName(i int) string {
	if p := t.panels[PanelCenter]; p != nil && i >= 0 && i < len(p.Views) {
		return p.Views[i].Name()
	}
	return ""
}

func (t *sampleTab) toCaseLoc(l location) cases.Location {
	return cases.Location{
		View: t.viewName(l.view), Cursor: int64(l.hex.Cur), Anchor: int64(l.hex.Anchor), Top: int64(l.hex.Top),
		Selecting: l.hex.Selecting, Key: l.key, Match: l.match, Pivot: l.pivot,
	}
}

// fromCaseLoc maps a saved location to t. The Analysis views are all in
// the stack (newTab), so the saved view is found by name; a view that is
// not there (a plugin's that is off) keeps its name and is skipped.
func (t *sampleTab) fromCaseLoc(c cases.Location) location {
	c.View = viewAlias(c.View)
	l := location{buffer: t.buf.ID, key: c.Key, match: c.Match, pivot: c.Pivot, viewName: c.View}
	l.view = -1
	if p := t.panels[PanelCenter]; p != nil {
		l.view = slices.IndexFunc(p.Views, func(v views.View) bool { return v.Name() == c.View })
	}
	if l.view < 0 && c.View == "" {
		l.view = 0
	}
	clampInt := func(v int64) int { return int(min(max(v, 0), max(t.buf.Size-1, 0))) }
	l.hex.Cur, l.hex.Anchor, l.hex.Top, l.hex.Selecting = clampInt(c.Cursor), clampInt(c.Anchor), clampInt(c.Top), c.Selecting
	return l
}

// --- saving ---

// historyOwner is the tab whose live stack holds t's entries: t itself,
// or the tab t is parked in.
func (a *App) historyOwner(t *sampleTab) *sampleTab {
	for _, s := range a.samples {
		if s == t || slices.Contains(s.parked, t) {
			return s
		}
	}
	return t
}

// caseHistory is what t's case saves as history: the entries the case
// brought (savedHist) and the live stack's entries for t's sample.
func (a *App) caseHistory(t *sampleTab) cases.History {
	owner := a.historyOwner(t)
	out := slices.Clone(t.cs.savedHist)
	at := len(out) - 1
	for i, l := range owner.hist.locs {
		if l.buffer != t.buf.ID {
			continue
		}
		out = append(out, t.toCaseLoc(l))
		if owner == t && i <= owner.hist.at {
			at = len(out) - 1
		}
	}
	if owner != t {
		at = len(out) - 1
	}
	if over := len(out) - cases.MaxHistory; over > 0 {
		out = out[over:]
		at -= over
	}
	return cases.History{Entries: out, At: max(at, 0)}
}

// snapshot is a copy of t's case for a writer goroutine.
func (a *App) snapshot(t *sampleTab) *cases.Case {
	c := t.cs.kase.Clone()
	c.History = a.caseHistory(t)
	return c
}

func (t *sampleTab) canSave(a *App) bool {
	return a.cases != nil && t.buf != nil && !t.scratch && t.cs.ready && t.cs.kase != nil && t.cs.noSave == ""
}

// saveCase writes t's case in a tea.Cmd (nil when it cannot be saved).
func (a *App) saveCase(t *sampleTab) tea.Cmd {
	if !t.canSave(a) {
		return nil
	}
	t.cs.seq++
	t.cs.dirty, t.cs.jumps = false, 0
	t.cs.queued = t.cs.seq
	snap, seq, store, id := a.snapshot(t), t.cs.seq, a.cases, t.buf.ID
	return func() tea.Msg { return caseSavedMsg{ID: id, Seq: seq, Err: store.Save(snap, seq)} }
}

// caseSaved is a queued write's report: once the newest queued write of
// its tab has landed, FlushCases has nothing of it to write.
func (a *App) caseSaved(m caseSavedMsg) {
	for _, t := range a.allTabs() {
		if t.buf != nil && t.buf.ID == m.ID && t.cs.queued == m.Seq {
			t.cs.queued = 0
		}
	}
}

// caseChanged records a change to t's case and queues its write.
func (a *App) caseChanged(t *sampleTab) {
	t.cs.ver++
	t.cs.kase.Modified = a.now()
	t.cs.dirty = true
	if c := a.saveCase(t); c != nil {
		a.queued = append(a.queued, c)
	}
	a.cartSync(t)
}

// historyChanged counts a recorded jump; every histSaveEvery of them the
// case is written.
func (a *App) historyChanged(t *sampleTab) {
	if !t.canSave(a) {
		return
	}
	t.cs.dirty = true
	if t.cs.jumps++; t.cs.jumps >= histSaveEvery {
		if c := a.saveCase(t); c != nil {
			a.queued = append(a.queued, c)
		}
	}
}

// FlushCases writes every case with unsaved changes or a queued write
// that has not landed, parked samples included, in this goroutine: Session.Run calls it after the program
// has exited, so the UI goroutine is not blocked.
func (a *App) FlushCases() error {
	var err error
	for _, t := range a.allTabs() {
		if !t.canSave(a) || (!t.cs.dirty && t.cs.queued == 0) {
			continue
		}
		t.cs.seq++
		if e := a.cases.Save(a.snapshot(t), t.cs.seq); e != nil {
			err = errors.Join(err, e)
		} else {
			t.cs.dirty, t.cs.queued = false, 0
		}
	}
	return err
}

// caseReady reports whether the active tab's cart can take items,
// saying why not in the status bar.
func (a *App) caseReady() bool {
	switch {
	case a.buf == nil:
		a.status = "no sample open"
	case a.provisional:
		a.status = "hashing… the cart waits for the sha256"
	case !a.cs.ready || a.cs.kase == nil:
		a.status = "loading case…"
	default:
		return true
	}
	return false
}
