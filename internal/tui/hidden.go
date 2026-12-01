package tui

import (
	"staticbench/internal/session"
	"staticbench/internal/triage"
)

// Hidden characters as evidence (card C-17): once a tab's store has
// settled (every slot it routes is done, its structure has landed, for a
// file with code the stack strings are in, and the carve job's
// XOR-encoded addresses), the file's name and
// its evidence's text are scanned for hidden characters in a job, and
// each kind found is one row, made by triage.HiddenEvidence as staticbench
// triage makes it (TestTriageParity). It runs once a store.

// hiddenState is a tab's scan: started and done name the store it was
// started for and applied to.
type hiddenState struct {
	started, done *session.Store
	// found is how many kinds the scan found (the ledger's count).
	found int
}

// startHidden starts t's scan when its store has settled and none has
// started for it.
func (a *App) startHidden(t *sampleTab) {
	a.applyXorEvidence(t) // the last evidence before it, as in triage.Run
	if t == nil || t.ev == nil || t.provisional || t.hidden.started == t.ev || !a.hiddenReady(t) {
		return
	}
	st := t.ev
	t.hidden.started = st
	id := st.Buffer()
	items := triage.HiddenItems(triage.HiddenName(t.path), st) // read here: the store is the UI goroutine's
	strs := st.StringsSnapshot()
	a.viewAsync(t)("hidden", func() func() {
		ev := triage.HiddenEvidence(id, items, strs)
		return func() {
			if t.ev != st {
				return // the store was replaced (a rescan): its own scan follows
			}
			t.hidden.done, t.hidden.found = st, len(ev)
			if len(ev) > 0 {
				a.applyEvidence(triage.CodeBatch(id, triage.SlotHidden, ev))
			}
		}
	})
}

// hiddenReady: what the scan reads has all landed in t's store.
func (a *App) hiddenReady(t *sampleTab) bool {
	if t.structView == nil || !t.structView.Ready() {
		return false
	}
	for _, slot := range t.slots {
		if es, ok := t.ev.Status(slot); !ok || !es.Ended() {
			return false
		}
	}
	// A file with code: its stack strings, which wait for the strings
	// slot, are applied first (triage.Run's order), and after them the
	// XOR-encoded addresses of the carve job.
	return (t.file == nil || t.det.stackApplied == t.ev) && t.xa.applied == t.ev
}

// hiddenSettled: t's scan is done, or will never start (no engines).
func (a *App) hiddenSettled(t *sampleTab) bool {
	return a.eng == nil || t.hidden.done == t.ev
}
