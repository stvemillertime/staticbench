package tui

import (
	"staticbench/internal/derive/brute"
	"staticbench/internal/session"
	"staticbench/internal/triage"
)

// XOR-encoded addresses in the shell. The carve job
// scans every buffer that is opened for IPv4 addresses, domain names and
// URLs under an XOR key (triage.ScanXor) and the tab keeps the hits. They
// become strings of the tab's store (triage.XorEvidence: type decoded,
// source xorscan, kind xor) once what that reads has settled: the
// structure, the strings slot and, for a file with code, the stack
// strings. That is the order of triage.Run, so staticbench triage prints
// the same rows (TestTriageParity). A store that replaces the tab's (a
// rescan, the sha256 of a provisional sample) gets them again.

// xorC2State is a tab's hits and the store they were applied to.
type xorC2State struct {
	hits    []brute.C2Hit
	applied *session.Store
	// facts is how the scan ended, and how many of its hits became rows
	// of their own (the ledger's step).
	facts triage.XorFacts
}

// applyXorEvidence gives t's store the carve job's encoded addresses,
// once a store.
func (a *App) applyXorEvidence(t *sampleTab) {
	if t == nil || t.ev == nil || t.provisional || !t.cv.done || t.xa.applied == t.ev {
		return
	}
	if t.structView == nil || !t.structView.Ready() || !a.stringsSettled(t) || t.file != nil && t.det.stackApplied != t.ev {
		return
	}
	t.xa.applied = t.ev
	id := t.ev.Buffer()
	t.xa.facts.New = 0
	if ev := triage.XorEvidence(t.ev, t.xa.hits, id); len(ev) > 0 {
		t.xa.facts.New = len(ev)
		a.applyEvidence(triage.CodeBatch(id, triage.SlotDetectors, ev))
	}
}
