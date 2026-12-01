package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestHoverRunsNoReconciler: a mouse move with no button only moves the
// hover, so the reconcilers do not run after it (ADR 0002 step 4); a
// key does run them.
func TestHoverRunsNoReconciler(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	before := a.reconciled
	for x := range 20 {
		a.Update(tea.MouseMotionMsg{X: 10 + x, Y: 10})
	}
	if a.reconciled != before {
		t.Errorf("%d hover moves ran the reconcilers %d times", 20, a.reconciled-before)
	}
	a.Update(keyMsg("j"))
	if a.reconciled != before+1 {
		t.Errorf("a key ran the reconcilers %d times, want once", a.reconciled-before)
	}
}

// TestFinderMessagesGoToTheirController: the finder's messages reach its
// controller (featureMsg), not a case of App.update.
func TestFinderMessagesGoToTheirController(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	if _, ok := a.route(finderScanMsg{ID: 99}); !ok {
		t.Fatal("finderScanMsg has no owner")
	}
	if _, ok := a.route(keyMsg("j")); ok {
		t.Fatal("a key was routed to a feature")
	}
}
