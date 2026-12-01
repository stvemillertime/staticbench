package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// TestTabCmdPanicIsAStatus: a tab command that panics on the sample's
// bytes (derive, carve, brute, a recipe preview, a diff, a plugin view)
// is a status line naming it; the app goes on, and the tab's count of
// running work is let go, so closing it does not wait.
func TestTabCmdPanicIsAStatus(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	tab := a.sampleTab
	drain(a, tabCmd(ctxOf(tab), "carve", func(context.Context) tea.Msg {
		var offs []int
		return offs[len(tab.buf.Data)] // a bad offset from a hostile table
	}, nil))
	if s := a.Status(); !strings.Contains(s, "carve panicked") || !strings.Contains(s, "goes on") {
		t.Fatalf("status %q", s)
	}
	if !tab.tabJobs.CloseWithin(5 * time.Second) {
		t.Fatal("the panicked command is still counted by its tab")
	}
}

// TestUpdateCmdsAreGuarded: any command Update hands Bubble Tea, and each
// one inside a batch it hands back, turns a panic into the status line
// instead of Bubble Tea's recover, which ends the program.
func TestUpdateCmdsAreGuarded(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	a.queued = append(a.queued, func() tea.Msg {
		return tea.BatchMsg{func() tea.Msg { panic("nested") }}
	})
	_, cmd := a.Update(nil)
	drain(a, cmd)
	if s := a.Status(); !strings.Contains(s, "panicked: nested") {
		t.Fatalf("status %q", s)
	}
}
