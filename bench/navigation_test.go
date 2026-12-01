package bench

import (
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// The navigation keystrokes, on the evidence-dense pool (evidenceApp)
// at 160×48: walking the jump history and switching sample tabs. Both
// redraw the whole frame: the Evidence panel, the Inspector, the hex rows
// with their marks and the breadcrumbs.

var (
	keyAltLeft  = key(tea.KeyLeft, "", tea.ModAlt)
	keyAltRight = key(tea.KeyRight, "", tea.ModAlt)
	keyG        = key('g', "g", 0)
	keyT        = key('t', "t", 0)
)

// historyApp is evidenceApp with 40 jumps recorded (n through the rules).
func historyApp(tb testing.TB) *tui.Session {
	tb.Helper()
	s := evidenceApp(tb)
	for range 40 {
		s.App.Update(keyN)
	}
	_ = s.App.View()
	return s
}

// walk is one history step, alternating back and forward so the walk
// never runs off either end.
func walk(s *tui.Session, i int) {
	k := keyAltLeft
	if i%2 == 1 {
		k = keyAltRight
	}
	s.App.Update(k)
	_ = s.App.View()
}

// twoTabs opens two dense 2 MB PEs as sample tabs.
func twoTabs(tb testing.TB) *tui.Session {
	tb.Helper()
	p2 := filepath.Join(tb.TempDir(), "second.dll")
	if err := os.WriteFile(p2, gen.SizedPE(2<<20, 2), 0o600); err != nil {
		tb.Fatal(err)
	}
	s := evidenceApps(tb, pePath(tb), p2)
	if s.App.Tabs() != 2 {
		tb.Fatalf("%d tabs", s.App.Tabs())
	}
	s.App.Update(keyN) // a selection to draw in the first tab
	return s
}

// switchTab is "g t": the pending g, then the switch and a full redraw.
func switchTab(s *tui.Session) {
	s.App.Update(keyG)
	_ = s.App.View()
	s.App.Update(keyT)
	_ = s.App.View()
}

func TestBudgetNavigationKeystrokes(t *testing.T) {
	budgetTest(t)
	s := historyApp(t)
	i := 0
	got := p95(t, 500, func() error { walk(s, i); i++; return nil })
	assertBudget(t, "KeystrokeHistoryWalk", got, keystrokeBudget)

	s2 := twoTabs(t)
	got = p95(t, 500, func() error { switchTab(s2); return nil })
	assertBudget(t, "KeystrokeTabSwitch (g t)", got, keystrokeBudget)
}

func BenchmarkNavigationKeystrokes(b *testing.B) {
	b.Run("KeystrokeHistoryWalk", func(b *testing.B) {
		s := historyApp(b)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			walk(s, i)
			i++
		}
	})
	b.Run("KeystrokeTabSwitch", func(b *testing.B) {
		s := twoTabs(b)
		b.ReportAllocs()
		for b.Loop() {
			switchTab(s)
		}
	})
}
