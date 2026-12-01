package bench

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cases"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/tui"
)

// evidenceApp is the 2 MB PE opened with an evidence-dense engine pool:
// the dense YARA-X stand-in (500 rules × 4 pattern spans, 2,000 indexed
// features resolved from the prevalence fixture), the native parsers'
// features and regions, capa not enabled, and strx strings. Every view the
// keystroke budget covers then has thousands of rows and spans behind it.
func evidenceApp(tb testing.TB) *tui.Session {
	tb.Helper()
	return evidenceApps(tb, pePath(tb))
}

// evidenceApps is evidenceApp with one sample tab per path.
func evidenceApps(tb testing.TB, paths ...string) *tui.Session {
	tb.Helper()
	return evidenceAppsWith(tb, nil, paths...)
}

// evidenceAppsWith is evidenceApps with a case store (the cart, the history).
func evidenceAppsWith(tb testing.TB, cs *cases.Store, paths ...string) *tui.Session {
	tb.Helper()
	db, keys := prevalenceIndex(tb)
	s := openedAppsAt(tb, paths, tui.Options{Engines: &tui.Engines{Router: denseRouter(tb, keys), Lookup: db}, Cases: cs})
	if st := s.App.Evidence(); st == nil || st.Len() < 2500 {
		tb.Fatalf("evidence store too small for the budget: %v", st)
	}
	return s
}

var (
	keyN        = key('n', "n", 0)
	keyTab      = key(tea.KeyTab, "", 0)
	keyCtrlW    = key('w', "", tea.ModCtrl)
	keyH        = key('h', "h", 0)
	keySpace    = key(tea.KeySpace, "", 0)
	keyThree    = key('3', "3", 0)
	keyTwo      = key('2', "2", 0)
	evidenceKey = []struct {
		name  string
		k     tea.KeyPressMsg
		setup []tea.KeyPressMsg
	}{
		// n: select the next evidence, jump hex to it, repaint the Inspector
		// and the marked hex rows.
		{"KeystrokeNextEvidence", keyN, nil},
		// Tab: next match of a rule with four spans.
		{"KeystrokeNextMatch", keyTab, []tea.KeyPressMsg{keyN}},
		// j in the Evidence panel: cursor move, Inspector follows.
		{"KeystrokeEvidenceRow", keyDown, []tea.KeyPressMsg{keyCtrlW, keyH, keySpace, keySpace}},
		// j in the Structure view.
		{"KeystrokeStructureRow", keyDown, []tea.KeyPressMsg{keyThree}},
		// j in the Strings view on the store.
		{"KeystrokeStringsRow", keyDown, []tea.KeyPressMsg{keyTwo}},
	}
)

func TestBudgetEvidenceKeystrokes(t *testing.T) {
	budgetTest(t)
	s := evidenceApp(t)
	for _, k := range evidenceKey {
		for _, m := range k.setup {
			s.App.Update(m)
		}
		got := p95(t, 500, func() error { keystroke(s, k.k); return nil })
		assertBudget(t, k.name, got, keystrokeBudget)
	}
}

func BenchmarkEvidenceKeystrokes(b *testing.B) {
	s := evidenceApp(b)
	for _, k := range evidenceKey {
		for _, m := range k.setup {
			s.App.Update(m)
		}
		b.Run(k.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				keystroke(s, k.k)
			}
		})
	}
}

// denseRouter is the dense evidence engines: denseEngine over keys, the
// native parsers, strx, capa disabled.
func denseRouter(tb testing.TB, keys []string) *engine.Router {
	tb.Helper()
	r := engine.NewRouter()
	for _, e := range []engine.Engine{denseEngine{keys: keys}, parserEngine{}} {
		if err := r.Register(e); err != nil {
			tb.Fatal(err)
		}
	}
	if err := r.Disable(adapters.SlotCapa); err != nil {
		tb.Fatal(err)
	}
	if err := r.Register(adapters.NewStrx()); err != nil {
		tb.Fatal(err)
	}
	return r
}
