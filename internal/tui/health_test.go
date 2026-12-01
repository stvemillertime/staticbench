package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// errUpkeep's health count fails.
type errUpkeep struct{ fakeUpkeep }

func (e *errUpkeep) Health(context.Context) (corpus.HealthReport, error) {
	return corpus.HealthReport{}, errors.New("index.db is locked")
}

func healthApp(t *testing.T, up Upkeep, w, h int) *App {
	t.Helper()
	a, err := New(Options{Theme: theme.MonoTheme(), Now: (&clock{t: time.Date(2026, 11, 22, 9, 41, 0, 0, time.Local)}).now,
		Settings: SettingsOptions{Upkeep: up, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return a
}

// TestCorpusHealth: Settings counts each corpus's
// health in a job the first time it opens and draws one line under each
// corpus; [check health], ctrl+w H, a click on the line and the palette count
// again (a click on the line puts the cursor there for Enter); every word of the line is in the glossary; a narrow panel wraps
// the line; a failed count says why.
func TestCorpusHealth(t *testing.T) {
	mal := index.Corpus{ID: 3, Name: "malware", Polarity: index.Mal, Root: "/data/malware"}
	good := index.Corpus{ID: 2, Name: "goodware", Polarity: index.Good, Root: "/data/goodware"}
	up := &fakeUpkeep{
		corpora: []index.CorpusStat{{Corpus: good, Files: 538962}, {Corpus: mal, Files: 49928}},
		health: &corpus.HealthReport{Samples: 588876, Multi: 16, Missing: 1, Elapsed: 3400 * time.Millisecond, Corpora: []index.CorpusHealth{
			{Corpus: good, Files: 538962, DupPaths: 367940, Shared: 16, Unparsed: 371112},
			{Corpus: mal, Files: 49928, DupPaths: 2931, Shared: 16, NotAnalyzed: 2, Missing: 1, Unparsed: 9083},
		}},
	}
	a := healthApp(t, up, 170, 70)
	clickTool(t, a, "⚙")
	settle(a)
	if up.healthN != 1 {
		t.Fatalf("opening Settings counted the health %d times, want 1", up.healthN)
	}
	lines := plain(a)
	for _, want := range []string{
		"health  367,940 duplicate paths · 16 in other corpora · 0 not analyzed · 0 missing from store · 371,112 unparsed",
		"health  2,931 duplicate paths · 16 in other corpora · 2 not analyzed · 1 missing from store · 9,083 unparsed",
		"health counted at 09:41 in 3.4s: 16 samples in more than one corpus",
		"[check health]",
	} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	// Opening Settings again does not count again by itself.
	pressDrain(a, ",")
	settle(a)
	if up.healthN != 1 {
		t.Errorf("Settings opened twice counted %d times", up.healthN)
	}
	// Every word of the line is explained, and hovering one says so.
	all := strings.Join(lines, "\n")
	for _, term := range []string{"health", "check health", index.HealthDup, index.HealthShared, index.HealthNotAnalyzed,
		index.HealthMissing, index.HealthUnparsed} {
		if !strings.Contains(all, term) {
			t.Errorf("%q is never drawn", term)
		}
		if glossFor("Settings", term) == "" {
			t.Errorf("%q has no glossary entry", term)
		}
	}
	x, y := chipAt(t, a, "2 not analyzed", "missing from store")
	if title, text, ok := a.explainAt(x-1, y); !ok || title != index.HealthMissing || text == "" {
		t.Errorf("hover over missing from store: %q %q %v", title, text, ok)
	}

	// The mouse: [check health], then a click on the line itself.
	x, y = chipAt(t, a, "name", "[check health]")
	clickDrain(a, x, y, tea.MouseLeft)
	settle(a)
	if up.healthN != 2 {
		t.Errorf("[check health]: %d counts (status %q)", up.healthN, a.Status())
	}
	// A click on the line puts the cursor on it, and Enter counts.
	x, y = chipAt(t, a, "2,931 duplicate", "unparsed")
	clickDrain(a, x, y, tea.MouseLeft)
	pressDrain(a, "enter")
	settle(a)
	if up.healthN != 3 {
		t.Errorf("a click on the line and Enter: %d counts (status %q)", up.healthN, a.Status())
	}
	// The keyboard.
	pressDrain(a, "ctrl+w", "H")
	settle(a)
	if up.healthN != 4 || !strings.Contains(a.Status(), "counted in 3.4s: 1 sample missing from the store") {
		t.Errorf("ctrl+w H: %d counts, status %q", up.healthN, a.Status())
	}
	// The palette.
	press(a, "ctrl+p")
	for _, r := range "corpus's health" {
		k := string(r)
		if k == " " {
			k = "space"
		}
		press(a, k)
	}
	i, _ := paletteRow(t, a, "settings.health")
	for a.palette.sel != i {
		press(a, "down")
	}
	pressDrain(a, "enter")
	settle(a)
	if up.healthN != 5 {
		t.Errorf("the palette: %d counts (status %q)", up.healthN, a.Status())
	}
	// The context menu lists it.
	found := false
	for _, it := range menuTable[views.ObjSettings] {
		found = found || it.Command == "settings.health"
	}
	if !found {
		t.Error("the Settings menu has no health item")
	}

	// A narrow panel wraps the line; each piece counts again on a click.
	n := healthApp(t, up, 80, 70)
	clickTool(t, n, "⚙")
	settle(n)
	nl := plain(n)
	if hasLine(nl, "1 missing from store · 9,083 unparsed") && hasLine(nl, "2,931 duplicate paths · 16 in other corpora · 2 not analyzed · 1 missing") {
		t.Errorf("an 80-column screen did not wrap the line:\n%s", strings.Join(nl, "\n"))
	}
	if !hasLine(nl, "9,083 unparsed") {
		t.Errorf("the wrapped line lost its end:\n%s", strings.Join(nl, "\n"))
	}
	for _, l := range nl {
		if len([]rune(l)) > 80 {
			t.Errorf("a line wider than the screen: %q", l)
		}
	}
	before := up.healthN
	x, y = chipAt(t, n, "9,083 unparsed", "unparsed")
	clickDrain(n, x, y, tea.MouseLeft)
	pressDrain(n, "enter")
	settle(n)
	if up.healthN != before+1 {
		t.Errorf("a click on the wrapped piece and Enter: %d counts", up.healthN-before)
	}

	// A count that fails says why on each corpus.
	e := healthApp(t, &errUpkeep{fakeUpkeep{corpora: up.corpora}}, 170, 70)
	clickTool(t, e, "⚙")
	settle(e)
	if el := plain(e); !hasLine(el, "health  could not be counted: index.db is locked") {
		t.Errorf("a failed count:\n%s", strings.Join(el, "\n"))
	}
}
