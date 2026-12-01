package tui

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
)

var update = flag.Bool("update", false, "rewrite golden frames in testdata/")

// goldenSizes are the minimum workbench and a roomy terminal.
var goldenSizes = [][2]int{{98, 22}, {160, 48}}

// checkGolden compares a frame, escapes stripped, with
// testdata/<name>_<w>x<h>.golden. The mono theme draws attributes only, so
// stripping loses cursor and selection highlights; TestHighlightStyles
// checks those. The canvas trims trailing blank cells per line, so the
// header, tray and status rows may be shorter than the width.
func checkGolden(t *testing.T, name string, w, h int, frame string) {
	t.Helper()
	got := ansi.Strip(frame) + "\n"
	path := filepath.Join("testdata", fmt.Sprintf("%s_%dx%d.golden", name, w, h))
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from golden (rerun with -update if intended):\n--- got\n%s--- want\n%s", path, got, want)
	}
}

// goldenScenario runs script against a fresh fixture app at each golden
// size and checks the resulting frame.
func goldenScenario(t *testing.T, name string, script func(a *App)) {
	t.Helper()
	goldenWith(t, name, newSampleApp, script)
}

// goldenEvidence runs script on the fixture with every kind of evidence
// (newEvidenceApp).
func goldenEvidence(t *testing.T, name string, script func(a *App)) {
	t.Helper()
	goldenWith(t, name, newEvidenceApp, script)
}

func goldenWith(t *testing.T, name string, mk func(testing.TB, []byte, int, int, *clock) *App, script func(a *App)) {
	t.Helper()
	for _, sz := range goldenSizes {
		a := mk(t, fixtureSample(), sz[0], sz[1], nil)
		script(a)
		frame := a.Render()
		for i, l := range strings.Split(ansi.Strip(frame), "\n") {
			if w := ansi.StringWidth(l); w > sz[0] {
				t.Errorf("%s %v: line %d is %d wide", name, sz, i, w)
			}
		}
		checkGolden(t, name, sz[0], sz[1], frame)
	}
}

func TestGoldenOpen(t *testing.T) {
	goldenScenario(t, "open", func(*App) {})
}

func TestGoldenStrings(t *testing.T) {
	goldenScenario(t, "strings", func(a *App) { press(a, "2", "j", "j", "j") })
}

func TestGoldenSelect(t *testing.T) {
	// Down two rows, right three bytes, select five bytes and one row down.
	goldenScenario(t, "select", func(a *App) {
		press(a, "j", "j", "l", "l", "l", "v", "l", "l", "l", "l", "j")
	})
}

func TestGoldenPalette(t *testing.T) {
	goldenScenario(t, "palette", func(a *App) { press(a, "ctrl+p", "p", "a", "g", "e") })
}

func TestGoldenGoto(t *testing.T) {
	goldenScenario(t, "goto", func(a *App) { press(a, ":", "0", "x", "4", "0", "8") })
}

func TestGoldenJump(t *testing.T) {
	// Str tab, down to "krnl32.dll" (the fourth string), Enter.
	goldenScenario(t, "jump", func(a *App) { press(a, "2", "j", "j", "j", "enter") })
}

// The Evidence panel with every section, badges ("~" stale, "?"
// a zero for a key the index lacks), gap lines, and nothing
// selected yet.
func TestGoldenEvidence(t *testing.T) {
	goldenEvidence(t, "evidence", func(*App) {})
}

// n twice: SB_Condition (file-level) then SB_Loader, jumped to its first
// match; Tab goes to the second. The Inspector shows prevalence, meta and
// the match list with the current match marked.
func TestGoldenEvidenceStep(t *testing.T) {
	goldenEvidence(t, "evidence_step", func(a *App) { press(a, "n", "n", "tab") })
}

// The last feature selected: FEATURES unfolds whole, and the list
// scrolls into it, so its heading stays on the first row and the bottom
// row names the sections below.
func TestGoldenEvidenceSticky(t *testing.T) {
	goldenEvidence(t, "evidence_sticky", func(a *App) {
		fs := a.ev.Kind(evidence.KindFeature)
		if len(fs) == 0 || !a.evPanel.SelectKey(fs[len(fs)-1].Key) {
			t.Fatal("no feature to select")
		}
	})
}

// The Structure view: sections, imports by library, features, regions.
func TestGoldenStructure(t *testing.T) {
	goldenEvidence(t, "structure", func(a *App) { press(a, "3", "j", "j") })
}

// Right-click on an evidence row opens its context menu.
func TestGoldenMenu(t *testing.T) {
	goldenEvidence(t, "menu", func(a *App) {
		r, _ := a.Layout().Rect(PanelEvidence)
		a.Update(tea.MouseClickMsg{X: r.X + 4, Y: r.Y + 3, Button: tea.MouseRight})
	})
}

// Breadcrumbs without evidence: sample › section › offset (the
// evidence_step frame has the evidence › match trail).
func TestGoldenBreadcrumbs(t *testing.T) {
	goldenEvidence(t, "crumbs", func(a *App) { press(a, ":", "0", "x", "4", "2", "0", "enter", "v", "l", "l", "l") })
}

// Two sample tabs: the header lists both, the second active in full.
func TestGoldenTabs(t *testing.T) {
	goldenEvidence(t, "tabs", func(a *App) {
		addFixtureTab(t, a, secondSample(), "/samples/second.exe")
		press(a, "ctrl+p", "#")
	})
}

// Goto targets: sym: lists imports with their IAT slots; ev: lists keys.
func TestGoldenGotoTargets(t *testing.T) {
	goldenEvidence(t, "goto_sym", func(a *App) { press(a, ":", "s", "y", "m", ":", "a") })
	goldenEvidence(t, "goto_ev", func(a *App) { press(a, ":", "e", "v", ":", "s", "b", "_") })
}
