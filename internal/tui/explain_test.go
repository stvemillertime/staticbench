package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// hoverOn moves the mouse onto the first cell of what on row y (or on the
// first row holding it when y < 0) and returns the hover box.
func hoverOn(t *testing.T, a *App, what string, y int) (title, text string) {
	t.Helper()
	a.tip = nil // the last box may cover the row looked for
	lines := plain(a)
	for i, l := range lines {
		if y >= 0 && i != y {
			continue
		}
		if x := strings.Index(l, what); x >= 0 {
			a.Update(tea.MouseMotionMsg{X: len([]rune(l[:x])), Y: i})
			a.Render()
			return a.Tip()
		}
	}
	t.Fatalf("%q is not on screen:\n%s", what, strings.Join(lines, "\n"))
	return "", ""
}

// TestHoverExplains: the mouse resting on a chip, a count, a toolbar
// button, a tab, a tray entry or a column heading shows what it means, the
// box never covers the pointer's row, a blank cell and a quoted string of
// the sample's show nothing, and a key or a click takes the box away.
func TestHoverExplains(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	for _, c := range []struct {
		what string
		y    int
		want string // in the text
	}{
		{"all", -1, "The filter of YARA-X"},
		{"/ search", -1, "not a filter of any section"},
		{"5m 0g", -1, "Malware files in your corpora"},
		{"Analysis", 1, "pages the middle panel can show"},
		{"Functions", 2, "the ones that look interesting first"},
		{"Open…", 1, "never run"},
		{"Structures", 2, "structure"},
		{"Cart 0", -1, "detection cart"},
		{"NORMAL", -1, "Normal mode"},
		{"FEATURES", -1, "read from its format"},
		{"offset", -1, "bytes from the beginning"},
	} {
		title, text := hoverOn(t, a, c.what, c.y)
		if !strings.Contains(text, c.want) {
			t.Errorf("hover on %q: %q / %q, want %q", c.what, title, text, c.want)
		}
	}
	// The box is drawn, and not on the pointer's row.
	hoverOn(t, a, "all", -1)
	lines := plain(a)
	y := -1
	for i, l := range lines {
		if strings.Contains(l, "The filter of") {
			y = i
		}
	}
	if y < 0 || a.tip == nil || y == a.tip.y || !strings.Contains(lines[a.tip.y], "all") {
		t.Errorf("the box is on row %d, the pointer's row holds %q", y, lines[a.tip.y])
	}
	// A blank cell: nothing. A sample string that happens to be a word: nothing.
	a.Update(tea.MouseMotionMsg{X: 150, Y: 30})
	if title, _ := a.Tip(); title != "" {
		t.Errorf("a blank cell explains %q", title)
	}
	if title, text := hoverOn(t, a, `"cmd.exe`, -1); title != "" {
		t.Errorf("a sample string explains %q: %q", title, text)
	}
	hoverOn(t, a, "all", -1)
	press(a, "j")
	if title, _ := a.Tip(); title != "" {
		t.Error("a key did not take the box away")
	}
}

// TestHoverMenuAndHints: in an open menu the box says what the item under
// the pointer does and why a dim one cannot run; on the hint line it says
// what a hint does.
func TestHoverMenuAndHints(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("panel.focus", Args{Panel: PanelEvidence})
	press(a, "j", "j")
	a.Render()
	_, hints := a.Hints()
	if len(hints) == 0 {
		t.Fatal("no hints")
	}
	a.Update(tea.MouseMotionMsg{X: hints[0].X0 + 1, Y: a.HintRow()})
	if title, text := a.Tip(); !strings.Contains(title, hints[0].Key) || !strings.Contains(text, "or click") {
		t.Errorf("hover on a hint: %q / %q", title, text)
	}
	press(a, "g", "m")
	a.Render()
	title, text := hoverOn(t, a, "Copy line as plain text", -1)
	if title != "Copy line as plain text" || !strings.Contains(text, "plain text") || !strings.Contains(text, "Key: K") {
		t.Errorf("hover on a menu item: %q / %q", title, text)
	}
	// Outside the menu nothing is explained while it is open.
	a.Update(tea.MouseMotionMsg{X: 1, Y: 1})
	if title, _ := a.Tip(); title != "" {
		t.Errorf("under an open menu: %q", title)
	}
}

// TestExplainOverlay: F1 (and the toolbar's Explain, and the menu) says
// what the focused view is for and lists its terms; it scrolls and Esc
// closes it.
func TestExplainOverlay(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	a.Run("panel.focus", Args{Panel: PanelEvidence})
	press(a, "f1")
	open, lines := a.Explain()
	all := strings.Join(lines, "\n")
	if !open || !strings.Contains(all, "WHAT EVIDENCE IS FOR") || !strings.Contains(all, "0g") || !strings.Contains(all, "THE COUNTS") {
		t.Fatalf("Explain for Evidence:\n%s", all)
	}
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "Explain · Evidence") || !strings.Contains(frame, "Esc closes") {
		t.Errorf("the overlay is not drawn:\n%s", frame)
	}
	top := a.explain.top
	press(a, "pgdown")
	a.Render()
	if a.explain.top <= top {
		t.Error("pgdown did not scroll")
	}
	press(a, "esc")
	if open, _ := a.Explain(); open {
		t.Error("Esc did not close it")
	}
	// The toolbar button and the menu item open it too.
	x := strings.Index(plain(a)[1], "Explain")
	if x < 0 {
		t.Fatalf("no Explain button: %q", plain(a)[1])
	}
	click(a, len([]rune(plain(a)[1][:x]))+1, 1)
	if open, _ := a.Explain(); !open {
		t.Error("the toolbar button did not open it")
	}
	click(a, 0, 0)
	if open, _ := a.Explain(); open {
		t.Error("a click did not close it")
	}
}

// TestGlossaryShape: every entry has terms and a sentence, no scope has a
// term twice, and every view with an "about" has entries.
func TestGlossaryShape(t *testing.T) {
	seen := map[string]bool{}
	scopes := map[string]int{}
	for _, g := range glossary {
		if len(g.terms) == 0 || len(g.text) < 12 || !strings.HasSuffix(g.text, ".") && !strings.HasSuffix(g.text, ")") {
			t.Errorf("entry %v: %q", g.terms, g.text)
		}
		scopes[g.scope]++
		for _, term := range g.terms {
			if k := g.scope + "\x00" + term; seen[k] {
				t.Errorf("%s: %q is listed twice", g.scope, term)
			} else {
				seen[k] = true
			}
		}
	}
	for name := range viewAbout {
		if scopes[glossScope(name)] == 0 {
			t.Errorf("view %s has an about and no glossary entries", name)
		}
	}
}

// TestEvidenceFilter: "/" starts typing in the Evidence panel's filter row
// and the list narrows with each letter to the entries holding every word;
// Enter keeps the filter, "/" then Esc clears it; a click on the row
// starts typing too; and a filter that matches nothing says so.
func TestEvidenceFilter(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 120, 40, nil)
	a.Run("panel.focus", Args{Panel: PanelCenter})
	all := a.evPanel.Rows()
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "/ search") || strings.Contains(frame, "/ filter") {
		t.Fatalf("no search row:\n%s", frame)
	}
	// From an Analysis view "/" is that view's search
	// (TestAnalysisSearch); the Evidence panel's is typed with the keys there.
	a.Run("panel.focus", Args{Panel: PanelEvidence})
	press(a, "/")
	if a.filter == nil || a.Focus() != PanelEvidence {
		t.Fatalf("/ did not start the filter (focus %s)", a.Focus())
	}
	typeText(a, "krnl dll")
	frame = strings.Join(plain(a), "\n")
	if a.evPanel.Filter() != "krnl dll" || a.evPanel.Rows() >= all || !strings.Contains(frame, "/ krnl dll▏") ||
		!strings.Contains(frame, `"krnl32.dll"`) || strings.Contains(frame, `"cmd.exe`) {
		t.Errorf("typed filter: %q, %d of %d rows:\n%s", a.evPanel.Filter(), a.evPanel.Rows(), all, frame)
	}
	// Letters that are keys elsewhere are typed, not run.
	typeText(a, "q")
	if a.evPanel.Filter() != "krnl dllq" {
		t.Errorf("q was not typed: %q", a.evPanel.Filter())
	}
	frame = strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "nothing here contains that") && a.evPanel.Rows() > 6 {
		t.Errorf("a filter matching nothing:\n%s", frame)
	}
	press(a, "backspace", "enter")
	if a.filter != nil || a.evPanel.Filter() != "krnl dll" {
		t.Errorf("Enter: editing %v, filter %q", a.filter != nil, a.evPanel.Filter())
	}
	if frame = strings.Join(plain(a), "\n"); strings.Contains(frame, "▏") || !strings.Contains(frame, "/ krnl dll") {
		t.Errorf("after Enter:\n%s", frame)
	}
	press(a, "/", "esc")
	if a.evPanel.Filter() != "" || a.evPanel.Rows() != all {
		t.Errorf("Esc: filter %q, %d rows of %d", a.evPanel.Filter(), a.evPanel.Rows(), all)
	}
	// A click on the search row (the panel's first) starts typing; a click elsewhere ends it.
	r, _ := a.layout.Rect(PanelEvidence)
	click(a, r.X+3, r.Y+a.bodyTop(PanelEvidence))
	if a.filter == nil {
		t.Fatal("a click on the filter row did not start it")
	}
	typeText(a, "loader")
	click(a, r.X+3, r.Y+a.bodyTop(PanelEvidence)+3)
	if a.filter != nil || a.evPanel.Filter() != "loader" {
		t.Errorf("a click elsewhere: editing %v, filter %q", a.filter != nil, a.evPanel.Filter())
	}
}
