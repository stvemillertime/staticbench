package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// wizHandApp is a wizard open on a cart; o, when given, is how the
// wizard opens (unfolded by default).
func wizHandApp(t *testing.T, o ...wizview.Options) (*App, string) {
	t.Helper()
	// 145 columns: the Rules page has what the Cart pane's 28 and the
	// Inspector's strip leave of the window, and under 120 the wizard is
	// one column.
	a := newEvidenceApp(t, fixtureSample(), 145, 48, nil)
	if len(o) > 0 {
		a.wizOpts = o[0]
	}
	withCases(t, a)
	home := t.TempDir()
	a.wizHome = &wizhome.Home{Rulesets: home, Author: "sm"}
	wizardCart(t, a)
	pressDrain(a, "W")
	if a.WizardView() == nil || a.wiz.draft == nil {
		t.Fatal("no wizard")
	}
	return a, home
}

// oneColumn makes the window 145 columns wide: the Rules page has what
// the Cart pane's 28 and the Inspector's strip leave of it, and under 120
// columns the wizard in its drawer is one column, so a sentence of it is
// one row.
func oneColumn(a *App) { a.Update(tea.WindowSizeMsg{Width: 145, Height: 48}) }

func usedFlags(a *App) []evidence.CartID {
	var out []evidence.CartID
	for _, e := range a.wiz.r.Entries {
		if e.Used() {
			out = append(out, e.Item.ID)
		}
	}
	return out
}

// TestWizardOffOnly: w o leaves the Cart's item out of the rule, w O
// keeps only it, and the item's clause chip and its menu, in the Cart,
// do the same (the wizard lists no items).
func TestWizardOffOnly(t *testing.T) {
	a, _ := wizHandApp(t)
	if got := usedFlags(a); len(got) != 3 {
		t.Fatalf("used %v", got)
	}
	cartItem(a, 1)
	pressDrain(a, "w", "o")
	if got := usedFlags(a); slices.Contains(got, 1) || len(got) != 2 {
		t.Fatalf("w o: used %v (%q)", got, a.Status())
	}
	cartItem(a, 2)
	pressDrain(a, "w", "O")
	if got := usedFlags(a); !slices.Equal(got, []evidence.CartID{2}) {
		t.Fatalf("w O: used %v (%q)", got, a.Status())
	}
	if !strings.Contains(a.wiz.r.Text, "$h1 = {") || strings.Contains(a.wiz.r.Text, `$s1 = "krnl32.dll"`) {
		t.Errorf("rule after only:\n%s", a.wiz.r.Text)
	}
	// The wizard has no row of the item, and the Cart's says it is off.
	if lines := centerLines(a); hasLine(lines, "] F-0001") || hasLine(lines, "ITEMS") {
		t.Errorf("the wizard lists cart items:\n%s", strings.Join(lines, "\n"))
	}
	// A click on F-0001's clause chip, in the Cart, puts it back in.
	x, y := chipAt(t, a, "[off ] F-0001", "[off ]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	if got := usedFlags(a); !slices.Contains(got, 1) {
		t.Fatalf("clause chip click: used %v (%q)", got, a.Status())
	}
	// The Cart's item menu has both, and Leave out runs.
	a.Update(tea.MouseClickMsg{X: x + 12, Y: y, Button: tea.MouseRight})
	a.Render()
	_, items := a.MenuOpen()
	i := slices.Index(items, "Leave out of the rule")
	if i < 0 || !slices.Contains(items, "Use only this item in the rule") || !slices.Contains(items, "Next clause in the rule") {
		t.Fatalf("item menu %v", items)
	}
	drain(a, a.runMenuItem(i))
	pressDrain(a, "esc")
	if got := usedFlags(a); slices.Contains(got, 1) {
		t.Errorf("menu leave out: used %v", got)
	}
}

// TestWizardRuleText: w e types in the rule where it is drawn; typing and
// paste (lines kept) change the rule at each key, with no editor over the
// screen and nothing to apply; the lint compiles it, S saves it as typed,
// text that is not one rule is kept and blocks the save, and w E goes back
// to the generated rule.
func TestWizardRuleText(t *testing.T) {
	a, home := wizHandApp(t)
	pressDrain(a, "w", "e")
	if a.textEdit == nil || a.textEdit.ed.Value() != a.wiz.r.Text {
		t.Fatalf("w e: editing %v (%q)", a.textEdit != nil, a.Status())
	}
	if l := plain(a)[a.h-1]; !strings.HasPrefix(l, " EDIT ") {
		t.Errorf("mode: %q", l)
	}
	if a.wiz.draft.Hand != "" {
		t.Error("the rule became hand-edited before a key was typed")
	}
	// Replace everything, then paste.
	e := a.textEdit.ed
	e.Set("")
	// The meta line family = "UsbP" is the analyst's own text: it stays in
	// the rule as typed, though staticbench has no family of its own.
	pasteDrain(a, "rule MAL_Win_Hand_Test\n{\n    meta:\n        author = \"sm\"\n        description = \"typed by hand\"\n        family = \"UsbP\"\n    strings:\n        $c = { 4B 72 ?? 6C }\n    condition:\n        is_pe and $c\n}")
	if line, _ := e.Cursor(); e.Lines() != 11 || line != 11 {
		t.Fatalf("paste: %d lines, line %d", e.Lines(), line)
	}
	// Type at the end of the condition line; the rule follows each key.
	e.SetCursor(10)
	pressDrain(a, "end")
	for _, k := range []string{"space", "a", "n", "d", "space", "#", "c", "space", ">", "space", "0"} {
		pressDrain(a, k)
	}
	if !strings.Contains(e.Value(), "        is_pe and $c and #c > 0\n") || !strings.Contains(a.wiz.draft.Hand, "#c > 0") {
		t.Fatalf("typed:\n%s", e.Value())
	}
	// The line being typed is drawn in the wizard, with its number.
	if !hasLine(plain(a), " 10          is_pe and $c and #c > 0") {
		t.Errorf("the typed line is not in the view:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "esc")
	if a.textEdit != nil {
		t.Fatalf("esc left the typing on: %q", a.Status())
	}
	pressDrain(a, "esc") // any key: an Update for the lint
	d, r, lint := a.Wizard()
	if d.Hand == "" || r.Name != "MAL_Win_Hand_Test" || d.Meta.Get("family") != "UsbP" || !strings.Contains(r.Text, "#c > 0") {
		t.Fatalf("hand draft %q name %q meta %v", d.Hand, r.Name, d.Meta.Values)
	}
	if !lint.Compiles {
		t.Errorf("lint %+v", lint)
	}
	if !hasLine(plain(a), "no longer shapes the rule: it is written by hand · [× back to generated]") {
		t.Errorf("no hand rows:\n%s", strings.Join(plain(a), "\n"))
	}
	// Generated-rule controls are refused while hand-edited.
	a.WizardView().SelectRow(wizview.RowRule)
	pressDrain(a, "]", "t")
	if !strings.Contains(a.Status(), "edited by hand") {
		t.Errorf("] t on a hand rule: %q", a.Status())
	}
	// S saves the text as typed (once the lint has caught up).
	lintDone := func() {
		for range 5 {
			if a.wiz.linted && a.wiz.lintVer == a.wiz.ver && !a.wiz.linting {
				break
			}
			pressDrain(a, "esc")
		}
	}
	lintDone()
	pressDrain(a, "S")
	path := filepath.Join(home, "drafts", "MAL_Win_Hand_Test.yar")
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "is_pe and $c and #c > 0") {
		t.Fatalf("saved %v:\n%s (status %q, wizard %q)\n%s", err, b, a.Status(), a.wiz.saved, a.wiz.draft.Hand)
	}
	// i types in it again; text that is not one rule is kept as typed,
	// said to be so, and not saved.
	pressDrain(a, "i")
	if a.textEdit == nil {
		t.Fatalf("i on a hand rule: %q", a.Status())
	}
	good := a.textEdit.ed.Value()
	a.textEdit.ed.Set("")
	pasteDrain(a, "rule a { condition: true }\nrule b { condition: true }")
	pressDrain(a, "esc")
	if d := a.wiz.draft; !strings.Contains(d.HandErr, "2 rules") || !strings.Contains(d.Hand, "rule b") || d.Name != "MAL_Win_Hand_Test" {
		t.Fatalf("two rules: err %q name %q", d.HandErr, d.Name)
	}
	lintDone()
	pressDrain(a, "S")
	if b2, _ := os.ReadFile(path); string(b2) != string(b) || !strings.Contains(a.Status(), "2 rules") {
		t.Fatalf("text that is not one rule was saved, or S did not say why: %q", a.Status())
	}
	pressDrain(a, "T")
	if !strings.Contains(a.Status(), "does not read yet") {
		t.Errorf("T on unreadable text: %q", a.Status())
	}
	pressDrain(a, "i")
	a.textEdit.ed.Set("")
	pasteDrain(a, good)
	pressDrain(a, "esc")
	if d := a.wiz.draft; d.HandErr != "" {
		t.Fatalf("the good text does not read: %q", d.HandErr)
	}
	// w E: back to the generated rule, the name kept.
	pressDrain(a, "w", "E")
	if d, r, _ := a.Wizard(); d.Hand != "" || r.Name != "MAL_Win_Hand_Test" || strings.Contains(r.Text, "#c > 0") {
		t.Errorf("w E: hand %q\n%s", d.Hand, r.Text)
	}
}

// TestWizardRuleTextMouse: the [i type in it] button starts the typing, a
// click on a rule line puts the cursor there, a click elsewhere ends the
// typing with the text kept.
func TestWizardRuleTextMouse(t *testing.T) {
	a, _ := wizHandApp(t)
	x, y := chipAt(t, a, "RULE · ", "[i type in it]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	if a.textEdit == nil {
		t.Fatalf("button click: %q", a.Status())
	}
	cr, _ := a.layout.Rect(PanelCenter)
	row := slices.IndexFunc(plain(a), func(l string) bool { return strings.Contains(l, "│  3      meta:") })
	if row < 0 {
		t.Fatalf("no line 3 on screen:\n%s", strings.Join(plain(a), "\n"))
	}
	clickDrain(a, cr.X+1+5+4, row, tea.MouseLeft) // line 3, column 5
	if a.textEdit == nil {
		t.Fatalf("a click on the text ended the typing: %q", a.Status())
	}
	if line, col := a.textEdit.ed.Cursor(); line != 3 || col != 5 {
		t.Errorf("click cursor %d:%d", line, col)
	}
	pressDrain(a, "x")
	if !strings.Contains(a.wiz.draft.Hand, "    xmeta:") {
		t.Errorf("typed at the click:\n%s", a.wiz.draft.Hand)
	}
	click(a, 0, a.h-1) // elsewhere: back to the keys, the text kept
	if a.textEdit != nil || !strings.Contains(a.wiz.draft.Hand, "    xmeta:") {
		t.Fatal("a click elsewhere kept the typing on or dropped the text")
	}
	// The palette lists the four commands.
	pal := a.Registry().Palette()
	for _, id := range []CommandID{"wizard.text", "wizard.unhand", "wizard.off", "wizard.only"} {
		if !slices.ContainsFunc(pal, func(e PaletteEntry) bool { return e.Command == id }) {
			t.Errorf("palette lacks %s", id)
		}
	}
}

// pasteDrain pastes and runs what the paste started (the lint of the
// text as it now is).
func pasteDrain(a *App, text string) {
	_, c := a.Update(tea.PasteMsg{Content: text})
	drain(a, c)
	a.Render()
}

// TestWizardRuleTextWraps: while the rule is typed in, a
// line longer than the panel is on the rows it needs, as it is when it is
// only read: it was one row cut with "…", scrolled sideways under the
// cursor. The cursor's row follows the cursor through the line's rows,
// and a click on a later row types there.
func TestWizardRuleTextWraps(t *testing.T) {
	a, _ := wizHandApp(t)
	pressDrain(a, "w", "e")
	if a.textEdit == nil {
		t.Fatalf("w e: %q", a.Status())
	}
	e := a.textEdit.ed
	long := strings.Repeat("abcdefghij", 20)
	e.Set("")
	pasteDrain(a, "rule MAL_Win_Hand_Test\n{\n    strings:\n        $c = \""+long+"\" ascii\n    condition:\n        $c\n}")
	e.SetCursor(4)
	pressDrain(a, "end")
	rows := e.LineRows(4)
	if rows < 2 {
		t.Fatalf("the long line is %d row(s)", rows)
	}
	var first, marks int
	text := ""
	cr, _ := a.layout.Rect(PanelCenter)
	for y, l := range plain(a) {
		l = strings.TrimRight(ansi.Cut(l, cr.X+1, cr.X+cr.W-2), " ")
		switch {
		case strings.HasPrefix(l, "  4          $c = \""):
			first = y
			text = strings.TrimLeft(strings.TrimPrefix(l, "  4"), " ")
		case first > 0 && y < first+rows:
			i := strings.Index(l, "↪ ")
			if i < 0 {
				t.Fatalf("row %d of the line has no ↪: %q", y-first, l)
			}
			marks++
			text += l[i+len("↪ "):]
		}
	}
	if first == 0 || marks != rows-1 {
		t.Fatalf("line 4 on row %d with %d rows after it, want %d:\n%s", first, marks, rows-1, screen(a))
	}
	if strings.Contains(text, "…") || !strings.Contains(strings.ReplaceAll(text, " ", ""), `"`+long+`"ascii`) {
		t.Errorf("the line as drawn: %q", text)
	}
	if line, sub := e.CursorRow(); line != 4 || sub != rows-1 {
		t.Errorf("end: line %d row %d", line, sub)
	}
	// Up from the end is the row above, in the same line.
	pressDrain(a, "up")
	if line, sub := e.CursorRow(); line != 4 || sub != rows-2 {
		t.Errorf("up: line %d row %d", line, sub)
	}
	// A click on the line's second row, four characters in.
	clickDrain(a, cr.X+1+5+2+4, first+1, tea.MouseLeft)
	if a.textEdit == nil {
		t.Fatalf("the click ended the typing: %q", a.Status())
	}
	if line, sub := e.CursorRow(); line != 4 || sub != 1 {
		t.Fatalf("click: line %d row %d", line, sub)
	}
	pressDrain(a, "X")
	if !strings.Contains(a.wiz.draft.Hand, "X") || strings.Count(strings.Replace(a.wiz.draft.Hand, "X", "", 1), long) != 1 {
		t.Errorf("typed at the click:\n%s", a.wiz.draft.Hand)
	}
}
