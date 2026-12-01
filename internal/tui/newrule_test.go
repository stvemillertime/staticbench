package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/cases"
	"staticbench/internal/ruletest"
	libview "staticbench/internal/tui/views/library"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// TestRuleTab: with no file open, New rule (ctrl+n) begins
// a rule in progress, with no tab: the wizard over a blank hand-written
// rule and the rule text editor up; the text applies, compiles, tests
// with no sample and saves as a draft with no reference binary and no
// case; a second New rule is a second row of IN PROGRESS, ] R and [ R
// step between them, w q closes one and ctrl+z puts it back; and no case
// file is written for a rule with no sample.
func TestRuleTab(t *testing.T) {
	a := newApp(t, 130, 40)
	home := t.TempDir()
	a.wizHome = &wizhome.Home{Rulesets: home, Author: "sm"}
	st := cases.Open(filepath.Join(t.TempDir(), "cases"))
	a.cases = st
	if ok, why := a.Can("rule.new", Args{}); !ok {
		t.Fatalf("New rule does not apply with no sample: %s", why)
	}
	pressDrain(a, "ctrl+n")
	pressDrain(a) // the setup lands
	for range 4 {
		_, c := a.Update(nil)
		drain(a, c)
	}
	if a.Tabs() != 1 || !a.wizTab().scratch || a.wizTab().wiz.draft == nil {
		t.Fatalf("after New rule: %d tabs, scratch %v, draft %v (status %q)", a.Tabs(), a.wizTab().scratch, a.wizTab().wiz.draft != nil, a.Status())
	}
	if a.textEdit == nil {
		t.Fatalf("the rule text is not being typed into (status %q)", a.Status())
	}
	if l := plain(a)[a.h-1]; !strings.HasPrefix(l, " EDIT ") {
		t.Errorf("the mode does not read EDIT: %q", l)
	}
	if _, ok := a.Panel(PanelCenter).view().(*wizview.View); !ok {
		t.Error("the center view is not the wizard")
	}
	text := a.textEdit.ed.Value()
	if !strings.Contains(text, "rule NEW_Rule_1") || !strings.Contains(text, `author = "sm"`) || strings.Contains(text, "reference_sha256") ||
		strings.Contains(text, "case =") {
		t.Errorf("the blank rule:\n%s", text)
	}
	// Write the rule: a new name and string.
	a.textEdit.ed.Set("")
	pasteDrain(a, strings.NewReplacer("NEW_Rule_1", "MAL_Idea_Gate", "replace this text", "gate.php?id=").Replace(text))
	pressDrain(a, "esc")
	for range 4 {
		_, c := a.Update(nil)
		drain(a, c)
	}
	d, r, lint := a.Wizard()
	if a.textEdit != nil || d.Name != "MAL_Idea_Gate" || !strings.Contains(r.Text, `"gate.php?id="`) || !lint.Compiles {
		t.Fatalf("typed: still editing %v, name %q, lint %+v\n%s", a.textEdit != nil, d.Name, lint, r.Text)
	}
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"rule MAL_Idea_Gate", "IN PROGRESS · 1", "● MAL_Idea_Gate · blank  by hand  lint ✓", "↕─ MAL_Idea_Gate in progress · blank · by hand", "✓ compiles"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the rule lacks %q:\n%s", want, frame)
		}
	}
	// The test runs with no sample of its own.
	pressDrain(a, "T")
	for range 6 {
		_, c := a.Update(nil)
		drain(a, c)
	}
	if strings.Contains(a.Status(), "no sample") || a.wizTab().wiz.testErr != "" {
		t.Errorf("T in a rule tab: %q / %q", a.Status(), a.wizTab().wiz.testErr)
	}
	for range 5 { // the lint of the text as the wizard completed it
		if a.wizTab().wiz.linted && a.wizTab().wiz.lintVer == a.wizTab().wiz.ver && !a.wizTab().wiz.linting {
			break
		}
		pressDrain(a, "esc")
	}
	pressDrain(a, "S")
	for range 4 {
		_, c := a.Update(nil)
		drain(a, c)
	}
	path := filepath.Join(home, "drafts", "MAL_Idea_Gate.yar")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the draft was not saved (%q): %v", a.Status(), err)
	}
	if strings.Contains(string(b), "reference_sha256") || !strings.Contains(string(b), `status = "draft"`) {
		t.Errorf("saved:\n%s", b)
	}
	if spec, ok, err := ruletest.Load(ruletest.TestPath(path, "MAL_Idea_Gate")); err != nil || !ok || len(spec.Match) != 0 {
		t.Errorf("the draft's test file: %+v %v %v", spec, ok, err)
	}
	// A second rule is a second rule in progress, not a tab.
	first := a.wizTab()
	pressDrain(a, "ctrl+n")
	for range 4 {
		_, c := a.Update(nil)
		drain(a, c)
	}
	if a.Tabs() != 1 || len(a.ruleTabs()) != 2 || a.textEdit == nil || !strings.Contains(a.textEdit.ed.Value(), "rule NEW_Rule_2") {
		t.Errorf("second New rule: %d tabs, %d rules", a.Tabs(), len(a.ruleTabs()))
	}
	pressDrain(a, "esc", "esc")
	if !hasLine(plain(a), "IN PROGRESS · 2") || !hasLine(plain(a), "● MAL_Idea_Gate · blank  saved") || !hasLine(plain(a), "● NEW_Rule_2    · blank  by hand") {
		t.Errorf("the IN PROGRESS rows:\n%s", strings.Join(plain(a), "\n"))
	}
	second := a.wizTab()
	pressDrain(a, "[", "R")
	if a.wizTab() != first {
		t.Fatalf("[ R did not show the first rule (status %q)", a.Status())
	}
	if !clickText(t, a, "NEW_Rule_2    · blank") || a.wizTab() != second {
		t.Fatalf("a click on the second rule's row did not show it (status %q)", a.Status())
	}
	if _, ok := a.Panel(PanelCenter).view().(*libview.View); !ok {
		t.Errorf("a click on a row of the list left the keys in %T", a.Panel(PanelCenter).view())
	}
	// w q closes the rule shown; ctrl+z puts it back, its text as it was.
	pressDrain(a, "w", "q")
	if len(a.ruleTabs()) != 1 || a.wizTab() != first || !strings.Contains(a.Status(), "closed rule NEW_Rule_2") {
		t.Fatalf("w q: %d rules, the first shown %v (status %q)", len(a.ruleTabs()), a.wizTab() == first, a.Status())
	}
	pressDrain(a, "ctrl+z")
	if len(a.ruleTabs()) != 2 || a.wizTab() != second || a.wizTab().wiz.draft == nil || a.wizTab().wiz.draft.Name != "NEW_Rule_2" {
		t.Fatalf("ctrl+z after w q: %d rules (status %q)", len(a.ruleTabs()), a.Status())
	}
	if err := a.FlushCases(); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(filepath.Join(filepath.Dir(home), "cases")); len(ents) != 0 {
		t.Errorf("a case was written for a rule tab: %v", ents)
	}
	_ = st
}

// TestRuleDraftOriginClosed: a sample tab closed with
// a rule in progress hands the rule on, with no sample: its text as it
// was, named for the closed file, and the Wizard still shows it.
func TestRuleDraftOriginClosed(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	pressDrain(a, "W")
	settle(a)
	d, r, _ := a.Wizard()
	if d == nil {
		t.Fatalf("W began no rule (status %q)", a.Status())
	}
	name, text := d.Name, r.Text
	pressDrain(a, "g", "q")
	settle(a)
	rules := a.ruleTabs()
	if len(rules) != 1 || !rules[0].scratch || a.Tabs() != 1 || a.buf != nil {
		t.Fatalf("after the close: %d rules, %d tabs (status %q)", len(rules), a.Tabs(), a.Status())
	}
	h := rules[0]
	if h.wiz.draft == nil || h.wiz.draft.Name != name || h.scratchText != text || !strings.HasSuffix(h.ruleFrom, " (closed)") {
		t.Fatalf("the kept rule: %q from %q\n%s", h.scratchName, h.ruleFrom, h.scratchText)
	}
	if a.wizTab() != h {
		t.Error("the Wizard does not show the kept rule")
	}
	// On the Rules page the list's cursor stays on the rule that was
	// kept, whatever else is in progress.
	pressDrain(a, "ctrl+n")
	settle(a)
	pressDrain(a, "esc", "[", "R")
	if a.lib.dr.prog != h {
		t.Fatalf("[ R did not come back to the kept rule (status %q)", a.Status())
	}
	pressDrain(a, "W")
	if _, ok := a.Panel(PanelCenter).view().(*wizview.View); !ok || !hasLine(plain(a), "● "+name) || !hasLine(plain(a), "CART · no sample open") {
		t.Errorf("W with no sample does not show the rules in progress (status %q):\n%s", a.Status(), strings.Join(plain(a), "\n"))
	}
}
