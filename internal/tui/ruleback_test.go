package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/views/ruletext"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard/wizhome"
)

// TestRuleTestOpenBack (item 10):
// a hit of a rule's test opens, with Enter in place and with O in a tab
// of its own, and the rule with no sample stays in progress either way;
// Back returns to the sample the rule was tested from, and the toolbar's
// Wizard there shows the rule (that sample's cart being empty), lit.
func TestRuleTestOpenBack(t *testing.T) {
	for _, key := range []string{"enter", "O"} {
		t.Run(key, func(t *testing.T) {
			a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
			withCases(t, a)
			a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
			fp := &fakeProber{}
			a.probes.init(fp)
			// The TP file is in the store, so it can be opened.
			store := t.TempDir()
			data := secondSample()
			d := digestsOf(t, data)
			if err := os.WriteFile(filepath.Join(store, d.SHA256.String()), data, 0o400); err != nil {
				t.Fatal(err)
			}
			a.samplePath = func(id evidence.BufferID) string { return filepath.Join(store, id.String()) }
			a.wizTester = &fakeTester{fp: fp, tp: d.SHA256}

			tabs := a.Tabs()
			drain(a, a.Run("rule.new", Args{}))
			settle(a)
			rule := a.wizTab()
			if !rule.scratch || rule.wiz.draft == nil || a.Tabs() != tabs {
				t.Fatalf("no rule in progress, or a tab for it: %d tabs (status %q)", a.Tabs(), a.Status())
			}
			pressDrain(a, "esc", "T")
			settle(a)
			a.WizardView().SelectHit(wizview.HitTP)
			pressDrain(a, key)
			settle(a)
			if a.buf == nil || a.buf.ID != d.SHA256 {
				t.Fatalf("%s on the TP did not open it (status %q)", key, a.Status())
			}
			if !slices.Contains(a.ruleTabs(), rule) || rule.wiz.draft == nil {
				t.Fatalf("%s on the TP: the rule is no longer in progress (status %q)", key, a.Status())
			}
			pressDrain(a, "ctrl+o")
			settle(a)
			if a.buf == nil || a.buf.ID == d.SHA256 {
				t.Fatalf("Back did not return to the first sample (status %q)", a.Status())
			}
			// The toolbar's Rules shows the page with the rule still under
			// the list's cursor; W gives the rule the keys.
			clickTool(t, a, "Rules")
			settle(a)
			if a.wizTab() != rule || a.lib.dr.prog != rule {
				t.Fatalf("the toolbar's Rules does not show the rule (status %q)", a.Status())
			}
			pressDrain(a, "W")
			settle(a)
			if _, ok := a.Panel(PanelCenter).view().(*wizview.View); !ok || a.wizTab() != rule {
				t.Fatalf("W does not give the rule the keys (status %q)", a.Status())
			}
			a.Render()
			if b := toolBt(t, a, "Rules"); !b.Active {
				t.Error("the Rules page is not lit")
			}
		})
	}
}

// TestRuleEditMouseClear: a drag over the rule text being typed selects
// in the editor (not the screen copy), ctrl+x cuts it and ctrl+z puts it
// back; rule.clear makes a rule tab's text the blank rule, and a sample's
// Wizard's the rule its cart generates, each undone with ctrl+z.
func TestRuleEditMouseClear(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	a.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	drain(a, a.Run("rule.new", Args{}))
	settle(a)
	if a.textEdit == nil {
		t.Fatalf("not typing in the new rule (status %q)", a.Status())
	}
	a.Render()
	// The rows of rule lines 1 and 3 on the screen.
	lines := plain(a)
	row := func(prefix string) int {
		for y, l := range lines {
			if i := strings.Index(l, prefix); i >= 0 {
				return y
			}
		}
		t.Fatalf("no %q on the screen:\n%s", prefix, strings.Join(lines, "\n"))
		return 0
	}
	y1, y3 := row("  1  rule NEW_Rule_1"), row("  3  ")
	cr, _ := a.layout.Rect(PanelCenter)
	x := cr.X + 1 + ruletext.Gutter
	a.Update(tea.MouseClickMsg{X: x + 5, Y: y1, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: x + 2, Y: y3, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: x + 2, Y: y3, Button: tea.MouseLeft})
	ed := a.textEdit.ed
	if a.tsel != nil || !ed.HasSelection() {
		t.Fatalf("the drag: screen selection %v, editor selection %q", a.tsel != nil, ed.Selection())
	}
	if sel := ed.Selection(); !strings.HasPrefix(sel, "NEW_Rule_1\n{\n") {
		t.Fatalf("the drag selected %q", sel)
	}
	before := ed.Value()
	pressDrain(a, "ctrl+x")
	if ed.Value() == before || !strings.HasPrefix(a.Status(), "cut") || len(a.copied) != 3 {
		t.Fatalf("ctrl+x: %q (copied %q)", a.Status(), a.copied)
	}
	pressDrain(a, "ctrl+z")
	if ed.Value() != before {
		t.Fatalf("ctrl+z after the cut:\n%s", ed.Value())
	}

	// rule.clear in a rule tab: the blank rule, and ctrl+z.
	pasteDrain(a, "// more\n")
	typed := ed.Value()
	drain(a, a.Run("rule.clear", Args{}))
	if !strings.Contains(ed.Value(), `"replace this text"`) || strings.Contains(ed.Value(), "// more") ||
		!strings.Contains(a.Status(), "ctrl+z") {
		t.Fatalf("clear in a rule tab: %q\n%s", a.Status(), ed.Value())
	}
	pressDrain(a, "ctrl+z")
	if ed.Value() != typed {
		t.Fatalf("ctrl+z after clear:\n%s", ed.Value())
	}
	pressDrain(a, "esc")

	// rule.clear in a sample's Wizard: the rule from the cart.
	b := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, b)
	b.wizHome = &wizhome.Home{Rulesets: t.TempDir(), Author: "sm"}
	wizardCart(t, b)
	pressDrain(b, "W")
	_, gen, _ := b.Wizard()
	drain(b, b.Run("wizard.text", Args{}))
	pasteDrain(b, "junk ")
	if d, _, _ := b.Wizard(); d.Hand == "" {
		t.Fatal("typing did not make the text the rule")
	}
	pressDrain(b, "w", "X") // typed: w X is text while typing
	drain(b, b.Run("rule.clear", Args{}))
	d, _, _ := b.Wizard()
	r := d.Clone().Sync()
	if d.Hand != "" || r.Text != gen.Text || !strings.Contains(b.Status(), "generated from the cart") {
		t.Fatalf("clear in the Wizard: hand %v, %q\n%s", d.Hand != "", b.Status(), r.Text)
	}
	pressDrain(b, "ctrl+z")
	if d, _, _ := b.Wizard(); !strings.Contains(d.Hand, "junk wX") {
		t.Fatalf("ctrl+z after the Wizard's clear:\n%s", d.Hand)
	}
}
