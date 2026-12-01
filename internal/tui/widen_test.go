package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui/views/common"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
	"staticbench/testdata/gen"
)

// TestNearMissDoneWhen.
// The malware corpus holds two build lines of the same code: the same
// strings and function, two import tables. A selection that is one line
// gives a cluster rule with that line's imphash as a condition;
// its corpus test matches the line and leaves the other line's builds
// as near-misses, and the wizard says so and offers the two ways out:
// w + puts the near-misses in the selection and opens the Common view,
// and w l takes the imphash out, after which the rule matches both
// lines and no goodware. The corpora are ingested and analyzed by the
// real pipeline and tested by the real tester over the real YARA-X.
func TestNearMissDoneWhen(t *testing.T) {
	const n = 5
	c := gen.Cluster(n, 6<<10, 4<<10, 21)
	w, ids := newWorld(t, worldSpec{
		groups: []worldGroup{{"drift", append(slices.Clone(c.Members[1:]), c.Line2...)}, {"other", c.Other}}, good: c.Good,
		rule:  fmt.Sprintf("rule SB_Drift { strings: $a = %q wide condition: is_pe and $a }\n", c.Wide),
		chaff: c.GoodChaff,
	})
	w.c, w.drift, w.other, w.good = c, ids["drift"], ids["other"], ids[""]
	line1, line2 := w.drift[:n-1], w.drift[n-1:]
	if len(line2) != len(c.Line2) {
		t.Fatalf("%d builds of the second line in the corpus, want %d", len(line2), len(c.Line2))
	}
	h := w.app(t, c.Members[0])
	a := h.a
	tab := a.sampleTab

	// One build line: the pivot on its imphash, every row, the finder.
	imphash := featureWith(t, a, "feature:pe.imphash=").Key
	runQueued(a, "pivot.open", Args{Key: imphash})
	pressDrain(a, "a")
	runQueued(a, "finder.open", Args{})
	finderDone(t, h)
	f := &tab.fnd
	if f.err != nil || f.res == nil || f.res.N != n {
		t.Fatalf("finder: %v %+v", f.err, f.res)
	}
	var fn *finder.Item
	codeLo, codeHi := c.CodeAt[0], c.CodeAt[0]+int64(len(c.Code))
	for i := range f.rows {
		it := &f.rows[i]
		if it.Kind != finder.KindGram || it.Cover != n {
			continue
		}
		if _, sp, ok := a.finderLocate(tab, it); ok && sp.Offset >= codeLo && sp.Offset+sp.Length <= codeHi {
			fn = it
			break
		}
	}
	if fn == nil {
		t.Fatal("no n-gram of the planted function among the rows")
	}
	a.focus = PanelCenter
	for _, id := range []string{"s:" + c.String, fn.ID, imphash} {
		i, _ := commonRow(f.rows, id)
		if i < 0 {
			t.Fatalf("no row %s", id)
		}
		runQueued(a, "view.top", Args{})
		for range i {
			pressDrain(a, "j")
		}
		pressDrain(a, "space")
	}
	pressDrain(a, "c")
	if len(a.CartItems()) != 3 {
		t.Fatalf("%d cart items after c (%q)", len(a.CartItems()), a.Status())
	}

	lintDone := func() {
		t.Helper()
		waitFor(t, h, "the wizard's lint", func() bool {
			d, _, _ := a.Wizard()
			return d != nil && a.wiz.linted && !a.wiz.linting && a.wiz.lintVer == a.wiz.ver
		})
	}
	test := func() *ruletest.RuleReport {
		t.Helper()
		_, r, _ := a.Wizard()
		pressDrain(a, "T")
		waitFor(t, h, "the rule test", func() bool {
			rep, running := a.TestReport()
			return rep != nil && !running && rep.Corpus && !a.wizTestState(tab).Stale
		})
		rep, _ := a.TestReport()
		rr := rep.Rule(r.Name)
		if rr == nil {
			t.Fatalf("no report for %s (%q)", r.Name, a.Status())
		}
		return rr
	}
	runQueued(a, "wizard.open", Args{})
	lintDone()
	d, r, lint := a.Wizard()
	if d.Template != wizard.FinderCluster || !lint.Compiles || !strings.Contains(r.Cond, "pe.imphash() ==") || !strings.Contains(r.Cond, "all of ($s1, $h1)") {
		t.Fatalf("template %s, compiles %v:\n%s", d.Template, lint.Compiles, r.Text)
	}
	// Before a test there is nothing to act on, and the commands say so.
	if ok, why := a.Can("wizard.widen", Args{}); ok || why != noOverfit {
		t.Errorf("wizard.widen before a test: %v %q", ok, why)
	}
	if strings.Contains(ansi.Strip(a.Render()), "add them to the selection") {
		t.Error("the widen chip is drawn before any test")
	}

	// --- the test: the line matches, the other line is near ---
	rr := test()
	m := rr.Metrics
	if m.TPFiles != len(line1) || m.FPFiles != 0 || m.NearMisses[scan.PhaseMal] != len(line2) || m.NearMisses[scan.PhaseGood] != 0 {
		t.Fatalf("TP %d, FP %d, near-misses %v; want the line's %d, 0, and the other line's %d", m.TPFiles, m.FPFiles, m.NearMisses, len(line1), len(line2))
	}
	oneColumn(a)
	a.Render()
	if !a.WizardView().SelectHit(wizview.HitTP) {
		t.Fatal("no TP row to put the cursor on")
	}
	frame := ansi.Strip(a.Render())
	for _, want := range []string{
		"3 malware near-misses, 4 matches: this may be one build line of several",
		"[w + add them to the selection]", "[w l leave out imphash]",
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("the wizard lacks %q:\n%s", want, frame)
		}
	}
	for _, id := range []CommandID{"wizard.widen", "wizard.loosen"} {
		if ok, why := a.Can(id, Args{}); !ok {
			t.Errorf("%s cannot run after the test: %s", id, why)
		}
	}

	// --- w +: the near-misses join the selection, the finder lists it ---
	before := len(tab.members())
	pressDrain(a, "w", "+")
	if got := len(tab.members()); got != before+len(line2) {
		t.Fatalf("%d samples selected after w +, want %d + %d (%q)", got, before, len(line2), a.Status())
	}
	for _, id := range line2 {
		if !tab.isPicked(id) {
			t.Errorf("near-miss %x is not in the selection", id[:4])
		}
	}
	if _, ok := a.panels[PanelCenter].view().(*common.View); !ok {
		t.Errorf("the Common view is not showing after w + (%q)", a.Status())
	}
	finderDone(t, h)
	if f.res == nil || f.res.N != n+len(line2) {
		t.Fatalf("the finder ran over %d samples, want %d", f.res.N, n+len(line2))
	}
	// The wider cluster still shares the string; the imphash is one
	// line's now.
	if _, it := commonRow(f.rows, "s:"+c.String); it == nil || it.Cover != n+len(line2) {
		t.Errorf("the shared string over the wider cluster: %+v", it)
	}
	if _, it := commonRow(f.rows, imphash); it != nil && it.Cover != n {
		t.Errorf("the imphash covers %d of the wider cluster, want the first line's %d", it.Cover, n)
	}
	// Again: nothing new to add.
	runQueued(a, "wizard.open", Args{})
	lintDone()
	pressDrain(a, "w", "+")
	if got := len(tab.members()); got != before+len(line2) {
		t.Errorf("w + again: %d selected, want the same %d", got, before+len(line2))
	}

	// --- w l: the imphash leaves the rule, which then matches both lines ---
	runQueued(a, "wizard.open", Args{})
	lintDone()
	if st := a.wizTestState(tab); st.Stale {
		t.Fatal("widening the selection made the test stale: the rule did not change")
	}
	// The chip, by a click.
	a.WizardView().SelectHit(wizview.HitTP)
	if !clickWizChip(a, "[w l leave out imphash]") {
		t.Fatalf("no [w l …] chip to click:\n%s", ansi.Strip(a.Render()))
	}
	lintDone()
	_, r, lint = a.Wizard()
	if strings.Contains(r.Cond, "imphash") || !lint.Compiles {
		t.Fatalf("after w l (%q):\n%s", a.Status(), r.Text)
	}
	if !strings.Contains(a.Status(), "imphash left out of the rule") {
		t.Errorf("status %q", a.Status())
	}
	if st := a.wizTestState(tab); !st.Stale {
		t.Error("the test is not stale after the rule changed")
	}
	if strings.Contains(ansi.Strip(a.Render()), "add them to the selection") {
		t.Error("the hint of a stale test is still drawn")
	}
	rr = test()
	m = rr.Metrics
	if m.TPFiles != len(w.drift) || m.FPFiles != 0 || m.NearMisses[scan.PhaseMal] != 0 {
		t.Errorf("without the imphash: TP %d, FP %d, near-misses %v; want both lines' %d, no goodware, none near", m.TPFiles, m.FPFiles, m.NearMisses, len(w.drift))
	}
	var tp []evidence.BufferID
	for _, x := range rr.TP {
		tp = append(tp, x.SHA256)
	}
	for _, id := range line2 {
		if !slices.Contains(tp, id) {
			t.Errorf("the second line's %x is not matched", id[:4])
		}
	}
	if o, _ := wizview.Overfit(a.wizViewState(tab)); o != nil {
		t.Errorf("the hint stands after a test with no near-miss: %+v", o)
	}
	if ok, _ := a.Can("wizard.loosen", Args{}); ok {
		t.Error("wizard.loosen can run with nothing to act on")
	}
}

// clickWizChip clicks the chip with the given text in the wizard view.
func clickWizChip(a *App, text string) bool {
	lines := strings.Split(ansi.Strip(a.Render()), "\n")
	for y, l := range lines {
		i := strings.Index(l, text)
		if i < 0 {
			continue
		}
		x := ansi.StringWidth(l[:i]) + 2
		clickDrain(a, x, y, tea.MouseLeft)
		return true
	}
	return false
}
