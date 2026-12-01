package tui

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/index"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/placeholder"
)

// TestCompareStrip: the strip parts the COMPARE
// group from the views before it with the heavier separator, and writes
// "compare" after it while every full name still fits. The word is the
// first thing a narrower strip drops.
func TestCompareStrip(t *testing.T) {
	var vs []views.View
	for _, n := range []string{"Hex", "Dis", "Xrefs", "Common", "Diff"} {
		vs = append(vs, placeholder.New(n, ""))
	}
	p := &Panel{ID: PanelCenter, Base: len(vs), Views: vs}
	const full = "Hex │ Dis │ Xrefs │ Common │ Diff" // 33 columns
	for _, c := range []struct {
		room      int
		sep, lead string
	}{
		{60, tabSep, "compare "},
		{41, tabSep, "compare "},
		{40, tabSep, ""}, // the word goes before any name is shortened
		{33, tabSep, ""},
		{32, tabSepTight, ""},
	} {
		labels, sep, first, last, group, lead := tabStrip(p, p.shown(), c.room)
		if sep != c.sep || lead != c.lead || group != 3 || first != 0 || last != len(vs)-1 {
			t.Errorf("room %d: sep %q lead %q group %d (%d–%d), want sep %q lead %q group 3", c.room, sep, lead, group, first, last, c.sep, c.lead)
		}
		if got := strings.Join(labels, tabSep); got != full {
			t.Errorf("room %d: labels %q", c.room, got)
		}
	}
	// A plugin's tab named like one of the group is not the group's.
	q := &Panel{ID: PanelCenter, Base: 1, Views: []views.View{vs[0], placeholder.New("Common", "")}}
	if _, _, _, _, group, lead := tabStrip(q, q.shown(), 60); group != -1 || lead != "" {
		t.Errorf("an opened view named Common starts a group: %d %q", group, lead)
	}

	// On screen: the heavy line and the word at 160 columns, the heavy
	// line alone at 98, and both are explained.
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	r, _ := a.layout.Rect(PanelCenter)
	if edge := plain(a)[r.Y]; !strings.Contains(edge, "Xrefs ┃ compare Common │ Diff") {
		t.Errorf("160 columns: %q", edge)
	}
	for _, what := range []string{"compare", "┃ compare"} {
		if _, text := hoverOn(t, a, what, r.Y); !strings.Contains(text, "compare group") {
			t.Errorf("hover on %q: %q", what, text)
		}
	}
	b := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	rb, _ := b.layout.Rect(PanelCenter)
	if edge := plain(b)[rb.Y]; !strings.Contains(edge, "Xr┃Com") || strings.Contains(edge, "compare") {
		t.Errorf("98 columns: %q", edge)
	}
}

// TestCompareKeys: the number row follows the strip, so the group is 7
// and 8, the last of the eight views (9 is a view plugin's tab), and Strings' shorter-minimum key moved off - to _.
func TestCompareKeys(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	p := a.Panel(PanelCenter)
	for key, want := range map[string]string{"5": "Dis", "6": "Xrefs", "7": "Common", "8": "Diff", "1": "Hex"} {
		pressDrain(a, key)
		if got := p.view().Name(); got != want {
			t.Errorf("%s shows %s, want %s", key, got, want)
		}
	}
	for key, want := range map[string]CommandID{"9": "view.select", "_": "strs.minlen", "+": "strs.minlen"} {
		found := false
		for _, c := range a.Registry().All() {
			for _, b := range c.Bindings {
				if slices.Contains(b.Keys, key) {
					found = found || c.ID == want
					if c.ID != want {
						t.Errorf("%s is bound to %s too", key, c.ID)
					}
				}
			}
		}
		if !found {
			t.Errorf("%s is not bound to %s", key, want)
		}
	}
}

// TestCompareBar: Common and Diff have the bar as their first row and no
// other view has it. Its Pivot gives the pivot list of the Inspector
// pane the keys, its names switch the view, its count is the selection
// ticked in the list, and its buttons run finder.open, diff.open and
// marks.clear, greyed by Can with the reason.
func TestCompareBar(t *testing.T) {
	pw := compareWorld(t, 160, 48)
	a := pw.a
	p := a.Panel(PanelCenter)
	r, _ := a.layout.Rect(PanelCenter)
	row := func() string {
		a.Render()
		return string([]rune(plain(a)[r.Y+a.compareRow(PanelCenter)])[r.X+1 : r.X+r.W-1])
	}
	plainTop := a.bodyTop(PanelCenter)
	for i, v := range p.Views {
		a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
		a.Render()
		on := slices.Contains(compareNames, v.Name())
		if got := a.hasCompareBar(PanelCenter); got != on {
			t.Errorf("%s: bar %v, want %v", v.Name(), got, on)
		}
		if got := a.bodyTop(PanelCenter) - plainTop; (got == 1) != on {
			t.Errorf("%s: the body starts %d rows lower", v.Name(), got)
		}
		if on && !strings.HasPrefix(row(), "Pivot ▸ Common ▸ Diff   0 picked · [common] [diff] [clear]") {
			t.Errorf("%s: bar %q", v.Name(), row())
		}
	}
	// A page has no bar.
	runQueued(a, "library.open", Args{})
	if a.hasCompareBar(PanelCenter) {
		t.Error("the Rules page has the compare bar")
	}
	runQueued(a, "analysis.open", Args{})

	cell := func(what string) (int, int) {
		t.Helper()
		l := row()
		i := strings.Index(l, what)
		if i < 0 {
			t.Fatalf("no %q in the bar %q", what, l)
		}
		return r.X + 1 + len([]rune(l[:i])), r.Y + a.compareRow(PanelCenter)
	}
	common := func() {
		t.Helper()
		a.focus = PanelCenter
		runQueued(a, "view.select", Args{Panel: PanelCenter, View: slices.IndexFunc(p.Views, func(v views.View) bool { return v.Name() == "Common" }) + 1})
		a.Render()
	}
	// The pivot list is pinned on the key the three samples share.
	runQueued(a, "pivot.open", Args{Key: compareKey})
	if !onPivotList(a) {
		t.Fatalf("pivot.open: focus %s (%q)", a.focus, a.Status())
	}
	common()
	for _, name := range []string{"Diff", "Common"} {
		x, y := cell(name)
		clickDrain(a, x, y, tea.MouseLeft)
		if got := p.view().Name(); got != name || a.focus != PanelCenter {
			t.Errorf("a click on %s in the bar shows %s (focus %s)", name, got, a.focus)
		}
	}
	// Pivot is the list they are fed from: a click gives it the keys.
	x, y := cell("Pivot")
	clickDrain(a, x, y, tea.MouseLeft)
	if !onPivotList(a) || p.view().Name() != "Common" {
		t.Errorf("a click on Pivot in the bar: focus %s, center %s", a.focus, p.view().Name())
	}
	common()

	// Nothing picked: [clear] is greyed with its reason, and a click
	// says it. [diff] has the row under the pinned list's cursor.
	if got := a.CompareBar(); !slices.Equal(got, []string{"Pivot", "Common", "Diff", "[common]", "[diff]", "·[clear]"}) {
		t.Errorf("bar targets with nothing picked: %v", got)
	}
	x, y = cell("[clear]")
	clickDrain(a, x, y, tea.MouseLeft)
	if !strings.Contains(a.Status(), "clear: no sample is picked") {
		t.Errorf("a click on the greyed [clear]: %q", a.Status())
	}
	// By its cell: the Evidence panel's filter row is on this screen row
	// and has a [clear] of its own, left of the bar's.
	a.tip = nil
	a.Update(tea.MouseMotionMsg{X: x, Y: y})
	a.Render()
	if _, text := a.Tip(); !strings.Contains(text, "Not available now: no sample is picked") || !strings.Contains(text, "g V") {
		t.Errorf("hover on the greyed [clear]: %q", text)
	}
	for what, want := range map[string]string{"picked": "selection Common and Diff read", "▸": "order they are usually used", "Common": "picked samples share", "Pivot": "pivot list in the Inspector pane"} {
		if _, text := hoverOn(t, a, what, y); !strings.Contains(text, want) {
			t.Errorf("hover on %q in the bar: %q", what, text)
		}
	}

	// Explain (F1) lists the bar's words with the view's own.
	pressDrain(a, "f1")
	// Its lines, not the screen: the list is longer than 48 rows.
	if _, lines := a.Explain(); !strings.Contains(strings.Join(lines, "\n"), "Empties the selection") {
		t.Errorf("Explain on Common has no bar words:\n%s", strings.Join(lines, "\n"))
	}
	pressDrain(a, "esc")

	// Tick three in the list: the count follows in the bar.
	tab := a.sampleTab
	a.focusPivot()
	pressDrain(a, "a")
	common()
	n := len(tab.fnd.order)
	if n != 3 || !strings.Contains(row(), "3 picked") {
		t.Fatalf("after a: %d picked, bar %q", n, row())
	}
	// Three and this sample are not a pair: [diff] is greyed, with why.
	if got := a.CompareBar(); !slices.Contains(got, "·[diff]") || !slices.Contains(got, "[clear]") {
		t.Errorf("bar targets with three picked: %v", got)
	}
	if _, text := hoverOn(t, a, "[diff]", y); !strings.Contains(text, "a diff takes two samples") {
		t.Errorf("hover on the greyed [diff]: %q", text)
	}
	x, y = cell("[common]")
	clickDrain(a, x, y, tea.MouseLeft)
	if p.view().Name() != "Common" || !tab.fnd.on || !strings.Contains(row(), "3 picked") {
		t.Errorf("[common]: view %s, finder on %v, bar %q", p.view().Name(), tab.fnd.on, row())
	}
	// [clear] empties the selection.
	x, y = cell("[clear]")
	clickDrain(a, x, y, tea.MouseLeft)
	if len(tab.fnd.order) != 0 || len(tab.members()) != 1 || !strings.Contains(a.Status(), "3 samples unpicked") || !strings.Contains(row(), "0 picked") {
		t.Errorf("[clear]: %d picked, status %q, bar %q", len(tab.fnd.order), a.Status(), row())
	}

	// The keyboard's clear is g V in the list or a compare view; the
	// palette's is marks.clear. With one picked, [diff] and d diff the
	// pair.
	a.focusPivot()
	pressDrain(a, "space")
	if len(tab.fnd.order) != 1 {
		t.Fatalf("space in the list picked %d", len(tab.fnd.order))
	}
	common()
	if got := a.CompareBar(); slices.Contains(got, "·[diff]") {
		t.Errorf("one picked and this sample: [diff] is greyed: %v", got)
	}
	a.focusPivot()
	pressDrain(a, "g", "V")
	if len(tab.fnd.order) != 0 {
		t.Errorf("g V in the list left %d picked: %q", len(tab.fnd.order), a.Status())
	}
	if ok, why := a.Can("marks.clear", Args{Panel: PanelInspector}); ok || !strings.Contains(why, "no row is marked") {
		t.Errorf("marks.clear with nothing picked or marked: %v %q", ok, why)
	}
	// Outside the list and the group g V keeps its old meaning: it does
	// not touch the selection.
	pressDrain(a, "space")
	a.focus = PanelCenter
	pressDrain(a, "1")
	if ok, _ := a.Can("marks.clear", Args{Panel: PanelCenter}); ok {
		t.Error("marks.clear applies in Hex with a sample picked")
	}
	if len(tab.fnd.order) != 1 {
		t.Errorf("the selection changed outside the group: %d", len(tab.fnd.order))
	}
}

// TestCompareBarNarrow: at 98 columns the bar is its short form, with
// every name and button still a target.
func TestCompareBarNarrow(t *testing.T) {
	pw := compareWorld(t, 98, 22)
	a := pw.a
	runQueued(a, "finder.open", Args{})
	a.focus = PanelCenter
	a.Render()
	r, _ := a.layout.Rect(PanelCenter)
	row := string([]rune(plain(a)[r.Y+a.compareRow(PanelCenter)])[r.X+1 : r.X+r.W-1])
	if !strings.HasPrefix(row, "Piv▸Common▸Diff [common][diff][clear]") {
		t.Errorf("bar %q", row)
	}
	if got := a.CompareBar(); len(got) != 6 {
		t.Errorf("targets %v", got)
	}
	// A panel too short for the row and the view's own has no bar.
	b := compareWorld(t, 98, 9).a
	runQueued(b, "finder.open", Args{})
	b.Render()
	if rb, _ := b.layout.Rect(PanelCenter); rb.H < 7 && b.hasCompareBar(PanelCenter) {
		t.Errorf("a %d-row panel draws the bar", rb.H)
	}
}

// TestCompareMenu: COMPARE is a group of every menu's right column,
// between GO and RULE, and holds what the object menus had scattered.
func TestCompareMenu(t *testing.T) {
	pw := compareWorld(t, 160, 60)
	a := pw.a
	r, _ := a.layout.Rect(PanelEvidence)
	a.Update(tea.MouseClickMsg{X: r.X + 3, Y: lineWith(a, "SB_Loader"), Button: tea.MouseRight})
	a.Render()
	var group []string
	last := groupObject
	var order []int
	for _, it := range a.MenuItems() {
		if it.Group != last {
			order, last = append(order, it.Group), it.Group
		}
		if it.Group == groupCompare {
			group = append(group, it.Title+" "+it.Key)
		}
	}
	if !slices.Equal(order, []int{groupGo, groupCompare, groupRule, groupPanel}) {
		t.Errorf("group order %v", order)
	}
	want := []string{"Pivot (who else has this) p", "Common (commonality finder) g M",
		"Diff two samples d", "Diff: both → Common g =", "Empty the sample selection g V"}
	if !slices.Equal(group, want) {
		t.Errorf("COMPARE holds %q", group)
	}
	if !strings.Contains(strings.Join(plain(a), "\n"), "COMPARE") {
		t.Error("no COMPARE heading in the menu")
	}
	// Greyed by Can, with the reason: no diff yet, nothing picked.
	for title, why := range map[string]string{"Diff: both → Common": "no diff yet", "Empty the sample selection": "no sample is picked"} {
		if it := menuIt(t, a, title); !it.Off || !strings.Contains(it.Why, why) {
			t.Errorf("%s: %+v", title, it)
		}
	}
	// No object menu keeps a row of its own for them.
	for obj, specs := range menuTable {
		for _, sp := range specs {
			switch {
			case sp.Command == "finder.open", sp.Command == "diff.common",
				sp.Command == "pivot.open" && sp.Title == "Pivot":
				t.Errorf("object %v still has %q", obj, sp.Title)
			}
		}
	}
	// The item runs.
	it := menuIt(t, a, "Common (commonality finder)")
	clickDrain(a, it.X, it.Y, tea.MouseLeft)
	if got := a.Panel(PanelCenter).view().Name(); got != "Common" {
		t.Errorf("the menu's Common shows %s", got)
	}
}

// compareKey is the key compareWorld's three samples share.
const compareKey = "feature:test.near=1"

// compareWorld is the pivot world with three more corpus samples under
// compareKey: a goodware file and two malware files.
func compareWorld(t testing.TB, w, h int) *pivotWorld {
	t.Helper()
	pw := newPivotWorld(t, w, h)
	tl := digestsOf(t, fixtureSample()).TLSH
	var rows []index.PivotRow
	for i, good := range []bool{true, false, false} {
		corpora := []string{"malware"}
		if good {
			corpora = []string{"goodware"}
		}
		rows = append(rows, index.PivotRow{SHA256: sha256.Sum256([]byte{byte(i), 'n'}), Size: 2048, Format: "pe",
			TLSH: tl, Built: 1_690_000_000, Mal: !good, Good: good, Corpora: corpora})
	}
	pw.db.res[compareKey] = index.PivotResult{Total: len(rows), Rows: rows}
	return pw
}
