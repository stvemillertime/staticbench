package tui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/index"
	"staticbench/internal/samplediff"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/common"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/tui/views/pivot"
	"staticbench/testdata/gen"
)

// diffWorld is a home for gen.Builds: build B and a build of another
// seed (which has A's imports, so A's imphash) in a labeled malware
// corpus, and one goodware file that imports what both builds import.
// Build A is what the tests open; no corpus holds it.
type diffWorld struct {
	*clusterWorld
	c     gen.BuildsInfo
	b     evidence.BufferID // build B
	other evidence.BufferID // the other seed's build A
}

func newDiffWorld(t *testing.T) *diffWorld {
	t.Helper()
	c := gen.Builds(11)
	good := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(0x800, 77)),
		gen.Section(".rdata", gen.Strings([]string{"sbgood: nothing to see here"}, nil).Data), gen.Imports("KERNEL32.dll", "VirtualAlloc"))
	w, ids := newWorld(t, worldSpec{
		groups: []worldGroup{{"builds", [][]byte{c.B, gen.Builds(12).A}}}, good: [][]byte{good},
		rule:  fmt.Sprintf("rule SB_Builds { strings: $a = %q condition: is_pe and $a }\n", c.Kept),
		chaff: "This program requires a newer version of the runtime.",
	})
	return &diffWorld{clusterWorld: w, c: c, b: ids["builds"][0], other: ids["builds"][1]}
}

// diffDone waits for the active tab's diff and its prevalence.
func diffDone(t *testing.T, h *recipeHarness) *samplediff.Result {
	t.Helper()
	waitFor(t, h, "the diff", func() bool {
		d := &h.a.dif
		return d.set && d.done && !d.running && (d.res != nil && d.prevOK || d.err != nil)
	})
	if err := h.a.dif.err; err != nil {
		t.Fatalf("diff: %v", err)
	}
	return h.a.dif.res
}

func diffRow(r *samplediff.Result, g samplediff.Group, text string) *samplediff.Row {
	for i := range r.Rows {
		if r.Rows[i].Group == g && r.Rows[i].Text == text {
			return &r.Rows[i]
		}
	}
	return nil
}

// diffCursorOn moves the Diff view's cursor to the first line whose
// screen text holds s.
func diffCursorOn(t *testing.T, a *App, s string) diffview.Cursor {
	t.Helper()
	v := a.dif.view
	v.Top()
	for i := 0; i < v.Lines(); i++ {
		if strings.Contains(v.CursorText(), s) {
			c, _ := v.At()
			a.Render()
			return c
		}
		v.Move(0, 1)
	}
	t.Fatalf("no Diff line with %q:\n%s", s, ansi.Strip(a.Render()))
	return diffview.Cursor{}
}

// TestDiffDoneWhen:
// two builds of a generated PE show the changed section
// ranges highlighted, imphash a → b as a value diff, and the "both"
// column lands in the finder. The corpora were ingested and analyzed by
// the real pipeline, and the finder's goodware scan is the real YARA-X
// scan.
func TestDiffDoneWhen(t *testing.T) {
	w := newDiffWorld(t)
	h := w.app(t, w.c.A)
	a := h.a
	if !a.Settled() {
		t.Fatal("not settled")
	}
	tab := a.sampleTab
	c := w.c

	// Before a pair is named, d says what it needs.
	if ok, why := a.Can("diff.open", Args{}); ok || !strings.Contains(why, "two samples") {
		t.Errorf("d with nothing selected: %v %q", ok, why)
	}
	if ok, why := a.Can("diff.step", Args{}); ok || !strings.Contains(why, "no diff yet") {
		t.Errorf("] d with no diff: %v %q", ok, why)
	}

	// --- d on a pivot row: this sample and the row under the cursor ---
	rich := featureWith(t, a, "feature:sb.pe.rich.hash=").Key
	runQueued(a, "pivot.open", Args{Key: rich})
	if r := a.pivotResult(tab); r.Err != nil || len(r.Res.Rows) != 2 {
		t.Fatalf("pivot on the Rich hash: %d rows (%v), want the two corpus builds", len(r.Res.Rows), r.Err)
	}
	for i := 0; i < 3; i++ {
		if id, ok := tab.pivotView.CursorSample(); ok && id == w.b {
			break
		}
		pressDrain(a, "j")
	}
	if id, _ := tab.pivotView.CursorSample(); id != w.b {
		t.Fatal("the cursor is not on build B's row")
	}
	a.Update(keyMsg("g"))
	a.Update(keyMsg("m"))
	if _, items := a.MenuOpen(); !slices.Contains(items, "Diff two samples") {
		t.Errorf("the sample row's menu: %v", items)
	}
	a.Update(keyMsg("esc"))
	pressDrain(a, "d")
	if a.panels[PanelCenter].view() != views.View(tab.dif.view) || tab.dif.view == nil {
		t.Fatalf("d did not open the Diff view (%s)", a.Status())
	}
	r := diffDone(t, h)
	if r.A != a.buf.ID || r.B != w.b || !tab.diffOpen() {
		t.Fatalf("diff of %s and %s, want the open sample and build B", pivot.ShortHash(r.A), pivot.ShortHash(r.B))
	}
	if len(tab.members()) != 1 {
		t.Errorf("d on a row changed the selection: %d members", len(tab.members()))
	}

	// --- sections aligned by name and TLSH, the changed ranges ---
	sa, _ := c.LayA.Section(".text")
	sb, _ := c.LayB.Section(".text")
	var text, same, renamed, drift, loneA, loneB *samplediff.Section
	for i := range r.Sections {
		switch s := &r.Sections[i]; s.Name {
		case ".text":
			text = s
		case c.Same:
			same = s
		case c.RenamedA:
			renamed = s
		case c.DriftA:
			drift = s
		case c.LoneA:
			loneA = s
		case c.LoneB:
			loneB = s
		}
	}
	if text == nil || same == nil || renamed == nil || drift == nil || loneA == nil || loneB == nil {
		t.Fatalf("sections: %+v", r.Sections)
	}
	if text.Where != samplediff.Changed || len(text.Ops) != len(c.TextChanges) {
		t.Fatalf(".text: %s with %d changes, want %d", text.Where, len(text.Ops), len(c.TextChanges))
	}
	for i, ch := range c.TextChanges {
		o := text.Ops[i]
		if o.AOff != sa.Offset+int64(ch[0]) || o.ALen != int64(ch[1]) || o.BOff != sb.Offset+int64(ch[0]) || o.BLen != int64(ch[1]) {
			t.Errorf(".text change %d: %+v, want %#x+%d", i, o, sa.Offset+int64(ch[0]), ch[1])
		}
	}
	if same.Where != samplediff.Both || renamed.Where != samplediff.Both || renamed.By != "sha256" || renamed.NameB != c.RenamedB ||
		drift.Where != samplediff.Changed || drift.By != "tlsh" || drift.NameB != c.DriftB ||
		loneA.Where != samplediff.OnlyA || loneB.Where != samplediff.OnlyB {
		t.Errorf("alignment: same %s, renamed %s by %s, drift %s by %s, lone %s / %s", same.Where, renamed.Where, renamed.By, drift.Where, drift.By, loneA.Where, loneB.Where)
	}
	frame := ansi.Strip(a.Render())
	for _, want := range []string{"diff  A " + pivot.ShortHash(a.buf.ID) + " (this)  ↔  B " + pivot.ShortHash(w.b) + "  · tlsh ",
		"SECTIONS", "~ ▸ .text", "3 changes · 28 bytes", "= ", "identical", c.RenamedA + " → " + c.RenamedB, "paired by sha256",
		c.DriftA + " → " + c.DriftB, "paired by tlsh", "A   " + c.LoneA, "VALUES", "[both → finder]", "all ", "A only ", "B only ", "both ", "changed "} {
		if !strings.Contains(frame, want) {
			t.Errorf("the Diff view lacks %q:\n%s", want, frame)
		}
	}

	// --- imphash a → b as a value diff, with each side's prevalence ---
	imp := diffRow(r, samplediff.GroupValue, "pe.imphash")
	mine := featureWith(t, a, "feature:pe.imphash=")
	if imp == nil || imp.Where != samplediff.Changed || imp.Key != mine.Key || imp.KeyB == imp.Key || !strings.HasPrefix(imp.KeyB, "feature:pe.imphash=") {
		t.Fatalf("the imphash row: %+v", imp)
	}
	if want := "pe.imphash  " + diffview.Short(imp.ValA) + " → " + diffview.Short(imp.ValB); !strings.Contains(frame, want) {
		t.Errorf("no %q on screen:\n%s", want, frame)
	}
	prev := tab.dif.prev
	for key, want := range map[string][2]int{
		imp.Key:                              {1, 0}, // the other seed's build has A's imports
		imp.KeyB:                             {1, 0}, // build B
		"feature:pe.imports=" + c.ImportBoth: {2, 1}, // both corpus builds and the goodware file
		"feature:pe.imports=" + c.ImportA:    {1, 0},
		"feature:pe.imports=" + c.ImportB:    {1, 0},
		rich:                                 {2, 0},
	} {
		if p, ok := prev[key]; !ok || p.MalFiles != want[0] || p.GoodFiles != want[1] {
			t.Errorf("prevalence of %s: %+v (known %v), want %d mal / %d good", key, p, ok, want[0], want[1])
		}
	}
	// Set diffs: imports, exports, strings; rules and features both have.
	for _, tc := range []struct {
		g     samplediff.Group
		text  string
		where samplediff.Where
	}{
		{samplediff.GroupImport, "pe.imports = " + c.ImportBoth, samplediff.Both},
		{samplediff.GroupImport, "pe.imports = " + c.ImportA, samplediff.OnlyA},
		{samplediff.GroupImport, "pe.imports = " + c.ImportB, samplediff.OnlyB},
		{samplediff.GroupExport, "pe.export_details.name = " + c.ExportB, samplediff.OnlyB},
		{samplediff.GroupString, c.Kept, samplediff.Both},
		{samplediff.GroupString, c.OnlyA, samplediff.OnlyA},
		{samplediff.GroupString, c.OnlyB, samplediff.OnlyB},
		{samplediff.GroupRule, "prod/SB_Builds", samplediff.Both},
		{samplediff.GroupFeature, "sb.pe.rich.hash = " + strings.TrimPrefix(rich, "feature:sb.pe.rich.hash="), samplediff.Both},
	} {
		if x := diffRow(r, tc.g, tc.text); x == nil || x.Where != tc.where {
			t.Errorf("%s %q: %+v, want %s", tc.g, tc.text, x, tc.where)
		}
	}
	diffCursorOn(t, a, "pe.imports = "+c.ImportBoth)
	if l := ansi.Strip(a.Render()); !strings.Contains(l, "2m 1g") {
		t.Errorf("the import both have has no prevalence badge:\n%s", l)
	}

	// --- the byte diff in Hex: Enter on the section, the ranges
	// highlighted, ] d and [ d ---
	if cur := diffCursorOn(t, a, "~ ▸ .text"); cur.Section != text || cur.Op != -1 {
		t.Fatalf("the cursor is on %+v, want .text", cur)
	}
	pressDrain(a, "enter")
	first := int(sa.Offset) + c.TextChanges[0][0]
	if a.panels[PanelCenter].view() != views.View(a.Hex()) || a.Hex().Cursor() != first {
		t.Fatalf("Enter on .text: Hex cursor %#x (%s), want its first change at %#x", a.Hex().Cursor(), a.Status(), first)
	}
	if !strings.Contains(a.Status(), "change 1/") || !strings.Contains(a.Status(), ".text") || !strings.Contains(a.Status(), " → ") {
		t.Errorf("status %q", a.Status())
	}
	// The Hex view is drawn here, whichever view the center panel shows.
	changed := func(off int) bool {
		a.Hex().Show(int64(off), 1)
		a.Hex().Render(views.Context{W: 100, H: 30, Tokens: a.tk})
		role, ok := a.Hex().Mark(off)
		return ok && role == theme.Changed
	}
	for _, ch := range c.TextChanges {
		lo := int(sa.Offset) + ch[0]
		for off := lo; off < lo+ch[1]; off++ {
			if !changed(off) {
				t.Errorf("byte %#x of a changed range is not highlighted", off)
			}
		}
		if changed(lo-1) || changed(lo+ch[1]) {
			t.Errorf("a byte beside the changed range at %#x is highlighted", lo)
		}
	}
	a.Hex().Show(int64(first), 1)
	pressDrain(a, "]", "d")
	if want := int(sa.Offset) + c.TextChanges[1][0]; a.Hex().Cursor() != want || !strings.Contains(a.Status(), "change 2/") {
		t.Errorf("] d: cursor %#x (%s), want %#x", a.Hex().Cursor(), a.Status(), want)
	}
	pressDrain(a, "[", "d")
	if a.Hex().Cursor() != first {
		t.Errorf("[ d: cursor %#x, want %#x", a.Hex().Cursor(), first)
	}
	// The Hex menu steps too, and Back returns to the Diff view, whose
	// cursor followed onto the range's own line.
	a.Update(keyMsg("g"))
	a.Update(keyMsg("m"))
	if _, items := a.MenuOpen(); !slices.Contains(items, "Next changed range") {
		t.Errorf("the bytes menu: %v", items)
	}
	a.Update(keyMsg("esc"))
	for i := 0; i < 4 && a.panels[PanelCenter].view() != views.View(tab.dif.view); i++ {
		pressDrain(a, "ctrl+o")
	}
	if a.panels[PanelCenter].view() != views.View(tab.dif.view) {
		t.Fatalf("Back did not return to the Diff view (%s)", a.Status())
	}
	if cur, ok := tab.dif.view.At(); !ok || cur.Section != text || cur.Op != 0 {
		t.Errorf("the Diff cursor is on %+v, want .text's first change", cur)
	}
	o := text.Ops[0]
	// The change reads as instructions where its section was read as
	// instructions, and as bytes elsewhere.
	if want := strings.TrimSuffix(diffview.OpText(&o), fmt.Sprintf("  (B %#x+%d)", o.BOff, o.BLen)); !strings.Contains(ansi.Strip(a.Render()), ansi.Truncate(want, 60, "")) {
		t.Errorf("the unfolded section does not list %q:\n%s", want, ansi.Strip(a.Render()))
	}
	// Space folds the section again; d on the Diff view hides and shows
	// the highlights.
	pressDrain(a, "space")
	if cur, _ := tab.dif.view.At(); cur.Section != text || cur.Op != -1 || strings.Contains(ansi.Strip(a.Render()), fmt.Sprintf("%#x+%d  ", o.AOff, o.ALen)) {
		t.Errorf("space on a change did not fold its section: %+v", cur)
	}
	pressDrain(a, "d")
	if changed(first) || !strings.Contains(a.Status(), "no longer highlighted") {
		t.Errorf("d on the Diff view left the ranges highlighted (%s)", a.Status())
	}
	runQueued(a, "view.select", Args{View: slices.Index(a.panels[PanelCenter].Views, views.View(tab.dif.view)) + 1})
	pressDrain(a, "d")
	if !changed(first) {
		t.Errorf("d again did not highlight the ranges (%s)", a.Status())
	}
	runQueued(a, "view.select", Args{View: slices.Index(a.panels[PanelCenter].Views, views.View(tab.dif.view)) + 1})

	// --- the sides: t steps, a click on a chip picks ---
	v := tab.dif.view
	all := v.Lines()
	pressDrain(a, "t")
	if v.Side() != diffview.SideA || v.Lines() >= all || !strings.Contains(a.Status(), "A only") {
		t.Errorf("t: side %s, %d of %d lines (%s)", v.Side(), v.Lines(), all, a.Status())
	}
	if x, y, ok := findCell(a, "changed "); !ok {
		t.Error("no changed chip on screen")
	} else {
		clickDrain(a, x, y, tea.MouseLeft)
		if v.Side() != diffview.SideChanged {
			t.Errorf("a click on the changed chip: side %s", v.Side())
		}
		for _, l := range strings.Split(ansi.Strip(a.Render()), "\n") {
			if strings.Contains(l, "pe.imports = ") {
				t.Errorf("the changed side lists a set row: %q", l)
			}
		}
	}
	if x, y, ok := findCellRightOf(a, PanelEvidence, "all "); ok { // the Diff's chip, not a section's profile
		clickDrain(a, x, y, tea.MouseLeft)
	}
	if v.Side() != diffview.SideAll || v.Lines() != all {
		t.Errorf("a click on all: side %s, %d lines, want %d", v.Side(), v.Lines(), all)
	}

	// --- a row of the open sample: Enter goes to it, p pivots on either
	// side's key, the menu ---
	diffCursorOn(t, a, fmt.Sprintf("%q", c.OnlyA))
	pressDrain(a, "enter")
	if x := diffRow(r, samplediff.GroupString, c.OnlyA); a.panels[PanelCenter].view() != views.View(a.Hex()) || int64(a.Hex().Cursor()) != x.AOff {
		t.Errorf("Enter on A's own string: Hex cursor %#x (%s), want %#x", a.Hex().Cursor(), a.Status(), x.AOff)
	}
	pressDrain(a, "ctrl+o")
	diffCursorOn(t, a, fmt.Sprintf("%q", c.OnlyB))
	pressDrain(a, "enter")
	if a.panels[PanelCenter].view() != views.View(v) || !strings.Contains(a.Status(), "only B has it") {
		t.Errorf("Enter on B's own string: %s", a.Status())
	}
	// A line of the open sample is the evidence it is: c carts it and Y
	// copies its offset. A line only B has is neither.
	before := len(a.cs.kase.Items)
	diffCursorOn(t, a, "pe.imports = "+c.ImportA)
	pressDrain(a, "c")
	if fl := a.cs.kase.Items; len(fl) != before+1 || fl[len(fl)-1].Key != "feature:pe.imports="+c.ImportA {
		t.Errorf("c on A's import: %d items (%s)", len(a.cs.kase.Items), a.Status())
	}
	diffCursorOn(t, a, "pe.imports = "+c.ImportB)
	pressDrain(a, "c")
	if len(a.cs.kase.Items) != before+1 || !strings.Contains(a.Status(), "nothing to add to the cart") {
		t.Errorf("c on B's import: %d items (%s)", len(a.cs.kase.Items), a.Status())
	}
	diffCursorOn(t, a, c.Same)
	pressDrain(a, "Y")
	if sec, _ := c.LayA.Section(c.Same); a.Status() != fmt.Sprintf("copied %#x", sec.Offset) {
		t.Errorf("Y on a section line: %s, want its offset %#x", a.Status(), sec.Offset)
	}
	// A click on a line's badge pivots on its key.
	diffCursorOn(t, a, "pe.imports = "+c.ImportBoth)
	bx, by := -1, -1
	for row, l := range strings.Split(ansi.Strip(a.Render()), "\n") {
		if at := strings.Index(l, "pe.imports = "+c.ImportBoth); at >= 0 {
			if i := strings.LastIndex(l[:at], "2m 1g"); i >= 0 {
				bx, by = len([]rune(l[:i])), row
			}
		}
	}
	if x, y := bx, by; x < 0 {
		t.Error("no badge on screen for the import both have")
	} else {
		clickDrain(a, x, y, tea.MouseLeft)
		_, cmd := a.Update(struct{}{})
		drain(a, cmd)
		if tab.pivotKey != "feature:pe.imports="+c.ImportBoth || !onPivotList(a) {
			t.Errorf("a click on a badge: pivot %q (%s)", tab.pivotKey, a.Status())
		}
		pressDrain(a, "ctrl+o")
	}
	diffCursorOn(t, a, "pe.imports = "+c.ImportB)
	a.Update(keyMsg("g"))
	a.Update(keyMsg("m"))
	_, items := a.MenuOpen()
	for _, want := range []string{"Go to it in this sample", "Next changed range", "Diff: both → Common", "Pivot (who else has this)", "Open the other sample in a new tab",
		"All / A only / B only / both / changed", "Show or hide changed ranges in Hex"} {
		if !slices.Contains(items, want) {
			t.Errorf("the Diff menu lacks %q: %v", want, items)
		}
	}
	a.Update(keyMsg("esc"))
	pressDrain(a, "p")
	_, cmd := a.Update(struct{}{})
	drain(a, cmd)
	if pr := a.pivotResult(tab); tab.pivotKey != "feature:pe.imports="+c.ImportB || len(pr.Res.Rows) != 1 || pr.Res.Rows[0].SHA256 != w.b {
		t.Errorf("p on the import only B has: pivot %q with %d rows (%s)", tab.pivotKey, len(pr.Res.Rows), a.Status())
	}
	pressDrain(a, "ctrl+o")
	if a.panels[PanelCenter].view() != views.View(v) {
		t.Fatalf("Back did not return to the Diff view (%s)", a.Status())
	}

	// --- "both" to the finder: g =, and the chip ---
	pressDrain(a, "g", "=")
	if got := tab.members(); len(got) != 2 || got[0] != a.buf.ID || got[1] != w.b {
		t.Fatalf("g =: the selection is %v, want the diff's two samples", got)
	}
	if _, ok := a.panels[PanelCenter].view().(*common.View); !ok {
		t.Fatalf("g = did not open the Common view (%s)", a.Status())
	}
	finderDone(t, h)
	f := &tab.fnd
	if f.err != nil || f.res == nil || f.res.N != 2 || len(f.rows) == 0 {
		t.Fatalf("the finder over the diff's samples: %v, %d rows", f.err, len(f.rows))
	}
	both := map[string]bool{}
	for i := range r.Rows {
		if x := &r.Rows[i]; x.Where == samplediff.Both {
			both[x.Key], both["s:"+x.Text] = true, true
		}
	}
	strs := 0
	for i := range f.rows {
		it := &f.rows[i]
		switch {
		case it.Kind == finder.KindString:
			strs++
			if !both["s:"+it.Text] {
				t.Errorf("the finder lists string %q, which is not in the diff's both column", it.Text)
			}
		case it.Kind == finder.KindGram:
		case !both[it.Key] && !strings.Contains(it.Key, ".sections."):
			// A section both have is one line of the diff, which stands
			// for its sha256, md5 and TLSH keys.
			t.Errorf("the finder lists key %s, which is not in the diff's both column", it.Key)
		}
		if it.Cover != 2 {
			t.Errorf("finder row %s is in %d of the 2 samples", it.Label(), it.Cover)
		}
	}
	for _, s := range []string{c.Kept, c.KeptWide} {
		if i, _ := commonRow(f.rows, "s:"+s); i < 0 {
			t.Errorf("the string both builds have, %q, is not in the finder", s)
		}
	}
	if i, _ := commonRow(f.rows, rich); i < 0 {
		t.Error("the Rich hash both builds have is not in the finder")
	}
	for _, id := range []string{"s:" + c.OnlyA, "s:" + c.OnlyB, "feature:pe.imports=" + c.ImportA, "feature:pe.imports=" + c.ImportBoth, imp.Key} {
		if i, _ := commonRow(f.rows, id); i >= 0 {
			t.Errorf("%s is in the finder: one build lacks it, or goodware has it", id)
		}
	}
	if strs < 2 {
		t.Errorf("%d string rows in the finder", strs)
	}
	// The chip does the same from a selection that moved on.
	tab.setPick(w.other, true)
	runQueued(a, "view.select", Args{View: slices.Index(a.panels[PanelCenter].Views, views.View(v)) + 1})
	if x, y, ok := findCell(a, "[both → finder]"); !ok {
		t.Error("no [both → finder] chip on screen")
	} else {
		clickDrain(a, x, y, tea.MouseLeft)
		if got := tab.members(); len(got) != 2 || got[1] != w.b {
			t.Errorf("the chip: selection %v", got)
		}
		if _, ok := a.panels[PanelCenter].view().(*common.View); !ok {
			t.Errorf("the chip did not open the Common view (%s)", a.Status())
		}
	}
	finderDone(t, h)

	// --- d with the selection: two samples picked is the same pair, and
	// three are one too many ---
	a.focusPivot()
	rev := tab.dif.rev
	pressDrain(a, "d")
	if a.panels[PanelCenter].view() != views.View(v) || tab.dif.rev != rev || tab.dif.b != w.b {
		t.Errorf("d with this sample and build B selected: rev %d → %d (%s)", rev, tab.dif.rev, a.Status())
	}
	tab.setPick(w.other, true)
	a.focusPivot()
	if _, _, ok, why := a.diffPair(Args{}); !ok || why != "" {
		// A pair is showing, so d stays available; with none it says why.
		t.Errorf("d with three selected and a diff showing: %v %q", ok, why)
	}
	tab.setPick(w.b, false)
	pressDrain(a, "d")
	r2 := diffDone(t, h)
	if r2.B != w.other || tab.dif.rev == rev {
		t.Fatalf("d with the other build selected: diff with %s", pivot.ShortHash(r2.B))
	}
	// Same imports, so the imphash is a row both have, not a value diff.
	if x := diffRow(r2, samplediff.GroupValue, "pe.imphash"); x != nil {
		t.Errorf("two builds with one import list: %+v", x)
	}
	if x := diffRow(r2, samplediff.GroupFeature, "pe.imphash = "+imp.ValA); x == nil || x.Where != samplediff.Both {
		t.Errorf("the imphash both have: %+v", x)
	}

	// --- O opens the other sample in a new tab ---
	pressDrain(a, "O")
	waitFor(t, h, "the other sample's tab", func() bool { return a.Tabs() == 2 && a.buf != nil && a.buf.ID == w.other })
}

// TestDiffView: the view's own lines, folds, sides and chips, without a
// corpus.
func TestDiffView(t *testing.T) {
	c := gen.Builds(11)
	res := diffFixture(t, c)
	st := diffview.State{Res: res, Rev: 1, A: "aaaa…aaaa (this)", B: "bbbb…bbbb good", Open: true, PrevDone: true,
		Prev: map[string]evidence.Prevalence{"feature:pe.imports=" + c.ImportBoth: {MalFiles: 5, GoodFiles: 3}}}
	v := diffview.New(func() diffview.State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	frame := func(w, h int) string {
		return ansi.Strip(v.Render(views.Context{W: w, H: h, Tokens: tk, Focused: true}))
	}
	out := frame(120, 400)
	for _, want := range []string{"diff  A aaaa…aaaa (this)  ↔  B bbbb…bbbb good", "▸▾ SUMMARY", " ▾ SECTIONS", "  size ", "VALUES", "IMPORTS", "EXPORTS", "RESOURCES", "FEATURES", "STRINGS",
		"5m 3g", "pe.imphash  ", fmt.Sprintf("%q", c.Kept), fmt.Sprintf("%q  (wide)", c.KeptWide)} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// A key the index does not hold has a dash for a badge.
	if !strings.Contains(out, "—") {
		t.Error("no dash for a key the index lacks")
	}
	for _, l := range strings.Split(out, "\n") {
		if ansi.StringWidth(l) > 120 {
			t.Errorf("line wider than the view: %q", l)
		}
	}
	// The summary comes first: what the two are to each
	// other, one fact a line, under a title that folds like any group.
	if len(res.Summary) == 0 {
		t.Fatal("the diff has no summary")
	}
	top := 1 + len(res.Summary) // the lines above the SECTIONS title
	if !v.Fold(nil) || !strings.Contains(frame(120, 60), "▸▸ SUMMARY") || strings.Contains(frame(120, 60), "  size ") {
		t.Errorf("fold on the SUMMARY title:\n%s", frame(120, 60))
	}
	v.Fold(nil)
	v.Move(0, top)
	// Folding a group hides its lines; folding it again shows them.
	n := v.Lines()
	if !v.Fold(nil) || v.Lines() >= n || !strings.Contains(frame(120, 60), "▸▸ SECTIONS") {
		t.Errorf("fold on the SECTIONS title: %d of %d lines", v.Lines(), n)
	}
	v.Fold(nil)
	if v.Lines() != n {
		t.Errorf("unfold: %d lines, want %d", v.Lines(), n)
	}
	// An identical section does not unfold; a changed one lists its
	// ranges, and a click on its arrow folds it again.
	for i := range res.Sections {
		v.Top()
		v.Move(0, top+1+i)
		cur, _ := v.At()
		want := len(res.Sections[i].Ops) > 0
		if got := v.Fold(nil); got != want {
			t.Errorf("fold on section %s: %v, want %v", cur.Section.Name, got, want)
		}
		if want {
			if v.Lines() != n+len(res.Sections[i].Ops) {
				t.Errorf("section %s unfolded into %d lines, want %d", cur.Section.Name, v.Lines()-n, len(res.Sections[i].Ops))
			}
			frame(120, 60)
			if z := v.Hit(views.Point{X: 3, Y: 2 + top + 1 + i}); z != views.ZoneFold {
				t.Errorf("the arrow of section %s is zone %d", cur.Section.Name, z)
			}
			v.Fold(&views.Point{X: 3, Y: 2 + top + 1 + i})
			if v.Lines() != n {
				t.Errorf("section %s did not fold again", cur.Section.Name)
			}
		}
	}
	// Each side lists only its own lines, and the chips say how many.
	frame(120, 60)
	for s := diffview.SideA; s <= diffview.SideChanged; s++ {
		v.SetSide(s)
		mark := map[diffview.Side]string{diffview.SideA: "A", diffview.SideB: "B", diffview.SideBoth: "=", diffview.SideChanged: "~"}[s]
		for i, l := range strings.Split(frame(120, 400), "\n")[2:] {
			if r := []rune(l); len(r) > 2 && !strings.Contains(l, "▾") && string(r[1]) != mark {
				t.Errorf("side %s, line %d: %q", s, i, l)
			}
		}
		if p, ok := v.SideAt(views.Point{X: 1, Y: 1}); !ok || p != diffview.SideAll {
			t.Errorf("the first chip is %v %v", p, ok)
		}
	}
	v.CycleSide(1)
	if v.Side() != diffview.SideAll || v.Lines() != n {
		t.Errorf("after the last side: %s, %d lines", v.Side(), v.Lines())
	}
	// Too narrow for the chips: they are left out, not cut.
	if out := frame(30, 20); strings.Contains(out, "[both") || v.FinderAt(views.Point{X: 20, Y: 1}) {
		t.Errorf("a 30-column view draws the finder chip:\n%s", out)
	}
	// The cursor's key and span: only what the open sample has.
	frame(120, 60)
	find := func(text string) {
		t.Helper()
		v.Top()
		for i := 0; i < v.Lines(); i++ {
			if cur, ok := v.At(); ok && cur.Row != nil && cur.Row.Text == text {
				return
			}
			v.Move(0, 1)
		}
		t.Fatalf("no row %q", text)
	}
	find("pe.imports = " + c.ImportA)
	if k, ok := v.InspectKey(); !ok || k != "feature:pe.imports="+c.ImportA {
		t.Errorf("A's import: key %q %v", k, ok)
	}
	find("pe.imports = " + c.ImportB)
	if k, ok := v.InspectKey(); ok {
		t.Errorf("B's import has a key to cart in A: %q", k)
	}
	if k, ok := v.Key(); !ok || k != "feature:pe.imports="+c.ImportB {
		t.Errorf("B's import: pivot key %q %v", k, ok)
	}
	find(c.OnlyB)
	if _, _, ok := v.CursorSpan(); ok {
		t.Error("B's string has a span in A")
	}
	find(c.Kept)
	if off, n, ok := v.CursorSpan(); !ok || string(c.A[off:off+n]) != c.Kept {
		t.Errorf("the string both have: span %#x+%d %v", off, n, ok)
	}
	st.Open = false
	if _, _, ok := v.CursorSpan(); ok {
		t.Error("a diff of two other samples has a span in this one")
	}
	// No result yet.
	st = diffview.State{Empty: "reading the two samples…", A: "a", B: "b", Running: true}
	if out := frame(80, 10); !strings.Contains(out, "reading the two samples…") || v.Lines() != 0 {
		t.Errorf("before the diff lands:\n%s", out)
	}
}

// diffFixture is the diff of gen.Builds' two builds, with the features
// engine's keys.
func diffFixture(t testing.TB, c gen.BuildsInfo) *samplediff.Result {
	t.Helper()
	side := func(data []byte) samplediff.Input {
		in := samplediff.Input{ID: sha256.Sum256(data), Data: data, File: parseObject(data)}
		buf := &evidence.Buffer{ID: in.ID, Data: data, Size: int64(len(data))}
		res, err := engine.Run(context.Background(), adapters.NewFeatures(nil, adapters.FeatureOptions{}), nil, buf, engine.Hints{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range res.Evidence {
			if e.Kind == evidence.KindFeature {
				in.Keys = append(in.Keys, e.Key)
			}
		}
		return in
	}
	res, err := samplediff.Run(context.Background(), side(c.A), side(c.B))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestGoldenDiff: the Diff view over gen.Builds' two builds, as a run
// leaves it, with .text unfolded into its changed ranges.
func TestGoldenDiff(t *testing.T) {
	c := gen.Builds(11)
	res := diffFixture(t, c)
	prev := map[string]evidence.Prevalence{}
	for i, k := range res.AllKeys() {
		if i%3 != 2 { // the index lacks every third key
			prev[k] = evidence.Prevalence{MalFiles: 1 + i%4, GoodFiles: i % 5 / 4, MalTotal: 50_000, GoodTotal: 50_000}
		}
	}
	for _, sz := range goldenSizes {
		a := newEvidenceApp(t, c.A, sz[0], sz[1], nil)
		tab := a.sampleTab
		d := &tab.dif
		if a.buf.ID != res.A {
			t.Fatal("the fixture app's sample is not build A")
		}
		d.a, d.b, d.set, d.marks = res.A, res.B, true, true
		drain(a, a.cmdDiff(Args{}))
		// The run's answer, through applyDiff.
		key := diffKey{a: d.a, b: d.b, gen: a.gen, nkeys: len(tab.indexedKeys()), parsed: tab.file != nil || tab.doc != nil}
		if d.cancel != nil {
			d.cancel()
		}
		d.running, d.runKey = true, key
		a.applyDiff(diffMsg{tab: a.buf.ID, key: key, res: res, prev: prev, prevOK: true,
			rowB: index.PivotRow{ID: 7, SHA256: res.B, Mal: true}})
		if d.res != res || len(d.spans) == 0 {
			t.Fatalf("the diff did not land: %v", d.err)
		}
		a.status = ""
		d.view.Move(0, 1)
		d.view.Fold(nil)
		checkGolden(t, "diff", sz[0], sz[1], a.Render())
	}
}

// TestDiffViewRerun: a newer answer for the same pair keeps the folds
// and the cursor; another pair starts over.
func TestDiffViewRerun(t *testing.T) {
	c := gen.Builds(11)
	res := diffFixture(t, c)
	st := diffview.State{Res: res, A: "a", B: "b", Open: true}
	v := diffview.New(func() diffview.State { return st })
	v.Move(0, 1+len(res.Summary)+1) // past the summary and the SECTIONS title
	if !v.Fold(nil) {
		t.Fatal(".text did not unfold")
	}
	v.Move(0, 2)
	n, at := v.Lines(), v.CursorText()
	again := *res
	st.Res = &again
	if v.Lines() != n || v.CursorText() != at {
		t.Errorf("a re-run of the same pair: %d lines at %q, want %d at %q", v.Lines(), v.CursorText(), n, at)
	}
	other := *res
	other.B[0] ^= 1
	st.Res = &other
	if v.Lines() != n-len(res.Sections[0].Ops) || !strings.Contains(v.CursorText(), "SUMMARY") {
		t.Errorf("another pair: %d lines at %q", v.Lines(), v.CursorText())
	}
}
