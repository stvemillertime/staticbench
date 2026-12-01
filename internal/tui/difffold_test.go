package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/samplediff"
	"staticbench/internal/tui/views"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/testdata/gen"
)

// TestDiffFoldDoneWhen:
// the diff of two builds whose code was recompiled lists the changes
// of the code itself, with the hundreds of operands that only moved
// folded into one line, and ] d steps through those changes and not
// through every moved address. The corpora are ingested and analyzed by
// the real pipeline.
func TestDiffFoldDoneWhen(t *testing.T) {
	c := gen.Recompiled(5)
	good := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(0x800, 77)), gen.Imports("KERNEL32.dll", "VirtualAlloc"))
	w, ids := newWorld(t, worldSpec{
		groups: []worldGroup{{"rec", [][]byte{c.B}}}, good: [][]byte{good},
		rule:  "rule SB_Rec { strings: $a = \"sbrecompiled: both builds have this\" condition: is_pe and $a }\n",
		chaff: "This program requires a newer version of the runtime.",
	})
	b := ids["rec"][0]
	h := w.app(t, c.A)
	a := h.a
	tab := a.sampleTab
	runQueued(a, "pivot.open", Args{Key: featureWith(t, a, "feature:sb.pe.rich.hash=").Key})
	if id, ok := tab.pivotView.CursorSample(); !ok || id != b {
		t.Fatal("the pivot's cursor is not on build B")
	}
	pressDrain(a, "d")
	res := diffDone(t, h)
	v := tab.dif.view

	// .text: 309 changes, 300 of them operands that moved and one the
	// fill at its end that the insertion pushed out.
	ti := -1
	for i := range res.Sections {
		if res.Sections[i].Name == ".text" {
			ti = i
		}
	}
	if ti < 0 {
		t.Fatal("no .text line")
	}
	text := &res.Sections[ti]
	small, larger := samplediff.Mix(text.Ops)
	if small != c.Small || larger != c.Larger || !diffview.Split(text) {
		t.Fatalf(".text: %d small and %d larger changes, split %v; want %d and %d, split", small, larger, diffview.Split(text), c.Small, c.Larger)
	}
	onText := func() {
		t.Helper()
		a.focus = PanelCenter
		if a.panels[PanelCenter].view() != views.View(v) {
			pressDrain(a, "d") // back to the diff that is showing
		}
		if a.panels[PanelCenter].view() != views.View(v) {
			t.Fatalf("the Diff view is not showing (%q)", a.Status())
		}
		runQueued(a, "view.top", Args{})
		for range v.Lines() {
			if cur, ok := v.At(); ok && cur.Section != nil && cur.Index == ti && cur.Op < 0 {
				return
			}
			pressDrain(a, "j")
		}
		t.Fatal("no .text line to stand on")
	}
	a.focus = PanelCenter
	onText()
	frame := ansi.Strip(a.Render())
	if want := fmt.Sprintf("309 changes (%d where the code changed)", c.Larger); !strings.Contains(frame, want) {
		t.Fatalf("the section line lacks %q:\n%s", want, frame)
	}
	before := v.Lines()

	// Unfolded: the moved addresses in one line, then the eight changes
	// of the code.
	pressDrain(a, "space")
	if got := v.Lines() - before; got != 1+c.Larger {
		t.Fatalf("unfolding .text added %d lines, want the small changes' line and %d larger changes", got, c.Larger)
	}
	frame = ansi.Strip(a.Render())
	for _, want := range []string{
		fmt.Sprintf("▸ %d addresses and relative targets that moved: the instructions are the same in both", c.Small),
		fmt.Sprintf("%#x+0 ", text.A.Offset+int64(c.InsertAt)), fmt.Sprintf("%#x+24 ", text.A.Offset+int64(c.ReplaceAt)),
	} {
		if !strings.Contains(frame, want) {
			t.Errorf("the unfolded section lacks %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "more changes") {
		t.Errorf("a split section with eight changes of the code says there are more:\n%s", frame)
	}

	// ] d from the top of the file: the insertion, the replaced run,
	// and every other change of the code, never one
	// of the 300 moved operands.
	var big []int64
	for i := range text.Ops {
		if !text.Ops[i].Small() {
			big = append(big, text.Ops[i].AOff)
		}
	}
	a.jumpHex(0, 1)
	var stops []int64
	over := 0 // the moved addresses the status lines say were stepped over
	for range c.Larger {
		pressDrain(a, "]", "d")
		stops = append(stops, int64(tab.hexView.Cursor()))
		if _, tail, ok := strings.Cut(a.Status(), " · "); ok {
			if i := strings.LastIndex(tail, " · "); i >= 0 {
				var n int
				if _, err := fmt.Sscanf(tail[i:], " · %d moved address", &n); err == nil {
					over += n
				}
			}
		}
		if cur, ok := v.At(); !ok || cur.Op < 0 || cur.Section.Ops[cur.Op].Small() {
			t.Errorf("] d left the Diff cursor on %+v (status %q)", cur, a.Status())
		}
	}
	ins, rep := text.A.Offset+int64(c.InsertAt), text.A.Offset+int64(c.ReplaceAt)
	if len(big) != c.Larger || big[0] != ins || big[1] != rep {
		t.Fatalf("the larger changes are at %#x, want the insertion at %#x and the replaced run at %#x", big, ins, rep)
	}
	if !slices.Equal(stops, big) {
		t.Errorf("] d stopped at %#x, want %#x in turn", stops, big)
	}
	// Every moved address before the last change of the code was
	// stepped over on the way to it.
	passed := 0
	for i := range text.Ops {
		if text.Ops[i].Small() && text.Ops[i].AOff < big[len(big)-1] {
			passed++
		}
	}
	if over != passed || passed == 0 || !strings.Contains(a.Status(), "moved addresses stepped over") {
		t.Errorf("the status lines count %d moved addresses stepped over, want %d (the last: %q)", over, passed, a.Status())
	}
	// Among the stops are the inverted branches and the changed
	// constants: one byte each, which by size were moved addresses.
	for _, at := range slices.Concat(c.FlipAt, c.ConstAt) {
		if !slices.Contains(stops, text.A.Offset+int64(at)) {
			t.Errorf("] d did not stop at the one-byte change of the code at %#x (stops %#x)", at, stops)
		}
	}
	pressDrain(a, "[", "d")
	if got := int64(tab.hexView.Cursor()); got != big[len(big)-2] {
		t.Errorf("[ d stopped at %#x, want %#x", got, big[len(big)-2])
	}

	// The small changes' line unfolds into them (the first 256), and
	// then ] d steps through them too.
	a.focus = PanelCenter
	onText()
	pressDrain(a, "j")
	if cur, ok := v.At(); !ok || cur.Op >= 0 || v.SmallOpen(ti) {
		t.Fatalf("the line under .text is not the folded small changes: %+v", cur)
	}
	lines := v.Lines()
	pressDrain(a, "space")
	if got := v.Lines() - lines; !v.SmallOpen(ti) || got != 256+1 {
		t.Fatalf("unfolding the small changes added %d lines, want 256 and a line for the 44 more", got)
	}
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, fmt.Sprintf("▾ %d addresses and relative targets that moved", c.Small)) {
		t.Errorf("the small changes' line is not drawn open:\n%s", frame)
	}
	a.jumpHex(rep, 1)
	pressDrain(a, "]", "d")
	first := text.A.Offset + int64(c.FirstSmall)
	if got := int64(tab.hexView.Cursor()); got != first {
		t.Errorf("with the small changes listed ] d stopped at %#x, want the first moved operand at %#x", got, first)
	}
	if cur, ok := v.At(); !ok || cur.Op < 0 || !cur.Section.Ops[cur.Op].Small() {
		t.Errorf("the Diff cursor is not on that change: %+v", cur)
	}
	// Space on a small change folds them again and stands on their line.
	pressDrain(a, "d") // back from Hex to the diff, the cursor where ] d left it
	pressDrain(a, "space")
	if cur, _ := v.At(); v.SmallOpen(ti) || cur.Op >= 0 || v.Lines() != lines {
		t.Errorf("folding from a small change: open %v, cursor %+v, %d lines (want %d)", v.SmallOpen(ti), cur, v.Lines(), lines)
	}
	// A change that is folded away is found on the line it is folded into.
	k := -1
	for i := range text.Ops {
		if text.Ops[i].Small() {
			k = i
			break
		}
	}
	v.Unfold(ti, k)
	pressDrain(a, "space")
	if !v.SmallOpen(ti) {
		t.Error("Unfold on a folded small change did not stand on the small changes' line")
	}
}

// A section with few changes lists them all, as before.
func TestDiffFoldSmallSection(t *testing.T) {
	c := gen.Builds(11)
	res := diffFixture(t, c)
	st := diffview.State{Res: res, Rev: 1, Open: true, PrevDone: true}
	v := diffview.New(func() diffview.State { return st })
	n := v.Lines()
	for i := range res.Sections {
		s := &res.Sections[i]
		if diffview.Split(s) {
			t.Errorf("%s with %d changes is split", s.Name, len(s.Ops))
		}
		if len(s.Ops) == 0 {
			continue
		}
		v.Unfold(i, 0)
		if got := v.Lines() - n; got != len(s.Ops) {
			t.Errorf("%s: unfolding added %d lines, want its %d changes", s.Name, got, len(s.Ops))
		}
		if cur, ok := v.At(); !ok || cur.Op != 0 {
			t.Errorf("%s: cursor %+v", s.Name, cur)
		}
		v.Fold(&views.Point{}) // no line at the origin: nothing folds
		n = v.Lines()
	}
}
