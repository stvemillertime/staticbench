package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/samplediff"
	"staticbench/internal/tui/views"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/testdata/gen"
)

// TestDiffReadDoneWhen: the diff of two
// builds of one program says first what they are to each other, and
// lists what changed in the code by function and as instructions: a
// function with another constant reads "mov eax, 0x1111 → mov eax,
// 0x2222", a function only B has lists its first instructions, the
// stack offsets of a function whose frame grew fold into one line, and
// ] d steps over them. The corpora are ingested and analyzed by the
// real pipeline.
func TestDiffReadDoneWhen(t *testing.T) {
	c := gen.Rebuilt(7)
	good := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(0x800, 77)), gen.Imports("KERNEL32.dll", "VirtualAlloc"))
	w, ids := newWorld(t, worldSpec{
		groups: []worldGroup{{"reb", [][]byte{c.B}}}, good: [][]byte{good},
		rule:  "rule SB_Reb { strings: $a = \"sbrebuilt: both builds have this\" condition: is_pe and $a }\n",
		chaff: "This program requires a newer version of the runtime.",
	})
	b := ids["reb"][0]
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
	a.focus = PanelCenter

	// The summary is the first thing on screen.
	frame := ansi.Strip(a.Render())
	for _, want := range []string{"▾ SUMMARY", "  size ", "  code ", ".text: 11 functions changed"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("the diff's first screen lacks %q:\n%s", want, frame)
		}
	}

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
	if !diffview.ByFunc(text) {
		t.Fatalf(".text is not listed by function: %d functions", len(text.Funcs))
	}
	// stand puts the cursor on the first line that ok accepts.
	stand := func(what string, ok func(diffview.Cursor) bool) {
		t.Helper()
		runQueued(a, "view.top", Args{})
		for range v.Lines() {
			if cur, hit := v.At(); hit && ok(cur) {
				return
			}
			pressDrain(a, "j")
		}
		t.Fatalf("no line for %s:\n%s", what, ansi.Strip(a.Render()))
	}
	stand(".text", func(c diffview.Cursor) bool { return c.Section != nil && c.Index == ti && c.Fn == nil && c.Op < 0 })
	before := v.Lines()
	pressDrain(a, "space")
	// Unfolded: the moved addresses in one line, then one line a
	// function.
	if got := v.Lines() - before; got != 1+len(text.Funcs) {
		t.Fatalf("unfolding .text added %d lines, want the moved addresses' line and %d functions", got, len(text.Funcs))
	}

	// A function with another constant: unfolded, its two changes as
	// instructions.
	var konst, frameFn, fresh *samplediff.Func
	for i := range text.Funcs {
		f := &text.Funcs[i]
		frame, other := f.FrameMix()
		switch {
		case f.Where == samplediff.OnlyB:
			fresh = f
		case f.Where == samplediff.Changed && frame == 0 && !f.Moved && konst == nil:
			konst = f
		case f.Where == samplediff.Changed && other == 0:
			frameFn = f
		}
	}
	if konst == nil || frameFn == nil || fresh == nil {
		t.Fatalf("the fixture's functions are not all listed: constant %v, frame %v, new %v", konst != nil, frameFn != nil, fresh != nil)
	}
	stand(konst.Name, func(c diffview.Cursor) bool { return c.Fn == konst && c.Hunk == nil })
	lines := v.Lines()
	pressDrain(a, "space")
	if got := v.Lines() - lines; got != 2 {
		t.Fatalf("unfolding %s added %d lines, want its two changes", konst.Name, got)
	}
	want := fmt.Sprintf("mov eax, %#x → mov eax, %#x", c.OldConst, c.NewConst)
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, want) {
		t.Errorf("the unfolded function does not read %q:\n%s", want, frame)
	}
	// Enter on a change goes to it in Hex.
	pressDrain(a, "j")
	cur, _ := v.At()
	if cur.Hunk == nil {
		t.Fatalf("the line under %s is not one of its changes: %+v", konst.Name, cur)
	}
	pressDrain(a, "enter")
	if got := int64(tab.hexView.Cursor()); got != cur.Hunk.AOff {
		t.Errorf("Enter on a change left the Hex cursor at %#x, want %#x", got, cur.Hunk.AOff)
	}
	pressDrain(a, "d") // back to the diff
	// Space on a change folds its function and stands on it.
	pressDrain(a, "space")
	if cur, _ := v.At(); cur.Fn != konst || cur.Hunk != nil || v.Lines() != lines {
		t.Errorf("space on a change did not fold its function: %+v, %d lines (want %d)", cur, v.Lines(), lines)
	}

	// The function whose frame grew: its shifted stack offsets are one
	// folded line, which Space lists.
	stand(frameFn.Name, func(c diffview.Cursor) bool { return c.Fn == frameFn && c.Hunk == nil })
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, frameFn.Name+"  only its frame changed size") {
		t.Errorf("the function whose frame grew does not say so:\n%s", frame)
	}
	lines = v.Lines()
	pressDrain(a, "space")
	if got := v.Lines() - lines; got != 1 {
		t.Fatalf("unfolding %s added %d lines, want the one line its stack offsets fold into", frameFn.Name, got)
	}
	pressDrain(a, "j")
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, "stack offsets that shifted: the function's frame changed size") {
		t.Errorf("no line for the shifted stack offsets:\n%s", frame)
	}
	pressDrain(a, "space")
	if got := v.Lines() - lines; got != 1+len(frameFn.Hunks) {
		t.Errorf("listing the shifted stack offsets added %d lines, want %d", got-1, len(frameFn.Hunks))
	}
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, "sub rsp, 0x40 → sub rsp, 0x60") {
		t.Errorf("the listed stack offsets do not show the frame's size:\n%s", frame)
	}
	// A click on that line's arrow folds them again.
	shifted, _ := frameFn.FrameMix()
	if x, y, ok := findCell(a, fmt.Sprintf("▾ %d stack offsets", shifted)); !ok {
		t.Errorf("the shifted stack offsets' open arrow is not on screen:\n%s", ansi.Strip(a.Render()))
	} else if clickDrain(a, x, y, 1); v.Lines() != lines+1 {
		t.Errorf("a click on the stack offsets' arrow did not fold them: %d lines, want %d", v.Lines(), lines+1)
	}

	// ] d from the frame function's start does not stop inside it: its
	// changes are all folded stack offsets.
	a.jumpHex(frameFn.A.Offset, 1)
	pressDrain(a, "]", "d")
	if got := int64(tab.hexView.Cursor()); got >= frameFn.A.Offset && got < frameFn.A.End() {
		t.Errorf("] d stopped at %#x, inside the function whose only changes are folded stack offsets (%s)", got, a.Status())
	}
	if !strings.Contains(a.Status(), "stepped over") {
		t.Errorf("the status line does not say what ] d stepped over: %q", a.Status())
	}

	// The function only B has: its first instructions, and Enter says
	// where B has it.
	a.focus = PanelCenter
	if a.panels[PanelCenter].view() != views.View(v) {
		pressDrain(a, "d")
	}
	stand(fresh.Name, func(c diffview.Cursor) bool { return c.Fn == fresh })
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, fresh.Name+"  only B has it: ") {
		t.Errorf("the new function's line does not say only B has it:\n%s", frame)
	}
	pressDrain(a, "space")
	v.Scroll(1) // the search row took a row of the page: the list's last line is one further down
	if frame := ansi.Strip(a.Render()); !strings.Contains(frame, "mov ebx, 0x7") || !strings.Contains(frame, "more instructions") {
		t.Errorf("the new function does not list its first instructions:\n%s", frame)
	}
	pressDrain(a, "enter")
	if !strings.Contains(a.Status(), "only B has "+fresh.Name) {
		t.Errorf("Enter on a function only B has: %q", a.Status())
	}
	// A click on a function's arrow folds it.
	open := v.Lines()
	if x, y, ok := findCell(a, "▾ B "+fresh.Name); !ok {
		t.Error("the new function's open arrow is not on screen")
	} else {
		clickDrain(a, x, y, 1)
		if v.Lines() >= open {
			t.Errorf("a click on the function's arrow did not fold it: %d lines, were %d", v.Lines(), open)
		}
	}
}
