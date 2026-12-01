package xrefs

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

func state() State {
	return State{
		Ver: 1, Subject: `"krnl32.dll" str`,
		To: []Row{
			{Tag: "=", Addr: 0x140001000, Where: "entry +0x0", How: "rip lea", Ins: "lea rcx, [rip+0xff9]"},
			{Tag: "~", Addr: 0x140003020, Where: "strings[3] +0x0", How: "table ptr"},
		},
		ToMore:    4,
		FromTitle: "fn entry",
		From:      []Row{{Tag: "=", Addr: 0x140001007, Where: "VirtualAlloc iat", How: "import call", Ins: "call qword ptr [rip+0x5033]"}},
	}
}

// The view lists the references under their headings, numbers them To
// then From, keeps the cursor off the headings, and never draws a line
// wider than it was given, at any size.
func TestView(t *testing.T) {
	st := state()
	v := New(func() State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	out := ansi.Strip(v.Render(views.Context{W: 110, H: 12, Focused: true, Tokens: tk}))
	for _, want := range []string{
		`xrefs  6 to "krnl32.dll" str · 1 from fn entry`, "address", "instruction",
		`── xrefs to "krnl32.dll" str (6) ──`, "▸= 0x140001000", "lea rcx, [rip+0xff9]", "… 4 more",
		"── xrefs from fn entry (1) ──", "import call", "= exact  ~ pattern",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if n, ok := v.CursorXref(); !ok || n != 0 {
		t.Fatalf("cursor %d %v", n, ok)
	}
	v.Move(0, 1)
	v.Move(0, 1) // over "… 4 more" and the second heading
	if n, _ := v.CursorXref(); n != 2 || v.Rows() != 3 {
		t.Errorf("after two steps: row %d of %d", n, v.Rows())
	}
	v.Move(0, 1)
	if n, _ := v.CursorXref(); n != 2 {
		t.Errorf("past the end: row %d", n)
	}
	v.Top()
	if n, _ := v.CursorXref(); n != 0 {
		t.Errorf("Top: row %d", n)
	}
	v.Bottom()
	if n, _ := v.CursorXref(); n != 2 {
		t.Errorf("Bottom: row %d", n)
	}
	// A heading is not a row to click; a reference is.
	if v.Hit(views.Point{Y: headerRows}) != views.ZoneNone || v.MoveTo(views.Point{Y: headerRows}) {
		t.Error("the heading is clickable")
	}
	if n, ok := v.XrefAt(views.Point{Y: headerRows + 2}); !ok || n != 1 || v.CursorObject() != views.ObjXref {
		t.Errorf("XrefAt: %d %v", n, ok)
	}
	for w := 1; w < 130; w += 7 {
		for h := 1; h < 14; h++ {
			for _, l := range strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: h, Tokens: tk})), "\n") {
				if ansi.StringWidth(l) > w {
					t.Fatalf("%dx%d: line %q is %d wide", w, h, l, ansi.StringWidth(l))
				}
			}
			if n := strings.Count(v.Render(views.Context{W: w, H: h, Tokens: tk}), "\n") + 1; n > h {
				t.Fatalf("%dx%d: %d lines", w, h, n)
			}
		}
	}
	// Nothing listed: the note, or how to list something.
	st = State{Ver: 2, Note: "scanning…"}
	if out := ansi.Strip(v.Render(views.Context{W: 80, H: 10, Tokens: tk})); !strings.Contains(out, "scanning…") {
		t.Errorf("note:\n%s", out)
	}
	st = State{Ver: 3}
	out = ansi.Strip(v.Render(views.Context{W: 120, H: 10, Tokens: tk}))
	if _, ok := v.CursorXref(); ok || !strings.Contains(out, "nothing picked yet") || !strings.Contains(out, "press g x") || v.Where() != "no xrefs" {
		t.Errorf("empty:\n%s", out)
	}
}
