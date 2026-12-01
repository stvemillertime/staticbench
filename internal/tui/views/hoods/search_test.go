package hoods

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the list holds the functions whose row has every word
// (the name, the address, where the bounds came from, the reasons), a
// group row by its name, and a .NET assembly's methods by theirs.
func TestSearch(t *testing.T) {
	st := State{Ver: 1, Total: 40, Rows: []Row{
		{Func: views.FuncRef{VA: 0x140001000, Label: "entry"}, Boundary: ".pdata", Score: 9, Why: "VirtualAlloc, 2 rare strings"},
		{Func: views.FuncRef{VA: 0x140002340, Label: "sub_140002340"}, Boundary: ".pdata", Score: 4, Why: "CreateMutexW"},
		{Func: views.FuncRef{Group: "C runtime"}, Members: 30},
	}}
	v := New(func() State { return st }, func(views.FuncRef) []Member { return nil })
	tk := theme.Resolve(theme.MonoTheme())
	draw := func() string { return ansi.Strip(v.Render(views.Context{W: 100, H: 14, Focused: true, Tokens: tk})) }
	draw()
	if _, ok := any(v).(views.Searcher); !ok {
		t.Fatal("the Functions view is no views.Searcher")
	}
	for _, c := range []struct {
		q    string
		n    int
		want string
	}{
		{"MUTEX", 1, "sub_140002340"},  // the reasons, in any case
		{"0x140001000", 1, "entry"},    // the address
		{"pdata virtual", 1, "entry"},  // two words, two columns
		{"runtime", 1, "C runtime"},    // a group row
		{".pdata", 2, "sub_140002340"}, // both
	} {
		v.SetFilter(c.q, true)
		out := draw()
		if got := v.SearchCount(); got.Shown != c.n || got.Total != 3 || !strings.Contains(out, c.want) {
			t.Errorf("%q: %+v\n%s", c.q, got, out)
		}
	}
	v.SetFilter("zzz", true)
	if out := draw(); v.Rows() != 0 || !strings.Contains(out, views.NothingFound) {
		t.Errorf("zzz:\n%s", out)
	}
	v.SetFilter("", false)
	if v.Rows() != 3 {
		t.Errorf("cleared: %d rows", v.Rows())
	}

	// A .NET assembly's methods.
	st = State{Ver: 2, IL: []ILRow{{Name: "App.Program::Main", Kind: "fat", Off: 0x250}, {Name: "App.Native::Beep", Kind: "pinvoke", Off: -1, Note: "kernel32.dll!Beep"}}}
	v.SetFilter("kernel32", true)
	if out := draw(); v.SearchCount().Shown != 1 || !strings.Contains(out, "Native::Beep") || strings.Contains(out, "Program::Main") {
		t.Errorf("IL, kernel32: %+v\n%s", v.SearchCount(), out)
	}
	v.SetFilter("zzz", true)
	if out := draw(); !strings.Contains(out, views.NothingFound) {
		t.Errorf("IL, zzz:\n%s", out)
	}
}
