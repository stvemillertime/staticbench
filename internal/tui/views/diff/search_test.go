package diff

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/samplediff"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the searched diff lists the summary's lines, the sections
// and the rows that hold every word, each under its group's heading; a
// group with none of them has no heading, a folded group is open while
// the search is set and folded again after.
func TestSearch(t *testing.T) {
	res := &samplediff.Result{
		Summary: []samplediff.Fact{{Label: "size", Text: "both 7,168 bytes"}, {Label: "imports", Text: "1 only in A"}},
		Sections: []samplediff.Section{
			{Name: ".text", Where: samplediff.Changed, Funcs: []samplediff.Func{{Name: "sub_140001220", Where: samplediff.Changed}}},
			{Name: ".rdata", Where: samplediff.Both},
		},
		Rows: []samplediff.Row{
			{Group: samplediff.GroupImport, Where: samplediff.OnlyA, Text: "KERNEL32.dll!CreateMutexW", AOff: -1, BOff: -1},
			{Group: samplediff.GroupImport, Where: samplediff.Both, Text: "KERNEL32.dll!Sleep", AOff: -1, BOff: -1},
			{Group: samplediff.GroupString, Where: samplediff.OnlyB, Text: "http://203.0.113.7/gate", AOff: -1, BOff: 0x44f, BLen: 23},
		},
	}
	st := State{Res: res, Rev: 1, A: "a (this)", B: "b", Open: true, PrevDone: true}
	v := New(func() State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	draw := func() string { return ansi.Strip(v.Render(views.Context{W: 120, H: 30, Focused: true, Tokens: tk})) }
	all := draw()
	lines := v.Lines()
	if _, ok := any(v).(views.Searcher); !ok {
		t.Fatal("the Diff view is no views.Searcher")
	}
	for _, c := range []struct {
		q         string
		n         int
		has, lack []string
	}{
		{"MUTEX", 1, []string{"CreateMutexW"}, []string{"Sleep", "SUMMARY", "SECTIONS", ".rdata", "203.0.113.7"}},
		{"kernel32", 2, []string{"CreateMutexW", "Sleep"}, []string{"SECTIONS", "203.0.113.7"}},
		{"sub_140001220", 1, []string{".text"}, []string{".rdata", "Sleep"}}, // a section by a function of it
		{"rdata", 1, []string{".rdata"}, []string{"CreateMutexW"}},
		{"7,168 size", 1, []string{"both 7,168 bytes"}, []string{"1 only in A", "SECTIONS"}},
	} {
		v.SetFilter(c.q, true)
		out := draw()
		if got := v.SearchCount(); got.Shown != c.n || got.Total != 7 {
			t.Errorf("%q: %+v\n%s", c.q, got, out)
		}
		for _, w := range c.has {
			if !strings.Contains(out, w) {
				t.Errorf("%q lacks %q:\n%s", c.q, w, out)
			}
		}
		for _, w := range c.lack {
			if strings.Contains(out, w) {
				t.Errorf("%q has %q:\n%s", c.q, w, out)
			}
		}
	}
	v.SetFilter("zzz", true)
	if out := draw(); v.Lines() != 0 || !strings.Contains(out, views.NothingFound) {
		t.Errorf("zzz:\n%s", out)
	}
	v.SetFilter("", false)
	if out := draw(); v.Lines() != lines || out != all {
		t.Errorf("cleared: %d lines of %d:\n%s", v.Lines(), lines, out)
	}

	// A folded group is open while it is searched, and folded after.
	v.fold[int(samplediff.GroupImport)+1], v.dirty = true, true
	if out := draw(); strings.Contains(out, "CreateMutexW") {
		t.Fatalf("the imports are not folded:\n%s", out)
	}
	v.SetFilter("mutex", true)
	if out := draw(); !strings.Contains(out, "CreateMutexW") {
		t.Errorf("a folded group, searched:\n%s", out)
	}
	v.SetFilter("", false)
	if out := draw(); strings.Contains(out, "CreateMutexW") {
		t.Errorf("the fold after the search:\n%s", out)
	}
}
