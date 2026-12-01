package common

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/finder"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the list holds the rows whose kind and name have every
// word, and a marked row the search hides stays marked.
func TestSearch(t *testing.T) {
	st := State{Rev: 1, N: 3, Rows: []finder.Item{
		{Kind: finder.KindString, ID: "s:Global\\{4F1C}", Text: "Global\\{4F1C}", Cover: 3},
		{Kind: finder.KindRule, ID: "yara:prod/SB_Loader", Key: "yara:prod/SB_Loader", Cover: 3},
		{Kind: finder.KindFeature, ID: "feature:pe.imphash=abc", Key: "feature:pe.imphash=abc", Cover: 2},
	}}
	v := New(func() State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	draw := func() string { return ansi.Strip(v.Render(views.Context{W: 100, H: 12, Focused: true, Tokens: tk})) }
	draw()
	if _, ok := any(v).(views.Searcher); !ok {
		t.Fatal("the Common view is no views.Searcher")
	}
	v.ToggleMark(nil) // the first row
	marked := v.Marked()
	if len(marked) != 1 {
		t.Fatalf("marked %v", marked)
	}
	v.SetFilter("LOADER rule", true)
	if out := draw(); v.Rows() != 1 || !strings.Contains(out, "SB_Loader") || strings.Contains(out, "imphash") {
		t.Errorf("loader rule: %d rows\n%s", v.Rows(), out)
	}
	if c := v.SearchCount(); c.Shown != 1 || c.Total != 3 {
		t.Errorf("loader rule: %+v", c)
	}
	if got := v.Marked(); len(got) != 1 || got[0].ID != marked[0].ID {
		t.Errorf("the marked row the search hides: %v", got)
	}
	// "a" marks the rows listed, then unmarks them: the hidden mark stays.
	if n := v.MarkAll(); n != 2 {
		t.Errorf("mark all of a search: %d marked", n)
	}
	if n := v.MarkAll(); n != 1 {
		t.Errorf("unmark all of a search: %d marked", n)
	}
	v.SetFilter("zzz", true)
	if out := draw(); v.Rows() != 0 || !strings.Contains(out, views.NothingFound) {
		t.Errorf("zzz:\n%s", out)
	}
	v.SetFilter("", false)
	draw()
	if got := v.Marked(); v.Rows() != 3 || len(got) != 1 {
		t.Errorf("cleared: %d rows, marked %v", v.Rows(), got)
	}
}
