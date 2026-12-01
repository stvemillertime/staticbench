package structure

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the searched tree lists the rows that hold every word,
// each under its parents, which are drawn unfolded whatever their fold;
// under a row that holds it the row's own fold decides; and the folds
// are as they were when the search is cleared.
func TestSearch(t *testing.T) {
	text := &Node{Label: ".text", Cells: []string{"r-x", "6.21"}}
	rdata := &Node{Label: ".rdata", Cells: []string{"r--", "4.10"}}
	sections := &Node{Label: "sections", Open: true, Children: []*Node{text, rdata}}
	machine := &Node{Label: "machine", Cells: []string{"x86-64"}}
	stamp := &Node{Label: "timestamp", Detail: "2019-03-02"}
	headers := &Node{Label: "headers", Children: []*Node{machine, stamp}} // folded
	root := &Node{Label: "PE32+", Open: true, Children: []*Node{headers, sections}}
	v := New(func() *session.Store { return nil }, false)
	v.SetTree(root, "")
	labels := func() (out []string) {
		for _, fr := range v.flat {
			out = append(out, fr.n.Label)
		}
		return out
	}
	before := labels()
	if !slices.Equal(before, []string{"PE32+", "headers", "sections", ".text", ".rdata"}) {
		t.Fatalf("the tree: %v", before)
	}
	if _, ok := any(v).(views.Searcher); !ok {
		t.Fatal("the Structures view is no views.Searcher")
	}

	// A row in a folded branch: its parents are drawn, the fold is not
	// changed. A cell is searched, in any case.
	v.SetFilter("X86", true)
	if got := labels(); !slices.Equal(got, []string{"PE32+", "headers", "machine"}) || headers.Open {
		t.Errorf("x86: %v (headers open %v)", got, headers.Open)
	}
	if c := v.SearchCount(); c.Shown != 1 || c.Total != 7 {
		t.Errorf("x86: count %+v", c)
	}
	if v.cursorNode() == nil {
		t.Error("x86: no row under the cursor")
	}
	// Two words, in the label and the detail.
	v.SetFilter("2019 time", true)
	if got := labels(); !slices.Equal(got, []string{"PE32+", "headers", "timestamp"}) {
		t.Errorf("2019 time: %v", got)
	}
	// A branch that holds it: its own fold decides what is under it.
	v.SetFilter("sections", true)
	if got := labels(); !slices.Equal(got, []string{"PE32+", "sections", ".text", ".rdata"}) {
		t.Errorf("sections (unfolded): %v", got)
	}
	v.SetFilter("headers", true)
	if got := labels(); !slices.Equal(got, []string{"PE32+", "headers"}) {
		t.Errorf("headers (folded): %v", got)
	}
	// Nothing holds it.
	v.SetFilter("zzz", true)
	tk := theme.Resolve(theme.MonoTheme())
	if out := ansi.Strip(v.Render(views.Context{W: 60, H: 10, Tokens: tk})); len(v.flat) != 0 || !strings.Contains(out, views.NothingFound) {
		t.Errorf("zzz: %v\n%s", labels(), out)
	}
	// Cleared: the tree and its folds as they were.
	v.SetFilter("", false)
	if got := labels(); !slices.Equal(got, before) || headers.Open || !sections.Open {
		t.Errorf("cleared: %v", got)
	}
}
