package xrefs

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the searched lists hold the references whose row has every
// word; a list with none of them loses its heading, and the notes that
// count what is not listed are left out.
func TestSearch(t *testing.T) {
	st := state()
	v := New(func() State { return st })
	tk := theme.Resolve(theme.MonoTheme())
	draw := func() string { return ansi.Strip(v.Render(views.Context{W: 110, H: 12, Focused: true, Tokens: tk})) }
	draw()
	if _, ok := any(v).(views.Searcher); !ok {
		t.Fatal("the Xrefs view is no views.Searcher")
	}
	v.SetFilter("IMPORT call", true)
	out := draw()
	if c := v.SearchCount(); c.Shown != 1 || c.Total != 3 {
		t.Errorf("import call: %+v", c)
	}
	if !strings.Contains(out, "── xrefs from fn entry (1) ──") || !strings.Contains(out, "VirtualAlloc iat") ||
		strings.Contains(out, "── xrefs to") || strings.Contains(out, "… 4 more") || strings.Contains(out, "rip lea") {
		t.Errorf("import call:\n%s", out)
	}
	// The cursor's reference is still numbered To then From.
	if n, ok := v.CursorXref(); !ok || n != 2 {
		t.Errorf("import call: the cursor is on reference %d (%v), want 2", n, ok)
	}
	v.SetFilter("0x140003020", true) // an address
	if out = draw(); !strings.Contains(out, "table ptr") || strings.Contains(out, "xrefs from") {
		t.Errorf("an address:\n%s", out)
	}
	v.SetFilter("zzz", true)
	if out = draw(); !strings.Contains(out, views.NothingFound) {
		t.Errorf("zzz:\n%s", out)
	}
	v.SetFilter("", false)
	if out = draw(); !strings.Contains(out, "… 4 more") || !strings.Contains(out, "── xrefs to") || !strings.Contains(out, "── xrefs from") {
		t.Errorf("cleared:\n%s", out)
	}
}
