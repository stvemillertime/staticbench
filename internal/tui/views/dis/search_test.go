package dis

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/disasm"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestSearch: the listing keeps its lines; the search finds the ones
// that hold every word, draws their address in the Found role, puts the
// cursor on the first from where the typing began, and steps round the
// ends.
func TestSearch(t *testing.T) {
	// push rbp; mov rbp, rsp; xor eax, eax; nop; xor ecx, ecx; pop rbp; ret
	code := []byte{0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x90, 0x31, 0xc9, 0x5d, 0xc3}
	d, ok := disasm.For("x86_64")
	if !ok {
		t.Fatal("no x86_64 decoder")
	}
	l := disasm.Linear(d, code, nil, 0, int64(len(code)), 0)
	if len(l.Lines) != 7 {
		t.Fatalf("%d lines", len(l.Lines))
	}
	v := New()
	v.SetListing(&l, "test", 0)
	tk := theme.Resolve(theme.Mocha())
	draw := func() string { return v.Render(views.Context{W: 80, H: 12, Focused: true, Tokens: tk}) }
	draw()
	if _, ok := any(v).(views.Finder); !ok {
		t.Fatal("the Dis view is no views.Finder")
	}
	cur := func() string { ln, _ := v.Cursor(); return ln.Text() }

	v.SetFilter("XOR", true)
	out := draw()
	if c := v.SearchCount(); c.Shown != 2 || !c.Found || c.String() != "2 found" {
		t.Errorf("xor: %+v", c)
	}
	if got := len(strings.Split(ansi.Strip(out), "\n")); got != 8 { // the title and every line
		t.Errorf("xor: %d rows drawn: the listing lost lines", got)
	}
	open, _ := tk.SGR(theme.Found)
	if n := strings.Count(out, open); open == "" || n != 1 { // the other match is the cursor's row
		t.Errorf("xor: %d addresses in the Found role", n)
	}
	if got := cur(); got != "xor eax, eax" {
		t.Errorf("typing: the cursor is on %q", got)
	}
	for _, want := range []string{"xor ecx, ecx", "xor eax, eax"} {
		if !v.FindStep(1) || cur() != want {
			t.Errorf("next: %q, want %q", cur(), want)
		}
	}
	if !v.FindStep(-1) || cur() != "xor ecx, ecx" {
		t.Errorf("previous, round the start: %q", cur())
	}
	// Two words; an address.
	v.SetFilter("mov rsp", false)
	if c := v.SearchCount(); c.Shown != 1 {
		t.Errorf("mov rsp: %+v", c)
	}
	v.SetFilter("zzz", false)
	if v.FindStep(1) || v.SearchCount().Shown != 0 {
		t.Error("zzz: a step with nothing found")
	}
	v.SetFilter("", false)
	if out := draw(); strings.Contains(out, open) || v.FindStep(1) {
		t.Error("cleared: still found")
	}

	// Another listing: the search is of it.
	v.SetFilter("ret", false)
	l2 := disasm.Linear(d, code[:4], nil, 0, 4, 0)
	v.SetListing(&l2, "test", 0)
	if c := v.SearchCount(); c.Shown != 0 {
		t.Errorf("a listing without it: %+v", c)
	}
	v.SetListing(&l, "test", 0)
	if c := v.SearchCount(); c.Shown != 1 {
		t.Errorf("the listing with it again: %+v", c)
	}
}
