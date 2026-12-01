package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestClipSaysLines: a copy that holds a newline
// says how many lines it is in the status line, once; one without says
// nothing more.
func TestClipSaysLines(t *testing.T) {
	was := nativeCopy
	nativeCopy = func(string) tea.Cmd { return nil }
	defer func() { nativeCopy = was }()
	a := newApp(t, 120, 40)
	for _, c := range []struct{ status, s, want string }{
		{"copied rule R", "rule R {\n}\n", "copied rule R · 2 lines"},
		{"copied: x", "x\n", "copied: x · 1 line and a newline"},
		{"copied 3 lines", "a\nb\nc", "copied 3 lines"},
		{"copied abc", "abc", "copied abc"},
		{"", "a\nb", "copied 2 lines"},
	} {
		a.status = c.status
		a.clip(c.s)
		if a.status != c.want {
			t.Errorf("%q: %q, want %q", c.s, a.status, c.want)
		}
	}
	if !strings.Contains(clipLines("a\n\nb"), "3 lines") {
		t.Error("an empty line is not counted")
	}
}
