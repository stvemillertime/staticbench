package status

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

func text(lines [][]Seg) []string {
	var out []string
	for _, l := range lines {
		var b strings.Builder
		for _, s := range l {
			b.WriteString(s.Text)
		}
		out = append(out, b.String())
	}
	return out
}

func TestWrap(t *testing.T) {
	for _, c := range []struct {
		in   []Seg
		w    int
		want []string
	}{
		{[]Seg{{Text: "one two three"}}, 7, []string{"one two", "three"}},
		{[]Seg{{Text: "one two three"}}, 8, []string{"one two", "three"}},
		{[]Seg{{Text: "  ✓ "}, {Text: "name"}, {Text: "  12 strings found here"}}, 12, []string{"  ✓ name  12", "strings", "found here"}},
		{[]Seg{{Text: "abcdefghij"}}, 4, []string{"abcd", "efgh", "ij"}},
		{[]Seg{{Text: "ab abcdefghij"}}, 4, []string{"ab", "abcd", "efgh", "ij"}},
		{[]Seg{{Text: "a\n  b c"}}, 5, []string{"a", "  b c"}},
		{[]Seg{{Text: ""}}, 5, []string{""}},
		{nil, 5, []string{""}},
	} {
		got := text(wrap(nil, c.in, c.w))
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("wrap(%v, %d) = %q, want %q", c.in, c.w, got, c.want)
		}
		for _, l := range got {
			if ansi.StringWidth(l) > c.w {
				t.Errorf("wrap(%v, %d): %q is wider", c.in, c.w, l)
			}
		}
	}
}

// The pane wraps at its width, draws only what fits, starts again from
// the top when its subject changes, and copies a paragraph whole.
func TestDetail(t *testing.T) {
	st := DetailState{Ver: 1, Subject: "a", Paras: []Para{
		{Segs: []Seg{{Text: "title"}}},
		{Head: "WHY", Segs: []Seg{{Text: "one two three four five six seven eight nine ten"}}},
	}}
	v := NewDetail(func() DetailState { return st })
	tk := theme.Resolve(theme.MonoTheme())
	c := views.Context{W: 12, H: 4, Tokens: tk, Focused: true}
	out := strings.Split(ansi.Strip(v.Render(c)), "\n")
	if len(out) != 4 || strings.TrimSpace(out[0]) != "title" || out[2] != "WHY" {
		t.Fatalf("first frame: %q", out)
	}
	if v.Lines() != 8 {
		t.Fatalf("lines: %d", v.Lines())
	}
	v.Bottom()
	out = strings.Split(ansi.Strip(v.Render(c)), "\n")
	if strings.TrimSpace(out[len(out)-1]) != "nine ten" {
		t.Fatalf("bottom: %q", out)
	}
	if p, ok := v.CursorPara(); !ok || !strings.HasSuffix(p, "nine ten") || !strings.HasPrefix(p, "one two") {
		t.Fatalf("CursorPara: %q %v", p, ok)
	}
	st.Subject, st.Ver = "b", 2
	out = strings.Split(ansi.Strip(v.Render(c)), "\n")
	if strings.TrimSpace(out[0]) != "title" {
		t.Fatalf("a new subject starts from the top: %q", out)
	}
	for _, l := range strings.Split(ansi.Strip(v.Render(views.Context{W: 5, H: 40, Tokens: tk})), "\n") {
		if ansi.StringWidth(l) > 5 {
			t.Fatalf("%q is wider than the pane", l)
		}
	}
}
