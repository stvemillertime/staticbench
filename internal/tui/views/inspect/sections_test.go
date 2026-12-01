package inspect

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestInspectorSections: the Inspector is
// sections under headings that reach the panel's edge, labels in one
// column and in another colour than their values, and the cursor's row
// one block. The goldens are mono, so the colours are checked here.
func TestInspectorSections(t *testing.T) {
	tk := theme.Resolve(theme.Mocha())
	e := &session.Entry{Evidence: evidence.Evidence{Key: "string:ab", Kind: evidence.KindString, Value: "cmd.exe /c %s", Source: "strings",
		Meta: map[string]string{"encoding": "ascii", "language": "go"}}}
	e.Resolved = true
	st := State{Entry: e, Matches: []Match{{Span: evidence.Span{Offset: 0x416, Length: 14}, Label: "ascii"}}, Cur: -1}
	v := New(func() State { return st })
	const w = 40
	raw := strings.Split(v.Render(views.Context{W: w, H: 40, Tokens: tk}), "\n")
	plain := strings.Split(ansi.Strip(strings.Join(raw, "\n")), "\n")
	row := func(prefix string) int {
		for i, l := range plain {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		t.Fatalf("no row %q in\n%s", prefix, strings.Join(plain, "\n"))
		return 0
	}
	// The order: what it is, its corpus counts, where it is, the rest.
	order := []string{" string  ascii", "string:ab", "value    cmd.exe·/c·%s", "language go", "PREVALENCE ─", "MATCHES 1 ─", " ascii 1/1 @0x416 +14", "META ─", "encoding=ascii"}
	last := -1
	for _, p := range order {
		i := row(p)
		if i <= last {
			t.Errorf("%q is on row %d, not under the row before it:\n%s", p, i, strings.Join(plain, "\n"))
		}
		last = i
	}
	for _, h := range []string{"PREVALENCE", "MATCHES 1", "META"} {
		i := row(h)
		if ansi.StringWidth(plain[i]) != w {
			t.Errorf("heading %q is %d cells, want the panel's %d", plain[i], ansi.StringWidth(plain[i]), w)
		}
		so, _ := tk.SGR(theme.Section)
		bo, _ := tk.SGR(theme.Border)
		if !strings.HasPrefix(raw[i], so+h) || !strings.Contains(raw[i], bo+" ─") {
			t.Errorf("heading %q is not its name in Section and its rule in Border: %q", h, raw[i])
		}
	}
	// A label and its value are two colours; so are a meta key and value.
	dim, _ := tk.SGR(theme.Dim)
	lit, _ := tk.SGR(theme.SynLiteral)
	txt, _ := tk.SGR(theme.Text)
	if dim == lit || dim == txt {
		t.Fatal("mocha draws Dim as its values")
	}
	if l := raw[row("value")]; !strings.HasPrefix(l, dim+"value") || !strings.Contains(l, lit+"cmd.exe") {
		t.Errorf("the value row is not a dim label and a literal: %q", l)
	}
	if l := raw[row("encoding=")]; !strings.HasPrefix(l, dim+"encoding=") || !strings.Contains(l, txt+"ascii") {
		t.Errorf("the meta row is not a dim key and its value: %q", l)
	}
	kind, _ := tk.SGR(theme.String)
	if l := raw[row(" string ")]; !strings.HasPrefix(l, kind+" string ") {
		t.Errorf("the kind is not a tag in its colour: %q", l)
	}
	// The cursor's row is one block, whatever its pieces: only the
	// value's space dots keep their own (dim) foreground on it.
	v.MoveTo(views.Point{Y: row("value")})
	cur, _ := tk.SGR(theme.Cursor)
	l := strings.Split(v.Render(views.Context{W: w, H: 40, Focused: true, Tokens: tk}), "\n")[row("value")]
	sp, _ := tk.SGR(theme.Space)
	if !strings.HasPrefix(l, cur) || strings.Contains(strings.ReplaceAll(l, sp+theme.SpaceDot, ""), dim) || ansi.StringWidth(l) != w {
		t.Errorf("the cursor's row is not one block: %q", l)
	}
	// A narrow panel has no label column, and nothing is wider than it.
	for i, l := range strings.Split(ansi.Strip(v.Render(views.Context{W: 24, H: 40, Tokens: tk})), "\n") {
		if ansi.StringWidth(l) > 24 {
			t.Errorf("narrow row %d %q is too wide", i, l)
		}
		if strings.HasPrefix(l, "value  ") {
			t.Errorf("a narrow panel pads its labels: %q", l)
		}
	}
}
