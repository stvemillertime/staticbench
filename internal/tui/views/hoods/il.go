package hoods

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// ILRow is one method of a .NET assembly: its code is IL, which no
// decoder here reads, so the list shows the methods instead of a
// ranking. Enter (or a double click) shows its IL in Hex.
type ILRow struct {
	Name string // "Namespace.Type::Method"
	// Kind is its body: "tiny" or "fat" (the IL method header), or why
	// it has none ("pinvoke", "none").
	Kind  string
	Size  int64 // the IL's bytes
	Off   int64 // the IL's file offset (-1: no body)
	Len   int64
	Entry bool   // the assembly's entry point
	Note  string // a P/Invoke's DLL and entry, ...
}

// ilHead is the IL list's column headings (each a glossary entry).
const ilHead = " kind       size  offset      method"

// ilNoteRows is the lines the note under the list takes.
func ilNoteRows(h int) int {
	if h < 8 {
		return 0
	}
	return 3
}

// renderIL draws the method list of a .NET assembly.
func (v *View) renderIL(c views.Context) string {
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	right := fmt.Sprintf("%s methods · %s", views.Commas(len(v.il)), v.ilWhat)
	b.WriteString(tk.Render(theme.Title, ansi.Truncate("methods (IL)  "+right, c.W, "…")))
	b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(ilHead, c.W, "")))
	note := ilNoteRows(c.H)
	v.listH = max(c.H-headerRows-note, 1)
	v.nav.Vis = v.listH
	v.nav.EnsureVisible()
	if len(v.il) == 0 && v.search != "" {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" "+views.NothingFound, c.W, "…")))
	}
	drawn := 0
	for i := v.nav.Top; i < len(v.il) && drawn < v.listH; i++ {
		b.WriteByte('\n')
		drawn++
		r := v.il[i]
		lead := " "
		if i == v.nav.Cur {
			lead = "▸"
		}
		size, off := "", ""
		if r.Off >= 0 {
			size, off = fmt.Sprint(r.Size), fmt.Sprintf("%#x", r.Off)
		}
		name := termsafe.Line(r.Name) // the sample's names, escaped
		if r.Entry {
			name += "  (entry point)"
		}
		if r.Note != "" {
			name += "  " + termsafe.Line(r.Note)
		}
		line := ansi.Truncate(fmt.Sprintf("%s%-8s %6s  %-10s  %s", lead, r.Kind, size, off, name), c.W, "…")
		role := theme.Text
		switch {
		case i == v.nav.Cur && c.Focused:
			role = theme.Cursor
		case i == v.nav.Cur:
			role = theme.Selection
		case r.Off < 0:
			role = theme.Dim
		}
		if i == v.nav.Cur {
			line += strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))
		}
		b.WriteString(tk.Render(role, line))
	}
	if len(v.il) == 0 {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" the metadata lists no methods", c.W, "…")))
		drawn++
	}
	for ; drawn < v.listH && note > 0; drawn++ {
		b.WriteByte('\n')
	}
	if note == 0 {
		return b.String()
	}
	lines := wrap(v.ilNote, max(c.W-2, 10))
	for k := 0; k < note; k++ {
		b.WriteByte('\n')
		if k < len(lines) {
			b.WriteString(tk.Render(theme.Dim, ansi.Truncate(" "+lines[k], c.W, "…")))
		}
	}
	return b.String()
}

// wrap breaks s into lines of at most w cells at spaces.
func wrap(s string, w int) []string {
	var out []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case ansi.StringWidth(line)+1+ansi.StringWidth(word) <= w:
			line += " " + word
		default:
			out = append(out, line)
			line = word
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

// CursorSpan implements views.Locator: the IL of the method under the
// cursor (a .NET assembly's list only).
func (v *View) CursorSpan() (off, length int64, ok bool) {
	v.sync()
	if v.il == nil || v.nav.Cur >= len(v.il) {
		return 0, 0, false
	}
	r := v.il[v.nav.Cur]
	if r.Off < 0 {
		return 0, 0, false
	}
	return r.Off, max(r.Len, 1), true
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	if !v.MoveTo(p) {
		return 0, 0, false
	}
	return v.CursorSpan()
}

// IL reports whether the view lists a .NET assembly's methods.
func (v *View) IL() bool { v.sync(); return v.il != nil }
