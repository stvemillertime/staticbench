// Package placeholder is a stand-in view for panels whose real view lands
// in a later step or milestone.
package placeholder

import (
	"strings"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// View shows a dim note in place of a real view.
type View struct {
	name string
	note string
}

// New makes a placeholder named name that shows note.
func New(name, note string) *View { return &View{name: name, note: note} }

func (v *View) Name() string { return v.name }

func (v *View) Render(c views.Context) string {
	if c.H <= 0 || c.W <= 0 {
		return ""
	}
	lines := make([]string, min(c.H, 2))
	lines[0] = c.Tokens.Render(theme.Dim, truncate(v.note, c.W))
	if len(lines) > 1 {
		lines[1] = ""
	}
	return strings.Join(lines, "\n")
}

func truncate(s string, w int) string {
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return string(r[:w])
	}
	return string(r[:w-1]) + "…"
}
