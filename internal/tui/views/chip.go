package views

import (
	"strings"

	"staticbench/internal/theme"
)

// What can be clicked looks it: a chip is a
// filled block (brackets in a theme with no colour), a column heading
// that sorts is underlined in the link colour, and dim text is never a
// thing to click.

// Chip draws a chip: a value a click changes. on is the chosen one of a
// group, or a value that is not the default. It is ChipW(label) cells.
func Chip(tk *theme.Tokens, label string, on bool) string {
	return tk.Render(ChipRole(on), "["+label+"]")
}

// ChipRole is the role of a chip written "[label]".
func ChipRole(on bool) theme.Role {
	if on {
		return theme.ChipOn
	}
	return theme.Chip
}

// SortMarks are the marks on the heading of the column a list is sorted
// by: its order, and that order reversed.
const SortMarks = "▾▴"

// SortHeads draws a heading row whose columns sort the list on a click.
// line is the row as plain text. Each word that sortable knows (it is
// given the word without its mark) is drawn as a heading that sorts, the
// one with a mark as the sorted column; the other words are dim, and so
// are the cells between them, so the underline is the word's alone.
func SortHeads(tk *theme.Tokens, line string, sortable func(word string) bool) string {
	var b strings.Builder
	b.Grow(len(line) + 64)
	for line != "" {
		n := strings.IndexByte(line, ' ')
		if n == 0 {
			n = len(line) - len(strings.TrimLeft(line, " "))
			b.WriteString(line[:n])
			line = line[n:]
			continue
		}
		if n < 0 {
			n = len(line)
		}
		word := line[:n]
		line = line[n:]
		name := strings.TrimRight(word, SortMarks)
		switch {
		case !sortable(name):
			b.WriteString(tk.Render(theme.Dim, word))
		case name != word:
			b.WriteString(tk.Render(theme.HeadOn, word))
		default:
			b.WriteString(tk.Render(theme.Head, word))
		}
	}
	return b.String()
}
