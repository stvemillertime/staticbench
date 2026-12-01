package views

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
)

// The search row: the Evidence panel's first row
// and the Analysis page's row above a view are the same row, drawn here.
// A view's search is its Filterer text; a Searcher also says how much of
// the view it lists, and a Finder steps through what it found instead of
// listing only that (Hex, Dis: a view whose rows cannot be taken away).

// Searcher is a view the Analysis page's search row searches.
type Searcher interface {
	Filterer
	// SearchCount is what the row counts: the rows listed of the view's,
	// or the matches found.
	SearchCount() SearchCount
}

// SearchCount is a search's progress: Shown of Total.
type SearchCount struct {
	Shown, Total int
	// Found counts matches, with no total ("41 found"): a Finder's.
	Found bool
	// More says Shown stopped at a cap; Busy that the search is running.
	More, Busy bool
}

// SearchBusy is the count's place while a search runs.
const SearchBusy = "searching…"

// String is the count as the row draws it.
func (c SearchCount) String() string {
	switch {
	case c.Busy:
		return SearchBusy
	case c.Found:
		s := Commas(c.Shown)
		if c.More {
			s += "+"
		}
		return s + " found"
	}
	return Commas(c.Shown) + " of " + Commas(c.Total)
}

// Finder is a Searcher that keeps its rows and steps through the matches:
// FindStep moves to the next (dir > 0) or the previous one from the
// cursor, round the ends, and reports whether there was one.
type Finder interface {
	Searcher
	FindStep(dir int) bool
}

// SearchHinter is a Searcher whose empty row says something of its own
// (Hex: a search can be bytes).
type SearchHinter interface{ SearchHint() string }

// SearchButtoner is a Searcher with buttons of its own at the right end
// of the search row (Strings: [clear all] and [wrap lines]), left to
// right. A row with no room for them all draws the last ones.
type SearchButtoner interface {
	SearchButtons() []SearchButton
}

// SearchButton is one of a view's buttons on the search row: its label, a
// shorter one for a narrow row ("": the button is not drawn there), the
// role it is drawn in, and the zone a click on it is (the zone's click
// binding is what runs).
type SearchButton struct {
	Label, Short string
	Role         theme.Role
	Zone         Zone
}

// ClearLabel is the button of the search row while it holds text.
const ClearLabel = "[clear]"

// SearchHint is the search row with nothing typed.
const SearchHint, SearchHintShort = "/ search: type to find", "/ search"

// NothingFound is what a searched list with no row left says.
const NothingFound = "nothing here contains that"

// SearchLine draws the search row w columns wide: hint (SearchHint when
// "") until something is typed, then the text, the typing cursor while it
// is edited, and count at the right. While it holds text, [clear] is at
// its right end: clearX0 and clearX1 are its columns (0, 0: not drawn).
func SearchLine(b *strings.Builder, tk *theme.Tokens, w int, hint, text string, editing bool, count string) (clearX0, clearX1 int) {
	if cw := ansi.StringWidth(ClearLabel); text != "" && w >= cw+9 { // "/ search" and a space
		defer func() { b.WriteString(" " + tk.Render(theme.Button, ClearLabel)) }()
		clearX0, clearX1 = w-cw, w
		w -= cw + 1
	}
	if text == "" && !editing {
		s := hint
		if s == "" {
			s = SearchHint
		}
		if ansi.StringWidth(s) > w {
			s = ansi.Truncate(SearchHintShort, w, "…")
		}
		b.WriteString(tk.Render(theme.Dim, s+strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))))
		return clearX0, clearX1
	}
	if count != "" {
		count = " " + count
	}
	text = tk.Esc(text) // a paste can hold what a terminal hides
	if editing {
		text += "▏"
	}
	if ansi.StringWidth(text) > w-2-ansi.StringWidth(count) {
		count = "" // a narrow panel: the text before the count
	}
	room := max(w-2-ansi.StringWidth(count), 4)
	if tw := ansi.StringWidth(text); tw > room { // keep the end, where the typing is
		text = "…" + ansi.TruncateLeft(text, tw-room+1, "")
	}
	role := theme.TabActive
	if editing {
		role = theme.TitleFocus
	}
	b.WriteString(tk.Render(theme.StatusKey, "/ "))
	b.WriteString(tk.RenderEsc(role, text))
	pad := max(w-2-ansi.StringWidth(text)-ansi.StringWidth(count), 0)
	b.WriteString(strings.Repeat(" ", pad))
	count = ansi.Truncate(count, max(w-2-ansi.StringWidth(text), 0), "")
	b.WriteString(tk.Render(theme.Dim, count))
	b.WriteString(strings.Repeat(" ", max(w-2-ansi.StringWidth(text)-pad-ansi.StringWidth(count), 0)))
	return clearX0, clearX1
}

// SearchWords is a search's words: lower case, split at spaces. Every
// one of them has to be in a row for the row to be listed.
func SearchWords(q string) []string { return strings.Fields(strings.ToLower(q)) }

// HasWords reports whether hay, already lower case, holds every word.
func HasWords(hay string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// MatchWords reports whether one of parts holds each word, in any case:
// HasWords with nothing joined or lowered when there is nothing to find.
func MatchWords(words []string, parts ...string) bool {
	if len(words) == 0 {
		return true
	}
	for _, w := range words {
		found := false
		for _, p := range parts {
			if containsFold(p, w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// containsFold reports whether s holds w (lower case) in any case, with
// no copy of s when it is ASCII.
func containsFold(s, w string) bool {
	if len(w) == 0 {
		return true
	}
	if len(s) < len(w) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return strings.Contains(strings.ToLower(s), w)
		}
	}
	w0 := w[0]
	for i := 0; i+len(w) <= len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != w0 {
			continue
		}
		j := 1
		for ; j < len(w); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != w[j] {
				break
			}
		}
		if j == len(w) {
			return true
		}
	}
	return false
}
