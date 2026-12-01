package inspect

import (
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// The Inspector draws a selected value whole: wrapped
// across as many rows as it takes, its hidden characters as escapes in
// the Hidden role. A real LNK's command line is 1,506 0x1c
// bytes of padding and then a PowerShell dropper; drawn one escape per
// byte, the command would be 6,000 cells down the panel. So a run of one
// hidden character is drawn as one escape and its count ("\x1c ×1,506"),
// and the command follows it.

// ValueCap is the most of a value the Inspector lays out, in bytes: what
// is past it is "… N more bytes", and the copy (I) has it all.
const ValueCap = 64 << 10

// RunMin is the shortest run of one hidden character drawn as one escape
// and its count; a shorter run is drawn an escape per character.
const RunMin = 4

// RunMark is what stands between a collapsed run's escape and its count.
const RunMark = "×"

// piece is a unit of a laid-out value: plain text (cut anywhere) or an
// escape with its count (never cut). nl ends the row after it.
type piece struct {
	text string
	esc  bool
	nl   bool
}

// pieces cuts s into plain runs and escapes, a run of RunMin or more of
// one hidden character (or of one byte that is not UTF-8) collapsed into
// one escape and its count. A newline is an escape that ends its row.
func pieces(s string) []piece {
	var out []piece
	plain := 0 // start of the plain text not yet out
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		bad := r == utf8.RuneError && n == 1
		if !bad && r != '\t' && r != '\n' && !termsafe.Hidden(r) {
			i += n
			continue
		}
		if i > plain {
			out = append(out, piece{text: s[plain:i]})
		}
		esc := termsafe.Escape(r)
		if bad {
			esc = termsafe.EscapeByte(s[i])
		}
		// The same character (or byte) again and again.
		j, count := i+n, 1
		for j+n <= len(s) && s[j:j+n] == s[i:i+n] {
			if bad && utf8.FullRuneInString(s[j:]) {
				if r2, n2 := utf8.DecodeRuneInString(s[j:]); r2 != utf8.RuneError || n2 != 1 {
					break // the byte starts a character there
				}
			}
			j += n
			count++
		}
		switch {
		case r == '\n' && !bad:
			for range count {
				out = append(out, piece{text: esc, esc: true, nl: true})
			}
		case count >= RunMin:
			out = append(out, piece{text: esc + " " + RunMark + views.Commas(count), esc: true})
		default:
			for range count {
				out = append(out, piece{text: esc, esc: true})
			}
		}
		i, plain = j, j
	}
	if plain < len(s) {
		out = append(out, piece{text: s[plain:]})
	}
	return out
}

// valueLines lays s out in rows w cells wide, ready to draw with
// RenderEsc: escapes (and a run's count) in the Hidden role and never cut
// across two rows, plain text cut anywhere, a newline's escape ending its
// row. Only the first ValueCap bytes are laid out; more is how many bytes
// were left out. spaces draws each space as a centre dot in the Space role:
// a value that starts or ends with spaces shows them.
func valueLines(tk *theme.Tokens, s string, w int, spaces bool) (lines []string, more int) {
	w = max(w, 4)
	if len(s) > ValueCap {
		cut := ValueCap
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s, more = s[:cut], len(s)-cut
	}
	open, closeSeq := "", ""
	if tk != nil {
		open, closeSeq = tk.SGR(theme.Hidden)
	}
	spOpen, spClose := "", ""
	if tk != nil {
		spOpen, spClose = tk.SGR(theme.Space)
	}
	var b strings.Builder
	used := 0
	dots := false // a run of space dots is open on this row
	end := func() {
		if dots {
			b.WriteString(spClose)
			dots = false
		}
		lines = append(lines, b.String())
		b.Reset()
		used = 0
	}
	for _, p := range pieces(s) {
		if p.esc {
			pw := ansi.StringWidth(p.text)
			if used > 0 && used+pw > w {
				end()
			}
			if dots {
				b.WriteString(spClose)
				dots = false
			}
			b.WriteString(open + p.text + closeSeq)
			used += pw
			if p.nl {
				end()
			}
			continue
		}
		for _, r := range p.text {
			rw := ansi.StringWidth(string(r))
			if used > 0 && used+rw > w {
				end()
			}
			switch sp := spaces && r == ' '; {
			case sp && !dots:
				b.WriteString(spOpen)
				dots = true
			case !sp && dots:
				b.WriteString(spClose)
				dots = false
			}
			if spaces && r == ' ' {
				b.WriteString(theme.SpaceDot)
			} else {
				b.WriteRune(r)
			}
			used += rw
		}
	}
	if b.Len() > 0 || len(lines) == 0 {
		end()
	}
	return lines, more
}

// Collapse is s as one line with its hidden characters escaped and each
// run of one collapsed into its escape and count (no colour): what a row
// that has no room for the whole value draws, and the tests read.
func Collapse(s string) string {
	var b strings.Builder
	for _, p := range pieces(s) {
		b.WriteString(p.text)
	}
	return b.String()
}
