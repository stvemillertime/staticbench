package theme

import (
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
)

// Clean is the last word before the screen:
// it keeps the escape sequences this theme writes and drops every other
// one, every control but newline, the C1 controls and the bidi controls,
// wherever they came from. A view that draws a sample's text raw (an
// export name holding OSC 52, a section name holding U+009B) therefore
// never reaches the terminal with it. What it drops is what ansi.StringWidth
// counts as no cells, so the layout the views measured holds; a byte that
// is not UTF-8 and is drawn becomes U+FFFD. (One case moves a cell: a
// control between a rune and a mark that joins it, which the views
// measured apart and the terminal then draws as one.)
//
// Views still write a sample's controls as visible escapes
// (termsafe.Line), so the analyst sees them; Clean is the guard for the
// views that do not.
func (tk *Tokens) Clean(s string) string {
	if !dirty(s, tk.known) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	// The walk is the one ansi.StringWidth makes: a sequence, a control
	// or a cluster of runes at a time, with the cells it takes.
	state := byte(0)
	for len(s) > 0 {
		seq, width, n, ns := ansi.DecodeSequence(s, state, nil) // with a parser, x/ansi panics on a CSI of over 32 parameters
		state = ns
		if n <= 0 {
			n = 1
			seq = s[:1]
		}
		s = s[n:]
		switch {
		case tk.known[seq]:
			b.WriteString(seq)
		case seq == "\n":
			b.WriteByte('\n')
		case width == 0:
			// a sequence, a control, or runes that take no cell: dropped
		default:
			kept := strings.Map(func(r rune) rune {
				if r == utf8.RuneError || termsafe.Bad(r) || r < 0x20 {
					return -1
				}
				return r
			}, seq)
			if kept == seq || kept != "" && ansi.StringWidth(kept) == width {
				b.WriteString(kept)
			} else {
				b.WriteString(strings.Repeat("\uFFFD", width))
			}
		}
	}
	return b.String()
}

// dirty reports whether Clean would change s.
func dirty(s string, known map[string]bool) bool {
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n' || c >= 0x20 && c < 0x7f:
			i++
		case c == 0x1b:
			j := sgrEnd(s, i)
			if j < 0 || !known[s[i:j]] {
				return true
			}
			i = j
		case c < utf8.RuneSelf:
			return true
		default:
			r, n := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && n == 1 || termsafe.Bad(r) {
				return true
			}
			i += n
		}
	}
	return false
}

// sgrEnd is the end of the SGR sequence at s[i] ("\x1b[" params "m"),
// or -1 when it is not one.
func sgrEnd(s string, i int) int {
	if i+1 >= len(s) || s[i+1] != '[' {
		return -1
	}
	for j := i + 2; j < len(s); j++ {
		switch c := s[j]; {
		case c == 'm':
			return j + 1
		case c >= '0' && c <= '9' || c == ';' || c == ':':
		default:
			return -1
		}
	}
	return -1
}

// splitSeqs cuts a run of SGR sequences ("\x1b[1m\x1b[4m") into each.
func splitSeqs(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		j := sgrEnd(s, i)
		if s[i] != 0x1b || j < 0 {
			break
		}
		out = append(out, s[i:j])
		i = j
	}
	return out
}

// Esc is a sample's text s for the screen: every hidden character
// (termsafe.Hidden: the C0 and C1 controls, the bidi controls, the
// characters that draw nothing) and every byte that is not UTF-8 written
// as its escape (\x1b, \u202e, \x9b) in the Hidden role, and the rest as
// it is. The analyst sees what the name holds and
// Clean has nothing to drop. Draw the result with RenderEsc, so the role
// around it goes on again after each escape. Text with nothing hidden is s itself.
func (tk *Tokens) Esc(s string) string {
	if !termsafe.NeedsLine(s) {
		return s
	}
	open, closeSeq := tk.sgr[Hidden][0], tk.sgr[Hidden][1]
	var b strings.Builder
	b.Grow(len(s) + 32)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		var esc string
		switch {
		case r == utf8.RuneError && n == 1:
			esc = termsafe.EscapeByte(s[i])
		case r == '\t' || r == '\n' || termsafe.Hidden(r):
			esc = termsafe.Escape(r)
		default:
			b.WriteString(s[i : i+n])
			i += n
			continue
		}
		b.WriteString(open)
		b.WriteString(esc)
		b.WriteString(closeSeq)
		i += n
	}
	return b.String()
}

// SpaceDot is what a space of a sample's string is drawn as by EscSpaces:
// a dot in the middle of the cell, one cell as the space was.
const SpaceDot = "·"

// EscSpaces is Esc for a string whose spaces have to be seen (a Strings
// row, the Inspector's value): each run of spaces
// (U+0020 only: a no-break space stays blank, so a blank cell is not a
// space) is as many SpaceDots in the Space role. Every cell is where it
// was. Draw the result with RenderEsc. Text with no space is Esc(s).
func (tk *Tokens) EscSpaces(s string) string {
	s = tk.Esc(s) // an escape holds no space
	if strings.IndexByte(s, ' ') < 0 {
		return s
	}
	open, closeSeq := tk.sgr[Space][0], tk.sgr[Space][1]
	var b strings.Builder
	b.Grow(len(s) + 32)
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], ' ')
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+j])
		i += j
		n := 0
		for i < len(s) && s[i] == ' ' {
			n++
			i++
		}
		b.WriteString(open)
		b.WriteString(strings.Repeat(SpaceDot, n))
		b.WriteString(closeSeq)
	}
	return b.String()
}
