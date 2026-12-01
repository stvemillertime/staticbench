// Package termsafe keeps text a sample controls from acting on the
// terminal.
//
// A terminal acts on more than ESC: BEL ends an OSC, the C1 controls
// U+0080–U+009F are 8-bit escapes (U+009B is a CSI, U+009D an OSC) that
// xterm and VTE take in UTF-8, a lone byte 0x9b is a CSI in an 8-bit
// terminal, and the bidi controls reorder what is drawn after them, so
// "\u202eexe.txt" reads as "txt.exe". Each of these is Bad.
//
// Hidden adds the characters that draw nothing and so hide in a name:
// the zero-width space, joiners and word joiner, the invisible operators,
// the soft hyphen, the Mongolian vowel separator, the byte-order mark,
// and the line and paragraph separators (which break a line in some
// terminals). They act on no terminal, but a name that holds one is not
// the name it reads as.
//
// Line and Text write every Hidden rune as a visible escape (\x1b,
// \u202e), for anything a person reads: the window title, the CLI's text
// output, a copy to the clipboard, and every view (theme.Tokens.Esc draws
// the escapes in their own role). The screen's layers are
// still cleaned by theme.Tokens.Clean, which keeps the layout and drops
// whatever Bad rune a view let through.
package termsafe

import (
	"io"
	"strconv"
	"unicode/utf8"
)

// Bad reports whether r would reach the terminal as a control: C0 but
// tab and newline, DEL, C1, and the bidi controls (embeddings and
// overrides, isolates, and the marks LRM, RLM and ALM).
func Bad(r rune) bool {
	switch {
	case r < 0x20:
		return r != '\t' && r != '\n'
	case r < 0x7f:
		return false
	case r == 0x7f, r <= 0x9f:
		return true
	case r == 0x200e, r == 0x200f, r == 0x061c:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// Hidden reports whether r is a hidden character: Bad, or one that draws
// nothing (see the package comment). Tab and newline are not.
func Hidden(r rune) bool {
	if r < 0x80 {
		return Bad(r)
	}
	switch r {
	case 0x00ad, 0x180e, 0x200b, 0x200c, 0x200d, 0x2028, 0x2029, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff:
		return true
	}
	return Bad(r)
}

// Escape is r as Line writes it: \x1b for a C0 control or DEL, \t and
// \n, \u202e for any other.
func Escape(r rune) string {
	switch {
	case r == '\n':
		return `\n`
	case r == '\t':
		return `\t`
	case r < 0x80:
		return `\x` + string([]byte{hexDigit[r>>4], hexDigit[r&15]})
	}
	q := strconv.QuoteRuneToASCII(r) // '\u202e'
	if len(q) > 2 && q[1] == '\\' {
		return q[1 : len(q)-1]
	}
	return `\u` + strconv.FormatInt(int64(0x10000+r), 16)[1:]
}

// EscapeByte is a byte that is not UTF-8 as Line writes it: \x9b.
func EscapeByte(c byte) string { return `\x` + string([]byte{hexDigit[c>>4], hexDigit[c&15]}) }

const hexDigit = "0123456789abcdef"

// needs reports whether s holds anything Text changes: a Bad rune or a
// byte that is not UTF-8.
func needs(s string, keepLines bool) bool {
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c < 0x20 && (c != '\t' && c != '\n' || !keepLines) || c == 0x7f {
				return true
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 || Hidden(r) {
			return true
		}
		i += n
	}
	return false
}

func escape(s string, keepLines bool) string {
	b := make([]byte, 0, len(s)+16)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			b = append(b, `\x`...)
			b = append(b, "0123456789abcdef"[s[i]>>4], "0123456789abcdef"[s[i]&15])
		case keepLines && (r == '\n' || r == '\t'):
			b = append(b, byte(r))
		case r == '\n':
			b = append(b, `\n`...)
		case r == '\t':
			b = append(b, `\t`...)
		case Hidden(r):
			b = append(b, Escape(r)...)
		default:
			b = append(b, s[i:i+n]...)
		}
		i += n
	}
	return string(b)
}

// NeedsLine reports whether Line changes s.
func NeedsLine(s string) bool { return needs(s, false) }

// Line is s on one line with every Bad rune, tab, newline and byte that
// is not UTF-8 written as an escape (\x1b, \t, \n, \u202e, \x9b).
func Line(s string) string {
	if !needs(s, false) {
		return s
	}
	return escape(s, false)
}

// Text is Line that keeps tabs and newlines: for text of several lines
// (a copy to the clipboard, a rule).
func Text(s string) string {
	if !needs(s, true) {
		return s
	}
	return escape(s, true)
}

// JSON is encoding/json's output b with every Hidden rune and DEL that
// it writes as it is (C1, the bidi controls, the zero-width ones) written
// as a JSON \u escape instead: the same JSON, which decodes to the same
// strings, with nothing in it a terminal or a pager acts on (the encoder
// escapes C0 itself, ESC as \u001b). Outside a string JSON holds only
// ASCII, so a rune that is not ASCII, or DEL, is in a string. b is valid
// UTF-8, as the encoder writes it; a byte that is not is written as
// U+FFFD's escape, which is what the encoder makes of one.
func JSON(b []byte) []byte {
	clean := true
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			if c == 0x7f {
				clean = false
				break
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n == 1 || Hidden(r) {
			clean = false
			break
		}
		i += n
	}
	if clean {
		return b
	}
	out := make([]byte, 0, len(b)+32)
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			if c == 0x7f {
				out = append(out, `\u007f`...)
			} else {
				out = append(out, c)
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			out = append(out, `\ufffd`...)
		case Hidden(r):
			out = append(out, '\\', 'u', hexDigit[r>>12&15], hexDigit[r>>8&15], hexDigit[r>>4&15], hexDigit[r&15])
		default:
			out = append(out, b[i:i+n]...)
		}
		i += n
	}
	return out
}

// Writer writes what it is given through Text: for the CLI's output, to
// a terminal, a pipe or a file alike. JSON stays JSON when it went
// through JSON first, which leaves the Writer nothing to change. A rune
// cut between two writes is held until the next one, or Flush.
type Writer struct {
	W     io.Writer
	carry []byte
}

func (w *Writer) Write(p []byte) (int, error) {
	buf := p
	if len(w.carry) > 0 {
		buf = make([]byte, 0, len(w.carry)+len(p))
		buf = append(buf, w.carry...)
		buf = append(buf, p...)
		w.carry = nil
	}
	// Hold back the start of a rune the next write may finish.
	cut := len(buf)
	for k := 1; k <= utf8.UTFMax-1 && k <= len(buf); k++ {
		c := buf[len(buf)-k]
		if c < utf8.RuneSelf {
			break
		}
		if utf8.RuneStart(c) {
			if !utf8.FullRune(buf[len(buf)-k:]) {
				cut = len(buf) - k
			}
			break
		}
	}
	w.carry = append(w.carry[:0], buf[cut:]...)
	out := buf[:cut]
	if !needs(string(out), true) {
		if _, err := w.W.Write(out); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if _, err := io.WriteString(w.W, escape(string(out), true)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes a rune that was held, escaped: nothing finished it.
func (w *Writer) Flush() error {
	if len(w.carry) == 0 {
		return nil
	}
	_, err := io.WriteString(w.W, escape(string(w.carry), true))
	w.carry = nil
	return err
}
