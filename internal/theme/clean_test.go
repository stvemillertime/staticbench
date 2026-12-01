package theme

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
)

func TestClean(t *testing.T) {
	for _, name := range Names() {
		th, err := Builtin(name)
		if err != nil {
			t.Fatal(err)
		}
		tk := Resolve(th)
		ours := tk.Paint(tk.Render(Yara, "hit")+" "+tk.Render(Button, "[ok]")+" │ → "+tk.Render(Cursor, "row"), FillSide)
		if got := tk.Clean(ours); got != ours {
			t.Errorf("%s: Clean changed the theme's own text:\n%q\n%q", name, ours, got)
		}
		in := ours + "a\x1b]52;c;ZQ==\x07b\x1b[38;5;201mc\u009b2Jd\u202ee\x9b2Jf\x1b]8;;http://x/\x1b\\g\x1b]8;;\x1b\\h\x01\x7f"
		out := tk.Clean(in)
		if !strings.HasPrefix(out, ours) {
			t.Errorf("%s: the theme's text was not kept: %q", name, out)
		}
		if rest := strings.TrimPrefix(out, ours); rest != "abc2Jdefgh" {
			t.Errorf("%s: Clean left %q", name, rest)
		}
		if ansi.StringWidth(in) != ansi.StringWidth(out) {
			t.Errorf("%s: width %d became %d", name, ansi.StringWidth(in), ansi.StringWidth(out))
		}
	}
}

func FuzzClean(f *testing.F) {
	f.Add("a\x1b]52;c;ZQ==\x07b\x1b[1m\u009b\u202e\x9b2J")
	tk := Resolve(Mocha())
	f.Fuzz(func(t *testing.T, s string) {
		out := tk.Clean(s)
		// Width is kept exactly where the library measures one way: text
		// with no ESC in it (its two parsers differ on a broken escape).
		// A dropped control before a mark can let two clusters join
		// ("\u1a40\x1f\u1a6f" is two cells, one without the \x1f): only a
		// drop followed by ASCII or nothing keeps the width exactly.
		if utf8.ValidString(s) && !strings.Contains(s, "\x1b") && !joins(s) && ansi.StringWidth(out) != ansi.StringWidth(s) {
			t.Fatalf("width %d -> %d: %q -> %q", ansi.StringWidth(s), ansi.StringWidth(out), s, out)
		}
		if tk.Clean(out) != out {
			t.Fatalf("not stable: %q -> %q -> %q", s, out, tk.Clean(out))
		}
		if !utf8.ValidString(out) || strings.ContainsFunc(out, func(r rune) bool { return r != 0x1b && termsafe.Bad(r) }) {
			t.Fatalf("a control is left: %q -> %q", s, out)
		}
		for i := strings.IndexByte(out, 0x1b); i >= 0; i = strings.IndexByte(out, 0x1b) {
			j := sgrEnd(out, i)
			if j < 0 || !tk.known[out[i:j]] {
				t.Fatalf("an escape the theme does not write is left: %q -> %q", s, out)
			}
			out = out[j:]
		}
	})
}

// joins reports whether s has a rune Clean drops followed by one that is
// not ASCII.
func joins(s string) bool {
	drop := false
	for _, r := range s {
		if drop && r >= utf8.RuneSelf {
			return true
		}
		drop = r < 0x20 && r != '\n' || termsafe.Bad(r)
	}
	return false
}

// EscSpaces is Esc with each run of spaces as centre dots in the Space
// role; RenderEsc puts the row's role back after it.
func TestEscSpaces(t *testing.T) {
	for _, th := range []*Theme{Mocha(), MonoTheme()} {
		tk := Resolve(th)
		open, closeSeq := tk.SGR(Space)
		if open == "" || closeSeq != hiddenClose {
			t.Fatalf("%s: the Space role is %q %q", th.Name, open, closeSeq)
		}
		hOpen, hClose := tk.SGR(Hidden)
		for _, c := range []struct{ in, want string }{
			{"", ""},
			{"none", "none"},
			{" a", open + "·" + closeSeq + "a"},
			{"a   b ", "a" + open + "···" + closeSeq + "b" + open + "·" + closeSeq},
			{"a \x1b b", "a" + open + "·" + closeSeq + hOpen + `\x1b` + hClose + open + "·" + closeSeq + "b"},
			{"a\u00a0b", "a\u00a0b"}, // a no-break space is not a space
			{"a·b", "a·b"},           // the sample's own dot is not in the role
		} {
			if got := tk.EscSpaces(c.in); got != c.want {
				t.Errorf("%s: EscSpaces(%q) = %q, want %q", th.Name, c.in, got, c.want)
			}
		}
		cur, _ := tk.SGR(Cursor)
		if got := tk.RenderEsc(Cursor, tk.EscSpaces("a b")); !strings.Contains(got, closeSeq+cur+"b") {
			t.Errorf("%s: the role is not put back after a dot: %q", th.Name, got)
		}
		// Clean has nothing to drop from it.
		if s := tk.RenderEsc(Text, tk.EscSpaces(" a  b ")); tk.Clean(s) != s {
			t.Errorf("%s: Clean changed %q to %q", th.Name, s, tk.Clean(s))
		}
	}
}
