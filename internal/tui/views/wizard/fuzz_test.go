package wizard

import (
	"strings"
	"testing"
)

// FuzzHighlight: the highlighter never panics and never drops or adds
// text.
func FuzzHighlight(f *testing.F) {
	for _, s := range []string{`$s1 = "a\"b" ascii wide // c`, "{ 8B ?? }", `pe.imphash() == "x" and #a > 2`, `"unterminated \`, "!=", "$", "= {"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, l string) {
		var b strings.Builder
		for _, s := range Highlight(l) {
			b.WriteString(s.text)
		}
		if b.String() != l {
			t.Fatalf("highlight changed %q to %q", l, b.String())
		}
	})
}
