package wizard

import (
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// TestMetaString: a meta value with a quote, a backslash, line breaks,
// control bytes, a bidi override and invalid UTF-8 is one YARA-X string
// literal that compiles (yr 1.23 has no \u escape) and keeps its text.
func TestMetaString(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`plain Müller`, `"plain Müller"`},
		{"a\"b\\c\nd\re\tf", `"a\"b\\c\nd\re\tf"`},
		{"x\x00\x07\x1b[2J\x7f", `"x\x00\x07\x1b[2J\x7f"`},
		{"rtl\u202eexe.txt", `"rtl\xe2\x80\xaeexe.txt"`},
		{"bad\xff\xfe", `"bad\xff\xfe"`},
		{"*/ end", `"*/ end"`},
	} {
		got := MetaString(c.in)
		if got != c.want {
			t.Errorf("MetaString(%q) = %s, want %s", c.in, got, c.want)
		}
		if _, err := yara_x.Compile("rule r { meta: d = " + got + " condition: true }"); err != nil {
			t.Errorf("MetaString(%q) = %s does not compile: %v", c.in, got, err)
		}
	}
}
