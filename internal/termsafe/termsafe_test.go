package termsafe

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain → ok":           "plain → ok",
		"a\x1b[2Jb":            `a\x1b[2Jb`,
		"\x1b]52;c;ZQ==\x07":   `\x1b]52;c;ZQ==\x07`,
		"a\u009b2J":            `a\u009b2J`,
		"x\u202eexe.txt\u202c": `x\u202eexe.txt\u202c`,
		"\u2066\u200f\u061c":   `\u2066\u200f\u061c`,
		"lone\x9b":             `lone\x9b`,
		"tab\tnl\n\x7f":        `tab\tnl\n\x7f`,
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Text("a\tb\nc\x1b"); got != "a\tb\nc\\x1b" {
		t.Errorf("Text = %q", got)
	}
}

func FuzzLine(f *testing.F) {
	f.Add("a\x1b[2J\u009b\u202e\x9b\n")
	f.Fuzz(func(t *testing.T, s string) {
		for _, out := range []string{Line(s), Text(s)} {
			if !utf8.ValidString(out) || strings.ContainsFunc(out, Bad) {
				t.Fatalf("%q -> %q", s, out)
			}
		}
		if strings.ContainsAny(Line(s), "\n\t") {
			t.Fatalf("Line kept a line break: %q", Line(s))
		}
	})
}

// TestWriterJSON: JSON through the Writer, in writes of any size, is the
// same JSON with no control raw.
func TestWriterJSON(t *testing.T) {
	v := map[string]string{"s": "a\u009b2J\u202e→\x1b", "t": strings.Repeat("é→", 50)}
	raw, _ := json.Marshal(v)
	for step := 1; step <= 7; step++ {
		var out bytes.Buffer
		w := &Writer{W: &out}
		for i := 0; i < len(raw); i += step {
			_, _ = w.Write(raw[i:min(i+step, len(raw))])
		}
		_ = w.Flush()
		var back map[string]string
		if err := json.Unmarshal(out.Bytes(), &back); err != nil || back["s"] != v["s"] || back["t"] != v["t"] {
			t.Fatalf("step %d: %v %q", step, err, out.String())
		}
		if strings.ContainsFunc(out.String(), Bad) {
			t.Fatalf("step %d: raw control in %q", step, out.String())
		}
	}
}

// TestJSON: encoding/json's output through JSON carries no Hidden rune
// raw, is still JSON, and decodes to the same strings.
func TestJSON(t *testing.T) {
	in := map[string]string{"k\u009b": "a\x1b]52;c;ZQ==\x07 \u009b2J \u202eexe.txt\u202c \u200b \x7f plain → ok"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	got := JSON(b)
	if bytes.ContainsFunc(got, Hidden) || bytes.IndexByte(got, 0x7f) >= 0 {
		t.Errorf("a hidden rune is left raw: %q", got)
	}
	var back map[string]string
	if err := json.Unmarshal(got, &back); err != nil {
		t.Fatalf("not JSON: %v (%q)", err, got)
	}
	for k, v := range in {
		if back[k] != v {
			t.Errorf("%q: %q, want %q", k, back[k], v)
		}
	}
	// Through the Writer it is unchanged.
	var out bytes.Buffer
	w := &Writer{W: &out}
	_, _ = w.Write(got)
	_ = w.Flush()
	if out.String() != string(got) {
		t.Errorf("the Writer changed the JSON: %q", out.String())
	}
	if plain := []byte(`{"a":"b → c"}`); &JSON(plain)[0] != &plain[0] {
		t.Error("clean JSON is copied")
	}
}
