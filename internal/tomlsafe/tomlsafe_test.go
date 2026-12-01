package tomlsafe

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCheckDepth(t *testing.T) {
	deep := func(n int) string { return "a = " + strings.Repeat("{b=", n) + "1" + strings.Repeat("}", n) + "\n" }
	for _, c := range []struct {
		text string
		ok   bool
	}{
		{deep(MaxDepth), true},
		{deep(MaxDepth + 1), false},
		{"a = " + strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1), false},
		{"[t]\n[[u]]\na = [[1, 2], {x = 3}]\n", true},
		// brackets inside strings and comments are not nesting
		{`a = "` + strings.Repeat("{", 100) + `"` + "\n", true},
		{`a = '` + strings.Repeat("[", 100) + `'` + "\n", true},
		{"a = \"\"\"\n" + strings.Repeat("{", 100) + "\n\"\"\"\n", true},
		{"a = '''" + strings.Repeat("[", 100) + "''''\n", true},
		{`a = "q\"{{{{"` + "\n" + deep(MaxDepth), true},
		{"# " + strings.Repeat("{", 100) + "\n" + deep(3), true},
		// an unclosed basic string ends at its line
		{"a = \"" + strings.Repeat("{", 5) + "\n" + deep(MaxDepth+1), false},
	} {
		if err := CheckDepth([]byte(c.text)); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrTooDeep) {
			t.Errorf("%.40q: %v", c.text, err)
		}
	}
}

// TestDecodeRefusesDeepFast is the deep-nesting shape at 256 KiB: refused in
// well under a second, where the decoder alone took minutes.
func TestDecodeRefusesDeepFast(t *testing.T) {
	d := 256 << 10 / 4
	text := "a = " + strings.Repeat("{b=", d) + "1" + strings.Repeat("}", d) + "\n"
	start := time.Now()
	var v map[string]any
	if _, err := Decode([]byte(text), &v); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("decoded: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v", took)
	}
	var ok struct{ A struct{ B int } }
	if md, err := Decode([]byte("a = {b = 2}\nc = 1\n"), &ok); err != nil || ok.A.B != 2 || len(md.Undecoded()) != 1 {
		t.Errorf("%+v %v", ok, err)
	}
}

func FuzzCheckDepth(f *testing.F) {
	f.Add([]byte(`a = {b = "}{", c = ['''x''']} # [`))
	f.Fuzz(func(t *testing.T, b []byte) { _ = CheckDepth(b) })
}
