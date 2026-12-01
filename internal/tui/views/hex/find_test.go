package hex

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

func TestParseQuery(t *testing.T) {
	for _, c := range []struct {
		in    string
		ok    bool
		bytes string // a byte query's needle, in hex
		text  bool
	}{
		{"", false, "", false},
		{"  ", false, "", false},
		{"a", false, "", false}, // one letter
		{"MZ", true, "", true},
		{"dead", true, "", true}, // a word of hex digits is text
		{"cafe", true, "", true},
		{"4d5a", true, "", true},
		{"4d 5a", true, "4d5a", false},
		{"4D 5a 90", true, "4d5a90", false},
		{"{4d5a}", true, "4d5a", false},
		{"{4d 5a", true, "4d5a", false}, // the brace not closed yet
		{"{4d 5", false, "", false},     // half a byte
		{"{}", false, "", false},
		{"{zz}", false, "", false},
		{"de ad beef", true, "", true}, // not all pairs: text
		{"4d", true, "", true},         // one pair is text
	} {
		q, ok := parseQuery(c.in)
		if ok != c.ok {
			t.Errorf("%q: ok %v, want %v", c.in, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if c.text {
			if len(q.needles) != 2 || !q.needles[0].fold || len(q.needles[1].b) != 2*len(q.needles[0].b) {
				t.Errorf("%q: text needles %+v", c.in, q.needles)
			}
			continue
		}
		if len(q.needles) != 1 || q.needles[0].fold || strings.ToLower(hexOf(q.needles[0].b)) != c.bytes {
			t.Errorf("%q: byte needles %+v, want %s", c.in, q.needles, c.bytes)
		}
	}
}

func hexOf(b []byte) string { return fmt.Sprintf("%x", b) }

func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{"", "{", "{4d 5a}", "4d 5a", "Hello", "{4", "\xff\xfe", "{ }"} {
		f.Add(s, []byte("MZ\x90\x00hello H\x00e\x00l\x00l\x00o\x00"))
	}
	f.Fuzz(func(t *testing.T, s string, data []byte) {
		q, ok := parseQuery(s)
		if !ok {
			return
		}
		found, _ := scan(data, q, func() bool { return false })
		for _, m := range found {
			if m.off < 0 || m.n <= 0 || m.off+m.n > len(data) {
				t.Fatalf("%q: match %+v outside %d bytes", s, m, len(data))
			}
		}
	})
}

func never() bool { return false }

func TestScan(t *testing.T) {
	wide := func(s string) []byte {
		var b []byte
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	data := slices.Concat([]byte("MZ\x90\x00 Hello "), wide("heLLo"), []byte(" HELLO\x00\x4d\x5a"))
	offs := func(q string) (out []int) {
		pq, ok := parseQuery(q)
		if !ok {
			t.Fatalf("%q does not parse", q)
		}
		found, more := scan(data, pq, never)
		if more {
			t.Errorf("%q: more", q)
		}
		for _, m := range found {
			out = append(out, m.off)
		}
		return out
	}
	if got := offs("hello"); !slices.Equal(got, []int{5, 11, 22}) {
		t.Errorf("hello (ASCII, wide, upper case): %v", got)
	}
	if got := offs("{4d 5a}"); !slices.Equal(got, []int{0, 28}) {
		t.Errorf("{4d 5a}: %v", got)
	}
	if got := offs("4D 5A 90"); !slices.Equal(got, []int{0}) {
		t.Errorf("4D 5A 90: %v", got)
	}
	if got := offs("zzz"); got != nil {
		t.Errorf("zzz: %v", got)
	}

	// A match over a chunk's end is found once, and the offsets stay in
	// order from chunk to chunk.
	big := make([]byte, findChunk+64)
	copy(big[findChunk-3:], "needle")
	copy(big[10:], "NEEDLE")
	copy(big[findChunk+20:], wide("Needle"))
	pq, _ := parseQuery("needle")
	found, _ := scan(big, pq, never)
	if len(found) != 3 || found[0].off != 10 || found[1].off != findChunk-3 || found[2].off != findChunk+20 || found[2].n != 12 {
		t.Errorf("over a chunk's end: %+v", found)
	}

	// The cap: maxFound of them, and more.
	many := bytes.Repeat([]byte("ab"), maxFound+50)
	pq, _ = parseQuery("ab")
	if found, more := scan(many, pq, never); len(found) != maxFound || !more || found[1].off != 2 {
		t.Errorf("the cap: %d found, more %v", len(found), more)
	}

	// A scan that was replaced finds nothing.
	if found, _ := scan(big, pq, func() bool { return true }); found != nil {
		t.Errorf("a stale scan found %d", len(found))
	}
}

// TestFind: the view's search selects the first match from where the
// typing began, steps round the ends, counts, and draws the matches in
// the Found role.
func TestFind(t *testing.T) {
	data := make([]byte, 4096)
	for _, o := range []int{0x40, 0x400, 0xc00} {
		copy(data[o:], "http://")
	}
	v := New(data)
	tk := mono
	v.Render(views.Context{W: 100, H: 12, Tokens: tk})
	v.Show(0x100, 1)
	if _, ok := any(v).(views.Finder); !ok {
		t.Fatal("the Hex view is no views.Finder")
	}
	v.SetFilter("ht", true)
	v.SetFilter("http", true)
	if c := v.SearchCount(); c.Shown != 3 || !c.Found || c.Busy || c.String() != "3 found" {
		t.Fatalf("count %+v %q", c, c.String())
	}
	if lo, hi, ok := v.Selection(); !ok || lo != 0x400 || hi != 0x403 {
		t.Errorf("typing: selection %#x-%#x %v, want the first match after 0x100", lo, hi, ok)
	}
	want := []int{0xc00, 0x40, 0x400}
	for i, w := range want {
		if !v.FindStep(1) || v.Cursor() != w {
			t.Errorf("step %d: cursor %#x, want %#x", i, v.Cursor(), w)
		}
	}
	if !v.FindStep(-1) || v.Cursor() != 0x40 {
		t.Errorf("step back: cursor %#x", v.Cursor())
	}
	if !v.FindStep(-1) || v.Cursor() != 0xc00 {
		t.Errorf("step back round the start: cursor %#x", v.Cursor())
	}
	v.Show(0x40, 1)
	v.Render(views.Context{W: 100, H: 12, Tokens: tk})
	found := func(off int) bool { r, ok := v.Mark(off); return ok && r == theme.Found }
	if !found(0x40) || !found(0x43) || found(0x44) {
		t.Errorf("marks: %v %v %v", found(0x40), found(0x43), found(0x44))
	}
	v.SetFilter("", false)
	v.Render(views.Context{W: 100, H: 12, Tokens: tk})
	if c := v.SearchCount(); c.Shown != 0 || found(0x40) || v.FindStep(1) {
		t.Errorf("cleared: %+v", c)
	}
}
