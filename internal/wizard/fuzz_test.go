package wizard

import (
	"bytes"
	"testing"

	"staticbench/internal/cart"
)

// FuzzParseSchema: any schema.toml parses or fails without panicking, and
// a parsed schema validates any metadata.
func FuzzParseSchema(f *testing.F) {
	f.Add([]byte("[fields.description]\nmin = 20\n[fields.tlp]\ntype = \"enum\"\nvalues = [\"a\"]\n"))
	f.Add([]byte("[fields.x]\nmin = -5\nmax = 3\ntype = \"int\"\nrequired = true\n"))
	f.Add([]byte("[fields]\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseSchema(b, "fuzz")
		if err != nil {
			return
		}
		m := NewMeta(s, "a", "2026-11-13", Sample{})
		for _, fl := range s.Fields {
			m.Set(fl.Name, string(b[:min(len(b), 40)]))
		}
		_ = m.Validate()
	})
}

// FuzzUnquote: cart.Quote's output always unquotes to the same bytes, and
// any input unquotes or fails without panicking.
func FuzzUnquote(f *testing.F) {
	f.Add([]byte("krnl32.dll"), `"\x4"`)
	f.Add([]byte{0, '"', '\\', 0xff}, `"\\"`)
	f.Fuzz(func(t *testing.T, raw []byte, lit string) {
		got, ok := Unquote(cart.Quote(raw))
		if !ok || !bytes.Equal(got, raw) {
			t.Fatalf("round trip %q: %q %v", raw, got, ok)
		}
		_, _ = Unquote(lit)
		_ = longestFixed(lit)
		_, _ = bestAtom([]byte(lit))
	})
}
