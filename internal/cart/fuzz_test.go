package cart

import (
	"testing"

	"staticbench/internal/evidence"
)

// FuzzFeatureCondition renders arbitrary feature paths and values (a
// case file can carry any key): it never panics, and a rendered
// condition is non-empty with balanced parentheses outside literals.
func FuzzFeatureCondition(f *testing.F) {
	for _, s := range [][2]string{
		{"pe.number_of_sections", "7"}, {"pe.sections.name", ".text"}, {"pe.imports", "a.dll!ord1"},
		{"pe.version_info", "a=b"}, {"pe.timestamp", "2024-03"}, {"pe.machine", "MACHINE_I386"},
		{"pe.signatures.certificates.issuer", "\x00\"\\"}, {"sb.pe.x", "1"}, {"dotnet.guids", "g"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, path, value string) {
		cond, _, err := FeatureCondition(path, value)
		if err != "" {
			return
		}
		if cond == "" {
			t.Fatalf("%s=%q: empty condition", path, value)
		}
		depth, inStr := 0, false
		for i := 0; i < len(cond); i++ {
			switch c := cond[i]; {
			case inStr && c == '\\':
				i++
			case c == '"':
				inStr = !inStr
			case !inStr && c == '(':
				depth++
			case !inStr && c == ')':
				depth--
			}
			if depth < 0 {
				t.Fatalf("%q: unbalanced", cond)
			}
		}
		if depth != 0 || inStr {
			t.Fatalf("%q: unbalanced", cond)
		}
		// The key round-trips into a cart item the same way.
		if k, e := evidence.FeatureKey(path, value); e == nil {
			items := Build([]evidence.CartItem{{ID: 1, Key: k.String()}}, Env{})
			if len(items) != 1 {
				t.Fatal("no item")
			}
		}
	})
}
