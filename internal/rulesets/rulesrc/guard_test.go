package rulesrc

import "testing"

func TestIntLiteral(t *testing.T) {
	for in, want := range map[string]int64{"10": 10, "0x10": 16, "0o10": 8, "2KB": 2048, "3MB": 3 << 20, "0x1KB": 1024} {
		got, ok := intLiteral(token{kind: tWord, text: in})
		if !ok || got != want {
			t.Errorf("%s: %d %v, want %d", in, got, ok, want)
		}
	}
	for _, in := range []string{"x", "1.5", "99999999999999999999", "9223372036854775807MB", "0xZZ"} {
		if _, ok := intLiteral(token{kind: tWord, text: in}); ok {
			t.Errorf("%s accepted", in)
		}
	}
}

func FuzzGuardTerms(f *testing.F) {
	f.Add("is_pe and filesize < 2MB and $a")
	f.Add("(a or b) and filesize >= 0x10 and 5 > filesize")
	f.Add("a ) and ( b")
	f.Fuzz(func(t *testing.T, cond string) {
		toks, err := tokenize(cond)
		if err != nil {
			return
		}
		for _, term := range condGuardTerms(toks) {
			if term.ref == "" && term.min < 0 {
				t.Fatalf("bad size term %+v", term)
			}
		}
	})
}
