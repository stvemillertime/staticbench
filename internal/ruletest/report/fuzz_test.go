package report

import (
	"math"
	"strings"
	"testing"
)

func FuzzParseSpec(f *testing.F) {
	f.Add("goals = [\"fp_files == 0\"]\n[[match]]\nsha256 = \"" + strings.Repeat("ab", 32) + "\"\nexpect_offsets = { \"$a\" = 0x10 }\n")
	f.Add("[[no_match]]\nsha256 = 1\n")
	f.Add("goals = [\"tp_files >= 1\"]\nbogus = true\n")
	f.Fuzz(func(t *testing.T, src string) {
		s, err := Parse([]byte(src))
		if err != nil {
			return
		}
		out, err := s.Encode("R")
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		back, err := Parse(out)
		if err != nil {
			t.Fatalf("round trip: %v\n%s", err, out)
		}
		if len(back.Goals) != len(s.Goals) || len(back.Match) != len(s.Match) || len(back.NoMatch) != len(s.NoMatch) {
			t.Fatalf("round trip changed the spec: %+v vs %+v", s, back)
		}
	})
}

func FuzzParseGoal(f *testing.F) {
	for _, s := range []string{"fp_files == 0", "recall(loaderx) >= 0.9", "precision>=.99", "overlap < 1", "tp_files"} {
		f.Add(s, 0.5, 1.0)
	}
	f.Fuzz(func(t *testing.T, s string, lo, hi float64) {
		g, err := ParseGoal(s)
		if err != nil {
			return
		}
		if math.IsNaN(lo) || math.IsNaN(hi) || lo > hi {
			return
		}
		r := g.Eval(Value{Lo: lo, Hi: hi})
		if lo == hi && r.State == GoalUnknown {
			t.Fatalf("%s over an exact %v is undecided", s, lo)
		}
		_ = g.GoodStop()
	})
}
