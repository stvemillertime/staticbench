package profile

import (
	"errors"
	"testing"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// FuzzParseQuery: the lexer, parser and compiler never panic; every error
// is a positioned *Error inside the expression; and a parsed expression
// prints to canonical text that parses back to the same text and compiles
// to a filter that agrees with the original on a few entries.
func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{
		`good == 0 and mal <= 50 and not tags ~ "hunt*"`,
		`kind in [yara_rule, capa_rule] and good == 0`,
		`mal >= 5 and good% < 0.01`,
		`meta.tlp != "red" and meta.author ~ "sm*"`,
		`kind == capa_rule and not namespace ~ "host-interaction/file-system/*"`,
		`"hunt" in tags or (carted and not chaff)`,
		`value =~ "^a.b$" or mal == -1.5 or x == 3d`,
		`has meta.mitre`, `((((`, `"\`, `kind in [`, `not not not carted`, `a == 'b\'c'`,
	} {
		f.Add(s)
	}
	ents := []*session.Entry{
		rule("prod", "Qak", prevalence(5, 0), map[string]string{"tags": "hunt x", "tlp": "red"}, 2),
		capaRule("vm", "anti-analysis/x", prevalence(1, 0)),
		feature("pe.imphash", "7d1c", nil),
		str("abc", &chaff.Score{Verdict: chaff.ExactHit, Files: 3}, nil),
	}
	env := &Env{Buffer: evidence.BufferID{1}, Carted: func(string) bool { return true }}
	f.Fuzz(func(t *testing.T, src string) {
		n, err := Parse(src)
		if err != nil {
			var qe *Error
			if !errors.As(err, &qe) || qe.Pos < 0 || qe.Pos > len(src) {
				t.Fatalf("%q: error %v is not positioned within the expression", src, err)
			}
			_ = qe.Caret()
			return
		}
		if n == nil {
			return
		}
		canon := n.String()
		again, err := Parse(canon)
		if err != nil {
			t.Fatalf("%q: canonical %q does not parse: %v", src, canon, err)
		}
		if again.String() != canon {
			t.Fatalf("%q: canonical %q re-prints as %q", src, canon, again.String())
		}
		f1, err1 := Compile(src)
		f2, err2 := Compile(canon)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("%q vs %q: compile disagrees: %v / %v", src, canon, err1, err2)
		}
		if err1 != nil {
			var qe *Error
			if !errors.As(err1, &qe) || qe.Pos < 0 || qe.Pos > len(src) {
				t.Fatalf("%q: compile error %v is not positioned", src, err1)
			}
			return
		}
		for _, e := range ents {
			if f1.Match(e, env) != f2.Match(e, env) {
				t.Fatalf("%q vs %q disagree on %s", src, canon, e.Key)
			}
		}
	})
}
