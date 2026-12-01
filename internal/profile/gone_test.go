package profile

import (
	"strings"
	"testing"
)

// TestGoneFieldsAreDropped: a filter or sort written when
// samples had families still loads; its terms on the gone fields are dropped.
func TestGoneFieldsAreDropped(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`fam >= 5 and good% < 0.01`, `good% < 0.01`},
		{`good == 0 or "qakbot" in families`, `good == 0`},
		{`not (fam == 1) and kind == capa_rule`, `kind == capa_rule`},
		{`families in [pikabot, x]`, ``},
		{`has fam`, ``},
		{`(good == 0 or mal > 1) and fam == 1`, `good == 0 or mal > 1`},
	} {
		f, err := Compile(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if g := f.String(); g != c.want {
			t.Errorf("%s: compiled to %q, want %q", c.in, g, c.want)
		}
		if c.want == "" && !f.Empty() {
			t.Errorf("%s: not the empty filter", c.in)
		}
	}
	s, err := ParseSort([]string{"good asc", "fam desc", "mal asc"})
	if err != nil {
		t.Fatal(err)
	}
	if g := strings.Join(s.Strings(), ","); g != "good asc,mal asc" {
		t.Errorf("sort: %s", g)
	}
	if g := strings.Join(DefaultSort.Strings(), ","); g != "good asc,mal asc" {
		t.Errorf("default sort: %s", g)
	}
}
