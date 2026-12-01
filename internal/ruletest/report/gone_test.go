package report

import (
	"slices"
	"strings"
	"testing"
)

// TestOldSpecStillLoads: a test file from when samples had families, with a
// families list and family goals, loads; those are dropped and are not
// written back.
func TestOldSpecStillLoads(t *testing.T) {
	src := `goals = ["fp_files == 0", "recall(LoaderX) >= 0.9", "precision >= 0.99", "families == 2", "tp_files >= 3"]
families = ["loaderx"]

[[match]]
sha256 = "` + strings.Repeat("ab", 32) + `"
note = "original"
`
	s, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Goals, []string{"fp_files == 0", "tp_files >= 3"}) || len(s.Match) != 1 {
		t.Fatalf("spec: %+v", s)
	}
	out, err := s.Encode("R")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"famil", "recall", "precision"} {
		if strings.Contains(string(out), w) {
			t.Errorf("written spec names %s:\n%s", w, out)
		}
	}
	for _, bad := range []string{"recall(x) >= 0.9", "precision >= 0.9", "families == 2", "tp_files(x) > 1"} {
		if _, err := ParseGoal(bad); err == nil {
			t.Errorf("goal %q accepted", bad)
		}
	}
	if _, err := Parse([]byte("bogus = true\n")); err == nil {
		t.Error("an unknown key was accepted")
	}
}
