package index

import "testing"

// TestSharedEvidence: SharedEvidence counts a sample's postings among
// the keys given.
func TestSharedEvidence(t *testing.T) {
	w := newWorld(t)
	// k1 is on m1, m2, g1, dup…; k2 on m1 only; k3 on g1 and g2.
	keys := []string{w.keys["k1"], w.keys["k2"], w.keys["k3"], "feature:not.indexed=x", w.keys["k1"]}
	shared, err := w.db.SharedEvidence(ctx, keys, []int64{w.samples["m1"], w.samples["g1"], w.samples["g2"], w.samples["m2"], 99999})
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]int{"m1": 2, "g1": 2, "g2": 1, "m2": 1} {
		if shared[w.samples[name]] != n {
			t.Errorf("%s shares %d, want %d", name, shared[w.samples[name]], n)
		}
	}
	if _, ok := shared[99999]; ok || len(shared) != 4 {
		t.Errorf("shared: %v", shared)
	}
	if got, err := w.db.SharedEvidence(ctx, nil, []int64{1}); err != nil || len(got) != 0 {
		t.Errorf("no keys: %v %v", got, err)
	}
}
