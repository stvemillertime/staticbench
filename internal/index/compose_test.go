package index

import (
	"crypto/sha256"
	"slices"
	"sort"
	"testing"

	"staticbench/internal/evidence"
)

func names(w *world, rows []PivotRow) []string {
	byHash := map[evidence.BufferID]string{}
	for _, n := range []string{"m1", "m2", "m3", "m4", "g1", "g2", "dup", "u1"} {
		byHash[sha256.Sum256([]byte(n))] = n
	}
	var out []string
	for _, r := range rows {
		out = append(out, byHash[r.SHA256])
	}
	sort.Strings(out)
	return out
}

// TestPivotSet: k1 is on m1..m4, g1, dup and u1; k2 on m1; k3 on g1 and
// g2. Terms apply left to right, a key the index lacks has no samples,
// and one term is Pivot.
func TestPivotSet(t *testing.T) {
	w := newWorld(t)
	k1, k2, k3 := w.keys["k1"], w.keys["k2"], w.keys["k3"]
	const missing = "feature:pe.imphash=ffffffffffffffffffffffffffffffff"
	for _, c := range []struct {
		name  string
		terms []PivotTerm
		want  []string
	}{
		{"one", []PivotTerm{{Key: k2}}, []string{"m1"}},
		{"and", []PivotTerm{{Key: k1}, {And, k3}}, []string{"g1"}},
		{"or", []PivotTerm{{Key: k2}, {Or, k3}}, []string{"g1", "g2", "m1"}},
		{"and then or", []PivotTerm{{Key: k1}, {And, k2}, {Or, k3}}, []string{"g1", "g2", "m1"}},
		{"or then and", []PivotTerm{{Key: k2}, {Or, k3}, {And, k1}}, []string{"g1", "m1"}},
		{"and missing", []PivotTerm{{Key: k1}, {And, missing}}, nil},
		{"or missing", []PivotTerm{{Key: k2}, {Or, missing}}, []string{"m1"}},
		{"missing first", []PivotTerm{{Key: missing}, {Or, k2}}, []string{"m1"}},
	} {
		res, err := w.db.PivotSet(ctx, c.terms, PivotOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := names(w, res.Rows); !slices.Equal(got, c.want) || res.Total != len(c.want) {
			t.Errorf("%s: %v (total %d), want %v", c.name, got, res.Total, c.want)
		}
		if res.Key != PivotExpr(c.terms) {
			t.Errorf("%s: key %q", c.name, res.Key)
		}
		for _, r := range res.Rows {
			if r.ID != w.idOf(r.SHA256) {
				t.Errorf("%s: row ID %d, want %d", c.name, r.ID, w.idOf(r.SHA256))
			}
		}
	}
	// One term gives what Pivot gives, row for row.
	a, _ := w.db.Pivot(ctx, k1, PivotOptions{})
	b, _ := w.db.PivotSet(ctx, []PivotTerm{{Key: k1}}, PivotOptions{})
	if len(a.Rows) != len(b.Rows) || a.Total != b.Total {
		t.Fatalf("pivot %d rows, set %d", len(a.Rows), len(b.Rows))
	}
	for i := range a.Rows {
		if a.Rows[i].SHA256 != b.Rows[i].SHA256 || a.Rows[i].Source != b.Rows[i].Source || a.Rows[i].ID != b.Rows[i].ID {
			t.Errorf("row %d: %+v vs %+v", i, a.Rows[i], b.Rows[i])
		}
	}
	// The corpus filter and the limit apply to the composed set.
	res, err := w.db.PivotSet(ctx, []PivotTerm{{Key: k1}, {Or, k3}}, PivotOptions{Corpus: "goodware", Limit: 1})
	if err != nil || res.Total != 3 || len(res.Rows) != 1 || !res.Rows[0].Good {
		t.Errorf("goodware, limit 1: %+v %v", res, err)
	}
	if _, err := w.db.PivotSet(ctx, []PivotTerm{{Key: k1}, {Key: k2}}, PivotOptions{}); err == nil {
		t.Error("a second term without an operation was accepted")
	}
	if _, err := w.db.PivotSet(ctx, make([]PivotTerm, MaxPivotTerms+1), PivotOptions{}); err == nil {
		t.Error("too many terms were accepted")
	}
}

func TestPivotExpr(t *testing.T) {
	terms := []PivotTerm{{Key: "yara:prod/Qak_Loader_A"}, {And, "feature:pe.rich_hash=51e0"}, {Or, "capa:encrypt data using RC4"}}
	s := PivotExpr(terms)
	if s != "yara:prod/Qak_Loader_A ∩ feature:pe.rich_hash=51e0 ∪ capa:encrypt data using RC4" {
		t.Errorf("expr %q", s)
	}
	if got := ParsePivotExpr(s); !slices.Equal(got, terms) {
		t.Errorf("parsed %+v", got)
	}
	if got := ParsePivotExpr("feature:a=b"); len(got) != 1 || got[0].Key != "feature:a=b" || got[0].Op != 0 {
		t.Errorf("one key: %+v", got)
	}
	if got := ParsePivotExpr(""); got != nil {
		t.Errorf("empty: %+v", got)
	}
}

// TestSamplesEvidence: each sample's row and every key posted for it; a
// sample the index does not hold is absent.
func TestSamplesEvidence(t *testing.T) {
	w := newWorld(t)
	sha := func(n string) evidence.BufferID { return sha256.Sum256([]byte(n)) }
	got, err := w.db.SamplesEvidence(ctx, []evidence.BufferID{sha("m1"), sha("g1"), sha("nope"), sha("m1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d samples, want m1 and g1", len(got))
	}
	m1 := got[sha("m1")]
	want := []string{w.keys["k1"], w.keys["k2"]}
	sort.Strings(want)
	if !slices.Equal(m1.Keys, want) || !m1.Row.Mal || m1.Row.ID != w.idOf(sha("m1")) {
		t.Errorf("m1: %+v", m1)
	}
	g1 := got[sha("g1")]
	want = []string{w.keys["k1"], w.keys["k3"]}
	sort.Strings(want)
	if !slices.Equal(g1.Keys, want) || !g1.Row.Good {
		t.Errorf("g1: %+v", g1)
	}
}
