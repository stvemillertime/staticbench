package index

import (
	"testing"

	"staticbench/internal/evidence"
)

// TestRVSTOR006KeyTextStoredOnce: evidence_key's text is stored once.
// Today the table holds it and its UNIQUE(key) index holds it again
// (1,487 MiB and 1,503 MiB on the real home). The R2 prototype replaces
// the text index with key_hash(h, id), a 64-bit hash checked against the
// text.
func TestRVSTOR006KeyTextStoredOnce(t *testing.T) {
	db := openTest(t)
	rows, err := db.r.QueryContext(ctx, `SELECT il.name FROM pragma_index_list('evidence_key') il
		JOIN pragma_index_info(il.name) ii WHERE ii.name = 'key'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		t.Errorf("index %s holds evidence_key's text a second time", name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestRVSTOR004LoneFeatureKeyIsNotAKey: a feature key only one sample
// carries is not an evidence_key row with its postings and prevalence
// (10.9 M of the real home's 18.2 M keys), yet it still answers as one
// file and pivots to its sample.
func TestRVSTOR004LoneFeatureKeyIsNotAKey(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error {
		return tx.Recompute(ctx, 7, []string{w.keys["k1"], w.keys["k2"], w.keys["k3"]})
	})
	var n int
	if err := w.db.r.QueryRowContext(ctx, `SELECT count(*) FROM evidence_key WHERE key = ?`, w.keys["k2"]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("k2 (on m1 alone) is an evidence_key row")
	}
	got := w.prevalence(t, "k2")
	if p := got["k2"]; p.MalFiles != 1 || p.GoodFiles != 0 {
		t.Errorf("k2's prevalence: %+v, want 1 malware file", p)
	}
	res, err := w.db.Pivot(ctx, w.keys["k2"], PivotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || len(res.Rows) != 1 || res.Rows[0].ID != w.samples["m1"] {
		t.Errorf("pivot on k2: %+v, want m1 alone", res)
	}
	_ = evidence.KindFeature
}
