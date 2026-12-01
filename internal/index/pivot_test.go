package index

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
)

// TestPivot: the world's k1 sits on m1..m4, g1, dup and u1. A pivot lists
// each with its polarity and corpora, in ingest order; the
// corpus filter, the limit (Total stays the full count) and an unknown
// key or corpus behave.
func TestPivot(t *testing.T) {
	w := newWorld(t)
	res, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 7 || len(res.Rows) != 7 || res.Truncated() {
		t.Fatalf("total %d rows %d", res.Total, len(res.Rows))
	}
	byName := map[[32]byte]PivotRow{}
	for _, r := range res.Rows {
		byName[r.SHA256] = r
	}
	row := func(name string) PivotRow { return byName[sha256.Sum256([]byte(name))] }
	if r := row("m1"); r.Polarity() != "mal" ||
		!slices.Equal(r.Corpora, []string{"malware"}) || r.Source != "m1" || r.Size != 1 {
		t.Errorf("m1: %+v", r)
	}
	if r := row("dup"); r.Polarity() != "both" || !slices.Equal(r.Corpora, []string{"goodware", "malware"}) {
		t.Errorf("dup: %+v", r)
	}
	if r := row("u1"); r.Polarity() != "unknown" {
		t.Errorf("u1: %+v", r)
	}
	if r := row("g1"); r.Polarity() != "good" {
		t.Errorf("g1: %+v", r)
	}
	for i := 1; i < len(res.Rows); i++ { // ingest (sample id) order
		a, b := res.Rows[i-1].SHA256, res.Rows[i].SHA256
		if w.idOf(a) > w.idOf(b) {
			t.Errorf("rows out of ingest order at %d", i)
		}
	}

	good, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{Corpus: "goodware"})
	if err != nil {
		t.Fatal(err)
	}
	if good.Total != 2 || len(good.Rows) != 2 {
		t.Fatalf("goodware: %+v", good)
	}
	for _, r := range good.Rows {
		if !r.Good {
			t.Errorf("goodware pivot returned %+v", r)
		}
	}

	cut, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	if cut.Total != 7 || len(cut.Rows) != 3 || !cut.Truncated() {
		t.Errorf("limit: total %d rows %d", cut.Total, len(cut.Rows))
	}

	none, err := w.db.Pivot(ctx, "feature:not.indexed=x", PivotOptions{})
	if err != nil || none.Total != 0 || len(none.Rows) != 0 {
		t.Errorf("unindexed key: %+v %v", none, err)
	}
	empty, err := w.db.Pivot(ctx, w.keys["k4"], PivotOptions{})
	if err != nil || empty.Total != 0 || empty.Rows == nil {
		t.Errorf("key with no postings: %+v %v", empty, err)
	}
	if _, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{Corpus: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown corpus: %v", err)
	}
}

func (w *world) idOf(sha [32]byte) int64 {
	for name, id := range w.samples {
		if sha256.Sum256([]byte(name)) == sha {
			return id
		}
	}
	return -1
}

func TestPivotSamples(t *testing.T) {
	w := newWorld(t)
	res, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := len(res.Rows) - 1; i >= 0; i-- { // reversed: the order given is kept
		ids = append(ids, w.idOf(res.Rows[i].SHA256))
	}
	ids = append(ids, 1<<40) // gone from the index: skipped
	rows, err := w.db.PivotSamples(ctx, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(res.Rows) {
		t.Fatalf("%d rows for %d", len(rows), len(res.Rows))
	}
	for i, r := range rows {
		want := res.Rows[len(res.Rows)-1-i]
		if r.SHA256 != want.SHA256 || r.Polarity() != want.Polarity() || !slices.Equal(r.Corpora, want.Corpora) {
			t.Errorf("row %d: %+v, want %+v", i, r, want)
		}
	}
}

// TestBuilt: a pivot row carries the month the sample says it was built
// (sample.built, set from its feature:pe.timestamp key), and a month no
// compiler wrote clears it.
func TestBuilt(t *testing.T) {
	w := newWorld(t)
	built := func() int64 {
		res, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Rows {
			if r.SHA256 == sha256.Sum256([]byte("m1")) {
				return r.Built
			}
		}
		t.Fatal("m1 not in the pivot")
		return 0
	}
	if got := built(); got != 0 {
		t.Fatalf("built before SetBuilt = %d", got)
	}
	write(t, w.db, func(tx *Tx) error { return tx.SetBuilt(ctx, w.samples["m1"], "2011-10") })
	if got := built(); got != 1317427200 { // 2011-10-01 UTC
		t.Fatalf("built = %d", got)
	}
	write(t, w.db, func(tx *Tx) error { return tx.SetBuilt(ctx, w.samples["m1"], "1970-01") })
	if got := built(); got != 0 {
		t.Fatalf("built after a 1970 stamp = %d", got)
	}
	// The exact seconds, with the same guard.
	write(t, w.db, func(tx *Tx) error { return tx.SetBuiltAt(ctx, w.samples["m1"], 1318012345) })
	if got := built(); got != 1318012345 {
		t.Fatalf("built at = %d", got)
	}
	write(t, w.db, func(tx *Tx) error { return tx.SetBuiltAt(ctx, w.samples["m1"], 12345) })
	if got := built(); got != 0 {
		t.Fatalf("built after a 1970 time = %d", got)
	}
}

// TestBuiltText: an exact time is drawn to the second; a month-only
// value from an older index stays a month, never a made-up time.
func TestBuiltText(t *testing.T) {
	for _, c := range []struct {
		unix int64
		want string
	}{
		{0, ""},
		{-5, ""},
		{1318012345, "2011-10-07 18:32:25 UTC"},
		{1317427200, "2011-10 (month only)"},    // 2011-10-01 00:00:00: a bucketed month
		{1317427201, "2011-10-01 00:00:01 UTC"}, // one second past is exact
	} {
		if got := BuiltText(c.unix); got != c.want {
			t.Errorf("BuiltText(%d) = %q, want %q", c.unix, got, c.want)
		}
	}
}
