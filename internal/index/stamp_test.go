package index

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"staticbench/internal/evidence"
)

// A second in February 2024 that the tests pivot on.
const tPivot = 1708012345

// TestPivotTime is the time pivots' index query: the exact second in
// any field, a window nearest first with the field and the distance, a
// junk time refused, a second on too many samples not listed, and a time
// only one sample has.
func TestPivotTime(t *testing.T) {
	w := newWorld(t)
	set := func(name string, st ...Stamp) {
		write(t, w.db, func(tx *Tx) error { return tx.SetStamps(ctx, w.samples[name], st) })
	}
	exp, _ := evidence.StampPathID("pe.export_timestamp")
	set("m1", Stamp{tPivot, evidence.StampBuilt})
	set("m2", Stamp{tPivot, exp}, Stamp{tPivot + 7, evidence.StampBuilt}) // the export time is the exact one
	set("m3", Stamp{tPivot - 3600, evidence.StampBuilt})
	set("g1", Stamp{tPivot + 86400, evidence.StampBuilt}) // the edge of the day
	set("g2", Stamp{tPivot + 86401, evidence.StampBuilt}) // a second past it
	set("u1", Stamp{tPivot + 40*86400, evidence.StampBuilt})
	// Junk is never stored.
	set("m4", Stamp{0, evidence.StampBuilt}, Stamp{evidence.DelphiTime, evidence.StampBuilt}, Stamp{0xFFFFFFFF, evidence.StampBuilt}, Stamp{5, 999})
	if got, err := w.db.SampleStamps(ctx, w.samples["m4"]); err != nil || len(got) != 0 {
		t.Fatalf("junk stored: %v %v", got, err)
	}
	name := func(r PivotRow) string {
		for n := range w.samples {
			if r.SHA256 == sha256.Sum256([]byte(n)) {
				return n
			}
		}
		return "?"
	}

	// Exact: m1 by its header, m2 by its export table.
	res, err := w.db.PivotTime(ctx, tPivot, 0, PivotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Time || res.Key != "time:1708012345" || res.Total != 2 || len(res.Rows) != 2 {
		t.Fatalf("exact: %+v", res)
	}
	for _, r := range res.Rows {
		want := map[string]string{"m1": "pe.timestamp", "m2": "pe.export_timestamp"}[name(r)]
		if r.Field != want || r.Delta != 0 || r.At != tPivot {
			t.Errorf("exact %s: field %q delta %d at %d", name(r), r.Field, r.Delta, r.At)
		}
	}

	// ±24h: nearest first, each sample once by its nearest time.
	day, err := w.db.PivotTime(ctx, tPivot, DayWindow, PivotOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, r := range day.Rows {
		order = append(order, name(r))
	}
	if day.Key != "time:1708012345±86400" || day.Total != 4 || len(order) != 4 || order[2] != "m3" || order[3] != "g1" {
		t.Fatalf("window: %v %+v", order, day)
	}
	if r := day.Rows[2]; r.Delta != -3600 || r.Field != "pe.timestamp" {
		t.Errorf("m3: %+v", r)
	}
	if r := day.Rows[3]; r.Delta != 86400 {
		t.Errorf("g1: %+v", r)
	}
	// The corpus filter and the limit.
	if good, err := w.db.PivotTime(ctx, tPivot, DayWindow, PivotOptions{Corpus: "goodware"}); err != nil || good.Total != 1 || name(good.Rows[0]) != "g1" {
		t.Errorf("goodware: %+v %v", good, err)
	}
	if cut, err := w.db.PivotTime(ctx, tPivot, DayWindow, PivotOptions{Limit: 1}); err != nil || cut.Total != 4 || len(cut.Rows) != 1 {
		t.Errorf("limit: %+v %v", cut, err)
	}

	// A time only one sample has, and one none has.
	if lone, err := w.db.PivotTime(ctx, tPivot+40*86400, 0, PivotOptions{}); err != nil || lone.Total != 1 || name(lone.Rows[0]) != "u1" {
		t.Errorf("lone: %+v %v", lone, err)
	}
	if none, err := w.db.PivotTime(ctx, tPivot+99, 0, PivotOptions{}); err != nil || none.Total != 0 || none.Rows == nil {
		t.Errorf("none: %+v %v", none, err)
	}

	// Junk is refused with its reason.
	for _, junk := range []int64{0, 0xFFFFFFFF, evidence.DelphiTime, 100, 5_000_000_000} {
		if _, err := w.db.PivotTime(ctx, junk, DayWindow, PivotOptions{}); !errors.Is(err, ErrJunkTime) {
			t.Errorf("junk %d: %v", junk, err)
		}
	}

	// A window past ten years is refused, not wrapped around int64.
	for _, win := range []int64{MaxTimeWindow + 1, 1<<63 - 1} {
		if _, err := w.db.PivotTime(ctx, tPivot, win, PivotOptions{}); !errors.Is(err, ErrTimeWindow) {
			t.Errorf("window %d: %v", win, err)
		}
		if _, err := w.db.PivotSet(ctx, ParsePivotExpr(TimeTerm(tPivot, win)+" ∩ "+w.keys["k1"]), PivotOptions{}); !errors.Is(err, ErrTimeWindow) {
			t.Errorf("composed window %d: %v", win, err)
		}
	}
	// The counts the Inspector shows.
	if c, err := w.db.TimeCounts(ctx, tPivot); err != nil || c.Exact != 2 || c.Day != 4 || c.Common || c.Junk != "" {
		t.Errorf("counts: %+v %v", c, err)
	}
	if c, err := w.db.TimeCounts(ctx, evidence.DelphiTime); err != nil || c.Junk == "" || c.Exact != 0 {
		t.Errorf("junk counts: %+v %v", c, err)
	}

	// A sample analyzed again keeps only what it has now.
	set("m2", Stamp{tPivot + 7, evidence.StampBuilt})
	if res, err := w.db.PivotTime(ctx, tPivot, 0, PivotOptions{}); err != nil || res.Total != 1 {
		t.Errorf("after re-analyze: %+v %v", res, err)
	}
}

// TestPivotTimeTooCommon: a second on more than CommonTime samples is a
// compiler's constant. Asked for exactly it is not listed and the result
// says how many samples have it; in a window it is left out and counted.
func TestPivotTimeTooCommon(t *testing.T) {
	w := newWorld(t)
	busy := int64(tPivot + 600)
	write(t, w.db, func(tx *Tx) error {
		for i := range CommonTime + 1 {
			id, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte{byte(i), byte(i >> 8), 'b'}), Size: 1, IngestedGen: 1})
			if err != nil {
				return err
			}
			if err := tx.SetStamps(ctx, id, []Stamp{{busy, evidence.StampBuilt}}); err != nil {
				return err
			}
		}
		return tx.SetStamps(ctx, w.samples["m1"], []Stamp{{tPivot, evidence.StampBuilt}})
	})
	res, err := w.db.PivotTime(ctx, busy, 0, PivotOptions{})
	if err != nil || !res.Common || res.Total != CommonTime+1 || len(res.Rows) != 0 {
		t.Fatalf("exact: common %v total %d rows %d err %v", res.Common, res.Total, len(res.Rows), err)
	}
	day, err := w.db.PivotTime(ctx, tPivot, DayWindow, PivotOptions{})
	if err != nil || day.Total != 1 || len(day.Rows) != 1 || day.Skipped != 1 || day.Common {
		t.Fatalf("window: total %d rows %d skipped %d err %v", day.Total, len(day.Rows), day.Skipped, err)
	}
	if c, err := w.db.TimeCounts(ctx, busy); err != nil || !c.Common || c.Exact != CommonTime+1 {
		t.Errorf("counts: %+v %v", c, err)
	}
	// Composed: the busy second cannot be combined; a window can.
	if _, err := w.db.PivotSet(ctx, ParsePivotExpr(TimeTerm(busy, 0)+" ∩ "+w.keys["k1"]), PivotOptions{}); !errors.Is(err, ErrCommonTime) {
		t.Errorf("composed busy: %v", err)
	}
}

// TestPivotTimeComposes: time terms are pivot terms like any key.
func TestPivotTimeComposes(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error {
		for n, at := range map[string]int64{"m1": tPivot, "g2": tPivot, "m2": tPivot + 60} {
			if err := tx.SetStamps(ctx, w.samples[n], []Stamp{{at, evidence.StampBuilt}}); err != nil {
				return err
			}
		}
		return nil
	})
	// k1 is on m1..m4, g1, dup, u1; the exact second on m1 and g2.
	and, err := w.db.PivotSet(ctx, ParsePivotExpr("time:1708012345 ∩ "+w.keys["k1"]), PivotOptions{})
	if err != nil || and.Total != 1 || and.Rows[0].SHA256 != sha256.Sum256([]byte("m1")) {
		t.Fatalf("∩: %+v %v", and, err)
	}
	or, err := w.db.PivotSet(ctx, ParsePivotExpr(w.keys["k2"]+" ∪ time:1708012345±3600"), PivotOptions{})
	if err != nil || or.Total != 3 { // k2: m1; the window: m1, g2, m2
		t.Fatalf("∪: %+v %v", or, err)
	}
	if terms := ParsePivotExpr(or.Key); len(terms) != 2 || terms[1].Key != "time:1708012345±3600" || terms[1].Op != Or {
		t.Errorf("round trip: %+v", terms)
	}
	if _, err := w.db.PivotSet(ctx, ParsePivotExpr("time:0 ∩ "+w.keys["k1"]), PivotOptions{}); !errors.Is(err, ErrJunkTime) {
		t.Errorf("junk term: %v", err)
	}
	for in, want := range map[string][2]int64{"time:5": {5, 0}, "time:5±7": {5, 7}, "time:5+-7": {5, 7}} {
		if at, win, ok := ParseTimeTerm(in); !ok || at != want[0] || win != want[1] {
			t.Errorf("ParseTimeTerm(%q) = %d %d %v", in, at, win, ok)
		}
	}
	for _, bad := range []string{"time:", "time:x", "time:5±", "time:5±0", "feature:pe.timestamp=2024-02"} {
		if _, _, ok := ParseTimeTerm(bad); ok {
			t.Errorf("ParseTimeTerm(%q) ok", bad)
		}
	}
}

// TestMigration0011Stamp: the stamp table is seeded from sample.built as
// pe.timestamp, without the built values that are only a month, Delphi's
// constant, or nothing.
func TestMigration0011Stamp(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:10])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO generation (gen, started, finished, reason) VALUES (1, 1, 2, 'ingest')`,
		`INSERT INTO sample (id, sha256, size, ingested_gen, built) VALUES
		   (1, randomblob(32), 1, 1, 1708012345),
		   (2, randomblob(32), 1, 1, 1706745600),  -- 2024-02-01 00:00:00: only a month
		   (3, randomblob(32), 1, 1, 708992537),   -- Delphi
		   (4, randomblob(32), 1, 1, NULL),
		   (5, randomblob(32), 1, 1, 1708012345)`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:11])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for id, want := range map[int64]int{1: 1, 2: 0, 3: 0, 4: 0, 5: 1} {
		got, err := db.SampleStamps(ctx, id)
		if err != nil || len(got) != want || want == 1 && got[0] != (Stamp{1708012345, evidence.StampBuilt}) {
			t.Errorf("sample %d: %v %v", id, got, err)
		}
	}
	res, err := db.PivotTime(ctx, 1708012345, 0, PivotOptions{})
	if err != nil || res.Total != 2 || res.Rows[0].Field != "pe.timestamp" {
		t.Fatalf("pivot after the migration: %+v %v", res, err)
	}
}
