package bench

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/tui/views/pivot"
)

// The time pivot's budget: a ±24h pivot that lists
// 500 samples in 100 ms, the Pivot500 budget, for the query (the stamp
// table's window, its busy seconds left out, the nearest time of each
// sample, polarity, corpora and a source path per row) plus the Pivot
// view's rows. The fixture is 10,000 samples with three exact times
// each (30,000 stamp rows): 500 of them have a time within a day of the
// pivoted one, 1,500 share one second inside that window (a compiler's
// constant, which the pivot leaves out), and the rest are spread over
// the years around it. The Inspector's counts for a selected timestamp
// (TimeCounts: the exact second and the ±24h window, not listed) have
// 50 ms: they are asked on every selection of a timestamp.

const (
	timePivotAt   = 1_708_012_345
	timePivotRows = 500
	timeBusy      = 1_500
)

func timePivotIndex(tb testing.TB) *index.DB {
	tb.Helper()
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(tb.TempDir(), "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	export, _ := evidence.StampPathID("pe.export_timestamp")
	signed, _ := evidence.StampPathID("pe.signatures.countersignatures.sign_time")
	err = db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g", Created: time.Unix(0, 0)})
		if err != nil {
			return err
		}
		for i := range prevSamples {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], uint64(i))
			sid, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256(b[:]), Size: int64(1000 + i), Format: "pe", IngestedGen: 1})
			if err != nil {
				return err
			}
			cid := mal
			if i%5 == 0 {
				cid = good
			}
			if err := tx.AddMember(ctx, cid, sid, fmt.Sprintf("dir/%d.bin", i), ""); err != nil {
				return err
			}
			var built int64
			switch {
			case i < timePivotRows: // within the day, a few minutes apart
				built = timePivotAt - index.DayWindow + int64(i)*(2*index.DayWindow/timePivotRows) + 1
			case i < timePivotRows+timeBusy: // one second, an hour off
				built = timePivotAt + 3600
			default: // every 7 hours from 2015 on, none in the window
				built = 1_420_070_400 + int64(i)*7*3600
				if built > timePivotAt-2*index.DayWindow {
					built += 30 * index.DayWindow
				}
			}
			st := []index.Stamp{{T: built, Path: evidence.StampBuilt}, {T: built - 400*index.DayWindow, Path: export},
				{T: built + 400*index.DayWindow, Path: signed}}
			if err := tx.SetStamps(ctx, sid, st); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db
}

// timePivotList is the budgeted path: the query and the view's rows.
func timePivotList(ctx context.Context, db *index.DB) (index.PivotResult, int, error) {
	res, err := db.PivotTime(ctx, timePivotAt, index.DayWindow, index.PivotOptions{})
	if err != nil {
		return res, 0, err
	}
	v := pivot.New(func() pivot.Result { return pivot.Result{Key: res.Key, Res: res} }, func() pivot.Self { return pivot.Self{} })
	return res, v.Rows(), nil
}

func TestBudgetPivotTime500(t *testing.T) {
	budgetTest(t)
	db := timePivotIndex(t)
	ctx := context.Background()
	res, n, err := timePivotList(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if n != timePivotRows || res.Total != timePivotRows || res.Skipped != 1 {
		t.Fatalf("%d rows, total %d, %d seconds left out; want %d, %d, 1", n, res.Total, res.Skipped, timePivotRows, timePivotRows)
	}
	got := p95(t, 50, func() error { _, _, err := timePivotList(ctx, db); return err })
	assertBudget(t, "PivotTime500", got, 100*time.Millisecond)

	c, err := db.TimeCounts(ctx, timePivotAt)
	if err != nil || c.Common || c.Day != timePivotRows {
		t.Fatalf("counts %+v %v", c, err)
	}
	if busy, err := db.TimeCounts(ctx, timePivotAt+3600); err != nil || !busy.Common || busy.Exact != timeBusy {
		t.Fatalf("the busy second's counts %+v %v", busy, err)
	}
	got = p95(t, 50, func() error { _, err := db.TimeCounts(ctx, timePivotAt); return err })
	assertBudget(t, "TimeCounts", got, 50*time.Millisecond)
}

func BenchmarkPivotTime500(b *testing.B) {
	db := timePivotIndex(b)
	ctx := context.Background()
	for b.Loop() {
		if _, _, err := timePivotList(ctx, db); err != nil {
			b.Fatal(err)
		}
	}
}
