package bench

import (
	"fmt"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	qview "staticbench/internal/tui/views/queue"
)

// The Queue page takes a batch of rows every 100 ms while a
// folder fills, on the UI goroutine: the view merges the new rows into
// its sorted, filtered order and draws the visible ones. On a queue at
// its cap (50,000 files), a batch of 256 merged and drawn
// (queueBatchBudget), a key moving the cursor and drawing, and a re-sort
// of the whole list by another column (a click on a heading) each stay
// inside the keystroke budget.
const queueBatchBudget = 8 * time.Millisecond

// queueRows are n rows like a real folder's: a third with prod hits, most
// with a rarest key, some not triaged.
func queueRows(n int) []qrow.Row {
	rows := make([]qrow.Row, n)
	for i := range rows {
		r := qrow.Row{Seq: i, Path: fmt.Sprintf("/q/dir%02d/sample_%06d.exe", i%37, i), Rel: fmt.Sprintf("dir%02d/sample_%06d.exe", i%37, i),
			Size: int64(1000 + i*7%900000), Kept: i % 400, Known: qrow.New, Format: evidence.FormatInfo{Format: "pe", Bits: 32, Arch: "x86"}}
		r.SHA256[0], r.SHA256[1], r.SHA256[2] = byte(i), byte(i>>8), byte(i>>16)
		switch {
		case i%11 == 0:
			r.State, r.Reason, r.Kept = qrow.Skipped, "empty file", -1
		case i%3 == 0:
			r.HitCount = 1 + i%4
			for k := range min(r.HitCount, qrow.MaxHits) {
				r.Hits = append(r.Hits, qrow.Hit{Rule: fmt.Sprintf("MAL_Win_Strain%03d_%d", i%250, k)})
			}
		}
		if r.State == qrow.Done && i%5 != 0 {
			r.Rare = &qrow.Rare{Key: fmt.Sprintf("feature:pe.imphash=%032x", i%9000), Kind: evidence.KindFeature,
				Label: fmt.Sprintf("pe.imphash=%032x", i%9000), Prev: evidence.Prevalence{MalFiles: 1 + i%500, MalTotal: 500000, GoodTotal: 500000}}
		}
		if i%7 == 0 {
			r.Known, r.Polarity, r.Corpora = qrow.InIndex, "mal", []string{"malware"}
		}
		rows[i] = r
	}
	return rows
}

func TestBudgetQueue(t *testing.T) {
	budgetTest(t)
	const n, batch = 50_000, 256
	all := queueRows(n + 400*batch)
	st := qview.State{Ver: 1, Gen: 1, Root: "~/q", Rows: all[:n-batch], Running: true, Line: "triaging"}
	v := qview.New(func() qview.State { return st })
	th, err := theme.Builtin("mocha")
	if err != nil {
		t.Fatal(err)
	}
	tk := theme.Resolve(th)
	ctx := views.Context{W: 158, H: 40, Focused: true, Tokens: tk}
	_ = v.Render(ctx)
	v.SetSort(qview.ColRare, false)

	got := p95(t, 200, func() error {
		st.Ver++
		st.Rows = all[:len(st.Rows)+batch]
		_ = v.Render(ctx)
		return nil
	})
	if l, _ := v.Listed(); l < n {
		t.Fatalf("%d listed", l)
	}
	assertBudget(t, "QueueBatch", got, queueBatchBudget)

	i := 0
	got = p95(t, 300, func() error {
		v.Move(0, []int{1, 1, -1, 20}[i%4])
		i++
		_ = v.Render(ctx)
		return nil
	})
	assertBudget(t, "QueueKeystroke", got, keystrokeBudget)

	// The resort at the cap: a new queue of n rows.
	st.Gen, st.Ver, st.Rows = 2, st.Ver+1, all[:n]
	_ = v.Render(ctx)
	cols := []qview.Column{qview.ColName, qview.ColHits, qview.ColKnown, qview.ColSize, qview.ColRare, qview.ColSeq}
	i = 0
	got = p95(t, 30, func() error {
		v.SetSort(cols[i%len(cols)], i%2 == 1)
		i++
		_ = v.Render(ctx)
		return nil
	})
	assertBudget(t, "QueueResort", got, keystrokeBudget)
}
