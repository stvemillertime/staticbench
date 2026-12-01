package bus

import (
	"context"
	"errors"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// TestJobCancelEndsOnlyItsJob (card C-2): JobStarted carries the job's
// owner and a Cancel that ends that job's context and no other's.
func TestJobCancelEndsOnlyItsJob(t *testing.T) {
	b := New(context.Background())
	r := newRecorder()
	b.Attach(r)
	defer b.Close()
	ctx := WithOwner(context.Background(), "tab one")
	wait := func(ctx context.Context, _ func(tea.Msg)) error { <-ctx.Done(); return ctx.Err() }
	one := b.Go(ctx, "one", wait)
	two := b.Go(ctx, "two", wait)
	started := map[JobID]JobStarted{}
	for len(started) < 2 {
		if js, ok := r.waitFor(t, func(m tea.Msg) bool { _, ok := m.(JobStarted); return ok }).(JobStarted); ok {
			started[js.ID] = js
		}
	}
	if started[one].Owner != "tab one" || started[one].Cancel == nil {
		t.Fatalf("JobStarted = %+v", started[one])
	}
	started[one].Cancel()
	d := r.waitFor(t, isDone).(JobDone)
	if d.ID != one || !errors.Is(d.Err, context.Canceled) {
		t.Fatalf("first JobDone = %+v", d)
	}
	select {
	case m := <-r.got:
		if jd, ok := m.(JobDone); ok {
			t.Fatalf("the other job ended too: %+v", jd)
		}
	case <-time.After(50 * time.Millisecond):
	}
	started[two].Cancel()
	if d := r.waitFor(t, isDone).(JobDone); d.ID != two {
		t.Fatalf("second JobDone = %+v", d)
	}
	started[one].Cancel() // after its end: nothing
}

// TestReportIsThrottled: a job reporting in a tight loop publishes a few
// JobProgress, not one per call, and always its last (done == total).
func TestReportIsThrottled(t *testing.T) {
	b := New(context.Background())
	r := newRecorder()
	b.Attach(r)
	defer b.Close()
	b.Go(context.Background(), "loop", func(ctx context.Context, _ func(tea.Msg)) error {
		for i := int64(1); i <= 100_000; i++ {
			Report(ctx, i, 100_000)
		}
		return nil
	})
	r.waitFor(t, isDone)
	r.mu.Lock()
	defer r.mu.Unlock()
	var got []JobProgress
	for _, m := range r.msgs {
		if p, ok := m.(JobProgress); ok {
			got = append(got, p)
		}
	}
	if len(got) == 0 || len(got) > 50 {
		t.Fatalf("%d JobProgress for 100,000 reports", len(got))
	}
	if last := got[len(got)-1]; last.Done != 100_000 || last.Total != 100_000 {
		t.Errorf("last JobProgress = %+v", last)
	}
	Report(context.Background(), 1, 2) // outside a job: nothing, no panic
}
