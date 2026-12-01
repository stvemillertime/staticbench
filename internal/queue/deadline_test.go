package queue

import (
	"context"
	"strings"
	"testing"
	"time"

	"staticbench/internal/queue/qrow"
	"staticbench/internal/queue/queuetest"
	"staticbench/internal/triage"
)

// TestRunFileDeadline: a file whose engine never finishes (a hang on its
// bytes) is that row's failure at the sample's deadline, and the folder
// still finishes.
func TestRunFileDeadline(t *testing.T) {
	dir := t.TempDir()
	queuetest.Folder(t, dir, 4)
	r := triage.New(context.Background(), triage.Engines{
		Router:  queuetest.RouterWith(t, queuetest.Engine{Delay: time.Hour}),
		Timeout: 150 * time.Millisecond,
	})
	t.Cleanup(r.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	_, rows, err := collect(t, ctx, r, nil, dir, Options{Workers: 2, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("took %s", el)
	}
	failed := 0
	for name, row := range rows {
		if row.State == qrow.Failed && strings.Contains(row.Reason, "sample deadline") {
			failed++
			continue
		}
		if row.State == qrow.Done {
			t.Errorf("%s done though its engine hangs", name)
		}
	}
	if failed < 4 {
		t.Fatalf("%d rows failed at the deadline, want the 4 files", failed)
	}
}
