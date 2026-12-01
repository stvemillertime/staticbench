package queue

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/queue/qrow"
	"staticbench/internal/queue/queuetest"
)

// TestRunPanicIsTheRowsFailure: a file whose triage panics is a Failed
// row saying so; every other file is still triaged.
func TestRunPanicIsTheRowsFailure(t *testing.T) {
	dir := t.TempDir()
	queuetest.Folder(t, dir, 6)
	bad := filepath.Join(dir, "f0002.bin")
	triageHook = func(p string) {
		if p == bad {
			panic("hostile table")
		}
	}
	t.Cleanup(func() { triageHook = nil })
	r := runner(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, rows, err := collect(t, ctx, r, nil, dir, Options{Workers: 2, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	row := rows["f0002.bin"]
	if row.State != qrow.Failed || !strings.Contains(row.Reason, "panicked: hostile table") {
		t.Fatalf("bad row %+v", row)
	}
	done := 0
	for _, r := range rows {
		if r.State == qrow.Done {
			done++
		}
	}
	if done < 5 {
		t.Fatalf("%d rows done after the panic, want the other 5", done)
	}
}
