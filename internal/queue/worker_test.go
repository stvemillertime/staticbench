package queue

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/queue/queuetest"
	"staticbench/internal/triage"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

func TestMain(m *testing.M) {
	workertest.Main()
	os.Exit(m.Run())
}

// A file that crashes or hangs the scan worker in an engine's run is a
// Failed row saying so; the rest of the folder is triaged.
func TestRunWorkerFaultIsTheRowsFailure(t *testing.T) {
	dir := t.TempDir()
	queuetest.Folder(t, dir, 4)
	for name, marker := range map[string]string{"crash.exe": gen.WorkerCrash + "@engine", "hang.exe": gen.WorkerHang + "@engine"} {
		if err := os.WriteFile(filepath.Join(dir, name), gen.WorkerHostile(marker, byte(len(name))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := engine.NewRouter()
	for _, s := range []string{adapters.SlotYara, adapters.SlotCapa, adapters.SlotStrings} {
		if err := r.Disable(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Register(adapters.NewFeatures(nil)); err != nil {
		t.Fatal(err)
	}
	cfg := workertest.Config()
	cfg.Timeout, cfg.Grace, cfg.MemoryMB = 2*time.Second, 500*time.Millisecond, 256
	pool := worker.New(cfg)
	t.Cleanup(pool.Close)
	run := triage.New(context.Background(), triage.Engines{Router: r.Map(pool.Engine)})
	t.Cleanup(run.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, rows, err := collect(t, ctx, run, nil, dir, Options{Workers: 2, MaxSize: 1 << 20, Triage: triage.Options{NoCode: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"crash.exe", "hang.exe"} {
		if row := rows[name]; row.State != qrow.Failed || !strings.Contains(row.Reason, "scan worker") {
			t.Errorf("%s: %+v", name, row)
		}
	}
	done := 0
	for _, r := range rows {
		if r.State == qrow.Done {
			done++
		}
	}
	if done != 5 { // queuetest.Folder's 4 files and its sub/deep/hit.exe
		t.Fatalf("%d rows done, want the folder's other 5", done)
	}
}
