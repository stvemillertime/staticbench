package corpus

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/index"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

func TestMain(m *testing.M) {
	workertest.Main()
	os.Exit(m.Run())
}

// A file that crashes or hangs the scan worker's sniff is that file's
// error row; the rest of the corpus is ingested.
func TestIngestHostileFileCostsOneFile(t *testing.T) {
	e := setup(t)
	bad := map[string]string{
		"hostile-crash.exe": gen.WorkerCrash,
		"hostile-hang.exe":  gen.WorkerHang,
		"hostile-oom.exe":   gen.WorkerOOM,
	}
	i := byte(0)
	for name, marker := range bad {
		if err := os.WriteFile(filepath.Join(e.m.Dir, "good", name), gen.WorkerHostile(marker, i), 0o600); err != nil {
			t.Fatal(err)
		}
		i++
	}
	e.add(t, "goodware", index.Good, "good")
	cfg := workertest.Config()
	cfg.Timeout, cfg.Grace, cfg.MemoryMB = 2*time.Second, 500*time.Millisecond, 256
	pool := worker.New(cfg)
	t.Cleanup(pool.Close)
	st := e.ingest(t, "goodware", Options{Pool: pool})
	if !st.Finished || st.Errors != len(bad) || st.New == 0 {
		t.Fatalf("stats %+v", st)
	}
	for name := range bad {
		var status, detail string
		if err := e.raw.QueryRow(`SELECT status, detail FROM source_file WHERE path = ?`, name).Scan(&status, &detail); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if status != "error" || !strings.Contains(detail, "scan worker") {
			t.Errorf("%s: %s %q", name, status, detail)
		}
	}
	// The others were sniffed in the worker as here.
	var unknown int
	if err := e.raw.QueryRow(`SELECT count(*) FROM sample WHERE format = '' OR format IS NULL`).Scan(&unknown); err != nil || unknown != 0 {
		t.Errorf("%d samples with no format (%v)", unknown, err)
	}
}
