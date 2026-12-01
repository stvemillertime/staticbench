package scan

import (
	"context"
	"os"
	"reflect"
	"testing"
	"time"

	"staticbench/internal/rulesets"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

func TestMain(m *testing.M) {
	workertest.Main()
	os.Exit(m.Run())
}

// A scan in scan workers counts what a scan here counts, and a file that
// crashes, hangs or runs away in a worker is that file's error or
// timeout: the scan goes on.
func TestRunInWorkers(t *testing.T) {
	files := []file{
		{data: blob("good one MARK"), good: true},
		{data: blob("mal a MARK"), mal: true},
		{data: blob("other MARK")},
		{data: blob("mal b MARK OTHER"), mal: true},
		{data: blob("nothing"), mal: true},
		{data: blob("gone MARK"), good: true, notStored: true},
	}
	good := len(files)
	files = append(files,
		file{data: gen.WorkerHostile(gen.WorkerCrash, 1), mal: true},
		file{data: gen.WorkerHostile(gen.WorkerHang, 2), mal: true},
		file{data: gen.WorkerHostile(gen.WorkerOOM, 3), mal: true},
	)
	st, ts := store(t, files)
	src := `rule Mark { strings: $m = "MARK" condition: $m }
rule Other { strings: $o = "OTHER" condition: $o }`
	po := rulesets.PoolOptions{Timeout: time.Second}
	want, err := Run(context.Background(), ruleSet(t, src, po), NewPlan(ts[:good], rulesets.AnyFile()), Options{Store: st, Workers: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := workertest.Config()
	cfg.Size, cfg.Timeout, cfg.Grace, cfg.MemoryMB = 3, 2*time.Second, 500*time.Millisecond, 256
	pool := worker.New(cfg)
	t.Cleanup(pool.Close)
	got, err := Run(context.Background(), ruleSet(t, src, po), NewPlan(ts, rulesets.AnyFile()), Options{Store: st, Workers: 3, Files: pool}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Mark", "Other"} {
		w, g := want.Rule(name), got.Rule(name)
		if !reflect.DeepEqual(w.Mal, g.Mal) || !reflect.DeepEqual(w.Good, g.Good) || !reflect.DeepEqual(w.Other, g.Other) || !reflect.DeepEqual(w.Patterns, g.Patterns) {
			t.Errorf("%s: in workers %+v, here %+v", name, g, w)
		}
	}
	mal := got.Phases[PhaseMal]
	if mal.Errors != 2 || mal.Timeouts != 1 || mal.Scanned != 3 {
		t.Errorf("malware phase %+v: want the crash and the runaway as errors, the hang a timeout", mal)
	}
	if got.Phases[PhaseGood].Missing != 1 {
		t.Errorf("good phase %+v: the file not stored is missing", got.Phases[PhaseGood])
	}
	if got.Stopped != Completed {
		t.Errorf("stopped %q", got.Stopped)
	}
}
