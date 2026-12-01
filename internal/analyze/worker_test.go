package analyze

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/worker"
	"staticbench/internal/worker/workertest"
	"staticbench/testdata/gen"
)

func TestMain(m *testing.M) {
	workertest.Main()
	os.Exit(m.Run())
}

func testPool(t *testing.T) *worker.Pool {
	t.Helper()
	cfg := workertest.Config()
	cfg.Size, cfg.Timeout, cfg.Grace, cfg.MemoryMB = 4, 2*time.Second, 500*time.Millisecond, 256
	pl := worker.New(cfg)
	t.Cleanup(pl.Close)
	return pl
}

// A pass in scan workers posts what a pass in this process posts.
func TestAnalyzeInWorkersPostsTheSame(t *testing.T) {
	inProc, inWorkers := setup(t), setup(t)
	for _, e := range []*env{inProc, inWorkers} {
		e.writeRules(t, markerRule("SB_Alpha", "alpha"), markerRule("SB_Bravo", "bravo"))
	}
	st := inProc.run(t, inProc.opts(t)) // yara-x and features
	ow := inWorkers.opts(t)
	ow.Pool = testPool(t)
	stw := inWorkers.run(t, ow)
	if !stw.Finished || stw.Analyzed != st.Analyzed {
		t.Fatalf("in workers %+v, in process %+v", stw, st)
	}
	for slot, r := range st.Runs {
		w := stw.Runs[slot]
		if w.OK != r.OK || w.Errors != 0 || w.Posted != r.Posted || w.Unsupported != r.Unsupported {
			t.Errorf("%s: in workers %+v, in process %+v", slot, w, r)
		}
	}
	q := `SELECT s.sha256, k.key FROM posting p JOIN sample s ON s.id = p.sample_id JOIN evidence_key k ON k.id = p.key_id ORDER BY 1, 2`
	a, b := rows(t, inProc, q), rows(t, inWorkers, q)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("%d postings in process, %d in workers", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("posting %d: %q in process, %q in workers", i, a[i], b[i])
		}
	}
	if ow.Pool.Stats().Faults != 0 {
		t.Errorf("faults on good samples: %+v", ow.Pool.Stats())
	}
}

func rows(t *testing.T, e *env, q string) []string {
	t.Helper()
	rs, err := e.raw.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	var out []string
	for rs.Next() {
		var a []byte
		var b string
		if err := rs.Scan(&a, &b); err != nil {
			t.Fatal(err)
		}
		out = append(out, string(a)+" "+b)
	}
	return out
}

// A sample that crashes, exits, hangs or runs away in the worker, in
// the sniff or in an engine's run, costs its own runs (crashed or
// timeout) and nothing else: the pass finishes and every other sample is
// analyzed.
func TestHostileSampleCostsOneSample(t *testing.T) {
	e := setup(t)
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	dir := filepath.Join(t.TempDir(), "hostile")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{} // file -> the status of its yara-x run
	for i, c := range []struct{ marker, status string }{
		{gen.WorkerCrash, index.RunCrashed},
		{gen.WorkerExit + "@engine", index.RunCrashed},
		{gen.WorkerHang + "@engine", index.RunTimeout},
		{gen.WorkerOOM + "@parse", index.RunCrashed},
		{gen.WorkerHang + "@parse", index.RunTimeout},
	} {
		name := filepath.Join(dir, "h"+string(rune('a'+i)))
		if err := os.WriteFile(name, gen.WorkerHostile(c.marker, byte(i)), 0o600); err != nil {
			t.Fatal(err)
		}
		want[name] = c.status
	}
	ctx := context.Background()
	if _, err := corpus.Add(ctx, e.db, e.paths, "hostile", index.Mal, dir, now); err != nil {
		t.Fatal(err)
	}
	if _, err := corpus.Ingest(ctx, e.db, e.paths, "hostile", corpus.Options{Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	o := e.opts(t)
	o.Pool = testPool(t)
	start := time.Now()
	st := e.run(t, o)
	samples := e.count(t, `SELECT count(*) FROM sample`)
	r := st.Runs[SlotYara]
	if !st.Finished || st.Analyzed != samples || r.OK != samples-len(want) || r.Errors != len(want) || r.Killed != len(want) {
		t.Fatalf("stats %+v, yara-x %+v; want %d samples, %d killed", st, r, samples, len(want))
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("the pass took %v", took)
	}
	for name, status := range want {
		got := ""
		err := e.raw.QueryRow(`SELECT se.status FROM sample_engine se JOIN sample s ON s.id = se.sample_id
			JOIN source_file f ON f.sample_id = s.id WHERE f.path = ?`, filepath.Base(name)).Scan(&got)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != status {
			t.Errorf("%s: status %q, want %q", filepath.Base(name), got, status)
		}
	}
	// The killed samples wait for --retry-errors, like errors.
	if st := e.run(t, o); st.Analyzed != 0 {
		t.Errorf("killed samples retried without --retry-errors: %+v", st)
	}
	// One worker each: an engine's run that killed one is not followed
	// by the sample's other engines.
	if n := o.Pool.Stats().Faults; n != len(want) {
		t.Errorf("%d workers lost, want %d", n, len(want))
	}
	if r := st.Runs["features"]; r.Killed != len(want) {
		t.Errorf("features %+v: want the %d killed samples recorded killed", r, len(want))
	}
}
