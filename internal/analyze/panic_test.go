package analyze

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/inflight"
)

// panicEngine panics on samples whose sha256 starts with an even byte
// (where fakeEngine fails).
type panicEngine struct{ calls atomic.Int64 }

func (*panicEngine) Info() engine.Info { return engine.Info{Slot: "fake", Name: "fake", Version: "1"} }
func (*panicEngine) Config() string    { return "" }
func (f *panicEngine) Run(_ context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	f.calls.Add(1)
	if buf.ID[0]%2 == 0 {
		var t []int
		_ = t[buf.ID[0]] // a parser's bad offset
	}
	k, _ := evidence.FeatureKey("fake.size", "x")
	return emit(engine.Batch{Evidence: []evidence.Evidence{evidence.New(k, "fake", "x")}})
}

func fakeOpts(e engine.Engine) Options {
	return Options{Engines: []Spec{{Engine: e, Scope: index.PostingScope{Kinds: []evidence.Kind{evidence.KindFeature}}}}, Now: func() time.Time { return now }}
}

// TestAdapterPanicIsAnErrorRun: an adapter that panics on some samples
// leaves the pass running; those samples are error runs, retried only
// with --retry-errors.
func TestAdapterPanicIsAnErrorRun(t *testing.T) {
	e := setup(t)
	f := &panicEngine{}
	o := fakeOpts(f)
	st := e.run(t, o)
	r := st.Runs["fake"]
	if !st.Finished || r.Errors == 0 || r.OK == 0 {
		t.Fatalf("stats %+v, runs %+v", st, r)
	}
	f.calls.Store(0)
	if st := e.run(t, o); st.Analyzed != 0 || f.calls.Load() != 0 {
		t.Errorf("panicked samples retried without --retry-errors: %+v", st)
	}
	o.RetryErrors = true
	if st := e.run(t, o); st.Analyzed != r.Errors {
		t.Errorf("retried %d, want %d", st.Analyzed, r.Errors)
	}
}

// TestPanicOutsideEngineIsAnErrorRun: a panic in the worker around the
// engines (the hook stands for a parser on the sample's bytes) is the
// sample's error, not the pass's end.
func TestPanicOutsideEngineIsAnErrorRun(t *testing.T) {
	e := setup(t)
	var bad atomic.Value
	analyzeHook = func(id evidence.BufferID) {
		if bad.CompareAndSwap(nil, id) {
			panic("hostile header")
		}
	}
	t.Cleanup(func() { analyzeHook = nil })
	st := e.run(t, fakeOpts(&fakeEngine{}))
	if !st.Finished || st.Runs["fake"].Errors == 0 {
		t.Fatalf("stats %+v", st)
	}
	id := bad.Load().(evidence.BufferID)
	if n := e.count(t, `SELECT count(*) FROM sample_engine se JOIN sample s ON s.id = se.sample_id WHERE s.sha256 = ? AND se.status = 'error'`, id[:]); n != 1 {
		t.Errorf("panicked sample has %d error runs, want 1", n)
	}
}

// TestLeftoverMarkerIsCrashed: a marker a dead process left names a
// sample that killed it; the next pass records it as crashed and does
// not run it, and --retry-errors does.
func TestLeftoverMarkerIsCrashed(t *testing.T) {
	e := setup(t)
	var victim evidence.BufferID
	if err := e.raw.QueryRow(`SELECT sha256 FROM sample ORDER BY id LIMIT 1`).Scan(&scanID{&victim}); err != nil {
		t.Fatal(err)
	}
	dir := inflight.Dir(e.paths.Cache)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A pid far past pid_max is no process: the run that wrote it died.
	marker := filepath.Join(dir, "analyze-"+strconv.Itoa(1<<30)+"-3")
	if err := os.WriteFile(marker, []byte(victim.String()+"\nfake\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &onlyWatch{victim: victim}
	o := fakeOpts(f)
	st := e.run(t, o)
	if st.Crashed != 1 || f.ranVictim.Load() {
		t.Fatalf("crashed %d, victim run %v", st.Crashed, f.ranVictim.Load())
	}
	if n := e.count(t, `SELECT count(*) FROM sample_engine se JOIN sample s ON s.id = se.sample_id WHERE s.sha256 = ? AND se.status = 'crashed'`, victim[:]); n != 1 {
		t.Errorf("%d crashed runs, want 1", n)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("marker left: %v", err)
	}
	if m, _ := inflight.Leftover(e.paths.Cache, inflightCmd); len(m) != 0 {
		t.Errorf("the pass left markers: %+v", m)
	}
	if st := e.run(t, o); st.Analyzed != 0 || f.ranVictim.Load() {
		t.Errorf("second pass: %+v", st)
	}
	o.RetryErrors = true
	if st := e.run(t, o); st.Analyzed != 1 || !f.ranVictim.Load() {
		t.Errorf("--retry-errors: analyzed %d, victim run %v", st.Analyzed, f.ranVictim.Load())
	}
}

type scanID struct{ id *evidence.BufferID }

func (s *scanID) Scan(v any) error { copy(s.id[:], v.([]byte)); return nil }

// onlyWatch is an engine that notes whether it ran victim.
type onlyWatch struct {
	victim    evidence.BufferID
	ranVictim atomic.Bool
}

func (*onlyWatch) Info() engine.Info { return engine.Info{Slot: "fake", Name: "fake", Version: "1"} }
func (*onlyWatch) Config() string    { return "" }
func (f *onlyWatch) Run(_ context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	if buf.ID == f.victim {
		f.ranVictim.Store(true)
	}
	k, _ := evidence.FeatureKey("fake.size", "x")
	return emit(engine.Batch{Evidence: []evidence.Evidence{evidence.New(k, "fake", "x")}})
}
