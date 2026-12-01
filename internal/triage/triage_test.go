package triage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/chaff"
	"staticbench/internal/deadline"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/runlog"
	"staticbench/testdata/gen"
)

// evenScorer calls a string chaff when its length is even.
type evenScorer struct{}

func (evenScorer) Score(s string) chaff.Score {
	if len(s)%2 == 0 {
		return chaff.Score{Verdict: chaff.ExactHit, Files: 7}
	}
	return chaff.Score{Verdict: chaff.Kept, Coverage: 0.25, HasCoverage: true}
}

// fixedLookup holds no key and counts its queries.
type fixedLookup struct {
	calls int
	asked []string
}

func (l *fixedLookup) Prevalence(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	l.calls++
	l.asked = append(l.asked, keys...)
	return map[string]evidence.Prevalence{}, nil
}

func stringsRouter(t *testing.T) *engine.Router {
	t.Helper()
	r := engine.NewRouter()
	if err := r.Disable(adapters.SlotCapa); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(adapters.NewStrx()); err != nil {
		t.Fatal(err)
	}
	return r
}

func openDetect(t *testing.T) *evidence.Buffer {
	t.Helper()
	data, _ := gen.DetectPE()
	p := filepath.Join(t.TempDir(), "detect.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	buf, err := buffer.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = buf.Close() })
	return buf
}

// TestRun: a run fills the store with the slot's strings, the code steps'
// constants and stack strings, a chaff verdict for every string and one
// prevalence query; a gap is a slot with no engine; two runs build the
// same report; Slots and NoCode leave their parts out.
func TestRun(t *testing.T) {
	buf := openDetect(t)
	look := &fixedLookup{}
	r := New(context.Background(), Engines{Router: stringsRouter(t), Lookup: look, Scorer: evenScorer{}})
	defer r.Close()
	res, err := r.Run(context.Background(), buf, "detect.exe", Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := res.Report(View{})
	if rep.Sample != buf.ID || rep.Size != buf.Size || rep.MD5 == "" || rep.SHA1 == "" || !strings.HasPrefix(rep.TLSH, "T1") || rep.Format.Format != "pe" {
		t.Errorf("sample: %+v", rep)
	}
	slots := map[string]EngineReport{}
	for _, er := range rep.Engines {
		slots[er.Slot] = er
	}
	if er := slots[adapters.SlotCapa]; len(er.Gaps) != 1 || er.Gaps[0].Reason != evidence.GapNotEnabled || er.Name != "" {
		t.Errorf("capa slot: %+v", er)
	}
	if er := slots[adapters.SlotStrings]; er.Name != "strx" || er.Count == 0 || er.Error != "" {
		t.Errorf("strings slot: %+v", er)
	}
	if er := slots[SlotDetectors]; er.Count == 0 {
		t.Errorf("detectors slot: %+v", er)
	}
	var consts, stack, strs int
	for _, rec := range rep.Evidence {
		switch {
		case strings.HasPrefix(rec.Key, "region:const:"):
			consts++
			if rec.Chaff != nil || rec.Prevalence != nil {
				t.Errorf("%s: a region has no prevalence and no verdict", rec.Key)
			}
		case rec.Kind == evidence.KindString:
			strs++
			if rec.Chaff == nil {
				t.Fatalf("%s %q has no chaff verdict", rec.Key, rec.Value)
			}
			even := len(rec.Value)%2 == 0
			if even && (rec.Chaff.Verdict != "exact" || rec.Chaff.GoodFiles != 7 || rec.Chaff.Coverage != nil) ||
				!even && (rec.Chaff.Verdict != "kept" || rec.Chaff.Coverage == nil || *rec.Chaff.Coverage != 0.25) {
				t.Errorf("%q: verdict %+v", rec.Value, rec.Chaff)
			}
			for _, c := range rec.Children {
				if c.Source == "stackstr" {
					stack++
					break
				}
			}
		}
	}
	if consts == 0 || stack == 0 || strs == 0 {
		t.Errorf("%d constants, %d stack strings, %d strings", consts, stack, strs)
	}
	// Strings and regions are not indexed: nothing to ask the index.
	if look.calls != 0 {
		t.Errorf("%d prevalence queries for keys that are never indexed: %v", look.calls, look.asked)
	}

	again, err := r.Run(context.Background(), buf, "detect.exe", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a, b := res.Report(View{}), again.Report(View{}); len(a.Evidence) != len(b.Evidence) {
		t.Errorf("two runs: %d and %d records", len(a.Evidence), len(b.Evidence))
	} else {
		for i := range a.Evidence {
			if a.Evidence[i].Key != b.Evidence[i].Key {
				t.Fatalf("two runs differ at %d: %s, %s", i, a.Evidence[i].Key, b.Evidence[i].Key)
			}
		}
	}

	// A profile: listed and hidden add up; kinds are not counted as hidden.
	p := &profile.Profile{ID: "t", Filter: `kind == region`, Capa: true, Features: true}
	lens, err := profile.NewLens(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	filtered := res.Report(View{Lens: lens})
	if filtered.Profile != "t" || filtered.Filter == "" || len(filtered.Evidence) == 0 || len(filtered.Evidence)+filtered.Hidden != len(rep.Evidence) {
		t.Errorf("profile: %q, %d listed, %d hidden of %d", filtered.Profile, len(filtered.Evidence), filtered.Hidden, len(rep.Evidence))
	}
	only := res.Report(View{Kinds: map[evidence.Kind]bool{evidence.KindString: true}, Lens: lens})
	if len(only.Evidence) != 0 || only.Hidden != strs {
		t.Errorf("kinds then profile: %d listed, %d hidden, %d strings", len(only.Evidence), only.Hidden, strs)
	}

	// Slots and NoCode.
	bare, err := r.Run(context.Background(), buf, "detect.exe", Options{NoCode: true, Slots: func(s string) bool { return s != adapters.SlotStrings }})
	if err != nil {
		t.Fatal(err)
	}
	if b := bare.Report(View{}); len(b.Evidence) != 0 || len(b.Engines) != 1 || b.Engines[0].Slot != adapters.SlotCapa {
		t.Errorf("no strings slot and no code steps: %d records, engines %+v", len(b.Evidence), b.Engines)
	}

	// A cancelled run is an error, not half a store.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Run(ctx, buf, "detect.exe", Options{}); err == nil {
		t.Error("a cancelled run returned a result")
	}
}

// A file no native parser reads has no code steps and still has strings.
func TestRunNoParser(t *testing.T) {
	p := filepath.Join(t.TempDir(), "blob.bin")
	if err := os.WriteFile(p, []byte("not an object file, only some text: hello triage\x00\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf, err := buffer.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = buf.Close() }()
	r := New(context.Background(), Engines{Router: stringsRouter(t)})
	defer r.Close()
	res, err := r.Run(context.Background(), buf, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := res.Report(View{})
	if len(rep.Evidence) == 0 {
		t.Error("no strings")
	}
	for _, rec := range rep.Evidence {
		if rec.Chaff != nil {
			t.Errorf("%s has a verdict with no scorer", rec.Key)
		}
	}
	for _, er := range rep.Engines {
		if er.Slot == SlotXrefs || er.Slot == SlotDetectors {
			t.Errorf("a %s slot for a file with no code", er.Slot)
		}
	}
}

// TestRunCodeStepPanics: a code step that panics on a sample's bytes is
// the detectors slot's error; the run, the strings and the report go on
// (a folder run triages the next file).
func TestRunCodeStepPanics(t *testing.T) {
	codeStepHook = func(context.Context) {
		var b []byte
		_ = b[3]
	}
	defer func() { codeStepHook = nil }()
	buf := openDetect(t)
	r := New(context.Background(), Engines{Router: stringsRouter(t), Lookup: &fixedLookup{}, Scorer: evenScorer{}})
	defer r.Close()
	res, err := r.Run(context.Background(), buf, "detect.exe", Options{})
	if err != nil {
		t.Fatal(err)
	}
	slots := map[string]EngineReport{}
	for _, er := range res.Report(View{}).Engines {
		slots[er.Slot] = er
	}
	if er := slots[SlotDetectors]; !strings.Contains(er.Error, "panicked") || !strings.Contains(er.Error, "index out of range") {
		t.Errorf("detectors slot: %+v", er)
	}
	if er := slots[adapters.SlotStrings]; er.Count == 0 || er.Error != "" {
		t.Errorf("strings slot: %+v", er)
	}
}

// TestRunDeadline: a code step that hangs (a walk a hostile file made
// endless, standing in for any loop that asks its ctx) ends the run at
// the sample's deadline, as deadline.ErrSample; the
// caller's own cancel stays context.Canceled.
func TestRunDeadline(t *testing.T) {
	codeStepHook = func(ctx context.Context) { <-ctx.Done() }
	defer func() { codeStepHook = nil }()
	buf := openDetect(t)
	r := New(context.Background(), Engines{Router: stringsRouter(t), Lookup: &fixedLookup{}, Scorer: evenScorer{}})
	defer r.Close()
	start := time.Now()
	res, err := r.Run(context.Background(), buf, "detect.exe", Options{Timeout: 200 * time.Millisecond})
	if !errors.Is(err, deadline.ErrSample) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the sample deadline", err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("took %s", el)
	}
	// What finished is returned with the error, and the ledger says what
	// was stopped: partial with the deadline, never failed, never still
	// running.
	if res == nil {
		t.Fatal("a run over its deadline returns nothing of what finished")
	}
	steps := res.Steps()
	if s := stepOf(t, steps, adapters.StepStrx); s.State != runlog.OK || s.Count == 0 {
		t.Errorf("strx finished before the deadline: %+v", s)
	}
	for _, id := range []string{StepFuncs, StepXrefs, StepStack, StepConsts} {
		if s := stepOf(t, steps, id); s.State != runlog.Partial || !strings.Contains(s.Why, "sample deadline") {
			t.Errorf("step %s of a stopped run: %+v", id, s)
		}
	}
	for _, s := range steps {
		if s.State == runlog.Running || s.State == runlog.Failed {
			t.Errorf("step %s of a stopped run is %s: %+v", s.ID, s.State, s)
		}
	}
	if rep := res.Report(View{}); rep.Strings == nil || rep.Strings.Unique == 0 {
		t.Error("the stopped run's strings are not in its report")
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if _, err := r.Run(ctx, buf, "detect.exe", Options{}); !errors.Is(err, context.Canceled) || errors.Is(err, deadline.ErrSample) {
		t.Fatalf("cancelled run: %v", err)
	}
}
