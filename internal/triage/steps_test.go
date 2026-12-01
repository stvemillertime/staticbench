package triage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/deadline"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
)

func stepOf(t *testing.T, steps []runlog.Step, id string) runlog.Step {
	t.Helper()
	s, ok := runlog.Find(steps, id)
	if !ok {
		t.Fatalf("no step %s", id)
	}
	return s
}

// TestStepsRun: a run's ledger has a row for every processor, each
// ended, and the ones that found nothing say so with a count of zero and
// not with silence.
func TestStepsRun(t *testing.T) {
	buf := openDetect(t)
	r := New(context.Background(), Engines{Router: stringsRouter(t), Lookup: &fixedLookup{}, Scorer: evenScorer{}})
	defer r.Close()
	res, err := r.Run(context.Background(), buf, "detect.exe", Options{})
	if err != nil {
		t.Fatal(err)
	}
	steps := res.Steps()
	seen := map[string]bool{}
	for _, s := range steps {
		if seen[s.ID] {
			t.Errorf("step %s is listed twice", s.ID)
		}
		seen[s.ID] = true
		if s.State == runlog.Running {
			t.Errorf("step %s has not ended: %+v", s.ID, s)
		}
		if s.Group == "" || s.Label == "" {
			t.Errorf("step %s has no group or label", s.ID)
		}
		if s.State != runlog.OK && s.Why == "" {
			t.Errorf("step %s is %s and does not say why", s.ID, s.State)
		}
		if s.Parent != "" && !seen[s.Parent] {
			t.Errorf("step %s comes before its parent %s", s.ID, s.Parent)
		}
	}
	for _, id := range []string{StepSniff, StepDigests, StepParse, StepRules, StepModules, StepNative, adapters.StepStrx, adapters.StepFLOSS, StepMerged,
		StepFuncs, StepXrefs, StepRust, StepHoods, StepTables, StepStack, StepConsts, StepBoiler, StepXor, StepHidden, StepPrevalence, StepChaff, StepCapa} {
		if !seen[id] {
			t.Errorf("no step %s", id)
		}
	}
	for id, want := range map[string]runlog.State{
		StepSniff: runlog.OK, StepDigests: runlog.OK, StepParse: runlog.OK, adapters.StepStrx: runlog.OK, StepMerged: runlog.OK,
		StepFuncs: runlog.OK, StepXrefs: runlog.OK, StepRust: runlog.NA, StepStack: runlog.OK, StepConsts: runlog.OK,
		StepXor: runlog.OK, StepHidden: runlog.OK, StepPrevalence: runlog.OK, StepChaff: runlog.OK, StepCapa: runlog.NA,
		// This router has no rules, no features and no FLOSS.
		StepRules: runlog.Partial, StepModules: runlog.Partial,
	} {
		if s := stepOf(t, steps, id); s.State != want {
			t.Errorf("step %s is %s, want %s: %+v", id, s.State, want, s)
		}
	}
	// Found nothing is a count of zero on a step that ran.
	for _, id := range []string{StepXor, StepHidden, StepTables} {
		if s := stepOf(t, steps, id); !s.Counted || s.Count != 0 {
			t.Errorf("step %s: %+v", id, s)
		}
	}
	if s := stepOf(t, steps, StepStack); s.Count == 0 || !strings.Contains(s.Why, "rows of their own") {
		t.Errorf("stack strings: %+v", s)
	}
	// The merged row counts what the report lists, and the strings by
	// source add up to it.
	rep := res.Report(View{})
	strs := 0
	for _, rec := range rep.Evidence {
		if rec.Kind == evidence.KindString {
			strs++
		}
	}
	if s := stepOf(t, steps, StepMerged); s.Count != strs || rep.Strings == nil || rep.Strings.Unique != strs {
		t.Errorf("merged counts %d, the report lists %d strings: %+v", s.Count, strs, rep.Strings)
	}
	found := 0
	for _, src := range rep.Strings.Sources {
		found += src.Found
		if src.Found == 0 {
			t.Errorf("source %s found nothing and is listed", src.Name)
		}
	}
	if found != rep.Strings.Found || rep.Strings.Found < rep.Strings.Unique {
		t.Errorf("strings by source: %+v", rep.Strings)
	}

	// NoCode: the code steps say they were not asked for.
	res, err = r.Run(context.Background(), buf, "detect.exe", Options{NoCode: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{StepParse, StepFuncs, StepStack, StepXor} {
		if s := stepOf(t, res.Steps(), id); s.State != runlog.Partial || !strings.Contains(s.Why, "not asked for") {
			t.Errorf("NoCode, step %s: %+v", id, s)
		}
	}
}

// TestStepsNoParser: a file no native parser reads has no code steps, and
// each says so; the scans of its bytes still run.
func TestStepsNoParser(t *testing.T) {
	p := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(p, []byte(strings.Repeat("plain text, no code here\n", 40)), 0o600); err != nil {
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
	steps := res.Steps()
	for _, id := range []string{StepParse, StepFuncs, StepXrefs, StepStack, StepConsts} {
		if s := stepOf(t, steps, id); s.State != runlog.NA || s.Why == "" {
			t.Errorf("step %s: %+v", id, s)
		}
	}
	if s := stepOf(t, steps, StepXor); s.State != runlog.OK {
		t.Errorf("the XOR scan reads any file: %+v", s)
	}
	if s := stepOf(t, steps, StepPrevalence); s.State != runlog.Partial {
		t.Errorf("prevalence with no index to ask: %+v", s)
	}
	// No chaff build is a new home, not a file read short: n/a.
	if s := stepOf(t, steps, StepChaff); s.State != runlog.NA || s.Why == "" {
		t.Errorf("the chaff filter with no build: %+v", s)
	}
}

// TestStepsStates: each way a step can end, from Facts alone.
func TestStepsStates(t *testing.T) {
	pe := evidence.FormatInfo{Format: "pe", Arch: "x86_64"}
	macho := evidence.FormatInfo{Format: "macho", Arch: "arm64"}
	flogg := adapters.FLOSSSlot("flogg")
	boom := errors.New("boom")
	mips := &obj.File{Format: "elf", Arch: "mips"}
	store := func(batches ...func(*session.Store)) *session.Store {
		st := session.NewStore(evidence.BufferID{1}, 100)
		for _, b := range batches {
			b(st)
		}
		return st
	}
	cases := []struct {
		name  string
		f     Facts
		id    string
		state runlog.State
		why   string
	}{
		{"digests failed", Facts{Format: pe, Digests: Outcome{Done: true, Err: boom}}, StepDigests, runlog.Failed, "boom"},
		{"digests running", Facts{Format: pe}, StepDigests, runlog.Running, ""},
		{"code panicked", Facts{Format: pe, Code: CodeFacts{Parsed: true, Panic: boom}}, StepFuncs, runlog.Failed, "boom"},
		{"mapping faulted", Facts{Format: pe, Code: CodeFacts{Parsed: true, Fault: true}}, StepStack, runlog.Failed, "could not be read"},
		{"parse failed", Facts{Format: pe, Code: CodeFacts{Parsed: true, ParseErr: boom}}, StepParse, runlog.Failed, "boom"},
		{"parse malformed", Facts{Format: pe, Code: CodeFacts{Parsed: true, File: &obj.File{Format: "pe", Arch: "x86"}, ParseErr: boom}}, StepParse, runlog.Partial, "boom"},
		{"parse capped", Facts{Format: pe, Code: CodeFacts{Parsed: true, File: &obj.File{Format: "pe", Capped: []string{"symbols"}}}}, StepParse, runlog.Partial, "capped: symbols"},
		{"stack strings on mips", Facts{Format: evidence.FormatInfo{Format: "elf", Arch: "mips"},
			Code: CodeFacts{Parsed: true, File: mips, Funcs: &FuncMaps{}, Xrefs: &Xrefs{}, Det: &Detected{}}}, StepStack, runlog.NA, "this is mips"},
		{"xrefs failed", Facts{Format: pe, Code: CodeFacts{Parsed: true, File: &obj.File{Format: "pe", Arch: "x86"}, Funcs: &FuncMaps{}, Xrefs: &Xrefs{Err: boom}}}, StepXrefs, runlog.Failed, "boom"},
		{"functions failed", Facts{Format: pe, Code: CodeFacts{Parsed: true, File: &obj.File{Format: "pe", Arch: "x86"}, Funcs: &FuncMaps{Err: boom}}}, StepFuncs, runlog.Failed, "boom"},
		{"xor too large", Facts{Format: pe, Xor: XorFacts{Done: true, TooLarge: true}}, StepXor, runlog.NA, "over 64 MiB"},
		{"xor failed", Facts{Format: pe, Xor: XorFacts{Done: true, Err: boom}}, StepXor, runlog.Failed, "boom"},
		{"prevalence failed", Facts{Format: pe, Prevalence: LookupFacts{Have: true, Done: true, Err: boom}}, StepPrevalence, runlog.Failed, "boom"},
		{"no index", Facts{Format: pe}, StepPrevalence, runlog.Partial, "no corpus index"},
		{"no chaff build", Facts{Format: pe}, StepChaff, runlog.NA, "no chaff build"},
		{"no FLOSS adapter", Facts{Format: pe, FLOSS: "switched off for this run"}, adapters.StepFLOSS, runlog.Partial, "switched off"},
		{"rules failed", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotYara, "yara-x", true, boom))
		})}, StepRules, runlog.Failed, "boom"},
		{"modules failed, native stands", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotFeatures, adapters.ModuleEngineName, true, errors.New("features: YARA-X modules: scan timed out")))
		})}, StepModules + ".pe", runlog.Failed, "scan timed out"},
		{"modules failed, native stands (native)", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotFeatures, adapters.ModuleEngineName, true, errors.New("features: YARA-X modules: scan timed out")))
		})}, StepNative, runlog.OK, ""},
		{"no module outputs", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch(adapters.SlotFeatures, "native", true, nil)
			b.Gap = &evidence.Gap{Engine: adapters.SlotFeatures, Reason: evidence.GapPartial, Detail: "YARA-X modules unavailable, native parsers only; capped at 4096 values: sb.x"}
			st.Apply(b)
		})}, StepModules + ".pe", runlog.Partial, "no module outputs"},
		{"native features capped", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch(adapters.SlotFeatures, "native", true, nil)
			b.Gap = &evidence.Gap{Engine: adapters.SlotFeatures, Reason: evidence.GapPartial, Detail: "YARA-X modules unavailable, native parsers only; capped at 4096 values: sb.x"}
			st.Apply(b)
		})}, StepNative, runlog.Partial, "capped at 4096 values: sb.x"},
		{"a module for another format", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotFeatures, adapters.ModuleEngineName, true, nil))
		})}, StepModules + ".macho", runlog.NA, "not a Mach-O"},
		{"a module that gave nothing for its format", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotFeatures, adapters.ModuleEngineName, true, nil))
		})}, StepModules + ".pe", runlog.Partial, "gave no output"},
		{"strings failed", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotStrings, "strx", true, boom))
		})}, adapters.StepStrx, runlog.Failed, "boom"},
		// Each FLOSS install is a slot (floss.<install>) with a step of its
		// own.
		{"FLOSS died mid-run", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch(flogg, "floss", false, nil)
			b.Steps = []runlog.Step{{ID: adapters.FLOSSStep("flogg"), Group: runlog.GroupStrings, Label: "flogg", State: runlog.Running}}
			st.Apply(b)
			st.Apply(batch(flogg, "floss", true, boom))
		})}, adapters.FLOSSStep("flogg"), runlog.Failed, "boom"},
		{"FLOSS cancelled mid-run", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch(flogg, "floss", false, nil)
			b.Steps = []runlog.Step{{ID: adapters.FLOSSStep("flogg"), Group: runlog.GroupStrings, Label: "flogg", State: runlog.Running}}
			st.Apply(b)
			st.Cancel(flogg)
		})}, adapters.FLOSSStep("flogg"), runlog.Partial, "cancelled"},
		{"a FLOSS that failed before it said anything", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(flogg, "floss", true, boom))
		})}, adapters.FLOSSStep("flogg"), runlog.Failed, "boom"},
		{"a cached result from before steps", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch(flogg, "floss", true, nil)
			b.Cached = true
			st.Apply(b)
		})}, adapters.FLOSSStep("flogg"), runlog.Partial, "before run records were kept"},
		{"an install not heard from yet", Facts{Format: pe, Store: store(), Routes: []engine.Route{{Slot: adapters.SlotStrings, Engine: adapters.NewStrx()}, {Slot: flogg, Engine: adapters.NewStrx()}}},
			adapters.FLOSSStep("flogg"), runlog.Running, ""},
		{"an install that does not read the file (the plan)", Facts{Format: macho, Store: store(), Routes: []engine.Route{{Slot: flogg, Gap: &evidence.Gap{Engine: flogg, Reason: evidence.GapUnsupported, Detail: "ARM64 Mach-O"}}}},
			adapters.FLOSSStep("flogg"), runlog.NA, "this is ARM64 Mach-O"},
		{"an install that does not read the file (the slot's gap)", Facts{Format: macho, Store: store(func(st *session.Store) {
			b := batch(flogg, "", true, nil)
			b.Gap = &evidence.Gap{Engine: flogg, Reason: evidence.GapUnsupported, Detail: "ARM64 Mach-O"}
			st.Apply(b)
		})}, adapters.FLOSSStep("flogg"), runlog.NA, "this is ARM64 Mach-O"},
		{"no install is on", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotStrings, "strx", true, nil))
		})}, adapters.StepFLOSS, runlog.Partial, "no FLOSS install is switched on"},
		{"merged waits for every install", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotStrings, "strx", true, nil))
			st.Apply(batch(flogg, "floss", false, nil))
		})}, StepMerged, runlog.Running, ""},
		{"merged once every install has ended", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch(adapters.SlotStrings, "strx", true, nil))
			st.Apply(batch(flogg, "floss", true, boom))
		})}, StepMerged, runlog.OK, "each listed once"},
		{"plugin failed", Facts{Format: pe, Store: store(func(st *session.Store) {
			st.Apply(batch("plugin.demo", "demo", true, boom))
		})}, "plugin.demo", runlog.Failed, "boom"},
		{"an unsupported slot", Facts{Format: pe, Store: store(func(st *session.Store) {
			b := batch("plugin.demo", "", true, nil)
			b.Gap = &evidence.Gap{Engine: "plugin.demo", Reason: evidence.GapUnsupported, Detail: "x86_64 PE"}
			st.Apply(b)
		})}, "plugin.demo", runlog.NA, "unsupported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := stepOf(t, Steps(c.f), c.id)
			if s.State != c.state || !strings.Contains(s.Why, c.why) {
				t.Errorf("%s is %s (%q), want %s (%q)", c.id, s.State, s.Why, c.state, c.why)
			}
		})
	}
	// Two installs: a step each, by name, after strx's and before merged;
	// the no-install step is not there.
	two := Steps(Facts{Format: pe, Store: store(func(st *session.Store) {
		st.Apply(batch(adapters.SlotStrings, "strx", true, nil))
		st.Apply(batch(adapters.FLOSSSlot("zeta"), "floss", true, nil))
		st.Apply(batch(flogg, "floss", true, nil))
	})})
	var order []string
	for _, s := range two {
		if s.Group == runlog.GroupStrings && s.Parent == "" {
			order = append(order, s.ID)
		}
	}
	if want := []string{adapters.StepStrx, adapters.FLOSSStep("flogg"), adapters.FLOSSStep("zeta"), StepMerged}; !slices.Equal(order, want) {
		t.Errorf("the strings group's steps %v, want %v", order, want)
	}
	if s := stepOf(t, two, adapters.FLOSSStep("zeta")); s.Label != "zeta" || s.Link == nil || s.Link.Source != "zeta" {
		t.Errorf("an install's step %+v", s)
	}
	// Worst and the tally are what the page's header reads.
	steps := Steps(Facts{Format: pe, Digests: Outcome{Done: true, Err: boom}})
	if runlog.Worst(steps) != runlog.Failed || runlog.Count(steps).Failed != 1 {
		t.Errorf("worst %s, tally %+v", runlog.Worst(steps), runlog.Count(steps))
	}
}

func batch(slot, impl string, done bool, err error) (b bus.EvidenceBatch) {
	b.Buffer, b.Engine, b.Impl, b.Done, b.Err = evidence.BufferID{1}, slot, impl, done, err
	return b
}

// slowStrings is a strings engine that takes its time, as FLOSS does.
type slowStrings struct {
	*adapters.Strx
	wait time.Duration
}

func (s slowStrings) Run(ctx context.Context, buf *evidence.Buffer, h engine.Hints, emit engine.Emit) error {
	select {
	case <-time.After(s.wait):
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.Strx.Run(ctx, buf, h, emit)
}

// TestRunEngineTimeout: an engine inside its own limit is not cut at the
// sample's deadline when the pool says engines have longer
// (Engines.EngineTimeout: FLOSS's minutes), and the run's work after it
// still has a deadline's worth of time. Without it the engine is stopped
// at the sample's deadline, and its step says so.
func TestRunEngineTimeout(t *testing.T) {
	buf := openDetect(t)
	router := func() *engine.Router {
		r := engine.NewRouter()
		if err := r.Register(slowStrings{adapters.NewStrx(), 600 * time.Millisecond}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := New(context.Background(), Engines{Router: router(), Scorer: evenScorer{}, EngineTimeout: 20 * time.Second})
	defer r.Close()
	res, err := r.Run(context.Background(), buf, "detect.exe", Options{Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatalf("an engine inside its own limit: %v", err)
	}
	steps := res.Steps()
	if s := stepOf(t, steps, adapters.StepStrx); s.State != runlog.OK || s.Count == 0 {
		t.Errorf("the slow engine's step: %+v", s)
	}
	if s := stepOf(t, steps, StepChaff); s.State != runlog.OK || s.Count == 0 {
		t.Errorf("the work after the engines had no time: %+v", s)
	}

	short := New(context.Background(), Engines{Router: router()})
	defer short.Close()
	res, err = short.Run(context.Background(), buf, "detect.exe", Options{Timeout: 200 * time.Millisecond})
	if !errors.Is(err, deadline.ErrSample) || res == nil {
		t.Fatalf("an engine over the sample's deadline: res %v err %v", res != nil, err)
	}
	if s := stepOf(t, res.Steps(), adapters.StepStrx); s.State != runlog.Partial || !strings.Contains(s.Why, "sample deadline") {
		t.Errorf("the stopped engine's step: %+v", s)
	}
	if s := stepOf(t, res.Steps(), StepConsts); s.State != runlog.OK {
		t.Errorf("the code steps finished in time: %+v", s)
	}
}

// TestStepsStartup: the app's own step is always there. With nothing to
// say it is ok with a count of zero; each thing start-up could not set
// up is a partial part of it, which says why.
func TestStepsStartup(t *testing.T) {
	steps := Steps(Facts{})
	s, ok := runlog.Find(steps, StepStartup)
	if !ok || s.State != runlog.OK || !s.Counted || s.Count != 0 || s.Group != runlog.GroupStartup {
		t.Fatalf("no notices: %+v (%v)", s, ok)
	}
	steps = Steps(Facts{Startup: []Notice{{What: "settings", Why: "ui.toml was not read"}, {What: "theme", Why: "gone: mocha is in use"}}})
	s, _ = runlog.Find(steps, StepStartup)
	if s.State != runlog.Partial || s.Count != 2 {
		t.Errorf("two notices: %+v", s)
	}
	p, ok := runlog.Find(steps, StepStartup+".2")
	if !ok || p.Parent != StepStartup || p.State != runlog.Partial || p.Label != "theme" || p.Why != "gone: mocha is in use" {
		t.Errorf("the second notice's part: %+v (%v)", p, ok)
	}
}
