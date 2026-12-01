// Package triage is the open of a sample without the screen:
// the routed engines through the same
// pipeline and result cache, the code steps that end in Evidence, corpus
// prevalence and chaff verdicts, all applied to the same session.Store the
// TUI's views read. staticbench triage and staticbench evidence both print
// from it, so what they print is what the TUI holds for the file.
package triage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/deadline"
	"staticbench/internal/derive/brute"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
)

// Engines is what a run reads. The caller owns all of it, as with the
// TUI's engine pool: the router's adapters, the cache, the index.
type Engines struct {
	Router  *engine.Router
	Cache   *engine.ResultCache // nil: no per-sample result cache
	Lookup  session.Lookup      // usually *index.DB; nil: no prevalence
	Scorer  bus.Scorer          // the chaff filter; nil: strings get no verdict
	Workers int                 // scheduler workers; 0 means GOMAXPROCS
	// Timeout is each run's deadline when its Options set none
	// (ui.toml's [limits] sample_timeout); 0 is deadline.Sample's.
	Timeout time.Duration
	// Modules names how the features adapter reads YARA-X's module
	// outputs ("capi", "dump"; "" for native parsers only), and NoFLOSS
	// why the router has no FLOSS adapter ("" when it has one): what the
	// ledger says of each (Facts).
	Modules string
	NoFLOSS string
	// Startup is what the caller could not set up as it started, for the
	// ledger's startup step (Facts.Startup).
	Startup []Notice
	// EngineTimeout is the longest limit an engine has of its own
	// (FLOSS's timeout, minutes where the sample's deadline is one). When
	// it is longer than the sample's deadline the engines get that long:
	// a FLOSS run inside its own limit is not cut at the sample's, which
	// bounds the code steps and the run's own work. 0: the engines stop
	// at the sample's deadline, as the rest does.
	EngineTimeout time.Duration
}

// Options narrow one run.
type Options struct {
	// Slots keeps a routed engine slot; nil keeps every slot. A slot that
	// is not kept is not run and has no row in the report.
	Slots func(slot string) bool
	// NoCode skips the code steps (data tables, constants, stack
	// strings) and the scan for XOR-encoded addresses, which only region
	// and string evidence come from.
	NoCode bool
	// Timeout is the sample's deadline: the run's work
	// past it stops, and Run fails with deadline.ErrSample. 0 is the
	// deadline ctx carries (deadline.WithLimit), else
	// deadline.DefaultSample.
	Timeout time.Duration
}

// Runner runs samples one at a time over one scheduler.
type Runner struct {
	eng   Engines
	sched *engine.Scheduler
}

// New starts a runner; Close stops its scheduler.
func New(ctx context.Context, eng Engines) *Runner {
	return &Runner{eng: eng, sched: engine.NewScheduler(ctx, eng.Workers, nil)}
}

// Close stops the scheduler. Every Run has returned by then.
func (r *Runner) Close() { r.sched.Close() }

// Result is one sample's run.
type Result struct {
	Buffer  *evidence.Buffer
	Path    string
	Store   *session.Store
	Digests buffer.Digests
	// Facts is what the run knows of its own steps; Steps (the ledger)
	// is made from it.
	Facts Facts
}

// Steps is the run's ledger: every processor and subsystem, and how
// each ended.
func (r *Result) Steps() []runlog.Step { return Steps(r.Facts) }

// collector takes the pipeline's messages in place of the event bus.
type collector struct {
	mu      sync.Mutex
	batches []bus.EvidenceBatch
	ids     atomic.Uint64
}

func (c *collector) Publish(m tea.Msg) {
	if b, ok := m.(bus.EvidenceBatch); ok {
		c.mu.Lock()
		c.batches = append(c.batches, b)
		c.mu.Unlock()
	}
}

func (c *collector) NewJobID() bus.JobID { return bus.JobID(c.ids.Add(1)) }

// Run analyzes buf (opened from path) and returns its filled store. The
// engines run as jobs of the runner's scheduler, as they do for a tab;
// their batches are applied in the router's slot order, then the code
// steps' evidence, so two runs of one file build the same store. An
// engine that fails is in its slot's status, not an error, and neither
// is an index that cannot be read (the ledger's failed step). Run fails
// when ctx ends, and when the sample's deadline passes
// (deadline.ErrSample): then it returns what had finished as well, a
// Result whose ledger says which steps were stopped, and the error. buf
// must stay open until Run returns.
func (r *Runner) Run(ctx context.Context, buf *evidence.Buffer, path string, opts Options) (*Result, error) {
	parent := ctx
	d := cmp.Or(opts.Timeout, r.eng.Timeout)
	ctx, cancel := deadline.Sample(ctx, d)
	defer cancel()
	// The engines' own deadline: the sample's, or their longest limit
	// when that is later (EngineTimeout).
	ectx := ctx
	if dl, ok := ctx.Deadline(); ok && r.eng.EngineTimeout > 0 {
		if edl := time.Now().Add(r.eng.EngineTimeout + engineGrace); edl.After(dl) {
			var ecancel context.CancelFunc
			ectx, ecancel = context.WithDeadline(parent, edl)
			defer ecancel()
		}
	}
	res, err := r.run(parent, ctx, ectx, d, buf, path, opts)
	if err != nil && parent.Err() == nil {
		err = deadline.Name(err)
	}
	return res, err
}

// engineGrace is what an engine gets past its own limit to say how it
// ended (FLOSS killed at its timeout still reports "timed out").
const engineGrace = 10 * time.Second

// run is Run: ctx bounds the code steps, ectx the engines; the work
// after them (their evidence into the store, the lookups) gets a
// sample's deadline d of its own under parent.
func (r *Runner) run(parent, ctx, ectx context.Context, d time.Duration, buf *evidence.Buffer, path string, opts Options) (*Result, error) {
	col := &collector{}
	pipe := engine.Pipeline{Router: r.eng.Router, Sched: r.sched, Cache: r.eng.Cache, Pub: col}
	hints := engine.Hints{Format: buf.Format, Path: path}
	g := r.sched.NewGroup("triage " + buf.ID.String()[:12])
	stop := context.AfterFunc(ectx, g.Cancel)
	defer stop()
	defer g.Cancel()

	// One plan for the run: the jobs are its routes with an engine, in order.
	plan := slices.DeleteFunc(r.eng.Router.Plan(buf.Format), func(rt engine.Route) bool { return opts.Slots != nil && !opts.Slots(rt.Slot) })
	var slots, ran []string
	for _, rt := range plan {
		slots = append(slots, rt.Slot)
		if rt.Gap == nil {
			ran = append(ran, rt.Slot)
		}
	}
	jobs := pipe.AnalyzeRoutes(g, engine.Foreground, buf, hints, plan)

	// Meanwhile, on this goroutine: the digests and the code steps.
	res := &Result{Buffer: buf, Path: path, Store: session.NewStore(buf.ID, buf.Size)}
	fx := &res.Facts
	fx.Format, fx.Size, fx.Store = buf.Format, buf.Size, res.Store
	fx.Routes = plan
	fx.Modules, fx.FLOSS, fx.Startup = r.eng.Modules, r.eng.NoFLOSS, r.eng.Startup
	fx.Elapsed = map[string]time.Duration{}
	timed := func(id string, fn func()) {
		t := time.Now()
		fn()
		fx.Elapsed[id] = time.Since(t)
	}
	timed(StepDigests, func() {
		d, derr := buffer.ComputeDigests(ctx, buf.Data, false)
		fx.Digests = Outcome{Done: true, Err: derr}
		if derr == nil {
			d.SHA256 = buf.ID
			res.Digests = d
		}
	})
	var tables []evidence.Evidence
	var det *Detected
	var codeErr error
	var xor []brute.C2Hit
	fx.Code.Off = opts.NoCode
	if !opts.NoCode && ctx.Err() == nil {
		fx.Code = codeSteps(ctx, buf.ID, buf.Data, fx.Elapsed)
		det, codeErr = fx.Code.Det, fx.Code.Panic
		if fx.Code.Xrefs != nil {
			tables = fx.Code.Xrefs.Tables
		}
		timed(StepXor, func() { xor, fx.Xor = ScanXorFacts(ctx, buf.Data) })
	}
	g.Wait()
	if err := parent.Err(); err != nil {
		return nil, err // the caller's own end: nothing to report
	}
	// A deadline that passed: what finished is still the sample's, and
	// the ledger says what did not. The lookups are
	// left out: the run is over its time.
	var over error
	switch {
	case ctx.Err() != nil && (!codeDone(fx.Code, opts.NoCode) || isCtx(fx.Xor.Err)):
		over = ctx.Err()
	case ectx.Err() != nil:
		over = ectx.Err()
	}
	if over != nil {
		fx.Stopped = deadline.Explain(parent, over)
	}
	ctx, cancel := deadline.Sample(parent, d)
	defer cancel()

	st := res.Store
	var keys []string
	for _, slot := range slots {
		for _, b := range col.batches {
			if b.Engine == slot {
				keys = append(keys, st.Apply(b)...)
			}
		}
	}
	// A job that failed before its engine could say so (the result cache
	// could not be read or written) has no Done batch: give it one, so
	// the slot is a failure in the report and not a slot still running.
	for i, j := range jobs {
		if i >= len(ran) {
			break
		}
		if es, ok := st.Status(ran[i]); j.Err() != nil && (!ok || !es.Done) {
			st.Apply(bus.EvidenceBatch{Buffer: buf.ID, Engine: ran[i], Done: true, Err: j.Err()})
		}
	}
	// A code step that panicked is the detectors slot's error, as the
	// TUI's failed job is its status line.
	if codeErr != nil {
		st.Apply(bus.EvidenceBatch{Buffer: buf.ID, Engine: SlotDetectors, Done: true, Err: codeErr})
	}
	// The code steps' evidence, as the TUI applies it: the tables, the
	// constants, and the stack strings once the strings slot has settled.
	if len(tables) > 0 {
		keys = append(keys, st.Apply(CodeBatch(buf.ID, SlotXrefs, tables))...)
	}
	if det != nil {
		if len(det.ConstEv) > 0 {
			keys = append(keys, st.Apply(CodeBatch(buf.ID, SlotDetectors, det.ConstEv))...)
		}
		ev, kept, dup := StackEvidence(st, det, buf.ID)
		fx.Stack = StackFacts{Done: true, Kept: kept, Dup: dup}
		if len(ev) > 0 {
			keys = append(keys, st.Apply(CodeBatch(buf.ID, SlotDetectors, ev))...)
		}
	}
	// The XOR-encoded addresses, as the TUI applies its carve job's.
	if ev := XorEvidence(st, xor, buf.ID); len(ev) > 0 {
		fx.Xor.New = len(ev)
		keys = append(keys, st.Apply(CodeBatch(buf.ID, SlotDetectors, ev))...)
	}
	// Last, the hidden characters in the file's name and in all of the
	// above, as the TUI makes them once its store has settled.
	timed(StepHidden, func() {
		ev := HiddenEvidence(buf.ID, HiddenItems(HiddenName(path), st), st)
		fx.Hidden = Counted{Done: true, Count: len(ev)}
		if len(ev) > 0 {
			keys = append(keys, st.Apply(CodeBatch(buf.ID, SlotHidden, ev))...)
		}
	})

	if over != nil {
		fx.Prevalence.Have, fx.Chaff.Have = r.eng.Lookup != nil, r.eng.Scorer != nil
		return res, over
	}
	fx.Prevalence.Have = r.eng.Lookup != nil
	if r.eng.Lookup != nil {
		fx.Prevalence.Done, fx.Prevalence.Asked = true, len(keys)
	}
	if r.eng.Lookup != nil && len(keys) > 0 {
		var prev map[string]evidence.Prevalence
		var err error
		timed(StepPrevalence, func() { prev, err = r.eng.Lookup.Prevalence(ctx, keys) })
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil:
			// The index could not be read: the ledger's failed step, and
			// records with no prevalence. The run's other results stand
			// (this failed the whole run before).
			fx.Prevalence.Err = err
		default:
			st.ApplyPrevalence(bus.PrevalenceBatch{Keys: keys, Results: prev})
		}
	}
	fx.Chaff.Have = r.eng.Scorer != nil
	if r.eng.Scorer != nil {
		fx.Chaff.Done = true
		if ks, values := st.TakeUnscored(); len(ks) > 0 {
			fx.Chaff.Asked = len(ks)
			scores := make([]chaff.Score, len(values))
			for i, v := range values {
				if i&255 == 0 && ctx.Err() != nil {
					return nil, ctx.Err()
				}
				scores[i] = r.eng.Scorer.Score(v)
			}
			st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf.ID, Keys: ks, Scores: scores})
		}
	}
	return res, nil
}

// codeSteps is the TUI's job chain after the structure parse, in one
// call: the function map, the xref scan and the detectors of an object
// file. A document, a container or a file no native parser reads has no
// code and so none of this; neither has a mapping that faults. A step
// that panics on the sample's bytes (a decoder's bug) is Panic, and the
// rest of the run goes on: the TUI's job ends the same way. Each step's
// time goes in elapsed under its step ID.
func codeSteps(ctx context.Context, id evidence.BufferID, data []byte, elapsed map[string]time.Duration) (c CodeFacts) {
	defer func() {
		if r := recover(); r != nil {
			c = CodeFacts{Parsed: c.Parsed, File: c.File, ParseErr: c.ParseErr, Panic: fmt.Errorf("code steps panicked: %v", r)}
		}
	}()
	timed := func(id string, fn func()) {
		t := time.Now()
		fn()
		if elapsed != nil {
			elapsed[id] = time.Since(t)
		}
	}
	gerr := buffer.Guard(func() {
		timed(StepParse, func() { c.File, c.ParseErr = parsers.ParseCtx(ctx, data) })
		c.Parsed = true
		if c.File == nil {
			return
		}
		if codeStepHook != nil {
			codeStepHook(ctx)
		}
		var fm FuncMaps
		timed(StepFuncs, func() { fm = BuildFuncMaps(ctx, data, c.File) })
		c.Funcs = &fm
		var xm Xrefs
		timed(StepXrefs, func() { xm = ScanXrefs(ctx, id, fm, data, c.File) })
		c.Xrefs = &xm
		var d Detected
		timed(StepStack, func() { d = Detect(ctx, id, fm, xm, data, c.File) })
		c.Det = &d
	})
	if gerr != nil {
		return CodeFacts{Parsed: true, Fault: true}
	}
	return c
}

// codeDone reports whether the code steps ran to their end: every step
// after a parse that gave a file, or the parse alone when it gave none.
func codeDone(c CodeFacts, off bool) bool {
	if off || c.Fault || c.Panic != nil {
		return true
	}
	if !c.Parsed {
		return false
	}
	if c.File == nil {
		return true
	}
	return c.Funcs != nil && !isCtx(c.Funcs.Err) && c.Xrefs != nil && !isCtx(c.Xrefs.Err) &&
		c.Det != nil && (c.Det.Consts != nil || c.Det.Stack != nil)
}

// isCtx reports whether err is a ctx ending.
func isCtx(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// HiddenName is the name of the file at path that HiddenItems scans: its
// base name, as the TUI's tab has it; "" for no path.
func HiddenName(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Base(path)
}

// codeStepHook, when set by a test, runs inside codeSteps' guard.
var codeStepHook func(ctx context.Context)
