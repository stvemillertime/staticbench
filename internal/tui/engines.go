package tui

import (
	"context"
	"slices"

	"staticbench/internal/bus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/triage"
	"staticbench/internal/worker"
)

// Engines configures the engine pool a Session analyzes its sample with.
// The caller owns everything in it: the
// router's adapters, the result cache and the index the lookups read.
type Engines struct {
	Router  *engine.Router
	Cache   *engine.ResultCache // nil: no per-sample result cache
	Lookup  session.Lookup      // usually *index.DB; nil: no prevalence
	Workers int                 // scheduler workers; 0 means GOMAXPROCS
	// SamplePath is where a corpus sample's bytes live (the store,
	// store/ab/cd/<sha256>); nil: pivot samples cannot be opened.
	SamplePath func(evidence.BufferID) string
	// ScanWorkers runs the Queue's YARA-X engines in sandboxed scan workers
	// (internal/worker): a file that crashes or hangs
	// one is that row's failure. A tab's own sample is analyzed in this
	// process, as before. nil: the Queue runs in this process too.
	ScanWorkers *worker.Pool
	// Modules names how the features adapter reads YARA-X's module
	// outputs ("capi", "dump"; "" for native parsers only), for the
	// ledger's modules step (triage.Engines.Modules).
	Modules string
}

// engineRuntime is a Session's engine state. The scheduler and resolver
// live as long as the session; the group and store belong to the open
// sample and are replaced when it changes.
type engineRuntime struct {
	ctx      context.Context
	sched    *engine.Scheduler
	pipe     *engine.Pipeline
	resolver *session.Resolver // nil without a Lookup
	bus      *bus.Bus
	scorer   bus.Scorer // the chaff filter; nil without a build
	cfg      *Engines   // the pool, for runs of the App's own (the Queue)
	// Optional queries on the Lookup (*index.DB has both).
	generations generationLookup
	goodOS      goodOSLookup
}

// StringsOnly is the engine pool of an open without engines
// (--no-engines, or no staticbench home): native strings (strx) only, no
// result cache and no index, with YARA-X, features and capa declared but
// not enabled, so the Evidence panel says so instead of staying empty.
func StringsOnly() *Engines {
	r := engine.NewRouter()
	for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures, adapters.SlotCapa} {
		if err := r.Disable(slot); err != nil {
			panic(err) // constant slot names
		}
	}
	if err := r.Register(adapters.NewStrx()); err != nil {
		panic(err)
	}
	return &Engines{Router: r}
}

// startEngines builds the scheduler, pipeline and resolver on bus b. With
// a scorer (the chaff filter), string Evidence gets its chaff verdict as
// its prevalence. The UI goroutine is not running yet.
func startEngines(ctx context.Context, cfg *Engines, b *bus.Bus, scorer bus.Scorer) *engineRuntime {
	rt := &engineRuntime{ctx: ctx, sched: engine.NewScheduler(ctx, cfg.Workers, b), bus: b, scorer: scorer, cfg: cfg}
	rt.pipe = &engine.Pipeline{Router: cfg.Router, Sched: rt.sched, Cache: cfg.Cache, Pub: b}
	if cfg.Lookup != nil {
		rt.resolver = session.NewResolver(ctx, cfg.Lookup, 0, b.Publish)
		rt.generations, _ = cfg.Lookup.(generationLookup)
		rt.goodOS, _ = cfg.Lookup.(goodOSLookup)
	}
	return rt
}

// baseline reads the index generation the open's prevalence will come
// from, so the first poll only re-resolves when it really moved. It runs
// in OpenSample, before the UI goroutine starts.
func (rt *engineRuntime) baseline() int64 {
	if rt.generations == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(rt.ctx, queryTimeout)
	defer cancel()
	g, err := rt.generations.LatestGeneration(ctx)
	if err != nil {
		return 0
	}
	return g
}

// firstFrameSlot reports whether an engine slot feeds the first frame.
// Only the strings slot does (hex and
// native strings first); YARA-X, features and capa start after the first
// frame (on the M1 gate PE they pushed first paint from 29 ms
// to 311 ms p95).
func firstFrameSlot(slot string) bool { return slot == adapters.SlotStrings }

func notFirstFrameSlot(slot string) bool { return !firstFrameSlot(slot) }

// firstPaintMsg says the frame showing the open's first strings has been
// drawn: the App published it from the Update that applied them, so it is
// delivered after that Update's View. Its handler starts the deferred
// work (afterFirstPaint).
type firstPaintMsg struct{}

// analyze starts the engines for tab t's sample in a new scheduler group
// (one per tab) with an empty evidence store, cancelling the tab's
// previous group. Until the first frame is painted only the strings slot
// starts, and the others wait for firstPaintMsg. A provisional buffer
// waits for its sha256 (DigestsMsg), since the ID keys the store and the
// result cache. It does no I/O, so the UI goroutine may call it.
func (a *App) analyze(t *sampleTab) {
	rt := a.eng
	if rt == nil || t == nil || t.buf == nil {
		return
	}
	if t.provisional {
		if t == a.sampleTab {
			a.askFirstPaint() // its first frame is the hex view alone
		}
		return
	}
	if t.group != nil {
		t.group.Cancel()
	}
	t.group = rt.sched.NewGroupFor("sample "+t.buf.ID.String()[:12], t)
	t.ev = session.NewStore(t.buf.ID, t.buf.Size)
	t.led.prevAsked, t.led.chaffAsked = 0, 0
	a.applyHoodTables(t) // the data tables, when the xref scan landed before this store
	a.applyDetectorEvidence(t)
	t.sel = selection{match: -1}
	t.slots = t.slots[:0]
	for _, r := range rt.pipe.Router.Plan(t.buf.Format) {
		t.slots = append(t.slots, r.Slot)
	}
	// The FLOSS installs start once strx has ended (startFLOSS).
	hints := engine.Hints{Format: t.buf.Format, Path: t.path}
	t.flossGen, t.flossFor = a.flossGen, nil
	if a.painted {
		t.deferred = false
		rt.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, hints, notFLOSSSlot)
		a.startFLOSS(t)
		return
	}
	t.deferred = true
	rt.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, hints, firstFrameSlot)
	if !slices.ContainsFunc(t.slots, firstFrameSlot) {
		a.askFirstPaint() // nothing to wait for
	}
}

// askFirstPaint publishes firstPaintMsg once, from the Update that makes
// the first frame paintable (the open sample's first strings, or nothing
// to wait for).
func (a *App) askFirstPaint() {
	if a.painted || a.paintAsked || a.bus == nil {
		return
	}
	a.paintAsked = true
	a.bus.Publish(firstPaintMsg{})
}

// afterFirstPaint runs once the first frame is drawn: every tab's
// deferred engine slots start (in the tab's current group), then the
// queued whenPainted work, in order.
func (a *App) afterFirstPaint() {
	if a.painted {
		return
	}
	a.painted = true
	for _, t := range a.allTabs() {
		if !t.deferred || t.group == nil || t.buf == nil {
			continue
		}
		t.deferred = false
		a.eng.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, engine.Hints{Format: t.buf.Format, Path: t.path},
			func(slot string) bool { return notFirstFrameSlot(slot) && notFLOSSSlot(slot) })
		a.startFLOSS(t)
	}
	queued := a.paintQueue
	a.paintQueue = nil
	for _, fn := range queued {
		fn()
	}
}

// whenPainted runs fn on the UI goroutine after the first frame is drawn,
// or now when it already has been. Open-time work the first frame does not
// show goes here (the cart's and probes' lookups, M2): fn must not do I/O
// itself, only start jobs.
func (a *App) whenPainted(fn func()) {
	if a.painted {
		fn()
		return
	}
	a.paintQueue = append(a.paintQueue, fn)
}

// applyEvidence feeds an engine batch to the store and queues the
// prevalence lookups it asks for: index prevalence for rules and
// features, a chaff scoring job for new strings (their prevalence is the
// chaff verdict, M1 decision 3).
func (a *App) applyEvidence(m bus.EvidenceBatch) {
	t := a.tabWith(m.Buffer)
	if t == nil {
		return
	}
	keys := t.ev.Apply(m)
	t.led.prevAsked += len(keys)
	t.led.ver++
	if m.Done && m.Err != nil {
		a.pluginEngineFailed(m.Engine, m.Err) // a plugin's fault is said where it is seen
	}
	if t == a.sampleTab && firstFrameSlot(m.Engine) {
		a.askFirstPaint()
	}
	defer a.derivedEvidence(t)
	defer a.rescanLanded(t, m)
	defer func() {
		if adapters.StringSlot(m.Engine) && m.Done {
			a.startFLOSS(t)            // the installs waited for strx
			a.applyDetectorEvidence(t) // the stack strings waited for FLOSS
		}
		if m.Engine != triage.SlotHidden {
			a.startHidden(t) // once the store has settled
		}
	}()
	rt := a.eng
	if rt == nil {
		return
	}
	if len(keys) > 0 && rt.resolver != nil {
		rt.resolver.Request(keys)
	}
	if rt.scorer == nil {
		return
	}
	if keys, values := t.ev.TakeUnscored(); len(keys) > 0 {
		t.led.chaffAsked += len(keys)
		rt.bus.ScoreStrings(ctxOf(t), t.ev.Buffer(), keys, values, rt.scorer)
	}
}

func (a *App) applyChaff(m bus.ChaffVerdicts) {
	if t := a.tabWith(m.Buffer); t != nil {
		t.ev.ApplyChaff(m)
	}
}

// applyPrevalence feeds every tab's store: prevalence belongs to the key,
// not the sample, and the resolver coalesces requests from all tabs.
func (a *App) applyPrevalence(m bus.PrevalenceBatch) {
	for _, t := range a.allTabs() {
		if t.ev != nil {
			t.ev.ApplyPrevalence(m)
		}
	}
}

// Settled reports whether everything the open started has landed: every
// routed engine slot is done, every indexed key has prevalence (when an
// index is open), every string has its chaff verdict (with a build), and
// the digests and structure tree are in. Tests and budget benchmarks wait
// on it.
func (a *App) Settled() bool {
	for _, t := range a.samples {
		if !a.tabSettled(t) {
			return false
		}
	}
	return len(a.jobs) == 0
}

func (a *App) tabSettled(t *sampleTab) bool {
	if t.buf == nil || t.ev == nil || t.digests == nil || t.structView == nil || !t.structView.Ready() || !a.hiddenSettled(t) || !a.ledgerSettled(t) {
		return false
	}
	if a.eng != nil {
		for _, slot := range t.slots {
			if es, ok := t.ev.Status(slot); !ok || !es.Ended() {
				return false
			}
		}
	}
	if a.chaffOn {
		if n, scored, _ := t.ev.StringCounts(); scored < n {
			return false
		}
	}
	if a.prevOn {
		for _, e := range t.ev.All() {
			if session.Indexed(e.Kind) && !e.Resolved {
				return false
			}
		}
	}
	return true
}

// Evidence is the open sample's evidence store, or nil before a
// provisional sample's sha256 lands. It is read on the UI goroutine only.
func (a *App) Evidence() *session.Store { return a.ev }

// stop cancels every tab's engine jobs and waits for them (they read the
// mapped buffers), then stops the scheduler and the resolver. It must not
// run on the UI goroutine while the program is live.
func (rt *engineRuntime) stop(tabs []*sampleTab) {
	for _, t := range tabs {
		if t.group != nil {
			t.group.Cancel()
			t.group.Wait()
		}
	}
	rt.sched.Close()
	if rt.resolver != nil {
		rt.resolver.Close()
	}
}
