package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/guard"
	"staticbench/internal/runlog"
)

// ReplayBatch is how many Evidence a cache replay puts in one
// EvidenceBatch, so applying a batch on the UI goroutine stays well inside
// a frame.
const ReplayBatch = 2048

// Pipeline runs the routed engines for a buffer as scheduler jobs and
// publishes their results as bus.EvidenceBatch messages, replaying them
// from the result cache when it can.
type Pipeline struct {
	Router *Router
	Sched  *Scheduler
	Cache  *ResultCache                  // nil disables caching
	Pub    interface{ Publish(tea.Msg) } // usually the *bus.Bus
}

// Analyze schedules every routed slot for buf in group g at priority p and
// returns the jobs. Gap routes publish their single gap batch at once.
// Analyze does no I/O itself, so the UI goroutine may call it; cache reads
// happen in the jobs. buf must stay open until every job is done (g.Wait).
func (p *Pipeline) Analyze(g *Group, pri Priority, buf *evidence.Buffer, hints Hints) []*Job {
	return p.AnalyzeSlots(g, pri, buf, hints, nil)
}

// AnalyzeSlots is Analyze for the routed slots that keep accepts (nil:
// every slot), so an open can start the slots its first frame needs before
// the rest.
func (p *Pipeline) AnalyzeSlots(g *Group, pri Priority, buf *evidence.Buffer, hints Hints, keep func(slot string) bool) []*Job {
	routes := slices.DeleteFunc(p.Router.PlanFor(hints.Format, hints.Pass), func(rt Route) bool { return keep != nil && !keep(rt.Slot) })
	return p.AnalyzeRoutes(g, pri, buf, hints, routes)
}

// AnalyzeRoutes is AnalyzeSlots over routes the caller planned: one job
// for each route with an engine, in that order, so a caller that keeps
// the plan knows which job is which slot's (a FLOSS install's route turns
// from engine to gap when its probe lands, between two plans).
func (p *Pipeline) AnalyzeRoutes(g *Group, pri Priority, buf *evidence.Buffer, hints Hints, routes []Route) []*Job {
	var jobs []*Job
	for _, rt := range routes {
		if rt.Gap != nil {
			p.Pub.Publish(bus.EvidenceBatch{Buffer: buf.ID, Engine: rt.Slot, Gap: rt.Gap, Done: true})
			continue
		}
		e, h := rt.Engine, hints
		h.Pass, h.Passed = nil, rt.Passed
		jobs = append(jobs, g.Submit(pri, "engine "+rt.Slot, func(ctx context.Context) error {
			_, err := run(ctx, e, p.Cache, buf, h, p.Pub.Publish, false)
			return err
		}))
	}
	return jobs
}

// Run runs one adapter over buf, or replays its cached result, publishing
// EvidenceBatch messages through publish (which may be nil). It returns
// the complete result. A successful run is written to cache (nil for
// none). A cancelled run publishes no Done batch and caches nothing; a
// failed one publishes a Done batch with Err. A *GapError from the adapter
// becomes a Done batch with that gap, is cached, and returns no error.
// Headless commands call Run directly.
func Run(ctx context.Context, e Engine, cache *ResultCache, buf *evidence.Buffer, hints Hints, publish func(tea.Msg)) (Result, error) {
	return run(ctx, e, cache, buf, hints, publish, true)
}

// mergeSteps adds more to steps: a step with an ID already there takes
// its place (an adapter says "running", then how it ended).
func mergeSteps(steps, more []runlog.Step) []runlog.Step {
	for _, m := range more {
		if i := slices.IndexFunc(steps, func(s runlog.Step) bool { return s.ID == m.ID }); i >= 0 {
			steps[i] = m
			continue
		}
		steps = append(steps, m)
	}
	return steps
}

// run is Run; keep false returns no Evidence. The pipeline's runs are
// read from their batches, and a large file's strings are millions:
// a run being cached is encoded batch by batch as it goes
// (EntryWriter) and a cached one is replayed a chunk at a time, so
// neither holds the run's Evidence.
func run(ctx context.Context, e Engine, cache *ResultCache, buf *evidence.Buffer, hints Hints, publish func(tea.Msg), keep bool) (Result, error) {
	in := e.Info()
	if publish == nil {
		publish = func(tea.Msg) {}
	}
	key := ResultKey{Sample: buf.ID, Slot: in.Slot, Name: in.Name, Version: in.Version, Config: e.Config()}
	if len(hints.Passed) > 0 { // standing in for an adapter passed over: its own result
		key.Config += ",passed=" + strings.Join(hints.Passed, "+")
	}
	seq := 0
	start := time.Now()
	send := func(b bus.EvidenceBatch) {
		b.Buffer, b.Engine, b.Impl, b.Version, b.Seq = buf.ID, in.Slot, in.Name, in.Version, seq
		if b.Done {
			b.Elapsed = time.Since(start)
		}
		seq++
		publish(b)
	}
	var res Result
	if cache != nil {
		gaps, steps, ok, err := cache.ReplaySteps(key, func(ev []evidence.Evidence) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if keep {
				res.Evidence = append(res.Evidence, ev...)
			}
			send(bus.EvidenceBatch{Evidence: ev, Cached: true})
			return nil
		})
		switch {
		case ok:
			res.Gaps, res.Steps = gaps, steps
			for i := range gaps {
				send(bus.EvidenceBatch{Gap: &gaps[i], Cached: true})
			}
			send(bus.EvidenceBatch{Done: true, Cached: true, Steps: steps})
			return res, nil
		case err != nil && ctx.Err() != nil:
			return Result{}, ctx.Err()
		case errors.Is(err, ErrCacheCorrupt):
			// Some batches went out; the next open runs the engine.
			send(bus.EvidenceBatch{Done: true, Err: err})
			return Result{}, err
		case err != nil:
			return Result{}, err // I/O trouble other than a miss: report it, don't rerun
		}
	}
	var w *EntryWriter
	if cache != nil {
		var err error
		if w, err = cache.Writer(key); err != nil {
			return Result{}, err
		}
		defer func() {
			if w != nil {
				w.Abort()
			}
		}()
	}
	// An adapter parses hostile bytes: its panic is this run's error, on
	// the headless path (Run) as on the scheduler's.
	err := guard.Call("engine "+in.Slot, func() error {
		return e.Run(ctx, buf, hints, func(b Batch) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(b.Evidence) == 0 && b.Gap == nil && len(b.Steps) == 0 {
				return nil
			}
			res.Steps = mergeSteps(res.Steps, b.Steps)
			if keep {
				res.Evidence = append(res.Evidence, b.Evidence...)
			}
			if w != nil {
				// Encoded before it is published: the receiver owns it then.
				if err := w.Add(b.Evidence); err != nil {
					return err
				}
			}
			if b.Gap != nil {
				res.Gaps = append(res.Gaps, *b.Gap)
			}
			send(bus.EvidenceBatch{Evidence: b.Evidence, Gap: b.Gap, Steps: b.Steps})
			return nil
		})
	})
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	gap, isGap := AsGap(err)
	switch {
	case isGap:
		res.Gaps = append(res.Gaps, gap)
		send(bus.EvidenceBatch{Gap: &gap, Done: true})
	case err != nil:
		// Only the run's own cancellation goes unreported here (the tab
		// closed); an adapter's internal timeout is a failure the panel shows.
		if ctx.Err() == nil {
			send(bus.EvidenceBatch{Done: true, Err: err})
		}
		return res, err
	default:
		send(bus.EvidenceBatch{Done: true})
	}
	if w != nil {
		for _, g := range res.Gaps {
			w.Gap(g)
		}
		w.Steps(res.Steps)
		cw := w
		w = nil
		if err := cw.Commit(); err != nil {
			return res, err
		}
	}
	return res, nil
}
