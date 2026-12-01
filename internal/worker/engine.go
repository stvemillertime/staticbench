package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

// rulesEngine is what a YARA-X rules adapter offers: adapters.Rules, and
// analyze's rules over a set other than prod (which embeds it).
type rulesEngine interface {
	Loaded(ctx context.Context) ([]*engine.LoadedSet, error)
}

// featuresEngine is adapters.Features.
type featuresEngine interface {
	Options() adapters.FeatureOptions
	Modules() bool
}

// Engine is e with its runs made in the pool's workers: the YARA-X rules
// adapter and the features adapter (the engines that run C code over a
// sample). Its Info and Config are e's, so the result cache and the
// index see the same engine; engine.Run's cache, panic net and batches
// are unchanged around it. Any other engine is e itself: native Go
// engines are contained by the panic net and the deadlines, and an
// engine plugin runs in a process of its own already.
//
// A run over a buffer with no file (a derived buffer: hints.Path "") is
// made in this process: the worker is given descriptors, never bytes.
func (pl *Pool) Engine(e engine.Engine) engine.Engine {
	switch x := e.(type) {
	case rulesEngine:
		return &remote{Engine: e, pool: pl, rules: x}
	case featuresEngine:
		if e.Info().Slot == adapters.SlotFeatures {
			return &remote{Engine: e, pool: pl, feats: &featuresSpec{Modules: x.Modules(), Options: x.Options()}}
		}
	}
	return e
}

// Remote reports whether e makes its runs in a worker.
func Remote(e engine.Engine) bool {
	_, ok := e.(*remote)
	return ok
}

type remote struct {
	engine.Engine // Info, Config
	pool          *Pool
	rules         rulesEngine
	feats         *featuresSpec
}

// Local is the engine the worker stands in for.
func (r *remote) Local() engine.Engine { return r.Engine }

func (r *remote) Run(ctx context.Context, buf *evidence.Buffer, hints engine.Hints, emit engine.Emit) error {
	if hints.Path == "" {
		return r.Engine.Run(ctx, buf, hints, emit)
	}
	f, err := buffer.OpenFile(hints.Path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := sameSize(f, buf); err != nil {
		return err
	}
	p := analyzeParams{ID: buf.ID, Format: hints.Format, Features: r.feats}
	var pools []*rulesets.Pool
	if r.rules != nil {
		sets, err := r.rules.Loaded(ctx)
		if err != nil {
			return err
		}
		for _, ls := range sets {
			pools = append(pools, ls.Pool)
			p.Rules = append(p.Rules, ls.Pool.ID())
		}
	}
	prep := func(w *proc) error {
		for _, pool := range pools {
			if err := r.pool.load(ctx, w, pool); err != nil {
				return err
			}
		}
		return nil
	}
	var res analyzeResult
	err = r.pool.do(ctx, f, prep, func(w *proc, tok uint64, timeout time.Duration) error {
		p.FD, p.TimeoutMS = tok, timeout.Milliseconds()
		return w.p.CallWithin(ctx, timeout+r.pool.cfg.Grace, "analyze", p, &res)
	})
	if err != nil {
		return err
	}
	var batches []engine.Batch
	if err := decode(res.Batches, &batches); err != nil {
		return fmt.Errorf("worker: its answer: %w", err)
	}
	for _, b := range batches {
		if err := emit(b); err != nil {
			return err
		}
	}
	switch {
	case res.Gap != nil:
		return &engine.GapError{Gap: *res.Gap}
	case res.Err != "":
		return errors.New(res.Err)
	}
	return ctx.Err()
}

// sameSize checks that the file opened is the one mapped: its size.
// (A stored sample is named by its sha256 and never rewritten.)
func sameSize(f *os.File, buf *evidence.Buffer) error {
	if buf.Data == nil {
		return nil // not mapped here (analyze's worker path)
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != int64(len(buf.Data)) {
		return fmt.Errorf("worker: %s changed since it was opened (%d bytes, now %d)", f.Name(), len(buf.Data), st.Size())
	}
	return nil
}

// ScanFile implements rulesets.FileScanner: one scan of the file at
// f.Path with p's rules, in a worker that holds them (loaded once).
func (pl *Pool) ScanFile(ctx context.Context, p *rulesets.Pool, fs rulesets.FileScan) (rulesets.FileResult, error) {
	file, err := buffer.OpenFile(fs.Path)
	if err != nil {
		return rulesets.FileResult{}, err
	}
	defer func() { _ = file.Close() }()
	params := scanParams{Rules: p.ID(), Guard: fs.Guard, Keep: fs.Keep, NamesOnly: fs.NamesOnly}
	var res scanResult
	err = pl.do(ctx, file, func(w *proc) error { return pl.load(ctx, w, p) }, func(w *proc, tok uint64, timeout time.Duration) error {
		// The pool's own scan timeout comes first; the sample's deadline
		// is the kill's.
		if st := p.Options().Timeout; st > 0 && st+pl.cfg.Grace > timeout {
			timeout = st + pl.cfg.Grace
		}
		params.FD, params.TimeoutMS = tok, timeout.Milliseconds()
		return w.p.CallWithin(ctx, timeout+pl.cfg.Grace, "scan", params, &res)
	})
	if err != nil {
		var f *Fault
		if errors.As(err, &f) && f.Status() == "timeout" {
			return rulesets.FileResult{}, fmt.Errorf("%w: %w", rulesets.ErrTimeout, err)
		}
		return rulesets.FileResult{}, err
	}
	out := rulesets.FileResult{Names: res.Names, Elapsed: time.Duration(res.ElapsedNS), Skipped: res.Skipped}
	if err := decode(res.Matches, &out.Matches); err != nil {
		return rulesets.FileResult{}, fmt.Errorf("worker: its answer: %w", err)
	}
	switch {
	case res.Timeout:
		return out, rulesets.ErrTimeout
	case res.Err != "":
		return out, errors.New(res.Err)
	}
	return out, nil
}

var _ rulesets.FileScanner = (*Pool)(nil)
