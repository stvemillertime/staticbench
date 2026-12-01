package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/guard"
	"staticbench/internal/plugin"
	"staticbench/internal/rpc"
	"staticbench/internal/rulesets"
)

// Hooks are what a test makes the worker do with a sample's bytes, to
// stand in for a fault, a hang or a runaway: set only by
// internal/worker/workertest, in a test binary that serves as its own
// worker. staticbench never sets them.
var Hooks struct {
	Sample func(method string, data []byte)
}

// fdWait is how long a call waits for its descriptor.
const fdWait = 5 * time.Second

// server is the child's state: the rules it loaded and the features
// adapters it made.
type server struct {
	fds *receiver

	mu    sync.Mutex
	rules map[uint64]*rulesets.Pool
	mo    yarax.ModuleOutput
	moErr error
	moSet bool
	feats map[featuresSpec]*adapters.Features
}

// Serve is `staticbench worker`: it limits itself (rlimits; on Linux
// no new privileges), then answers the host on standard input and output
// until the host closes them. It is started by Pool, never by hand.
func Serve(ctx context.Context) error {
	if err := limitSelf(); err != nil {
		return fmt.Errorf("worker: limits: %w", err)
	}
	return serve(ctx, os.Stdin, os.Stdout, os.NewFile(sockFD, "worker-socket"))
}

func serve(ctx context.Context, in io.Reader, out io.Writer, sock *os.File) error {
	fds, err := newReceiver(sock)
	if err != nil {
		return err
	}
	_ = sock.Close() // FileConn holds its own copy
	s := &server{fds: fds, rules: map[uint64]*rulesets.Pool{}, feats: map[featuresSpec]*adapters.Features{}}
	conn := rpc.NewConn(in, out, rpc.Options{MaxMessage: MaxMessage, Handler: s.handle})
	select {
	case <-conn.Done():
	case <-ctx.Done():
		conn.Close()
	}
	s.close()
	if err := conn.Err(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, rpc.ErrClosed) {
		return err
	}
	return nil
}

func (s *server) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.rules {
		p.Close()
	}
	if c, ok := s.mo.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

func (s *server) handle(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	switch method {
	case "initialize":
		return plugin.Hello{API: plugin.API, Name: Name, Version: "1", Kind: Kind}, nil
	case "shutdown":
		return nil, nil
	case "parse":
		var p parseParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return s.parse(p)
	case "analyze":
		var p analyzeParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return s.analyze(ctx, p)
	case "scan":
		var p scanParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return s.scan(ctx, p)
	case "rules.load":
		var p rulesLoadParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		return nil, s.loadRules(p)
	case "rules.drop":
		var p rulesDropParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, rpc.Errorf(rpc.CodeInvalidParams, "%v", err)
		}
		s.mu.Lock()
		if pool := s.rules[p.ID]; pool != nil {
			pool.Close()
			delete(s.rules, p.ID)
		}
		s.mu.Unlock()
		return nil, nil
	}
	return nil, rpc.Errorf(rpc.CodeMethodNotFound, "no worker method %q", method)
}

// sample maps the descriptor of tok; the descriptor is closed at once
// (the mapping outlives it).
func (s *server) sample(tok uint64) (data []byte, unmap func() error, err error) {
	f, err := s.fds.take(tok, fdWait)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	return buffer.MapFD(f)
}

// onBytes runs fn over the sample's bytes as the in-process paths do: a
// fault on the mapping (a truncated file) and a panic are fn's error.
func onBytes(name string, data []byte, fn func() error) error {
	var err error
	ferr := buffer.Guard(func() {
		err = guard.Call(name, func() error {
			if Hooks.Sample != nil {
				Hooks.Sample(name, data)
			}
			return fn()
		})
	})
	if ferr != nil {
		return fmt.Errorf("reading the mapping: %w", ferr)
	}
	return err
}

func (s *server) parse(p parseParams) (any, error) {
	data, unmap, err := s.sample(p.FD)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unmap() }()
	var res parseResult
	res.Size = int64(len(data))
	err = onBytes("parse", data, func() error {
		if len(data) > 0 {
			res.Format = format.Sniff(data)
		}
		return nil
	})
	return res, err
}

func (s *server) analyze(ctx context.Context, p analyzeParams) (any, error) {
	data, unmap, err := s.sample(p.FD)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unmap() }()
	if p.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(p.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	buf := evidence.NewBuffer(p.ID, data, nil)
	buf.Format = p.Format
	var batches []engine.Batch
	emit := func(b engine.Batch) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(b.Evidence) > 0 || b.Gap != nil {
			batches = append(batches, b)
		}
		return nil
	}
	var run func() error
	switch {
	case p.Features != nil:
		f, err := s.features(*p.Features)
		if err != nil {
			return analyzeResult{Err: err.Error()}, nil
		}
		run = func() error { return f.Run(ctx, buf, engine.Hints{Format: p.Format}, emit) }
	case len(p.Rules) > 0:
		pools := make([]*rulesets.Pool, len(p.Rules))
		s.mu.Lock()
		for i, id := range p.Rules {
			pools[i] = s.rules[id]
		}
		s.mu.Unlock()
		for i, pool := range pools {
			if pool == nil {
				return nil, fmt.Errorf("worker: rules %d not loaded", p.Rules[i])
			}
		}
		run = func() error { return scanRules(ctx, pools, buf, emit) }
	default:
		return nil, rpc.Errorf(rpc.CodeInvalidParams, "analyze: no engine named")
	}
	rerr := onBytes("engine", data, run)
	if rerr == nil && ctx.Err() != nil {
		rerr = ctx.Err()
	}
	var res analyzeResult
	if gap, ok := engine.AsGap(rerr); ok {
		res.Gap, rerr = &gap, nil
	}
	if rerr != nil {
		res.Err = rerr.Error()
	}
	if res.Batches, err = encode(batches); err != nil {
		return nil, err
	}
	return res, nil
}

// scanRules is adapters.Rules.Run over loaded pools: one batch per set.
func scanRules(ctx context.Context, pools []*rulesets.Pool, buf *evidence.Buffer, emit engine.Emit) error {
	for _, pool := range pools {
		ms, err := pool.ScanMatches(ctx, buf.Data)
		if err != nil {
			return fmt.Errorf("yara-x: scan: %w", err)
		}
		ev := make([]evidence.Evidence, 0, len(ms))
		for i := range ms {
			e, err := adapters.RuleEvidence(buf.ID, &ms[i])
			if err != nil {
				return err
			}
			ev = append(ev, e)
		}
		if err := emit(engine.Batch{Evidence: ev}); err != nil {
			return err
		}
	}
	return nil
}

// features is the features adapter the host runs, made once per spec.
func (s *server) features(spec featuresSpec) (*adapters.Features, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.feats[spec]; f != nil {
		return f, nil
	}
	var mo yarax.ModuleOutput
	if spec.Modules {
		if !s.moSet {
			s.mo, s.moErr = yarax.New()
			s.moSet = true
		}
		if s.moErr != nil {
			return nil, fmt.Errorf("YARA-X module features unavailable in the worker: %w", s.moErr)
		}
		mo = s.mo
	}
	f := adapters.NewFeatures(mo, spec.Options)
	s.feats[spec] = f
	return f, nil
}

func (s *server) loadRules(p rulesLoadParams) error {
	f, err := s.fds.take(p.FD, fdWait)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	// The host's copy of the file shares its offset: read by position.
	rules, err := rulesets.ReadRules(io.NewSectionReader(f, 0, p.Size))
	if err != nil {
		return fmt.Errorf("worker: loading rules: %w", err)
	}
	pool := rulesets.NewPoolWith(rules, p.Opts.options())
	s.mu.Lock()
	if old := s.rules[p.ID]; old != nil {
		old.Close()
	}
	s.rules[p.ID] = pool
	s.mu.Unlock()
	return nil
}

func (s *server) scan(ctx context.Context, p scanParams) (any, error) {
	s.mu.Lock()
	pool := s.rules[p.Rules]
	s.mu.Unlock()
	if pool == nil {
		return nil, fmt.Errorf("worker: rules %d not loaded", p.Rules)
	}
	data, unmap, err := s.sample(p.FD)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unmap() }()
	if p.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(p.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	var res scanResult
	if p.Guard != nil && !p.Guard.AdmitsData(data) {
		res.Skipped = true
		return res, nil
	}
	var ms []rulesets.Match
	var serr error
	start := time.Now()
	err = onBytes("scan", data, func() error {
		if p.NamesOnly {
			res.Names, serr = pool.ScanNames(ctx, data)
		} else {
			ms, serr = pool.ScanMatches(ctx, data)
		}
		return nil
	})
	res.ElapsedNS = int64(time.Since(start))
	switch {
	case err != nil:
		res.Err = err.Error()
	case errors.Is(serr, rulesets.ErrTimeout):
		res.Timeout, res.Err = true, serr.Error()
	case serr != nil:
		res.Err = serr.Error()
	}
	if p.Keep > 0 {
		for i := range ms {
			for j := range ms[i].Patterns {
				if pm := &ms[i].Patterns[j]; len(pm.Matches) > p.Keep {
					pm.Matches = pm.Matches[:p.Keep]
				}
			}
		}
	}
	if res.Matches, err = encode(ms); err != nil {
		return nil, err
	}
	return res, nil
}
