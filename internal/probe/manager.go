package probe

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/scan"
)

// Defaults of the carousel.
const (
	// DefaultCommonGood is the common threshold: a probe that matches this
	// many goodware files is stopped and marked common.
	DefaultCommonGood = 50
	// DefaultShardFiles is the samples per carousel shard. A new probe
	// joins the rule set at the next shard boundary.
	DefaultShardFiles = 512
	// DefaultPublishEvery is how often a running probe's counts are
	// published.
	DefaultPublishEvery = 2 * time.Second
)

// Config configures a Manager.
type Config struct {
	DB    *index.DB
	Store *corpus.Store
	// Workers scan a shard; 0 means half the cores ("on half
	// the cores by default").
	Workers      int
	ShardFiles   int // default DefaultShardFiles
	CommonGood   int // default DefaultCommonGood
	PublishEvery time.Duration
	// Corpora are scanned; empty means every malware and goodware corpus.
	Corpora []string
	Now     func() time.Time
	// OnShard, when set, is called on the carousel goroutine after each
	// shard is scanned and before any Update that shard causes is
	// published, so a test that saw a probe finish sees its shard (tests).
	OnShard func(ShardStats)
}

func (c *Config) defaults() {
	if c.Workers <= 0 {
		c.Workers = max(runtime.GOMAXPROCS(0)/2, 1)
	}
	if c.ShardFiles <= 0 {
		c.ShardFiles = DefaultShardFiles
	}
	if c.CommonGood <= 0 {
		c.CommonGood = DefaultCommonGood
	}
	if c.PublishEvery <= 0 {
		c.PublishEvery = DefaultPublishEvery
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// ShardStats describe one scanned shard.
type ShardStats struct {
	Shard, Shards int
	Files         int
	Probes        int // probes in the rule set
	Elapsed       time.Duration
}

// Manager runs the carousel: one background scanner that walks the corpora
// in fixed shards, round and round, with every active probe compiled into
// one YARA-X rule set. A new probe joins at the current shard and is done
// after one revolution. All methods are safe from any goroutine; Want and
// Hold never block on the scan.
type Manager struct {
	cfg      Config
	throttle scan.Throttle

	mu      sync.Mutex
	wants   []Spec
	publish func(tea.Msg)
	wake    chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}
	holds   int

	// The carousel goroutine's own state.
	known   map[[32]byte]Status // finished (or failed) this session
	active  []*active
	byName  map[string]*active
	shards  [][]index.ScanTarget
	total   int
	gen     int64
	cur     int
	rs      *scan.RuleSet
	dirty   bool // the active set changed since rs was compiled
	scanned int  // shards scanned (tests)
}

type active struct {
	spec    Spec
	st      Status
	need    []bool // shards still to scan
	left    int
	hits    []int64
	lastPub time.Time
}

// New makes a manager; Start runs it.
func New(cfg Config) *Manager {
	cfg.defaults()
	return &Manager{cfg: cfg, wake: make(chan struct{}, 1), known: map[[32]byte]Status{}, byName: map[string]*active{}}
}

// Start runs the carousel until ctx is done or Close. publish receives
// Update and PauseMsg messages (the bus's Publish).
func (m *Manager) Start(ctx context.Context, publish func(tea.Msg)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done != nil {
		return
	}
	ctx, m.cancel = context.WithCancel(ctx)
	m.publish, m.done = publish, make(chan struct{})
	go m.run(ctx)
}

// Close stops the carousel and waits for it. Running probes are dropped
// (only finished probes are stored); they start again when next wanted.
func (m *Manager) Close() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// Want asks for a probe's status. A stored or known probe is answered at
// once (an Update); a new one is queued for the carousel. It never blocks.
func (m *Manager) Want(s Spec) {
	m.mu.Lock()
	m.wants = append(m.wants, s)
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Hold pauses the carousel between files until the returned release is
// called; holds nest. A wizard test holds it while it scans the corpora.
func (m *Manager) Hold() (release func()) {
	m.mu.Lock()
	m.holds++
	first := m.holds == 1
	pub := m.publish
	m.mu.Unlock()
	if first {
		m.throttle.Pause()
		if pub != nil {
			pub(PauseMsg{Paused: true})
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.holds--
			last := m.holds == 0
			pub := m.publish
			m.mu.Unlock()
			if last {
				m.throttle.Resume()
				if pub != nil {
					pub(PauseMsg{Paused: false})
				}
			}
		})
	}
}

// Paused reports whether a hold is in place.
func (m *Manager) Paused() bool { return m.throttle.Paused() }

func (m *Manager) send(msg tea.Msg) {
	if m.publish != nil {
		m.publish(msg)
	}
}

func (m *Manager) run(ctx context.Context) {
	defer close(m.done)
	defer func() {
		if m.rs != nil {
			m.rs.Pool.Close()
		}
	}()
	for {
		m.takeWants(ctx)
		if len(m.active) == 0 {
			select {
			case <-m.wake:
				continue
			case <-ctx.Done():
				return
			}
		}
		if err := m.step(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			m.failAll(err)
		}
	}
}

// takeWants answers or queues every wanted spec.
func (m *Manager) takeWants(ctx context.Context) {
	m.mu.Lock()
	wants := m.wants
	m.wants = nil
	m.mu.Unlock()
	if len(wants) == 0 {
		return
	}
	if len(m.active) == 0 {
		if err := m.loadTargets(ctx); err != nil {
			for _, s := range wants {
				m.send(Update{Status: Status{Hash: s.Hash, State: Failed, Err: "probe targets: " + err.Error()}})
			}
			return
		}
	}
	for _, s := range wants {
		if st, ok := m.known[s.Hash]; ok {
			m.send(Update{Status: st})
			continue
		}
		if a := m.findActive(s.Hash); a != nil {
			m.send(Update{Status: a.st})
			continue
		}
		m.add(ctx, s)
	}
}

func (m *Manager) findActive(h [32]byte) *active {
	for _, a := range m.active {
		if a.spec.Hash == h {
			return a
		}
	}
	return nil
}

// loadTargets snapshots the corpora into shards, when there are none yet
// or the index generation moved. Only called with no active probe, so no
// probe's shard bookkeeping refers to the old snapshot.
func (m *Manager) loadTargets(ctx context.Context) error {
	gen, err := m.cfg.DB.LatestGeneration(ctx)
	if err != nil {
		return err
	}
	if m.shards != nil && gen == m.gen {
		return nil
	}
	ts, err := m.cfg.DB.ScanTargets(ctx, m.cfg.Corpora)
	if err != nil {
		return err
	}
	ts = interleave(ts)
	m.shards, m.total, m.gen, m.cur = nil, len(ts), gen, 0
	for i := 0; i < len(ts); i += m.cfg.ShardFiles {
		m.shards = append(m.shards, ts[i:min(i+m.cfg.ShardFiles, len(ts))])
	}
	return nil
}

// interleave orders targets so malware and goodware alternate in
// proportion: a probe common in goodware reaches the threshold within its
// first shards wherever it joins, instead of after the whole malware
// corpus.
func interleave(ts []index.ScanTarget) []index.ScanTarget {
	var mal, rest []index.ScanTarget
	for _, t := range ts {
		if t.Mal {
			mal = append(mal, t)
		} else {
			rest = append(rest, t)
		}
	}
	out := make([]index.ScanTarget, 0, len(ts))
	i, j := 0, 0
	for i < len(mal) || j < len(rest) {
		if j >= len(rest) || i < len(mal) && i*len(rest) <= j*len(mal) {
			out = append(out, mal[i])
			i++
		} else {
			out = append(out, rest[j])
			j++
		}
	}
	return out
}

// add looks a new spec up in index.db and answers it, or makes it active.
func (m *Manager) add(ctx context.Context, s Spec) {
	stored, err := m.cfg.DB.ProbeByHash(ctx, s.Hash)
	switch {
	case err == nil && (stored.State == index.ProbeCommon || stored.ScannedGen >= m.gen):
		st := m.fromStored(stored)
		m.known[s.Hash] = st
		m.send(Update{Status: st})
		return
	case err != nil && !errors.Is(err, index.ErrNotFound):
		m.send(Update{Status: Status{Hash: s.Hash, State: Failed, Err: "probe lookup: " + err.Error()}})
		return
	}
	a := &active{spec: s, need: make([]bool, len(m.shards))}
	a.st = Status{Hash: s.Hash, State: Running, CommonGood: m.cfg.CommonGood}
	if err == nil {
		// Done at an older generation: scan only the shards holding samples
		// ingested since, starting from the stored counts ("After
		// an ingest, finished probes scan only the new files").
		a.st.Mal, a.st.Good = stored.Mal, stored.Good
		for i, sh := range m.shards {
			for _, t := range sh {
				if t.Gen > stored.ScannedGen {
					a.need[i] = true
					a.st.Total += len(sh)
					break
				}
			}
		}
	} else {
		for i := range a.need {
			a.need[i] = true
		}
		a.st.Total = m.total
	}
	for _, n := range a.need {
		if n {
			a.left++
		}
	}
	if a.left == 0 {
		m.finish(ctx, a, Done)
		return
	}
	m.active = append(m.active, a)
	m.byName[s.RuleName()] = a
	m.dirty = true
	m.send(Update{Status: a.st})
	a.lastPub = m.cfg.Now()
}

func compileErr(err error) string {
	var ce *rulesets.CompileError
	if errors.As(err, &ce) && len(ce.Errors) > 0 {
		return ce.Errors[0].Title
	}
	return err.Error()
}

func (m *Manager) fromStored(p index.Probe) Status {
	st := Status{Hash: p.Hash, State: Done, Mal: p.Mal, Good: p.Good,
		Scanned: m.total, Total: m.total, Stored: true, CommonGood: m.cfg.CommonGood}
	if p.State == index.ProbeCommon {
		st.State = Common
	}
	return st
}

// compile rebuilds the carousel's rule set from the active probes. When
// the set does not compile, each probe is compiled alone and the ones
// YARA-X rejects fail (one bad pattern never stops the others); probes
// are validated this way only on error, since compiling 200 probes one by
// one costs more than a shard scan.
func (m *Manager) compile() error {
	err := m.compileSet()
	if err == nil {
		return nil
	}
	kept := m.active[:0]
	for _, a := range m.active {
		if _, cerr := rulesets.CompileBare("probe", a.spec.Rule()); cerr != nil {
			st := a.st
			st.State, st.Err = Failed, compileErr(cerr)
			m.known[a.spec.Hash] = st
			delete(m.byName, a.spec.RuleName())
			m.send(Update{Status: st})
			continue
		}
		kept = append(kept, a)
	}
	if len(kept) == len(m.active) {
		return err
	}
	m.active = kept
	if len(m.active) == 0 {
		return nil
	}
	return m.compileSet()
}

func (m *Manager) compileSet() error {
	var src strings.Builder
	names := make([]string, 0, len(m.active))
	for _, a := range m.active {
		src.WriteString(a.spec.Rule())
		names = append(names, a.spec.RuleName())
	}
	rules, err := rulesets.CompileBare("probes", src.String())
	if err != nil {
		return fmt.Errorf("probes: compiling %d probes: %w", len(m.active), err)
	}
	if m.rs != nil {
		m.rs.Pool.Close()
	}
	m.rs = &scan.RuleSet{
		Name:  "probes",
		Rules: names,
		Pool: rulesets.NewPoolWith(rules, rulesets.PoolOptions{
			Size: m.cfg.Workers, Timeout: scan.DefaultTimeout, FastScan: true, MaxMatchesPerPattern: 1,
		}),
		Guard: rulesets.AnyFile(),
	}
	m.dirty = false
	return nil
}

// step scans the current shard with every active probe, updates and
// finishes probes, and moves to the next shard.
func (m *Manager) step(ctx context.Context) error {
	// A shard no probe needs (catching-up probes need only the shards
	// with new samples) is passed over, not scanned.
	needed := false
	for _, a := range m.active {
		needed = needed || a.need[m.cur]
	}
	if !needed {
		m.cur = (m.cur + 1) % len(m.shards)
		return nil
	}
	if m.dirty || m.rs == nil {
		if err := m.compile(); err != nil {
			return err
		}
		if len(m.active) == 0 {
			return nil // every probe failed to compile
		}
	}
	shard := m.shards[m.cur]
	start := m.cfg.Now()
	plan := scan.NewPlan(shard, rulesets.AnyFile())
	res, err := scan.Run(ctx, m.rs, plan, scan.Options{
		Store: m.cfg.Store, Workers: m.cfg.Workers, Throttle: &m.throttle, KeepOffsets: 1,
		ProgressEvery: time.Hour, Now: m.cfg.Now,
	}, nil)
	if err != nil {
		return err
	}
	for _, h := range res.Hits {
		for _, mt := range h.Matches {
			a := m.byName[mt.Rule]
			if a == nil || !a.need[m.cur] {
				continue // a catching-up probe already has this shard's hits
			}
			a.hit(h.Target)
		}
	}
	unscanned := 0
	for _, ps := range res.Phases {
		unscanned += ps.Unscanned()
	}
	now := m.cfg.Now()
	m.scanned++
	if m.cfg.OnShard != nil {
		m.cfg.OnShard(ShardStats{Shard: m.cur, Shards: len(m.shards), Files: len(shard), Probes: len(m.rs.Rules), Elapsed: now.Sub(start)})
	}
	stillActive := m.active[:0]
	var finished []*active
	for _, a := range m.active {
		if a.need[m.cur] {
			a.need[m.cur] = false
			a.left--
			a.st.Scanned += len(shard)
			a.st.Unscanned += unscanned
		}
		switch {
		case a.st.Good >= m.cfg.CommonGood:
			finished = append(finished, a)
			a.st.State = Common
		case a.left == 0:
			finished = append(finished, a)
			a.st.State = Done
		default:
			stillActive = append(stillActive, a)
			if now.Sub(a.lastPub) >= m.cfg.PublishEvery {
				a.lastPub = now
				m.send(Update{Status: a.st})
			}
		}
	}
	m.active = stillActive
	for _, a := range finished {
		delete(m.byName, a.spec.RuleName())
		m.dirty = true
		m.finish(ctx, a, a.st.State)
	}
	m.cur = (m.cur + 1) % len(m.shards)
	return nil
}

func (a *active) hit(t scan.Target) {
	a.hits = append(a.hits, t.ID)
	if t.Mal {
		a.st.Mal++
	}
	if t.Good {
		a.st.Good++
	}
}

// finish stores a finished probe and publishes it with a toast.
func (m *Manager) finish(ctx context.Context, a *active, state State) {
	st := a.st
	st.State = state
	if state == Done {
		st.Scanned = st.Total
	}
	p := index.Probe{Hash: a.spec.Hash, Pattern: a.spec.Pattern, FirstFlag: a.spec.Item, State: index.ProbeDone,
		ScannedGen: m.gen, Updated: m.cfg.Now()}
	if state == Common {
		p.State = index.ProbeCommon
	}
	var saved index.Probe
	err := m.cfg.DB.Write(ctx, func(tx *index.Tx) error {
		var err error
		saved, err = tx.SaveProbe(ctx, p, a.hits)
		return err
	})
	if err != nil {
		st.Err = "not saved: " + err.Error()
	} else {
		// The stored recount is exact (memberships now).
		st.Mal, st.Good = saved.Mal, saved.Good
	}
	m.known[a.spec.Hash] = st
	m.send(Update{Status: st, Toast: a.st.Scanned > 0})
}

// failAll fails every active probe after a scan error.
func (m *Manager) failAll(err error) {
	for _, a := range m.active {
		st := a.st
		st.State, st.Err = Failed, err.Error()
		m.known[a.spec.Hash] = st
		m.send(Update{Status: st})
	}
	m.active, m.byName, m.dirty = nil, map[string]*active{}, true
}

// MalwareMembers lists the malware files the stored probes with these
// pattern hashes matched, with each file's format and size: the wizard's
// automatic guard comes from them. Only finished probes
// are stored, so a running probe contributes nothing.
func (m *Manager) MalwareMembers(ctx context.Context, hashes [][32]byte) ([]index.ProbeMember, error) {
	return m.cfg.DB.ProbeMalwareMembers(ctx, hashes)
}
