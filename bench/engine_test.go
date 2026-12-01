package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/session"
)

// coalescedLookup sends the 2,000 lookup keys as 20 engine-sized batches
// from 20 goroutines, the way batches arriving together on open do, and
// waits for every answer. All of them fall in one 10 ms window.
func coalescedLookup(ctx context.Context, r *session.Resolver, lookup []string) error {
	const parts = 20
	errs := make(chan error, parts)
	n := len(lookup) / parts
	for i := range parts {
		go func() {
			_, err := r.Resolve(ctx, lookup[i*n:(i+1)*n])
			errs <- err
		}()
	}
	for range parts {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}

// TestBudgetPrevalenceCoalesced is the "Prevalence for 2,000 evidence keys"
// budget through the resolver: 20 batches in
// one 10 ms window become one index query, and the p95 from first request
// to last answer, window included, is 50 ms.
func TestBudgetPrevalenceCoalesced(t *testing.T) {
	budgetTest(t)
	db, lookup := prevalenceIndex(t)
	ctx := context.Background()
	r := session.NewResolver(ctx, db, session.DefaultWindow, nil)
	defer r.Close()
	before := r.Calls()
	if err := coalescedLookup(ctx, r, lookup); err != nil {
		t.Fatal(err)
	}
	if got := r.Calls() - before; got != 1 {
		t.Fatalf("20 batches in one window made %d queries, want 1", got)
	}
	d := p95(t, 50, func() error { return coalescedLookup(ctx, r, lookup) })
	if calls := r.Calls(); calls != 52 {
		t.Errorf("%d queries for 52 windows", calls)
	}
	assertBudget(t, "Prevalence2000KeysCoalesced", d, 50*time.Millisecond)
}

func BenchmarkPrevalenceCoalesced(b *testing.B) {
	db, lookup := prevalenceIndex(b)
	ctx := context.Background()
	r := session.NewResolver(ctx, db, session.DefaultWindow, nil)
	defer r.Close()
	for b.Loop() {
		if err := coalescedLookup(ctx, r, lookup); err != nil {
			b.Fatal(err)
		}
	}
}

// parserEngine is a bench-only adapter over the native parsers (the real
// features adapter is internal/engine/adapters').
type parserEngine struct{}

func (parserEngine) Info() engine.Info {
	return engine.Info{Slot: "features", Name: "sb", Version: "bench", Cover: engine.Coverage{Formats: []string{"pe", "elf", "macho", "macho-fat"}}}
}
func (parserEngine) Config() string { return "" }
func (parserEngine) Run(_ context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	f, err := parsers.Parse(buf.Data)
	if err != nil {
		return err
	}
	ev, _ := f.Evidence(buf.ID)
	reg, err := f.RegionEvidence(buf.ID, buf.Data)
	if err != nil {
		return err
	}
	return emit(engine.Batch{Evidence: append(ev, reg...)})
}

// denseEngine stands in for YARA-X output on a busy sample: 500 rule
// matches with 4 pattern children each and 4,000 module features, every
// one with spans, keyed under the prevalence fixture's keys so most
// resolve.
type denseEngine struct{ keys []string }

func (denseEngine) Info() engine.Info {
	return engine.Info{Slot: "yara-x", Name: "dense", Version: "bench"}
}
func (denseEngine) Config() string { return "compiled-hash-bench" }
func (d denseEngine) Run(_ context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	var ev []evidence.Evidence
	for i := range 500 {
		k, _ := evidence.YaraKey("prod", fmt.Sprintf("Bench_Rule_%04d", i))
		e := evidence.New(k, "prod", k.Name)
		e.Meta = map[string]string{"author": "bench", "description": "bench rule 07"}
		for c := range 4 {
			off := int64((i*4096 + c*977) % (int(buf.Size) - 64))
			e.Children = append(e.Children, evidence.Evidence{Key: fmt.Sprintf("$s%d", c), Value: fmt.Sprintf("$s%d", c),
				Spans: []evidence.Span{{BufferID: buf.ID, Offset: off, Length: 16, Label: fmt.Sprintf("$s%d", c)}}})
		}
		ev = append(ev, e)
	}
	for i, key := range d.keys {
		k, err := evidence.ParseKey(key)
		if err != nil {
			return err
		}
		e := evidence.New(k, "pe", k.Value)
		e.Spans = []evidence.Span{{BufferID: buf.ID, Offset: int64(i*499) % (buf.Size - 8), Length: 8}}
		ev = append(ev, e)
	}
	return emit(engine.Batch{Evidence: ev})
}

// uiLoop plays the TUI's Update for one store: it applies batches, asks
// the resolver for new keys, and signals once every engine is done and
// every asked key is resolved.
type uiLoop struct {
	mu          sync.Mutex
	store       *session.Store
	resolver    *session.Resolver
	slots       int
	only        []string // when set, only these slots' Done batches count
	done        int
	outstanding int
	finished    chan struct{}
}

func (u *uiLoop) Send(m tea.Msg) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.store == nil {
		return
	}
	switch m := m.(type) {
	case bus.EvidenceBatch:
		keys := u.store.Apply(m)
		u.outstanding += len(keys)
		u.resolver.Request(keys)
		if m.Done && (u.only == nil || slices.Contains(u.only, m.Engine)) {
			u.done++
		}
	case bus.PrevalenceBatch:
		u.store.ApplyPrevalence(m)
		u.outstanding -= len(m.Keys)
	default:
		return
	}
	if u.done == u.slots && u.outstanding == 0 && u.finished != nil {
		close(u.finished)
		u.finished = nil
	}
}

// TestBudgetReopenFromCache is "Reopen a previously analyzed sample:
// 300 ms, everything from cache/" as far as the engine core reaches: mmap
// and sha256 the 2 MB PE, route it, replay both engines from the result
// cache through the scheduler and the bus into the evidence store, and
// resolve the prevalence of every indexed key through the coalescer. The
// YARA-X adapters will replace the stand-ins; their
// cached path is this one.
func TestBudgetReopenFromCache(t *testing.T) {
	budgetTest(t)
	ctx := context.Background()
	db, lookup := prevalenceIndex(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.exe")
	if err := os.WriteFile(path, parsePE(), 0o600); err != nil {
		t.Fatal(err)
	}

	b := bus.New(ctx)
	resolver := session.NewResolver(ctx, db, session.DefaultWindow, b.Publish)
	sched := engine.NewScheduler(ctx, 0, b)
	ui := &uiLoop{resolver: resolver, slots: 3}
	b.Attach(ui)
	defer func() { sched.Close(); resolver.Close(); b.Close() }()

	router := engine.NewRouter()
	for _, e := range []engine.Engine{parserEngine{}, denseEngine{keys: lookup[:1800]}} {
		if err := router.Register(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := router.Disable("capa"); err != nil {
		t.Fatal(err)
	}
	p := &engine.Pipeline{Router: router, Sched: sched, Cache: engine.NewResultCache(filepath.Join(dir, "cache")), Pub: b}

	var store *session.Store
	open := func() (err error) {
		store, err = analyzeOpen(sched, p, ui, path)
		return err
	}
	// The first open analyzes and fills the cache; p95 then runs warm.
	if err := open(); err != nil {
		t.Fatal(err)
	}
	cached := 0
	for _, st := range store.Statuses() {
		if st.Cached {
			cached++
		}
	}
	if cached != 0 {
		t.Fatalf("first open replayed %d engines from an empty cache", cached)
	}
	d := p95(t, 30, open)
	ui.mu.Lock()
	sts := store.Statuses()
	n, spans := store.Len(), store.Spans()
	resolved := 0
	for _, e := range allEntries(store) {
		if e.Resolved {
			resolved++
		}
	}
	ui.mu.Unlock()
	for _, st := range sts {
		if st.Slot != "capa" && !st.Cached {
			t.Errorf("%s not replayed from cache: %+v", st.Slot, st)
		}
	}
	t.Logf("store: %d keys, %d spans, %d resolved; %d prevalence queries", n, spans, resolved, resolver.Calls())
	if n < 2000 || resolved < 2000 {
		t.Errorf("store holds %d keys, %d resolved; the fixture is too small", n, resolved)
	}
	assertBudget(t, "ReopenFromCache", d, 300*time.Millisecond)
}

// analyzeOpen is one open as the TUI does it: mmap and sha256 the file, a
// fresh store, the routed engines in a new scheduler group, and every
// batch and prevalence answer applied through ui. It returns once every
// engine is done and every asked key is resolved.
func analyzeOpen(sched *engine.Scheduler, p *engine.Pipeline, ui *uiLoop, path string) (*session.Store, error) {
	buf, err := buffer.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = buf.Close() }()
	fin := make(chan struct{})
	ui.mu.Lock()
	ui.store, ui.done, ui.outstanding, ui.finished = session.NewStore(buf.ID, buf.Size), 0, 0, fin
	store := ui.store
	ui.mu.Unlock()
	g := sched.NewGroup("tab")
	jobs := p.Analyze(g, engine.Foreground, buf, engine.Hints{Format: buf.Format, Path: path})
	g.Wait()
	for _, j := range jobs {
		if err := j.Err(); err != nil {
			return nil, err
		}
	}
	select {
	case <-fin:
	case <-time.After(10 * time.Second):
		return nil, fmt.Errorf("open did not finish")
	}
	return store, nil
}
