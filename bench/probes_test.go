package bench

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/probe"
	"staticbench/internal/tui"
	"staticbench/testdata/gen"
)

// The cart probes' budgets:
//
//   - a carousel revolution with 200 probes scans within x4 of one probe
//     (x2.7 measured: CPU grows with the atoms, but stays far above disk
//     speed, so a disk-bound pass barely changes), and projected to the
//     reference corpus on half the cores it fits the 4 min pass with room
//     for the disk;
//   - the open's first paint with the probes on (and the 200-item cart
//     case) stays under the 100 ms margin: probe lookups wait for it;
//   - the Cart view's keystrokes with every item badged, and a probe
//     update landing, stay inside 16 ms.

// probeHome indexes n generated PEs of size bytes (the first half malware,
// the rest goodware) into a fresh index.db and
// store. Every fourth file carries "sbgen-probe-marker".
func probeHome(tb testing.TB, n, size int) (*index.DB, *corpus.Store) {
	tb.Helper()
	ctx := context.Background()
	dir := tb.TempDir()
	db, err := index.Open(ctx, filepath.Join(dir, "index.db"))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	st, err := corpus.OpenStore(filepath.Join(dir, "store"))
	if err != nil {
		tb.Fatal(err)
	}
	err = db.Write(ctx, func(tx *index.Tx) error {
		mal, err := tx.AddCorpus(ctx, index.Corpus{Name: "malware", Polarity: index.Mal, Root: "/m"})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, index.Corpus{Name: "goodware", Polarity: index.Good, Root: "/g"})
		if err != nil {
			return err
		}
		g, _, err := tx.BeginGeneration(ctx, "ingest bench", time.Unix(0, 0))
		if err != nil {
			return err
		}
		src := filepath.Join(dir, "src")
		for i := range n {
			var opts []gen.Option
			if i%4 == 0 {
				opts = append(opts, gen.Section(".rdata", []byte("sbgen-probe-marker\x00")))
			}
			data := gen.SizedPE(size, uint64(i+1), opts...)
			sha := evidence.BufferID(sha256.Sum256(data))
			if err := os.WriteFile(src, data, 0o600); err != nil {
				return err
			}
			if _, err := st.Put(src, data, sha); err != nil {
				return err
			}
			id, _, err := tx.InsertSample(ctx, index.Sample{SHA256: sha, Size: int64(size), Format: "pe", IngestedGen: g})
			if err != nil {
				return err
			}
			c := good
			if i < n/2 {
				c = mal
			}
			if err := tx.AddMember(ctx, c, id, fmt.Sprint(i), ""); err != nil {
				return err
			}
		}
		return tx.FinishGeneration(ctx, g, time.Unix(0, 0))
	})
	if err != nil {
		tb.Fatal(err)
	}
	return db, st
}

// probeSpecs are n distinct probes: strings and hex patterns that miss,
// plus the marker (salt keeps runs from being answered from index.db).
func probeSpecs(n int, salt string) []probe.Spec {
	specs := []probe.Spec{probe.NewSpec("", `"sbgen-probe-marker" ascii`, fmt.Sprintf(`"%s-probe-salt"`, salt))}
	for i := 1; i < n; i++ {
		if i%2 == 0 {
			specs = append(specs, probe.NewSpec("", fmt.Sprintf(`"%s-probe-%04d-not-there" ascii wide`, salt, i)))
		} else {
			specs = append(specs, probe.NewSpec("", fmt.Sprintf(`{ 8B 45 %02X 89 45 FC 33 C0 B9 %02X %02X 00 }`, i%256, len(salt)%256, (i/256)%256)))
		}
	}
	return specs
}

// revolution runs one carousel revolution for specs and returns its wall
// time (from the first Want to the last probe finishing) and the time
// spent scanning shards (the wall time less lookups, compiling and
// storing).
func revolution(tb testing.TB, db *index.DB, st *corpus.Store, specs []probe.Spec) (wall, scanning time.Duration) {
	tb.Helper()
	var shardTime time.Duration
	var shards int
	m := probe.New(probe.Config{DB: db, Store: st, ShardFiles: 16, OnShard: func(s probe.ShardStats) {
		shardTime += s.Elapsed
		shards++
	}})
	var mu sync.Mutex
	left := map[[32]byte]bool{}
	for _, s := range specs {
		left[s.Hash] = true
	}
	done := make(chan struct{})
	var marker probe.Status
	// Every probe is wanted before the carousel starts, so all of them
	// join at shard 0 and the revolution is exactly one pass.
	for _, s := range specs {
		m.Want(s)
	}
	start := time.Now()
	m.Start(context.Background(), func(msg tea.Msg) {
		// Called from the carousel goroutine only.
		u, ok := msg.(probe.Update)
		if !ok || !u.State.Finished() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if u.Hash == specs[0].Hash {
			marker = u.Status
		}
		if left[u.Hash] {
			delete(left, u.Hash)
			if len(left) == 0 {
				close(done)
			}
		}
	})
	select {
	case <-done:
	case <-time.After(5 * time.Minute):
		tb.Fatal("revolution did not finish")
	}
	el := time.Since(start)
	m.Close() // OnShard ran on the carousel goroutine; Close waits for it
	if shards != 6 {
		tb.Fatalf("%d shards scanned, want 6", shards)
	}
	if marker.State != probe.Done || marker.Mal == 0 {
		tb.Fatalf("marker probe %+v", marker)
	}
	return el, shardTime
}

// TestBudgetProbeCarousel: one revolution over 96 1 MiB PEs (warm page
// cache, half the cores, the carousel's default) with 1 and with 200
// probes. 200 probes must scan in under four times one probe's time, and
// the 200-probe
// byte rate projected to the reference corpus (250 GB) must fit the 4 min
// pass less 85 s for the disk, as TestBudgetWizardScan does for a test.
func TestBudgetProbeCarousel(t *testing.T) {
	budgetTest(t)
	const n, size = 96, 1 << 20
	db, st := probeHome(t, n, size)
	revolution(t, db, st, probeSpecs(1, "warm")) // page cache
	best := func(np int) (wall, scanning time.Duration) {
		for i := range 3 {
			w, sc := revolution(t, db, st, probeSpecs(np, fmt.Sprintf("r%d-%d", np, i)))
			if scanning == 0 || sc < scanning {
				wall, scanning = w, sc
			}
		}
		return wall, scanning
	}
	oneWall, one := best(1)
	manyWall, many := best(200)
	ratio := float64(many) / float64(one)
	rate := float64(n*size) / many.Seconds()
	projected := time.Duration(float64(refCorpusBytes) / rate * float64(time.Second))
	t.Logf("revolution over %d MiB, scanning (wall): 1 probe %v (%v), 200 probes %v (%v), x%.2f; %.2f GB/s on %d workers; projected %v for 250 GB",
		n*size>>20, one.Round(time.Millisecond), oneWall.Round(time.Millisecond), many.Round(time.Millisecond), manyWall.Round(time.Millisecond),
		ratio, rate/1e9, max(runtime.GOMAXPROCS(0)/2, 1), projected.Round(time.Second))
	// Measured x2.7 on the development machine:
	// the CPU side grows with the patterns' atoms, but at 11 GB/s it
	// stays far above a disk-bound pass's read rate, so the pass's wall
	// time barely moves. x4 guards against a regression.
	if ratio > 4 {
		t.Errorf("200 probes cost x%.2f of one probe's scanning (guard x4)", ratio)
	}
	assertBudget(t, "probe revolution projection (200 probes, half the cores, warm cache)", projected, 4*time.Minute-85*time.Second)
}

// TestBudgetOpenFirstPaintProbes is TestBudgetOpenFirstPaintCart with the
// background probes on, over a stored corpus: the probes start with the
// session but want nothing before the first paint.
func TestBudgetOpenFirstPaintProbes(t *testing.T) {
	budgetTest(t)
	path := openPathPE(t)
	eng := realEngines(t)
	_, keys := prevalenceIndex(t)
	cs := cartCase(t, path, keys)
	db, st := probeHome(t, 32, 256<<10)
	got := firstPaintP95(t, 40, path, func() tui.Options {
		return tui.Options{Engines: eng, Cases: cs, RuleSource: benchRules, Probes: probe.New(probe.Config{DB: db, Store: st})}
	})
	assertMargin(t, "OpenFirstPaintProbes", got, openMargin, openBudget)
}

// stubProber answers nothing; the benchmark feeds updates itself.
type stubProber struct {
	mu    sync.Mutex
	specs []probe.Spec
}

func (s *stubProber) Start(context.Context, func(tea.Msg)) {}
func (s *stubProber) Want(p probe.Spec)                    { s.mu.Lock(); s.specs = append(s.specs, p); s.mu.Unlock() }
func (s *stubProber) Hold() func()                         { return func() {} }
func (s *stubProber) Close()                               {}

func (s *stubProber) wanted() []probe.Spec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]probe.Spec(nil), s.specs...)
}

// run executes cmd and feeds its messages back, synchronously, as Bubble
// Tea would (the blob windows are commands).
func run(s *tui.Session, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch m := cmd().(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range m {
			run(s, c)
		}
	default:
		_, c := s.App.Update(m)
		run(s, c)
	}
}

// probeCartApp is cartApp with the stub prober: every probeable item (50
// hex selections, 50 4 KiB blobs) wanted and badged as running. It runs
// the open's commands, as Bubble Tea does (the blob windows are commands).
func probeCartApp(tb testing.TB) (*tui.Session, *stubProber) {
	tb.Helper()
	p := pePath(tb)
	db, keys := prevalenceIndex(tb)
	sp := &stubProber{}
	s, err := tui.OpenSamples(context.Background(), []string{p}, tui.Options{
		Engines: &tui.Engines{Router: denseRouter(tb, keys), Lookup: db}, Cases: cartCase(tb, p, keys), Probes: sp})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	_, c := s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	run(s, c)
	deadline := time.After(time.Minute)
	for !s.App.Settled() || len(sp.wanted()) < 100 {
		select {
		case m := <-ch:
			_, c := s.App.Update(m)
			run(s, c)
		case <-deadline:
			tb.Fatalf("settled %v, %d probes wanted", s.App.Settled(), len(sp.wanted()))
		}
	}
	_ = s.App.View()
	specs := sp.wanted()
	for i, x := range specs {
		s.App.Update(probe.Update{Status: probe.Status{Hash: x.Hash, State: probe.Running, Mal: i, Scanned: 41, Total: 100}})
	}
	return s, sp
}

func TestBudgetCartProbeKeystrokes(t *testing.T) {
	budgetTest(t)
	s, sp := probeCartApp(t)
	s.App.Update(keyShiftC)
	_ = s.App.View()
	if s.App.CartView() == nil {
		t.Fatal("C did not open the Cart view")
	}
	got := p95(t, 500, func() error { s.App.Update(keyDown); _ = s.App.View(); return nil })
	assertBudget(t, "KeystrokeCartViewBadged", got, keystrokeBudget)
	// A probe update lands: every badge is rebuilt, then the frame drawn.
	i := 0
	got = p95(t, 500, func() error {
		x := sp.specs[i%len(sp.specs)]
		i++
		s.App.Update(probe.Update{Status: probe.Status{Hash: x.Hash, State: probe.Running, Mal: i, Scanned: i % 100, Total: 100}})
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "ProbeUpdateRedraw", got, keystrokeBudget)
}
