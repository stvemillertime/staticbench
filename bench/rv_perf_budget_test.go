package bench

// The R3 budget tests. Each is
// skipped with its finding's ID until the fix branch removes the skip;
// without the skip each fails on main as the finding says.

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/index"
	"staticbench/internal/theme"
	"staticbench/internal/tui"
)

// gateChaffCopyEnv names a copy of a real chaff/ folder (never the live
// home's). Unset, TestRVPERF002 skips.
const gateChaffCopyEnv = "STATICBENCH_GATE_CHAFF_COPY"

// frameReader times the frames a program writes: the first byte after a
// key, and the end of the burst (no byte for gap).
type frameReader struct {
	ch chan time.Time
}

func newFrameReader(r io.Reader) *frameReader {
	f := &frameReader{ch: make(chan time.Time, 1<<16)}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				f.ch <- time.Now()
			}
			if err != nil {
				close(f.ch)
				return
			}
		}
	}()
	return f
}

// quiet drains until nothing has been written for d.
func (f *frameReader) quiet(d time.Duration) {
	for {
		select {
		case _, ok := <-f.ch:
			if !ok {
				return
			}
		case <-time.After(d):
			return
		}
	}
}

// frame returns when the frame after t0 ended, or false after timeout.
func (f *frameReader) frame(t0 time.Time, gap, timeout time.Duration) (time.Duration, bool) {
	var last time.Time
	to := time.After(timeout)
	for {
		var g <-chan time.Time
		if !last.IsZero() {
			g = time.After(gap - time.Since(last))
		}
		select {
		case t, ok := <-f.ch:
			if !ok {
				return 0, false
			}
			last = t
		case <-g:
			return last.Sub(t0), true
		case <-to:
			return 0, !last.IsZero()
		}
	}
}

// TestRVPERF001KeystrokeToFrame is "Keystroke or mouse event to redraw:
// 16 ms" the way the analyst feels it: the key's bytes go into a real
// tea.Program (the binary's tui.Run) and the clock stops when the frame's
// bytes are written, renderer included. The in-process budget tests stop
// at View, so they passed at p95 2–3 ms while the binary in a terminal
// answered hex j/k at p95 24 ms:
// the renderer wrote a frame only on its 60 fps ticker (0–16.7 ms after
// View), and a frame cost View, a lipgloss compositor that parsed every
// panel again, plus the renderer's diff. It runs the analyst's theme
// (latte, a light one: every panel painted), and walks hex, strings and
// the Evidence panel.
func TestRVPERF001KeystrokeToFrame(t *testing.T) {
	budgetTest(t)
	db, keys := prevalenceIndex(t)
	latte, err := theme.Builtin("latte")
	if err != nil {
		t.Fatal(err)
	}
	s, err := tui.OpenSamples(context.Background(), []string{pePath(t)}, tui.Options{Theme: latte, Engines: &tui.Engines{Router: denseRouter(t, keys), Lookup: db}})
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = s.Run(ctx, tea.WithInput(inR), tea.WithOutput(outW), tea.WithWindowSize(160, 48),
			tea.WithoutSignalHandler(), tea.WithoutSignals())
		_ = outW.Close()
	})
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		wg.Wait()
	})
	fr := newFrameReader(outR)
	fr.quiet(2 * time.Second) // the open settles
	keys3 := []string{"j", "j", "k"}
	for _, view := range []struct{ name, setup string }{
		{"hex", "1"}, {"strings", "2"}, {"evidence panel", "1\x17h"},
	} {
		if _, err := io.WriteString(inW, view.setup); err != nil {
			t.Fatal(err)
		}
		fr.quiet(300 * time.Millisecond)
		var ds []time.Duration
		for i := range 200 {
			t0 := time.Now()
			if _, err := io.WriteString(inW, keys3[i%3]); err != nil {
				t.Fatal(err)
			}
			d, ok := fr.frame(t0, 4*time.Millisecond, time.Second)
			if !ok {
				t.Fatalf("%s: key %d drew no frame", view.name, i)
			}
			ds = append(ds, d)
			fr.quiet(30*time.Millisecond + time.Duration(rand.Int64N(int64(34*time.Millisecond))))
		}
		assertBudget(t, "KeystrokeToFrame ("+view.name+" j/k through the program)", percentile95(ds), keystrokeBudget)
	}
}

// TestRVPERF002ChaffOpenCold is the open's share of "Open 2 MB PE: hex +
// native strings visible: 150 ms". The chaff filter is opened before the
// first frame; on a copy whose pages are not in memory (a fresh APFS
// clone) OpenCurrent takes 113 ms, faulting in one page per fuse shard
// header across the 590 MB build, so a real 2 MB PE shows strings at
// 185 ms. Opening must not touch the
// filter's pages: budget 10 ms.
func TestRVPERF002ChaffOpenCold(t *testing.T) {
	budgetTest(t)
	src := os.Getenv(gateChaffCopyEnv)
	if src == "" {
		t.Skip("set " + gateChaffCopyEnv + " to a copy of a real chaff/ folder")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the cold clone is APFS clonefile")
	}
	home, _ := os.UserHomeDir()
	if abs, _ := filepath.Abs(src); abs == filepath.Join(home, ".staticbench", "chaff") {
		t.Fatalf("%s is the live home's chaff: use a copy", src)
	}
	var ds []time.Duration
	for i := range 5 {
		dst := filepath.Join(filepath.Dir(src), "rv-perf-002-cold-"+strconv.Itoa(i))
		_ = os.RemoveAll(dst)
		if err := clonefile(src, dst, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dst) })
		start := time.Now()
		f, err := chaff.OpenCurrent(dst)
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(start))
		_ = f.Close()
	}
	assertBudget(t, "ChaffOpenCold (slowest of 5 cold clones)", slices.Max(ds), 10*time.Millisecond)
}

// TestRVPERF003SweepUnchangedCorpus is the watched-folder sweep that the
// TUI runs at every open and every 5 minutes, over a corpus where nothing
// changed. On the real goodware corpus (538,962 files) it takes 14 s of
// CPU and allocates 1.3 GB, which leaves the process at 1.4 GB resident
// for the rest of the session: it walks and
// lstat's every file and reads every source_file row into one map. Here,
// 20,000 unchanged files: the sweep allocates at most 256 bytes a file.
func TestRVPERF003SweepUnchangedCorpus(t *testing.T) {
	budgetTest(t)
	const files = 20_000
	root := filepath.Join(t.TempDir(), "corpus")
	for i := range files {
		dir := filepath.Join(root, strconv.Itoa(i%100))
		if i < 100 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), []byte("rv-perf-003 sample "+strconv.Itoa(i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	paths := config.PathsFor(filepath.Join(t.TempDir(), "home"))
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := corpus.Add(ctx, db, paths, "goodware", index.Good, root, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := corpus.Ingest(ctx, db, paths, "goodware", corpus.Options{}); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	st, err := corpus.Ingest(ctx, db, paths, "goodware", corpus.Options{})
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatal(err)
	}
	if st.New != 0 {
		t.Fatalf("the unchanged corpus had %d new files", st.New)
	}
	perFile := float64(m1.TotalAlloc-m0.TotalAlloc) / files
	t.Logf("sweep of %d unchanged files: %v, %.0f bytes allocated a file", files, took, perFile)
	if perFile > 256 {
		t.Errorf("the sweep allocated %.0f bytes a file, budget 256", perFile)
	}
}

// largeLensApp opens a generated 500 MB PE (2.4 M strings) with the
// filter profiles, so the Evidence panel has a lens (sort and filter),
// as `staticbench open` always does. It returns the session before the
// open settles and the channel its jobs answer on.
func largeLensApp(t *testing.T) (*tui.Session, chan tea.Msg) {
	t.Helper()
	path := bigPEPath(t, 500<<20)
	paths := config.PathsFor(filepath.Join(t.TempDir(), "home"))
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	s, err := tui.OpenSamples(context.Background(), []string{path}, tui.Options{Profiles: tui.LoadProfiles(paths)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	return s, ch
}

// TestRVPERF004NoLongFramesLargeFile holds the UI goroutine to the
// keystroke budget while a large file loads: no Update and View of one
// message may take longer than a frame. Today every batch of strings,
// and every batch of their chaff verdicts, makes the Evidence panel
// re-filter and re-sort the whole store on the UI goroutine
// (evlist.rebuild → profile.Lens.Apply). On a real 500 MB file the
// strings appear after 84 s and hex j/k answers at p50 56 ms while the
// verdicts are still landing.
func TestRVPERF004NoLongFramesLargeFile(t *testing.T) {
	budgetTest(t)
	s, ch := largeLensApp(t)
	var ds []time.Duration
	firstStrings, shownAt := -1, -1 // the messages of the first strings batch and of the first string row drawn
	deadline := time.After(10 * time.Minute)
	for !s.App.Settled() {
		select {
		case m := <-ch:
			start := time.Now()
			s.App.Update(m)
			mid := time.Now()
			_ = s.App.View()
			d := time.Since(start)
			ds = append(ds, d)
			if b, ok := m.(bus.EvidenceBatch); ok && b.Engine == "strings" && len(b.Evidence) > 0 && firstStrings < 0 {
				firstStrings = len(ds)
			}
			if _, rows := s.App.DrawnRows(); rows > 0 && shownAt < 0 {
				shownAt = len(ds)
			}
			if d > keystrokeBudget {
				what := ""
				if b, ok := m.(bus.EvidenceBatch); ok {
					what = fmt.Sprintf(" %s, %d evidence, done %v", b.Engine, len(b.Evidence), b.Done)
				}
				t.Logf("message %d (%T%s): Update %v, View %v", len(ds), m, what, mid.Sub(start), time.Since(mid))
			}
		case <-deadline:
			t.Fatal("the open did not settle in 10 minutes")
		}
	}
	// The first screenful of strings is drawn from the first batch.
	t.Logf("first strings batch: message %d; first string row drawn: message %d", firstStrings, shownAt)
	if firstStrings < 0 || shownAt != firstStrings {
		t.Errorf("strings were first drawn at message %d, their first batch was message %d", shownAt, firstStrings)
	}
	slices.Sort(ds)
	t.Logf("%d messages while loading; p50 %v, p95 %v, max %v", len(ds), ds[len(ds)/2], percentile95(ds), ds[len(ds)-1])
	assertBudget(t, "LongestFrameLargeFile", ds[len(ds)-1], keystrokeBudget)
}

// TestRVPERF005LargeFileHeap bounds the heap a large file costs once it
// is open. A real 500 MB file holds 3.0 GB of live Go heap and 7.2 GB
// resident: every string is a session.Entry with its key, spans, interval
// index rows and map slots. Budget: the live
// heap stays under the file's size.
func TestRVPERF005LargeFileHeap(t *testing.T) {
	budgetTest(t)
	s, ch := largeLensApp(t)
	deadline := time.After(10 * time.Minute)
	for !s.App.Settled() {
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			t.Fatal("the open did not settle in 10 minutes")
		}
	}
	_ = s.App.View()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if d := os.Getenv("RVPERF005_HEAP"); d != "" { // a file to write the settled heap's profile to
		if f, err := os.Create(d); err == nil {
			_ = pprof.WriteHeapProfile(f)
			_ = f.Close()
		}
	}
	t.Logf("500 MB file: %d strings, %d MiB live heap", s.App.StringsStats().Total, ms.HeapAlloc>>20)
	if ms.HeapAlloc > 500<<20 {
		t.Errorf("live heap %d MiB, budget 500 MiB (the file's size)", ms.HeapAlloc>>20)
	}
}

// TestRVPERF006UnchangedFrameAllocs: Bubble Tea calls View after every
// message, mouse motion and job results included, whether or not the
// frame changed. A frame costs 1.4–2.4 ms and allocates 1.4 MB in 8,000
// objects, 62 % of it a new cell canvas.
// Budget: a View with nothing changed since the last allocates under
// 64 KiB.
func TestRVPERF006UnchangedFrameAllocs(t *testing.T) {
	budgetTest(t)
	s := evidenceApp(t)
	_ = s.App.View()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	const n = 100
	for range n {
		_ = s.App.View()
	}
	runtime.ReadMemStats(&m1)
	per := (m1.TotalAlloc - m0.TotalAlloc) / n
	t.Logf("unchanged View: %d bytes, %d objects", per, (m1.Mallocs-m0.Mallocs)/n)
	if per > 64<<10 {
		t.Errorf("an unchanged View allocated %d KiB, budget 64 KiB", per>>10)
	}
}

// TestRVPERF004LensChangeLargeFile holds a profile step to the keystroke
// budget on the 500 MB file once it is open: the lens reads every string
// again, which takes longer than a frame, so it is done off the UI
// goroutine and swapped in.
func TestRVPERF004LensChangeLargeFile(t *testing.T) {
	budgetTest(t)
	s, ch := largeLensApp(t)
	settle(t, s, ch)
	_ = s.App.View()
	var ds []time.Duration
	for range 6 {
		start := time.Now()
		s.App.Update(tea.KeyPressMsg{}) // a message, then the toggle as its command would run
		s.App.Run("profile.use", tui.Args{Step: 1})
		_ = s.App.View()
		ds = append(ds, time.Since(start))
	}
	slices.Sort(ds)
	t.Logf("profile steps: p50 %v, max %v", ds[len(ds)/2], ds[len(ds)-1])
	assertBudget(t, "ChipToggleLargeFile", ds[len(ds)-1], keystrokeBudget)
}

// settle feeds s the messages of its open until it is settled.
func settle(t *testing.T, s *tui.Session, ch chan tea.Msg) {
	t.Helper()
	deadline := time.After(10 * time.Minute)
	for !s.App.Settled() {
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			t.Fatal("the open did not settle in 10 minutes")
		}
	}
}

// TestStorageLargeFileCached is the open and the cached reopen of the
// generated 500 MB PE with the result cache on (once
// the cache kept a run's Evidence and wrote gob, so a large file's open
// peaked at about three times its live heap and a cached reopen decoded
// it all; the cache now encodes each batch as it lands and replays a chunk
// at a time). The peak heap is sampled every 20 ms while each settles,
// garbage included. On main: 1,086 MiB without the cache, 3,246 MiB for
// the open that writes it and 3,387 MiB for the cached reopen. Budget:
// the cache costs no more than a quarter over an open without it.
func TestStorageLargeFileCached(t *testing.T) {
	budgetTest(t)
	path := bigPEPath(t, 500<<20)
	paths := config.PathsFor(filepath.Join(t.TempDir(), "home"))
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	cache := engine.NewResultCache(paths.Cache)
	open := func(name string) (peak uint64, took time.Duration, cached bool) {
		t.Helper()
		runtime.GC()
		eng := tui.StringsOnly()
		if cache != nil {
			eng.Cache = cache
		}
		start := time.Now()
		s, err := tui.OpenSamples(context.Background(), []string{path}, tui.Options{Profiles: tui.LoadProfiles(paths), Engines: eng})
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan tea.Msg, 1024)
		s.Bus.Attach(chanSender(ch))
		s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
		stop := make(chan struct{})
		peakc := make(chan uint64)
		go func() {
			var ms runtime.MemStats
			var p uint64
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					peakc <- p
					return
				case <-tick.C:
					runtime.ReadMemStats(&ms)
					p = max(p, ms.HeapAlloc)
				}
			}
		}()
		deadline := time.After(10 * time.Minute)
		for !s.App.Settled() {
			select {
			case m := <-ch:
				if b, ok := m.(bus.EvidenceBatch); ok && b.Engine == "strings" && b.Cached {
					cached = true
				}
				s.App.Update(m)
			case <-deadline:
				t.Fatal("the open did not settle in 10 minutes")
			}
		}
		took = time.Since(start)
		close(stop)
		peak = <-peakc
		t.Logf("%s: settled in %v, peak heap %d MiB, %d strings, strings replayed from the cache %v",
			name, took.Round(time.Millisecond), peak>>20, s.App.StringsStats().Total, cached)
		_ = s.Close()
		return peak, took, cached
	}
	c := cache
	cache = nil
	p0, _, _ := open("open without a cache")
	cache = c
	p1, _, _ := open("first open, cache written")
	packs, err := cache.Packs(nil)
	if err != nil || len(packs) != 1 {
		t.Fatalf("%d packs after the open (%v)", len(packs), err)
	}
	t.Logf("pack: %d MiB on disk", packs[0].Size>>20)
	p2, _, cached := open("reopen from the cache")
	if !cached {
		t.Error("the reopen ran the strings engine again")
	}
	for name, p := range map[string]uint64{"first open": p1, "cached reopen": p2} {
		if budget := p0 + p0/4; p > budget {
			t.Errorf("%s: peak heap %d MiB, budget %d MiB (the open without a cache, %d MiB, and a quarter)", name, p>>20, budget>>20, p0>>20)
		}
	}
}
