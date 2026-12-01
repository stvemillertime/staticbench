package bench

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"staticbench/internal/chaff"
	"staticbench/testdata/gen"
)

// memPeak samples the Go runtime's mapped, unreleased memory until stop is
// called, and returns the peak over the baseline taken at the start.
func memPeak() (stop func() uint64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	read := func() uint64 {
		metrics.Read(samples)
		return samples[0].Value.Uint64() - samples[1].Value.Uint64()
	}
	runtime.GC()
	debug.FreeOSMemory()
	base := read()
	var (
		mu   sync.Mutex
		peak = base
		done = make(chan struct{})
		wg   sync.WaitGroup
	)
	wg.Go(func() {
		t := time.NewTicker(2 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				v := read()
				mu.Lock()
				peak = max(peak, v)
				mu.Unlock()
			}
		}
	})
	return func() uint64 {
		close(done)
		wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		peak = max(peak, read())
		if peak < base {
			return 0
		}
		return peak - base
	}
}

func largeSources(tb testing.TB, o gen.LargeGoodwareOptions) []chaff.Source {
	tb.Helper()
	dir := tb.TempDir()
	paths, err := gen.LargeGoodware(dir, o)
	if err != nil {
		tb.Fatal(err)
	}
	out := make([]chaff.Source, len(paths))
	oses := []string{"win11", "ubuntu", "macos"}
	for i, p := range paths {
		out[i] = chaff.Source{SHA256: sha256.Sum256([]byte(p)), Path: p, OS: []string{oses[i%len(oses)]}}
	}
	return out
}

// chaffMem builds a chaff filter over sources with --mem mem and returns
// the Go runtime's peak memory above the baseline. The GC limit is set the
// way `staticbench chaff build` sets it.
func chaffMem(tb testing.TB, sources []chaff.Source, mem int64, workers int) (uint64, chaff.Result) {
	tb.Helper()
	old := debug.SetMemoryLimit(chaff.MemoryLimit(mem))
	defer debug.SetMemoryLimit(old)
	root := filepath.Join(tb.TempDir(), "chaff")
	stop := memPeak()
	start := time.Now()
	res, err := chaff.Build(context.Background(), sources, root, chaff.BuildOptions{
		Options: chaff.Options{MemBudget: mem, Workers: workers},
	})
	peak := stop()
	if err != nil {
		tb.Fatal(err)
	}
	var bytes int64
	for _, s := range sources {
		if fi, err := os.Stat(s.Path); err == nil {
			bytes += fi.Size()
		}
	}
	tb.Logf("chaff build: %d files, %.0f MB, --mem %s, %d workers: peak %.1f MiB over baseline, %v; exact %d keys, ngram %d keys, %d runs",
		len(sources), float64(bytes)/1e6, chaff.FormatSize(mem), workers, float64(peak)/(1<<20),
		time.Since(start).Round(time.Millisecond), res.Manifest.Exact.Keys, res.Manifest.Ngram.Keys, res.Stats.Runs)
	return peak, res
}

// TestBudgetChaffMem holds the chaff build to its --mem budget:
// Go memory stays within mem + 64 MiB
// while one file holds far more distinct windows than a worker's share.
//
// STATICBENCH_CHAFF_MEM=large runs a bigger profile (16 × 256 MB plus a
// 2 GB file, at --mem 1GiB) for the budget's numbers; it needs ~6 GB of
// temporary disk and several minutes.
func TestBudgetChaffMem(t *testing.T) {
	budgetTest(t)
	const slack = 64 << 20
	cases := []struct {
		o       gen.LargeGoodwareOptions
		mem     int64
		workers int
	}{
		{gen.LargeGoodwareOptions{Files: 8, Size: 4 << 20, Big: 32 << 20, Seed: 1}, 32 << 20, 4},
	}
	if os.Getenv("STATICBENCH_CHAFF_MEM") == "large" {
		cases = []struct {
			o       gen.LargeGoodwareOptions
			mem     int64
			workers int
		}{{gen.LargeGoodwareOptions{Files: 17, Size: 256 << 20, Big: 2 << 30, Seed: 2}, 1 << 30, runtime.GOMAXPROCS(0)}}
	}
	for _, c := range cases {
		sources := largeSources(t, c.o)
		peak, _ := chaffMem(t, sources, c.mem, c.workers)
		if limit := uint64(c.mem) + slack; peak > limit { //nolint:gosec // a size
			t.Errorf("peak %.1f MiB over the %s budget + %d MiB", float64(peak)/(1<<20), chaff.FormatSize(c.mem), slack>>20)
		}
	}
}
