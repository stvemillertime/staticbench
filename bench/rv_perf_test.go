package bench

// The R3 profiles. With
// STATICBENCH_PROFILE_DIR naming a folder, TestRVPerfProfiles drives each
// listed path through the App as the budget tests do and writes, for each,
// <path>-cpu.pprof, <path>-allocs-{0,1}.pprof and <path>-block-{0,1}.pprof
// (the 0 files are taken before the timed loop: use them with -base). It
// logs p50, p95 and p99 and the allocations per step. Without the variable
// it skips, so `make check` never pays for it.
//
//	STATICBENCH_PROFILE_DIR=/tmp/prof go test -run TestRVPerfProfiles -v ./bench/

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	"staticbench/testdata/gen"
)

var keyCtrlP = key('p', "", tea.ModCtrl)

// bigPEPath writes a generated PE of size bytes.
func bigPEPath(tb testing.TB, size int) string {
	tb.Helper()
	p := filepath.Join(tb.TempDir(), "big.dll")
	if err := os.WriteFile(p, gen.SizedPE(size, 7), 0o600); err != nil {
		tb.Fatal(err)
	}
	return p
}

// profiled runs step n times under the CPU, allocation and block
// profilers and logs the step's p50, p95, p99 and allocations.
func profiled(t *testing.T, dir, name string, n int, step func(i int)) {
	t.Helper()
	write := func(kind, suffix string) {
		f, err := os.Create(filepath.Join(dir, name+"-"+kind+suffix+".pprof"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := pprof.Lookup(kind).WriteTo(f, 0); err != nil {
			t.Fatal(err)
		}
	}
	step(-1) // warm
	runtime.GC()
	runtime.SetBlockProfileRate(int(100 * time.Microsecond))
	defer runtime.SetBlockProfileRate(0)
	write("allocs", "-0")
	write("block", "-0")
	cpu, err := os.Create(filepath.Join(dir, name+"-cpu.pprof"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pprof.StartCPUProfile(cpu); err != nil {
		t.Fatal(err)
	}
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	ds := make([]time.Duration, n)
	for i := range n {
		start := time.Now()
		step(i)
		ds[i] = time.Since(start)
	}
	runtime.ReadMemStats(&ms1)
	pprof.StopCPUProfile()
	_ = cpu.Close()
	write("allocs", "-1")
	write("block", "-1")
	slices.Sort(ds)
	at := func(p int) time.Duration { return ds[min(len(ds)-1, len(ds)*p/100)] }
	t.Logf("%-34s n %5d  p50 %9v  p95 %9v  p99 %9v  max %9v  %8.0f allocs/step  %9.0f B/step",
		name, n, at(50), at(95), at(99), ds[len(ds)-1],
		float64(ms1.Mallocs-ms0.Mallocs)/float64(n), float64(ms1.TotalAlloc-ms0.TotalAlloc)/float64(n))
}

func press(s *tui.Session, ks ...tea.KeyPressMsg) {
	for _, k := range ks {
		s.App.Update(k)
	}
	_ = s.App.View()
}

// jk is j twice then k: the cursor walks down and the frame always changes.
func jk(i int) tea.KeyPressMsg {
	if i%3 == 2 {
		return keyUp
	}
	return keyDown
}

func TestRVPerfProfiles(t *testing.T) {
	dir := os.Getenv("STATICBENCH_PROFILE_DIR")
	if dir == "" {
		t.Skip("set STATICBENCH_PROFILE_DIR to write the R3 profiles")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("open", func(t *testing.T) {
		path := pePath(t)
		profiled(t, dir, "open-first-paint", 40, func(int) {
			s, err := openToFirstPaint(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
		})
	})

	t.Run("500MB", func(t *testing.T) {
		start := time.Now()
		path := bigPEPath(t, 500<<20)
		t.Logf("generated 500 MB in %v", time.Since(start))
		start = time.Now()
		s, err := openToFirstPaint(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("500 MB: first paint (hex and strings) in %v", time.Since(start))
		_ = s.Close()
		start = time.Now()
		s = openedAppAt(t, path, tui.Options{})
		t.Logf("500 MB: settled in %v, %d strings", time.Since(start), s.App.StringsStats().Total)
		press(s, keyOne)
		profiled(t, dir, "hex500-j", 1000, func(i int) { press(s, jk(i)) })
		profiled(t, dir, "hex500-pgdn", 1000, func(int) { keystroke(s, keyPgDown) })
		press(s, keyTwo)
		profiled(t, dir, "strings500-j", 1000, func(i int) { press(s, jk(i)) })
		profiled(t, dir, "strings500-pgdn", 500, func(int) { press(s, keyPgDown) })
	})

	t.Run("evidence", func(t *testing.T) {
		s := evidenceApp(t)
		t.Logf("evidence store: %d entries", s.App.Evidence().Len())
		press(s, keyCtrlW, keyH)
		profiled(t, dir, "evidence-j", 1000, func(i int) { press(s, jk(i)) })
		profiled(t, dir, "evidence-n", 500, func(int) { press(s, keyN) })
		// The mouse resting and moving over the hex view: every motion
		// message runs Update (the want* reconcilers) and View.
		profiled(t, dir, "mouse-motion", 2000, func(i int) {
			s.App.Update(tea.MouseMotionMsg{X: 60 + i%20, Y: 10 + i%7})
			_ = s.App.View()
		})
		// A message that changes nothing: Update alone, then View alone.
		profiled(t, dir, "update-noop", 2000, func(int) { s.App.Update(noopMsg{}) })
		profiled(t, dir, "view-only", 2000, func(int) { _ = s.App.View() })
	})

	t.Run("library", func(t *testing.T) {
		st := bigLibrary(1000)
		v := libview.New(func() libview.State { return st })
		c := views.Context{W: 158, H: 44, Focused: true, Tokens: theme.Resolve(theme.Mocha())}
		_ = v.Render(c)
		filters := []string{"g", "ga", "gat", "gate", "gate_0", "gate_00", "strain123 t1055", ""}
		profiled(t, dir, "library1k-filter", 400, func(i int) {
			v.SetFilter(filters[(i+len(filters))%len(filters)], true)
			_ = v.Render(c)
		})
		v.SetFilter("", false)
		profiled(t, dir, "library1k-sort", 200, func(int) { v.CycleSort(); _ = v.Render(c) })
	})

	t.Run("wizard", func(t *testing.T) {
		s := cartApp(t)
		press(s, keyShiftW)
		profiled(t, dir, "wizard200-j", 1000, func(i int) { press(s, jk(i)) })
		profiled(t, dir, "wizard200-template", 200, func(int) { press(s, keyRB, keyT) })
	})

	t.Run("pivot", func(t *testing.T) {
		s := pivotApp(t)
		profiled(t, dir, "pivot500-j", 1000, func(i int) { pivotStep(s, i) })
		profiled(t, dir, "pivot500-sort", 200, func(int) { pivotSort(s) })
	})

	t.Run("palette", func(t *testing.T) {
		s := evidenceApp(t)
		press(s, keyCtrlP)
		ka, bs := key('a', "a", 0), key(tea.KeyBackspace, "", 0)
		profiled(t, dir, "palette-typing", 1000, func(i int) {
			if i%2 == 0 {
				press(s, ka)
			} else {
				press(s, bs)
			}
		})
	})
}

type noopMsg struct{}

func (noopMsg) String() string { return "noop" }

// allEntries is every entry of st, its strings too (made one by one:
// for the gates' small samples).
func allEntries(st *session.Store) []*session.Entry {
	return append(slices.Clone(st.All()), st.StringEntries()...)
}
