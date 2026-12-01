package archtest

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Leaks snapshots the goroutines that are running and returns a check
// that fails t for any goroutine started after the snapshot that is
// still running after wait. Goroutines that are part of the Go runtime
// and the testing package are ignored, as are those whose stack has one
// of the ignore substrings (a process-wide singleton the code under test
// starts once on purpose). It is a dependency-free stand-in for goleak.
func Leaks(t testing.TB, ignore ...string) func(wait time.Duration) {
	t.Helper()
	before := map[string]bool{}
	for _, g := range goroutines() {
		before[g.id] = true
	}
	return func(wait time.Duration) {
		t.Helper()
		deadline := time.Now().Add(wait)
		var left []goroutine
		for {
			left = left[:0]
			for _, g := range goroutines() {
				if before[g.id] || g.ignorable() || slices.ContainsFunc(ignore, func(s string) bool { return strings.Contains(g.stack, s) }) {
					continue
				}
				left = append(left, g)
			}
			if len(left) == 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		for _, g := range left {
			t.Errorf("leaked goroutine:\n%s", g.stack)
		}
	}
}

type goroutine struct{ id, stack string }

func goroutines() []goroutine {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	var out []goroutine
	for _, s := range strings.Split(string(buf), "\n\n") {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "goroutine ") {
			continue
		}
		id, _, _ := strings.Cut(strings.TrimPrefix(s, "goroutine "), " ")
		out = append(out, goroutine{id: id, stack: s})
	}
	return out
}

// ignorable is the caller (it is running this check), the testing
// package's own goroutines, and the runtime's.
func (g goroutine) ignorable() bool {
	for _, s := range []string{
		"archtest.goroutines(",
		"testing.(*T).Run(",
		"testing.(*M).",
		"testing.tRunner.func",
		"testing.runFuzzing",
		"runtime.goexit\n\t", // only when it is the sole frame
		"os/signal.signal_recv",
		"os/signal.loop",
		"runtime.ensureSigM",
		"runtime/trace.",
	} {
		if strings.Contains(g.stack, s) && (s != "runtime.goexit\n\t" || strings.Count(g.stack, "\n") <= 2) {
			return true
		}
	}
	return false
}
