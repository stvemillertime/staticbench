package bench

import (
	"context"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/tui"
)

// The M0 gate measures the open path on a
// real sample the analyst names. These tests are skipped unless
// STATICBENCH_GATE_FILE is set, so `make check` never reads a real sample.
// The file is only mapped read-only and parsed (hashing, magic sniffing,
// string extraction), exactly as `staticbench open` does; it is never
// executed.
const (
	gateFileEnv  = "STATICBENCH_GATE_FILE"
	gateChaffEnv = "STATICBENCH_GATE_CHAFF" // "1": load the current chaff build from $STATICBENCH_HOME
	gateBudget   = time.Second              // the M0 exit criterion; 150 ms is the p95 budget
)

var stringsHeader = regexp.MustCompile(`STRINGS( …)?\s+[0-9,]+`)

func gateFile(t *testing.T) string {
	t.Helper()
	p := os.Getenv(gateFileEnv)
	if p == "" {
		t.Skip("set " + gateFileEnv + " to a real PE to run the M0 gate")
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("gate file %s: %d bytes (%.2f MiB) on %s/%s, %d CPUs", p, fi.Size(), float64(fi.Size())/(1<<20), runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	return p
}

// gateOptions opens the chaff build per run when asked, since a real
// `staticbench open` pays for that before the first frame too.
func gateOptions(t *testing.T) func() tui.Options {
	t.Helper()
	if os.Getenv(gateChaffEnv) != "1" {
		return func() tui.Options { return tui.Options{} }
	}
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	f, err := chaff.OpenCurrent(paths.Chaff)
	if err != nil {
		t.Fatalf("%s=1 but: %v", gateChaffEnv, err)
	}
	t.Logf("chaff build %s: %d goodware files, %d exact keys, %d %d-grams (min-df %d)",
		f.ID, f.Manifest.Files, f.Manifest.Exact.Keys, f.Manifest.Ngram.Keys, f.Manifest.Ngram.N, f.Manifest.Ngram.MinDF)
	_ = f.Close()
	return func() tui.Options {
		f, err := chaff.OpenCurrent(paths.Chaff)
		if err != nil {
			t.Fatal(err)
		}
		return tui.Options{Chaff: f}
	}
}

// TestGateOpen: open → first frame with hex and string rows, p95 over 40
// runs, against the 150 ms budget and the 1 s exit criterion.
func TestGateOpen(t *testing.T) {
	path := gateFile(t)
	opts := gateOptions(t)
	ctx := context.Background()
	var first time.Duration
	got := p95(t, 40, func() error {
		start := time.Now()
		s, err := openToFirstPaintWith(ctx, path, opts())
		if err != nil {
			return err
		}
		if first == 0 {
			first = time.Since(start)
		}
		return s.Close()
	})
	t.Logf("GATE open→first paint: first warm run %v, p95 %v", first, got)
	assertBudget(t, "GateOpen", got, openBudget)
	if got > gateBudget {
		t.Errorf("open p95 %v misses the M0 exit criterion (%v)", got, gateBudget)
	}
}

// TestGateLoaded: everything the open path starts (strings, digests,
// chaff scoring) to completion, then keystrokes on the loaded file.
func TestGateLoaded(t *testing.T) {
	path := gateFile(t)
	opts := gateOptions(t)
	start := time.Now()
	s := openedAppAt(t, path, opts())
	loaded := time.Since(start)
	frame := s.App.Render()
	t.Logf("GATE all jobs done in %v", loaded)
	for _, l := range strings.Split(ansi.Strip(frame), "\n") {
		if m := stringsHeader.FindString(l); m != "" {
			t.Logf("GATE evidence header: %s", m)
		}
	}
	if d, ok := s.App.Digests(); ok {
		t.Logf("GATE digests: md5 %x sha1 %x tlsh %s", d.MD5, d.SHA1, d.TLSH)
	}
	if n := s.App.StringsStats(); n.Total > 0 {
		t.Logf("GATE strings: %d total, %d scored, %d chaff", n.Total, n.Scored, n.Chaff)
	}
	for _, k := range []struct {
		name string
		run  func()
	}{
		{"GateKeystrokeScroll", func() { keystroke(s, keyDown) }},
		{"GateKeystrokePage", func() { keystroke(s, keyPgDown) }},
	} {
		got := p95(t, 300, func() error { k.run(); return nil })
		assertBudget(t, k.name, got, keystrokeBudget)
	}
}
