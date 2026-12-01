package derive

import (
	"bytes"
	"compress/zlib"
	"context"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
	"weak"

	"staticbench/internal/derive/transform"
)

// recipePeak is the most heap Apply holds for one zlib step at the cap
// and steps-1 xor steps after it, with MaxOutput at limit.
func recipePeak(t *testing.T, limit, steps int) uint64 {
	t.Helper()
	old := transform.MaxOutput
	transform.MaxOutput = limit
	defer func() { transform.MaxOutput = old }()
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(make([]byte, limit))
	_ = w.Close()
	r, err := Parse("zlib" + strings.Repeat(" | xor(key=0x01)", steps-1))
	if err != nil {
		t.Fatal(err)
	}
	// HeapAlloc counts garbage not yet collected too; at a GC percent of
	// 10 it stays close to what is held, which is what the finding is
	// about (before the fix the held set alone was steps times the cap).
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	peak := make(chan uint64)
	go func() {
		var top uint64
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				peak <- top
				return
			default:
			}
			runtime.ReadMemStats(&m)
			top = max(top, m.HeapAlloc)
			time.Sleep(50 * time.Microsecond) // ReadMemStats stops the world
		}
	}()
	out, err := r.Apply(context.Background(), z.Bytes())
	close(stop)
	top := <-peak
	if err != nil || len(out) != limit {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	return top - min(top, before.HeapAlloc)
}

// TestRVSEC007RecipeHoldsOneStep: a
// recipe's steps are each capped at MaxOutput, and Apply used to keep
// every step's output until the end, so 64 steps held 64 times the cap
// (16 GiB at 256 MiB) from a sample's 256 KiB. It holds a step or two.
//
// It counts the step outputs still reachable, not the heap:
// each step is wrapped so that, before it runs, a full
// GC clears the weak pointers of every earlier output nobody holds, and
// the ones left are what Apply keeps. Under -race the heap read 36 MiB
// at an 8 MiB cap from shadow memory alone; this count is the same with
// and without the race detector.
func TestRVSEC007RecipeHoldsOneStep(t *testing.T) {
	r, err := Parse("zlib" + strings.Repeat(" | xor(key=0x01)", maxSteps-1))
	if err != nil {
		t.Fatal(err)
	}
	var outs []weak.Pointer[byte]
	most := 0
	for i := range r.Steps {
		spec := *r.Steps[i].Spec
		fn := spec.Fn
		spec.FnCtx = nil // the wrapper below is the step (a streaming step's Fn is its FnCtx)
		spec.Fn = func(in []byte, p transform.Params) ([]byte, error) {
			runtime.GC()
			held := 0
			for _, w := range outs {
				if w.Value() != nil {
					held++
				}
			}
			most = max(most, held)
			out, err := fn(in, p)
			if len(out) > 0 {
				if len(in) > 0 && &out[0] == &in[0] {
					t.Fatalf("step %d (%s) wrote in place: nothing to count", i, spec.Name)
				}
				outs = append(outs, weak.Make(&out[0]))
			}
			return out, err
		}
		r.Steps[i].Spec = &spec
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(make([]byte, 1<<20))
	_ = w.Close()
	out, err := r.Apply(context.Background(), z.Bytes())
	if err != nil || len(out) != 1<<20 || len(outs) != maxSteps {
		t.Fatalf("%d bytes, %d outputs, %v", len(out), len(outs), err)
	}
	// Before a step runs, its input (the step before's output) is live and
	// nothing older is: one. Two leaves room for a caller's last result.
	if most > 2 {
		t.Errorf("a %d-step recipe held %d step outputs at once, want at most 2", maxSteps, most)
	}
}

func TestRVSEC007Measure(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement")
	}
	const limit = 8 << 20
	for _, n := range []int{1, 8, 64} {
		t.Logf("%2d steps at a %d MiB cap: peak %d MiB", n, limit>>20, recipePeak(t, limit, n)>>20)
	}
}
