package bench

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"testing"
	"time"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/derive/carve"
	"staticbench/internal/parsers"
	"staticbench/internal/similarity"
	"staticbench/internal/strx"
	"staticbench/testdata/gen"
)

// Allocation caps. A header can
// declare any size or count; what the open pipeline does with it must
// not depend on what is declared, only on the bytes there are. Each
// well-formed fixture has each aligned 32-bit word of its first 4 KiB set,
// in turn, to a size no file has, and goes through what an open runs
// without the engines: the parse, the function map, carving, the
// similarity features and the strings. The most any one input allocated,
// and the longest it took, is the stage's worst.

type stageWorst struct {
	stage, input string
	alloc        uint64
	took         time.Duration
}

var probeValues = []uint32{0xffffffff, 0x7fffffff, 0x10000000, 0x00ffffff}

func probeInputs() []gen.Variant {
	vs := gen.Wellformed()
	vs = append(vs, gen.Documents()...)
	d, _ := gen.DotNet(gen.DotNetSpec{MVID: [16]byte{1}, Padding: 2})
	vs = append(vs, gen.Variant{Name: "pe/dotnet", Format: "pe", Data: d},
		gen.Variant{Name: "pe/icon", Format: "pe", Data: gen.IconPE(1)},
		gen.Variant{Name: "pe/signed", Format: "pe", Data: gen.Sign(gen.PE(gen.PE32), gen.Random(64, 1), 7)})
	return vs
}

func runProbe(t *testing.T, every int) ([]stageWorst, int) {
	t.Helper()
	stages := []struct {
		name string
		fn   func([]byte)
	}{
		{"parse", func(b []byte) { _, _ = parsers.Any(b) }},
		{"funcmap", func(b []byte) {
			if f, err := parsers.Any(b); err == nil {
				_, _ = funcmap.Build(context.Background(), b, f)
			}
		}},
		{"carve", func(b []byte) {
			f, _ := parsers.Any(b)
			carve.Scan(context.Background(), b, f)
		}},
		{"similarity", func(b []byte) {
			f, _ := parsers.Any(b)
			_, _ = similarity.Features(context.Background(), b, f, similarity.Options{SSDeep: true})
		}},
		{"strings", func(b []byte) {
			_ = strx.Extract(context.Background(), b, strx.Options{MinLen: 4}, func(strx.Batch) error { return nil })
		}},
	}
	worst := map[string]*stageWorst{}
	inputs := 0
	var ms runtime.MemStats
	for _, v := range probeInputs() {
		for off := 0; off+4 <= min(len(v.Data), 4096); off += 4 * every {
			for _, val := range probeValues {
				inputs++
				b := slices.Clone(v.Data)
				binary.LittleEndian.PutUint32(b[off:], val)
				for _, st := range stages {
					runtime.ReadMemStats(&ms)
					a0 := ms.TotalAlloc
					t0 := time.Now()
					st.fn(b)
					took := time.Since(t0)
					runtime.ReadMemStats(&ms)
					w := worst[st.name]
					if w == nil {
						w = &stageWorst{stage: st.name}
						worst[st.name] = w
					}
					in := fmt.Sprintf("%s @%#x=%#x", v.Name, off, val)
					if a := ms.TotalAlloc - a0; a > w.alloc {
						w.alloc, w.input = a, in
					}
					w.took = max(w.took, took)
				}
			}
		}
	}
	out := make([]stageWorst, 0, len(worst))
	for _, w := range worst {
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].stage < out[j].stage })
	return out, inputs
}

// TestRVSecAllocCaps holds the open pipeline to a fixed allocation per
// input whatever its headers declare: 64 MiB for these fixtures of under
// 64 KiB. STATICBENCH_RV_ALLOC=1 probes every word (the R4 measurement);
// otherwise every 16th, which make check can afford.
func TestRVSecAllocCaps(t *testing.T) {
	if testing.Short() {
		t.Skip("probe")
	}
	every := 16
	if os.Getenv("STATICBENCH_RV_ALLOC") != "" {
		every = 1
	}
	worst, inputs := runProbe(t, every)
	t.Logf("%d inputs from %d fixtures", inputs, len(probeInputs()))
	for _, w := range worst {
		t.Logf("%-10s worst %7.1f MiB (%s), slowest %v", w.stage, float64(w.alloc)/(1<<20), w.input, w.took.Round(time.Millisecond))
		if w.alloc > 64<<20 {
			t.Errorf("%s: %d MiB for one input (%s)", w.stage, w.alloc>>20, w.input)
		}
		if w.took > 2*time.Second {
			t.Errorf("%s: %v for one input", w.stage, w.took)
		}
	}
}
