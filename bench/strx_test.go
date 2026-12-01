package bench

import (
	"context"
	"testing"

	"staticbench/internal/strx"
	"staticbench/testdata/gen"
)

// BenchmarkExtract2MB is the strings half of the 150 ms open budget: a full
// native-strings pass over a generated 2 MB PE.
func BenchmarkExtract2MB(b *testing.B) {
	data := gen.SizedPE(2<<20, 1)
	b.SetBytes(int64(len(data)))
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if err := strx.Extract(ctx, data, strx.Options{}, func(strx.Batch) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExtractFirstBatch is what the strings view waits for before its
// first paint: one 64 KiB region.
func BenchmarkExtractFirstBatch(b *testing.B) {
	data := gen.SizedPE(2<<20, 1)
	ctx := context.Background()
	errStop := context.Canceled
	for b.Loop() {
		_ = strx.Extract(ctx, data, strx.Options{}, func(strx.Batch) error { return errStop })
	}
}

// BenchmarkExtract2MBUnicode is the pass the strings adapters run since
// StrxVersion 2 (Options.Unicode): the UTF-16LE text beyond ASCII and the
// UTF-8 lanes too. On this all-random 2 MB PE, its worst case, it costs
// about 3× the plain pass (25 ms against 8.5 ms) (one class lookup and branch per byte for the
// wide lanes, unpredictable on random bytes); on real files about 2-3×.
func BenchmarkExtract2MBUnicode(b *testing.B) {
	data := gen.SizedPE(2<<20, 1)
	b.SetBytes(int64(len(data)))
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if err := strx.Extract(ctx, data, strx.Options{Unicode: true}, func(strx.Batch) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}
