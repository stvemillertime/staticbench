package similarity_test

import (
	"context"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/internal/similarity"
	"staticbench/testdata/gen"
)

// BenchmarkFeatures2MBPE: every hash over a 2 MB PE (sections of code
// and random data, an icon), with and without ssdeep.
func BenchmarkFeatures2MBPE(b *testing.B) {
	data := gen.SizedPE(2<<20, 3, gen.Section(".text", gen.CodeX64(1<<19, 5)),
		gen.Icons(1, 1, gen.IconImageSpec{Size: 256, BPP: 32, Data: gen.IconPNG(gen.IconImage(256, 2))}))
	f, err := parsers.Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name string
		o    similarity.Options
	}{{"default", similarity.Options{}}, {"ssdeep", similarity.Options{SSDeep: true}}} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := similarity.Features(context.Background(), data, f, c.o); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
