package boiler

import (
	"context"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzClassify: any file's map classifies without a fault, and every
// group's ranges are well formed.
func FuzzClassify(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	data, _ := gen.DetectPE()
	f.Add(data)
	f.Fuzz(func(t *testing.T, b []byte) {
		pf, err := parsers.Parse(b)
		if pf == nil || err != nil && pf == nil {
			return
		}
		m, _ := funcmap.Build(context.Background(), b, pf)
		r := Classify(b, pf, m, nil)
		for _, g := range r.Info {
			for _, rg := range g.Ranges {
				if rg.End <= rg.Start {
					t.Fatalf("range %+v", rg)
				}
			}
		}
	})
}
