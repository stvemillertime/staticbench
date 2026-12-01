package region

import (
	"testing"

	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzClassify: any bytes, parsed or not, classify without a panic and
// the regions tile the file.
func FuzzClassify(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	f.Add(append(gen.PE(gen.PE64), gen.PE(gen.PE32)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		pf, _ := parsers.Parse(data)
		m := Classify(data, pf)
		var at int64
		for _, r := range m.Regions {
			if r.Off != at || r.End <= r.Off {
				t.Fatalf("regions do not tile at %d: %+v", at, r)
			}
			at = r.End
		}
		if at != int64(len(data)) {
			t.Fatalf("regions end at %d of %d", at, len(data))
		}
		_, _ = m.Next(0)
		_, _ = m.Prev(int64(len(data)) - 1)
	})
}
