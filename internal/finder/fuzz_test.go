package finder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// FuzzSample: hostile bytes never panic the extraction or a run over
// them, the input is not written to, and every string and n-gram a run
// returns is where Locate says it is, inside the buffer.
func FuzzSample(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
	c := gen.Cluster(2, 1<<10, 256, 3)
	f.Add(c.Members[0])
	f.Add(gen.ELF(gen.ELF64, gen.ARM64, gen.Section(".text", gen.CodeARM64(512, 1))))
	f.Add(gen.MachO(gen.Section(".text", gen.CodeX64(512, 2))))
	f.Add(junkBuild(1, []string{junkPushes}))
	peer := c.Members[1]
	px, err := Sample(context.Background(), peer, mustParse(peer))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		orig := bytes.Clone(data)
		file, _ := parsers.Parse(data)
		x, err := Sample(context.Background(), data, file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(orig, data) {
			t.Fatal("input modified")
		}
		for _, r := range append(append([]rec(nil), x.strs...), x.grams...) {
			if int64(r.off)+int64(r.n) > int64(len(data)) || r.n == 0 {
				t.Fatalf("rec %+v outside %d bytes", r, len(data))
			}
		}
		for i := 1; i < len(x.grams); i++ {
			if x.grams[i-1].h >= x.grams[i].h {
				t.Fatal("n-grams not sorted by hash, or a hash twice")
			}
		}
		// A run with itself (everything is shared) and with a real build.
		for _, ms := range [][]Member{
			{{ID: sha256.Sum256(data), X: x, Data: data}, {ID: [32]byte{1}, X: x, Data: data}},
			{{ID: sha256.Sum256(data), X: x, Data: data}, {ID: sha256.Sum256(peer), X: px, Data: peer}},
		} {
			res, err := Run(context.Background(), ms, Options{}, Env{})
			if err != nil {
				t.Fatal(err)
			}
			for i := range res.Items {
				it := &res.Items[i]
				for m := range ms {
					l, ok := res.Locate(it, m)
					if has := it.Members&(1<<m) != 0; ok != has {
						t.Fatalf("%s: Locate in member %d = %v, members %b", it.ID, m, ok, it.Members)
					}
					if !ok {
						continue
					}
					d := ms[m].Data
					if l.Offset < 0 || l.Length <= 0 || l.Offset+l.Length > int64(len(d)) {
						t.Fatalf("%s: location %+v outside %d bytes", it.ID, l, len(d))
					}
					if it.Kind == KindGram {
						if !it.Pattern.Match(d[l.Offset:]) {
							t.Fatalf("%s does not match member %d at %#x", it.ID, m, l.Offset)
						}
						if w := l.Window; w.Offset < 0 || w.Offset > l.Offset || w.End() < l.Offset+l.Length || w.End() > int64(len(d)) {
							t.Fatalf("%s: window %+v around %+v in %d bytes", it.ID, w, l, len(d))
						}
					}
				}
			}
		}
		if !bytes.Equal(orig, data) {
			t.Fatal("input modified by a run")
		}
	})
}

func mustParse(data []byte) *obj.File {
	f, _ := parsers.Parse(data)
	return f
}
