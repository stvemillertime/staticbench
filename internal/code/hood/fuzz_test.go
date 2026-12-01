package hood

import (
	"context"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/disasm"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzBuild parses arbitrary bytes, maps and scans them, and builds and
// ranks their neighborhoods, checking the set's invariants; nothing may
// panic or fault.
func FuzzBuild(f *testing.F) {
	d, _ := gen.HoodPE()
	f.Add(d)
	d64, _ := gen.XrefPE(64)
	f.Add(d64)
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := parsers.Parse(data)
		if file == nil || file.Slices != nil {
			return
		}
		m, _ := funcmap.Build(context.Background(), data, file)
		x, err := xref.Scan(data, file, m)
		if err != nil {
			return
		}
		s := Build(data, file, m, x)
		checkSet(t, "fuzz", s)
		if s != nil {
			_ = s.TableEvidence([32]byte{1}, x)
			var locs []Loc
			for i, o := range s.Objs {
				if i == 16 {
					break
				}
				locs = append(locs, Loc{Key: o.Key, VA: o.VA, HasVA: i%2 == 0})
			}
			_ = s.Cohesion(locs).Text(s)
		}
	})
}

// FuzzConstants decodes arbitrary bytes for constants: each one's bytes
// must be inside the code given and hold its value.
func FuzzConstants(f *testing.F) {
	f.Add([]byte{0xb8, 0xa5, 0x19, 0x3c, 0x7b, 0xc3})
	f.Add([]byte{0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11})
	decs := []disasm.Decoder{}
	for _, a := range []string{"x86", "x86_64"} {
		if d, ok := disasm.For(a); ok {
			decs = append(decs, d)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, d := range decs {
			for _, c := range Constants(d, b, 0x401000, nil) {
				if c.Off < 0 || c.Off+c.Size > len(b) || (c.Size != 4 && c.Size != 8) {
					t.Fatalf("constant %+v in %d bytes", c, len(b))
				}
				var v uint64
				for i := c.Size - 1; i >= 0; i-- {
					v = v<<8 | uint64(b[c.Off+i])
				}
				if v != c.Value {
					t.Fatalf("constant %+v: bytes hold %#x", c, v)
				}
			}
		}
	})
}
