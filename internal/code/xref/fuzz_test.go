package xref

import (
	"context"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// FuzzScan parses arbitrary bytes, builds the function map and scans
// them, checking the index's invariants; nothing may panic or fault.
func FuzzScan(f *testing.F) {
	d64, _ := gen.XrefPE(64)
	d32, _ := gen.XrefPE(32)
	f.Add(d64)
	f.Add(d32)
	bare, _ := gen.XrefPE32NoReloc()
	f.Add(bare)
	for _, build := range []func(...gen.Option) []byte{gen.ELF, gen.MachO} {
		a, _ := gen.XrefARM64(build)
		f.Add(a)
	}
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := parsers.Parse(data)
		if file == nil || file.Slices != nil {
			return
		}
		m, _ := funcmap.Build(context.Background(), data, file)
		x, err := Scan(data, file, m)
		if err != nil {
			return
		}
		checkIndex(t, "fuzz", x)
	})
}

// FuzzMatchMem runs the instruction matcher on arbitrary bytes.
func FuzzMatchMem(f *testing.F) {
	f.Add([]byte{0x48, 0x8d, 0x0d, 1, 2, 3, 4})
	f.Add([]byte{0x66, 0xc7, 0x05, 1, 2, 3, 4, 5, 6})
	f.Add([]byte{0x68, 0x00, 0x20, 0x40, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, x64 := range []bool{true, false} {
			if m, ok := matchMem(b, x64); ok && (m.n > len(b) || m.dispAt+4 > m.n || m.dispAt < 1) {
				t.Fatalf("match %+v on %d bytes", m, len(b))
			}
		}
	})
}
