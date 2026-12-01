package disasm

import (
	"math/rand/v2"
	"testing"

	"staticbench/internal/addr"
)

// BenchmarkLinear64K is a linear sweep of 64 KiB of random bytes, the
// worst case for the decoders (most bytes take the invalid path).
func BenchmarkLinear64K(b *testing.B) {
	data := make([]byte, 64<<10)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	sp := addr.Flat(0x401000, int64(len(data)))
	for _, arch := range Arches() {
		d, _ := For(arch)
		b.Run(arch, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				Linear(d, data, sp, 0, int64(len(data)), 0)
			}
		})
	}
}
