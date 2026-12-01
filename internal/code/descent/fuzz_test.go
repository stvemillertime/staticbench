package descent

import (
	"context"
	"testing"

	"staticbench/internal/code"
	"staticbench/testdata/gen"
)

// FuzzDescent puts arbitrary bytes in a .text (x86-64 with .pdata ranges,
// x86 and AArch64 with none) and descends from an arbitrary hit: no
// panic, every instruction inside the function's range (when the map
// states it), blocks sorted and inside the listing, edges between known
// blocks or out of the function.
func FuzzDescent(f *testing.F) {
	f.Add(textX64(), uint16(0x10), uint8(0))
	f.Add(textX86(), uint16(0x24), uint8(1))
	f.Add([]byte{0xfd, 0x7b, 0xbf, 0xa9, 0xc0, 0x03, 0x5f, 0xd6}, uint16(4), uint8(2))
	f.Add([]byte{0xeb, 0xfe, 0x74, 0xfc, 0xe9, 0, 0, 0, 0x80}, uint16(2), uint8(0))
	f.Fuzz(func(t *testing.T, text []byte, hit uint16, arch uint8) {
		if len(text) == 0 || len(text) > 1<<14 {
			return
		}
		var data []byte
		switch arch % 3 {
		case 0:
			n := uint32(len(text))
			data = gen.PE(gen.PE64, gen.Section(".text", text), gen.Functions(gen.Func{Off: 0, Size: n / 2}, gen.Func{Off: n / 2, Size: n - n/2}))
		case 1:
			data = gen.PE(gen.PE32, gen.X86, gen.Section(".text", text))
		default:
			data = gen.ELF(gen.ELF64, gen.AArch64, gen.Section(".text", text))
		}
		fx := load(t, data)
		va := fx.text.Addr + uint64(int(hit)%len(text))
		for _, fn := range []func(context.Context, Input, uint64) (*Result, error){Containing, At} {
			r, err := fn(context.Background(), fx.in, va)
			if err != nil {
				continue
			}
			g := r.Graph
			if g.Func.Source.Exact() {
				noReadPastEnd(t, r)
			}
			if !g.Contains(va) && g.Func.Source.Exact() && g.Func.Contains(va) && !g.Capped {
				t.Errorf("hit %#x inside %s not in its listing", va, g.Func.Label())
			}
			for i := range g.Blocks {
				b := g.Blocks[i]
				if b.End <= b.Start || (i > 0 && b.Start < g.Blocks[i-1].Start) {
					t.Fatalf("blocks %+v", g.Blocks)
				}
			}
			n := 0
			for _, b := range g.Blocks {
				n += b.Insts
			}
			if n != len(r.Listing.Lines) || n != g.Insts {
				t.Fatalf("%d insts in blocks, %d lines, Insts %d", n, len(r.Listing.Lines), g.Insts)
			}
			for _, e := range g.Edges {
				if _, ok := g.BlockAt(e.From); !ok || (e.Kind != code.EdgeOut && !g.Contains(e.To)) {
					t.Fatalf("edge %+v", e)
				}
			}
		}
	})
}
