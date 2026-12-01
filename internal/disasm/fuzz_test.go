package disasm

import (
	"testing"

	"staticbench/internal/addr"
)

// FuzzDecode feeds hostile bytes to every registered decoder, one
// instruction and as a linear sweep: nothing panics, every length is in
// range, invalid lines step by the architecture's minimum, and the sweep
// covers the range back to back without reading past it.
func FuzzDecode(f *testing.F) {
	f.Add([]byte{0x48, 0x89, 0x5c, 0x24, 0x08, 0xc3}, uint64(0x180002610))
	f.Add([]byte{0xc0, 0x03, 0x5f, 0xd6, 0x02, 0x00, 0x00, 0x94}, uint64(0x100003f20))
	f.Add([]byte{0x62, 0xf1, 0x7c, 0x48, 0x10, 0x04, 0x24}, uint64(0)) // EVEX
	f.Add([]byte{0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x2e, 0x3e, 0x26, 0x64, 0x65, 0x36, 0x48, 0x0f, 0x38, 0xf1}, ^uint64(0))
	f.Add([]byte{0x48, 0x00, 0x00, 0x11, 0x4e, 0x80, 0x00, 0x20, 0x04, 0x10, 0x00, 0x00}, uint64(0x10000))  // ppc: bl, blr, a prefix word
	f.Add([]byte{0xef, 0x00, 0x00, 0x01, 0x82, 0x80, 0x17, 0x25, 0x00, 0x00, 0x13}, uint64(0x10000))        // riscv: jal, c.jr, auipc, a cut addi
	f.Add([]byte{0xc0, 0xe5, 0x00, 0x00, 0x00, 0x80, 0x07, 0xfe, 0xa7, 0xf4, 0xff, 0xfe, 0xc0}, ^uint64(1)) // s390x: brasl, br, j, a cut brasl
	f.Fuzz(func(t *testing.T, data []byte, at uint64) {
		for _, arch := range Arches() {
			d, _ := For(arch)
			if len(data) > 0 {
				inst, _ := d.Decode(data, at)
				if inst.Len < 1 || inst.Len > len(data) || inst.Len > d.MaxLen() || inst.Addr != at {
					t.Fatalf("%s % x: len %d addr %#x", arch, data, inst.Len, inst.Addr)
				}
				if inst.HasTarget && inst.Flow != Jump && inst.Flow != CondJump && inst.Flow != Call {
					t.Fatalf("%s % x: target on %v", arch, data, inst.Flow)
				}
				_ = inst.Text()
			}
			sp := addr.Flat(at, int64(len(data)))
			l := Linear(d, data, sp, 0, int64(len(data)), 0)
			o := int64(0)
			for _, ln := range l.Lines {
				if ln.Off != o || ln.Len < 1 {
					t.Fatalf("%s: line at %d, want %d (len %d)", arch, ln.Off, o, ln.Len)
				}
				if ln.Flow == Invalid && ln.Len != min(d.Step(), len(data)-int(o)) {
					t.Fatalf("%s: invalid line len %d at %d", arch, ln.Len, o)
				}
				o += int64(ln.Len)
			}
			if o != int64(len(data)) {
				t.Fatalf("%s: sweep ended at %d of %d", arch, o, len(data))
			}
		}
	})
}
