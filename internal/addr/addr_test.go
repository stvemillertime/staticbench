package addr

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestImage(t *testing.T) {
	// .text and .data with a bss tail, a headers mapping listed last (as
	// the PE parser does), and an uninitialized section.
	s := New(0x400000, []Mapping{
		{Addr: 0x401000, Offset: 0x400, Size: 0x200, MemSize: 0x1000},
		{Addr: 0x402000, Offset: 0x600, Size: 0x100, MemSize: 0x800},
		{Addr: 0x404000, MemSize: 0x1000},
		{Addr: 0x400000, Offset: 0, Size: 0x400},
	})
	for _, c := range []struct {
		va  uint64
		off int64
		st  Status
	}{
		{0x400000, 0, InFile},
		{0x4003ff, 0x3ff, InFile},
		{0x400400, -1, Unmapped},
		{0x401000, 0x400, InFile},
		{0x4011ff, 0x5ff, InFile},
		{0x401200, -1, NotInFile},
		{0x401fff, -1, NotInFile},
		{0x402080, 0x680, InFile},
		{0x402100, -1, NotInFile},
		{0x404800, -1, NotInFile},
		{0x405000, -1, Unmapped},
		{0, -1, Unmapped},
		{math.MaxUint64, -1, Unmapped},
	} {
		off, st := s.Resolve(c.va)
		if off != c.off || st != c.st {
			t.Errorf("Resolve(%#x) = %#x %v, want %#x %v", c.va, off, st, c.off, c.st)
		}
		if st == InFile {
			if va, ok := s.OffsetToVA(off); !ok || va != c.va {
				t.Errorf("OffsetToVA(%#x) = %#x %v", off, va, ok)
			}
			rva := c.va - 0x400000
			if o, ok := s.RVAToOffset(rva); !ok || o != off {
				t.Errorf("RVAToOffset(%#x) = %#x %v", rva, o, ok)
			}
			if r, ok := s.OffsetToRVA(off); !ok || r != rva {
				t.Errorf("OffsetToRVA(%#x) = %#x %v", off, r, ok)
			}
		}
	}
	if _, ok := s.OffsetToVA(0x700); ok {
		t.Error("offset past every mapping has a VA")
	}
	if _, ok := s.OffsetToVA(-1); ok {
		t.Error("negative offset has a VA")
	}
	if off, ok := s.VARange(0x401100, 0x100); !ok || off != 0x500 {
		t.Errorf("VARange inside .text = %#x %v", off, ok)
	}
	if _, ok := s.VARange(0x401100, 0x101); ok {
		t.Error("VARange running into bss mapped")
	}
	if _, ok := s.VARange(0x4003ff, 2); ok {
		t.Error("VARange across two mappings mapped (not contiguous in the address model)")
	}
}

func TestOverlapFirstWins(t *testing.T) {
	s := New(0, []Mapping{
		{Addr: 0x1000, Offset: 0x100, Size: 0x100},
		{Addr: 0x1080, Offset: 0x800, Size: 0x100}, // VA overlaps the first
		{Addr: 0x5000, Offset: 0x140, Size: 0x10},  // offset overlaps the first
	})
	if off, _ := s.VAToOffset(0x1090); off != 0x190 {
		t.Errorf("overlapped VA -> %#x, want the first mapping's 0x190", off)
	}
	if off, _ := s.VAToOffset(0x1100); off != 0x880 {
		t.Errorf("VA past the first mapping -> %#x, want 0x880", off)
	}
	if va, _ := s.OffsetToVA(0x145); va != 0x1045 {
		t.Errorf("overlapped offset -> %#x, want the first mapping's 0x1045", va)
	}
	if off, _ := s.VAToOffset(0x5005); off != 0x145 {
		t.Errorf("third mapping -> %#x", off)
	}
}

func TestWrap(t *testing.T) {
	s := New(0, []Mapping{{Addr: math.MaxUint64 - 0xf, Offset: 0x100, Size: 0x20}})
	if off, ok := s.VAToOffset(math.MaxUint64); !ok || off != 0x10f {
		t.Errorf("top of space -> %#x %v", off, ok)
	}
	if off, ok := s.VAToOffset(3); !ok || off != 0x113 {
		t.Errorf("wrapped VA -> %#x %v", off, ok)
	}
	if va, ok := s.OffsetToVA(0x113); !ok || va != 3 {
		t.Errorf("wrapped offset -> %#x %v", va, ok)
	}
	if _, ok := s.VAToOffset(0x10); ok {
		t.Error("past the wrapped end mapped")
	}
}

func TestFlatAndRebase(t *testing.T) {
	f := Flat(0, 100)
	if off, ok := f.VAToOffset(42); !ok || off != 42 {
		t.Errorf("flat 42 -> %d %v", off, ok)
	}
	if _, ok := f.VAToOffset(100); ok {
		t.Error("flat past the end mapped")
	}
	f = Flat(0x1000, 100)
	if off, ok := f.VAToOffset(0x1010); !ok || off != 0x10 {
		t.Errorf("flat at 0x1000 -> %d %v", off, ok)
	}
	if _, ok := f.VAToOffset(0x10); ok {
		t.Error("flat below its base mapped")
	}

	img := New(0x140000000, []Mapping{{Addr: 0x140001000, Offset: 0x400, Size: 0x200, MemSize: 0x400}})
	r := img.Rebase(0x10000000)
	if r.Base() != 0x10000000 || img.Base() != 0x140000000 {
		t.Errorf("bases %#x %#x", r.Base(), img.Base())
	}
	if off, ok := r.VAToOffset(0x10001010); !ok || off != 0x410 {
		t.Errorf("rebased VA -> %#x %v", off, ok)
	}
	if va, ok := r.OffsetToVA(0x410); !ok || va != 0x10001010 {
		t.Errorf("rebased offset -> %#x %v", va, ok)
	}
	if _, st := r.Resolve(0x10001300); st != NotInFile {
		t.Errorf("rebased bss: %v", st)
	}
	if _, ok := r.VAToOffset(0x140001010); ok {
		t.Error("native VA mapped in the rebased view")
	}
	if off, ok := r.RVAToOffset(0x1010); !ok || off != 0x410 {
		t.Errorf("RVA is base independent: %#x %v", off, ok)
	}
}

func TestFat(t *testing.T) {
	a := New(0x100000000, []Mapping{{Addr: 0x100000000, Offset: 0x1000, Size: 0x1000}})
	b := New(0x100000000, []Mapping{{Addr: 0x100000000, Offset: 0x4000, Size: 0x800}, {Addr: 0x100002000, Offset: 0x4800, Size: 0x100}})
	f := Fat([]Slice{{Offset: 0x1000, Size: 0x1000, Arch: "x86_64", Space: a}, {Offset: 0x4000, Size: 0x900, Arch: "arm64", Space: b}})
	if off, _ := f.VAToOffset(0x100000010); off != 0x1010 {
		t.Errorf("shared VA -> %#x, want the first slice", off)
	}
	if off, _ := f.VAToOffset(0x100002010); off != 0x4810 {
		t.Errorf("second-slice-only VA -> %#x", off)
	}
	if va, ok := f.OffsetToVA(0x4010); !ok || va != 0x100000010 {
		t.Errorf("second slice offset -> %#x %v", va, ok)
	}
	if r, ok := f.OffsetToRVA(0x4810); !ok || r != 0x2010 {
		t.Errorf("slice RVA -> %#x %v", r, ok)
	}
	if off, ok := f.RVAToOffset(0x2010); !ok || off != 0x4810 {
		t.Errorf("RVA tries every slice -> %#x %v", off, ok)
	}
	if sl, ok := f.SliceAt(0x4100); !ok || sl.Arch != "arm64" {
		t.Errorf("SliceAt -> %+v %v", sl, ok)
	}
	if _, ok := f.OffsetToVA(0x10); ok {
		t.Error("fat header has a VA")
	}
	if f.Rebase(5) != f || f.Base() != 0 {
		t.Error("a fat Space has no base to move")
	}
}

func TestNil(t *testing.T) {
	var s *Space
	if _, ok := s.VAToOffset(0); ok {
		t.Error("nil maps")
	}
	if _, ok := s.OffsetToVA(0); ok {
		t.Error("nil maps")
	}
	if _, st := s.Resolve(0); st != Unmapped {
		t.Error("nil resolves")
	}
	if _, ok := s.RVAToOffset(0); ok {
		t.Error("nil maps")
	}
	if s.Rebase(1) != nil || s.Mappings() != nil || s.Slices() != nil {
		t.Error("nil views")
	}
}

// Reference implementation: the linear scans the parsers used before
// this package (obj.File.VAToOffset / OffsetToVA), plus the bss status.
func refResolve(maps []Mapping, va uint64) (int64, Status) {
	for _, m := range maps {
		if m.Offset >= 0 && m.Size > 0 && va-m.Addr < uint64(m.Size) {
			return m.Offset + int64(va-m.Addr), InFile //nolint:gosec // < Size
		}
	}
	for _, m := range maps {
		size := uint64(max(m.Size, 0))
		if m.Offset >= 0 && m.MemSize > size && va-(m.Addr+size) < m.MemSize-size {
			return -1, NotInFile
		}
	}
	return -1, Unmapped
}

func refOffsetToVA(maps []Mapping, off int64) (uint64, bool) {
	for _, m := range maps {
		if m.Offset >= 0 && m.Size > 0 && off >= m.Offset && off-m.Offset < m.Size {
			return m.Addr + uint64(off-m.Offset), true //nolint:gosec // >= 0
		}
	}
	return 0, false
}

// FuzzSpace builds a Space from arbitrary mappings and checks every lookup
// against the reference linear scan, plus the round-trip invariants.
func FuzzSpace(f *testing.F) {
	enc := func(ms ...Mapping) []byte {
		var b []byte
		for _, m := range ms {
			b = binary.LittleEndian.AppendUint64(b, m.Addr)
			b = binary.LittleEndian.AppendUint64(b, uint64(m.Offset)) //nolint:gosec // fuzz encoding
			b = binary.LittleEndian.AppendUint64(b, uint64(m.Size))   //nolint:gosec // fuzz encoding
			b = binary.LittleEndian.AppendUint64(b, m.MemSize)
		}
		return b
	}
	f.Add(enc(Mapping{0x401000, 0x400, 0x200, 0x1000}, Mapping{0x400000, 0, 0x400, 0}), uint64(0x401010), int64(0x410))
	f.Add(enc(Mapping{math.MaxUint64 - 4, 8, 16, 32}, Mapping{0, 8, 4, 0}), uint64(2), int64(9))
	f.Add(enc(Mapping{0x1000, 0x100, 0x100, 0}, Mapping{0x1080, 0x800, 0x100, 0}, Mapping{0x5000, 0x140, 0x10, 0}), uint64(0x1090), int64(0x145))
	f.Fuzz(func(t *testing.T, raw []byte, va uint64, off int64) {
		var maps []Mapping
		for len(raw) >= 32 && len(maps) < 64 {
			le := binary.LittleEndian
			// Keep offsets and sizes small enough to overlap often.
			maps = append(maps, Mapping{
				Addr:    le.Uint64(raw),
				Offset:  int64(le.Uint64(raw[8:])%(1<<20)) - 16,
				Size:    int64(le.Uint64(raw[16:])%(1<<16)) - 16,
				MemSize: le.Uint64(raw[24:]) % (1 << 17),
			})
			raw = raw[32:]
		}
		probe := []uint64{va, va + 1, va - 1}
		for _, m := range maps {
			probe = append(probe, m.Addr, m.Addr-1, m.Addr+uint64(max(m.Size, 0)), m.Addr+uint64(max(m.Size, 0))-1, m.Addr+m.MemSize)
		}
		base := uint64(0)
		if len(maps) > 0 {
			base = maps[0].Addr &^ 0xfff
		}
		s := New(base, maps)
		for _, v := range probe {
			o, st := s.Resolve(v)
			ro, rst := refResolve(maps, v)
			if o != ro || st != rst {
				t.Fatalf("Resolve(%#x) = %d %v, reference %d %v (maps %+v)", v, o, st, ro, rst, maps)
			}
			if st != InFile {
				continue
			}
			// Round trip: the offset is loaded somewhere, and that VA maps.
			v2, ok := s.OffsetToVA(o)
			if !ok {
				t.Fatalf("VA %#x -> offset %d has no VA", v, o)
			}
			if _, ok := s.VAToOffset(v2); !ok {
				t.Fatalf("offset %d -> VA %#x does not map back", o, v2)
			}
			if r, ok := s.OffsetToRVA(o); !ok || s.RVAToVA(r) != v2 {
				t.Fatalf("RVA of offset %d: %#x %v", o, r, ok)
			}
			// Rebasing moves VAs, never offsets.
			rb := s.Rebase(base + 0x10000)
			if o2, ok := rb.VAToOffset(v + 0x10000); !ok || o2 != o {
				t.Fatalf("rebased %#x -> %d %v, want %d", v+0x10000, o2, ok, o)
			}
		}
		offs := []int64{off, off + 1, off - 1}
		for _, m := range maps {
			offs = append(offs, m.Offset, m.Offset+max(m.Size, 0)-1, m.Offset+max(m.Size, 0))
		}
		for _, o := range offs {
			v, ok := s.OffsetToVA(o)
			rv, rok := refOffsetToVA(maps, o)
			if v != rv || ok != rok {
				t.Fatalf("OffsetToVA(%d) = %#x %v, reference %#x %v (maps %+v)", o, v, ok, rv, rok, maps)
			}
			if ok {
				if _, ok := s.VAToOffset(v); !ok {
					t.Fatalf("offset %d -> VA %#x does not map back", o, v)
				}
			}
		}
		if n := int64(va % 512); n > 0 {
			if o, ok := s.VARange(va, n); ok {
				for _, k := range []int64{0, n / 2, n - 1} {
					if ko, ok := s.VAToOffset(va + uint64(k)); !ok || ko != o+k { //nolint:gosec // k >= 0
						t.Fatalf("VARange(%#x, %d) = %d but byte %d -> %d %v", va, n, o, k, ko, ok)
					}
				}
			}
		}
	})
}
