package parsers

import (
	"fmt"
	"testing"

	"staticbench/internal/addr"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// images is f's thin images: f itself, or a fat binary's slices.
func images(f *obj.File) []*obj.File {
	if f.Slices != nil {
		return f.Slices
	}
	return []*obj.File{f}
}

// checkRoundTrips asserts that every location the parse states resolves
// through f's address layer: each
// mapping's bytes map offset -> VA -> offset and VA -> offset -> VA, the
// RVA view agrees, and the entry point, sections and symbols land where
// the parser put them. strict requires the exact round trip of every
// mapping (no overlaps), which every generated fixture satisfies.
func checkRoundTrips(t *testing.T, name string, f *obj.File, size int64, strict bool) {
	t.Helper()
	fat := f.Space()
	for _, img := range images(f) {
		sp := img.Space()
		if sp.Base() != img.ImageBase {
			t.Errorf("%s: Space base %#x, ImageBase %#x", name, sp.Base(), img.ImageBase)
		}
		for _, m := range img.Mappings {
			if m.Size <= 0 {
				if _, st := sp.Resolve(m.Addr); m.MemSize > 0 && st == addr.Unmapped {
					t.Errorf("%s: memory-only mapping %+v unmapped", name, m)
				}
				continue
			}
			for _, k := range []int64{0, m.Size / 2, m.Size - 1} {
				off, va := m.Offset+k, m.Addr+uint64(k) //nolint:gosec // k >= 0
				gotOff, okOff := sp.VAToOffset(va)
				gotVA, okVA := sp.OffsetToVA(off)
				if !okOff || !okVA {
					t.Errorf("%s: mapping %+v byte %d: VA ok %v, offset ok %v", name, m, k, okOff, okVA)
					continue
				}
				if gotOff < 0 || gotOff >= size {
					t.Errorf("%s: VA %#x -> offset %d outside %d bytes", name, va, gotOff, size)
				}
				if strict && (gotOff != off || gotVA != va) {
					t.Errorf("%s: mapping %+v byte %d: VA %#x -> %#x, offset %#x -> %#x", name, m, k, va, gotOff, off, gotVA)
				}
				if back, _ := sp.OffsetToVA(gotOff); back != gotVA && strict {
					t.Errorf("%s: %#x -> %#x -> %#x", name, va, gotOff, back)
				}
				rva := sp.VAToRVA(va)
				if o, ok := sp.RVAToOffset(rva); !ok || o != gotOff {
					t.Errorf("%s: RVA %#x -> %#x %v, VA gave %#x", name, rva, o, ok, gotOff)
				}
				if r, ok := sp.OffsetToRVA(off); strict && (!ok || r != rva) {
					t.Errorf("%s: offset %#x -> RVA %#x %v, want %#x", name, off, r, ok, rva)
				}
				// A fat binary's own Space finds the slice holding the offset.
				if f.Slices != nil {
					if v, ok := fat.OffsetToVA(off); !ok || v != gotVA {
						t.Errorf("%s: fat offset %#x -> %#x %v, slice says %#x", name, off, v, ok, gotVA)
					}
				}
			}
			if strict {
				if o, ok := sp.VARange(m.Addr, m.Size); !ok || o != m.Offset {
					t.Errorf("%s: VARange of mapping %+v -> %#x %v", name, m, o, ok)
				}
			}
		}
		if img.EntryOffset >= 0 && img.Entry != 0 { // LC_MAIN may give an offset no segment maps
			if off, ok := sp.VAToOffset(img.Entry); !ok || off != img.EntryOffset {
				t.Errorf("%s: entry %#x -> %#x %v, parser said %#x", name, img.Entry, off, ok, img.EntryOffset)
			}
		}
		for _, s := range img.Sections {
			if s.Addr == 0 || s.Size == 0 {
				continue
			}
			if off, ok := sp.VAToOffset(s.Addr); ok && off != s.Offset && strict {
				t.Errorf("%s: section %s VA %#x -> %#x, raw at %#x", name, s.Name, s.Addr, off, s.Offset)
			}
		}
		for _, s := range img.Symbols {
			if s.Offset < 0 || s.Addr == 0 {
				continue
			}
			if off, ok := sp.VAToOffset(s.Addr); !ok || off != s.Offset {
				t.Errorf("%s: symbol %s %#x -> %#x %v, parser said %#x", name, s.Name, s.Addr, off, ok, s.Offset)
			}
		}
	}
}

// TestAddrRoundTripsWellformed: every generated wellformed fixture round
// trips exactly through the address layer.
func TestAddrRoundTripsWellformed(t *testing.T) {
	for _, v := range gen.Wellformed() {
		f, err := Parse(v.Data)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		checkRoundTrips(t, v.Name, f, int64(len(v.Data)), true)
	}
}

// TestAddrRoundTripsMalformed: whatever a malformed fixture's partial
// parse maps stays inside the buffer and round trips (not necessarily
// exactly: planted overlaps are what make some of them malformed).
func TestAddrRoundTripsMalformed(t *testing.T) {
	for _, v := range gen.Malformed() {
		f, _ := Parse(v.Data)
		if f == nil {
			continue
		}
		checkRoundTrips(t, v.Name, f, int64(len(v.Data)), false)
	}
}

// TestAddrLayouts checks the layer against where the generators say they
// put each section (gen.Record): PE by RVA, ELF and Mach-O by VA, and each
// slice of a fat binary at its absolute offset.
func TestAddrLayouts(t *testing.T) {
	type build struct {
		name string
		rva  bool // Layout.Addr is an RVA (PE)
		fn   func(*gen.Layout) []byte
	}
	strs := gen.Strings([]string{"sbgen addr ascii"}, nil)
	builds := []build{
		{"pe32", true, func(l *gen.Layout) []byte { return gen.PE(gen.PE32, gen.Section(".rdata", strs.Data), gen.Record(l)) }},
		{"pe64", true, func(l *gen.Layout) []byte {
			return gen.PE(gen.PE64, gen.Section(".rdata", strs.Data), gen.Overlay(64), gen.Record(l))
		}},
		{"pe64-dll-arm64", true, func(l *gen.Layout) []byte { return gen.PE(gen.PE64, gen.DLL, gen.AArch64, gen.Record(l)) }},
		{"sized-pe", true, func(l *gen.Layout) []byte { return gen.SizedPE(1<<16, 7, gen.Record(l)) }},
		{"elf32", false, func(l *gen.Layout) []byte {
			return gen.ELF(gen.ELF32, gen.Section(".rodata", strs.Data), gen.Record(l))
		}},
		{"elf64-dyn", false, func(l *gen.Layout) []byte {
			return gen.ELF(gen.ELF64, gen.DLL, gen.Section(".rodata", strs.Data), gen.Record(l))
		}},
		{"macho-x86_64", false, func(l *gen.Layout) []byte {
			return gen.MachO(gen.X86_64, gen.Section(".cstring", strs.Data), gen.Record(l))
		}},
		{"macho-arm64", false, func(l *gen.Layout) []byte { return gen.MachO(gen.ARM64, gen.Record(l)) }},
	}
	for _, b := range builds {
		var lay gen.Layout
		data := b.fn(&lay)
		f, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", b.name, err)
		}
		checkLayout(t, b.name, f.Space(), &lay, 0, b.rva)
		if lay.EntryOffset > 0 && f.EntryOffset != lay.EntryOffset {
			t.Errorf("%s: entry offset %#x, layout %#x", b.name, f.EntryOffset, lay.EntryOffset)
		}
	}

	// Fat: each slice's layout shifted to where the slice landed.
	var la, lb gen.Layout
	a := gen.MachO(gen.X86_64, gen.Section(".cstring", strs.Data), gen.Record(&la))
	bb := gen.MachO(gen.ARM64, gen.Section(".cstring", strs.Data), gen.Record(&lb))
	f, err := Parse(gen.Fat(a, bb))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Slices) != 2 {
		t.Fatalf("%d slices", len(f.Slices))
	}
	for i, lay := range []*gen.Layout{&la, &lb} {
		sl := f.Slices[i]
		name := fmt.Sprintf("fat/%s", sl.Arch)
		checkLayout(t, name, sl.Space(), lay, sl.SliceRange.Offset, false)
		// The fat Space resolves offsets inside the slice the same way.
		for _, s := range lay.Sections {
			off := sl.SliceRange.Offset + s.Offset
			if va, ok := f.Space().OffsetToVA(off); !ok || va != s.Addr {
				t.Errorf("%s %s: fat offset %#x -> %#x %v, want %#x", name, s.Name, off, va, ok, s.Addr)
			}
		}
	}
}

func checkLayout(t *testing.T, name string, sp *addr.Space, lay *gen.Layout, shift int64, rva bool) {
	t.Helper()
	if len(lay.Sections) == 0 {
		t.Fatalf("%s: no sections recorded", name)
	}
	for _, s := range lay.Sections {
		if s.Size == 0 || s.Addr == 0 {
			continue
		}
		for _, k := range []int64{0, s.Size - 1} {
			off := shift + s.Offset + k
			var got int64
			var ok bool
			if rva {
				got, ok = sp.RVAToOffset(s.Addr + uint64(k)) //nolint:gosec // k >= 0
			} else {
				got, ok = sp.VAToOffset(s.Addr + uint64(k)) //nolint:gosec // k >= 0
			}
			if !ok || got != off {
				t.Errorf("%s %s+%d: -> %#x %v, layout %#x", name, s.Name, k, got, ok, off)
			}
			want := s.Addr + uint64(k) //nolint:gosec // k >= 0
			var back uint64
			if rva {
				back, ok = sp.OffsetToRVA(off)
			} else {
				back, ok = sp.OffsetToVA(off)
			}
			if !ok || back != want {
				t.Errorf("%s %s+%d: offset %#x -> %#x %v, want %#x", name, s.Name, k, off, back, ok, want)
			}
		}
	}
}

// FuzzAddr parses arbitrary bytes and checks the address layer of
// whatever comes back against the parse's own mappings: lookups stay in
// the buffer, round trips hold and nothing panics.
func FuzzAddr(f *testing.F) {
	for _, v := range gen.Wellformed() {
		f.Add(v.Data)
	}
	for _, v := range gen.Malformed() {
		f.Add(v.Data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, _ := Parse(data)
		if file == nil {
			return
		}
		checkRoundTrips(t, "fuzz", file, int64(len(data)), false)
		// Probe the edges of every mapping, in and out.
		for _, img := range images(file) {
			sp := img.Space()
			for _, m := range img.Mappings {
				for _, va := range []uint64{m.Addr - 1, m.Addr, m.Addr + uint64(max(m.Size, 0)), m.Addr + m.MemSize} {
					if off, ok := sp.VAToOffset(va); ok && (off < 0 || off >= int64(len(data))) {
						t.Fatalf("VA %#x -> offset %d outside %d bytes", va, off, len(data))
					}
				}
			}
		}
	})
}
