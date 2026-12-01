package elf

import (
	"encoding/binary"
	"slices"
	"strconv"
	"testing"

	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestWellformed(t *testing.T) { parsetest.Wellformed(t, Parse, "elf") }

func TestMalformedRejected(t *testing.T) { parsetest.Malformed(t, Parse, "elf") }

func FuzzParseELF(f *testing.F) {
	parsetest.Seed(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

func TestLayoutAndMapping(t *testing.T) {
	for _, bits := range []gen.Class{gen.ELF32, gen.ELF64} {
		var lay gen.Layout
		data := gen.ELF(bits, gen.Section(".rodata", []byte("rodata probe")), gen.Overlay(33), gen.Record(&lay))
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if f.Bits != int(bits) || f.EntryOffset != lay.EntryOffset || f.ImageBase != 0x400000 {
			t.Errorf("ELF%d: bits %d entry %d (want %d) base %#x", bits, f.Bits, f.EntryOffset, lay.EntryOffset, f.ImageBase)
		}
		for _, want := range lay.Sections {
			s, ok := f.Section(want.Name)
			if !ok || s.Offset != want.Offset || s.Addr != want.Addr || s.Size != want.Size {
				t.Errorf("ELF%d %s: got %+v want %+v", bits, want.Name, s, want)
			}
			if off, ok := f.Space().VAToOffset(want.Addr + 3); !ok || off != want.Offset+3 {
				t.Errorf("ELF%d %s: VA+3 -> %d %v", bits, want.Name, off, ok)
			}
		}
		if got := parsetest.Feature(f, "sb.elf.overlay.offset"); !slices.Equal(got, []string{strconv.FormatInt(lay.OverlayOffset, 10)}) {
			t.Errorf("ELF%d overlay %v want %d", bits, got, lay.OverlayOffset)
		}
		if got := parsetest.Feature(f, "sb.elf.stripped"); !slices.Equal(got, []string{"true"}) {
			t.Errorf("ELF%d stripped %v", bits, got)
		}
	}
}

func TestSymbolsDynamicInterp(t *testing.T) {
	for _, bits := range []gen.Class{gen.ELF32, gen.ELF64} {
		var lay gen.Layout
		data := gen.ELF(bits, gen.Interp("/lib/ld.so.1"), gen.Needed("libc.so.6", "libm.so.6"),
			gen.Symbols("alpha", "beta"), gen.Record(&lay))
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsetest.Feature(f, "sb.elf.interpreter"); !slices.Equal(got, []string{"/lib/ld.so.1"}) {
			t.Errorf("interp %v", got)
		}
		if got := parsetest.Feature(f, "sb.elf.needed"); !slices.Equal(got, []string{"libc.so.6", "libm.so.6"}) {
			t.Errorf("needed %v", got)
		}
		for _, l := range f.Libraries {
			sp := parsetest.Spans(f, "sb.elf.needed", l)
			if string(data[sp[0].Offset:sp[0].End()]) != l {
				t.Errorf("needed %s span holds %q", l, data[sp[0].Offset:sp[0].End()])
			}
		}
		if got := parsetest.Feature(f, "sb.elf.symtab.name"); !slices.Equal(got, []string{"alpha", "beta"}) {
			t.Fatalf("symtab %v", got)
		}
		text, _ := lay.Section(".text")
		sp := parsetest.Spans(f, "sb.elf.symtab.name", "beta")
		if len(sp) != 2 || sp[1].Offset != text.Offset+16 || sp[1].Length != 16 {
			t.Errorf("beta spans %v (.text at %d)", sp, text.Offset)
		}
		if got := parsetest.Feature(f, "sb.elf.stripped"); !slices.Equal(got, []string{"false"}) {
			t.Errorf("stripped %v", got)
		}
		if got := parsetest.Feature(f, "sb.elf.segments.type"); !slices.Equal(got, []string{"PT_INTERP", "PT_LOAD", "PT_DYNAMIC"}) {
			t.Errorf("segments %v", got)
		}
	}
}

// TestDynamicWithoutSections strips the section headers: DT_NEEDED must
// still come from PT_DYNAMIC and DT_STRTAB.
func TestDynamicWithoutSections(t *testing.T) {
	data := gen.ELF(gen.ELF64, gen.Needed("libz.so.1"))
	le := binary.LittleEndian
	le.PutUint64(data[0x28:], 0) // e_shoff
	le.PutUint16(data[0x3c:], 0) // e_shnum
	le.PutUint16(data[0x3e:], 0) // e_shstrndx
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Libraries, []string{"libz.so.1"}) || len(f.Sections) != 0 {
		t.Errorf("libraries %v, %d sections", f.Libraries, len(f.Sections))
	}
}

func TestBigEndian(t *testing.T) {
	// A minimal big-endian ELF32 header for MIPS with no tables.
	d := make([]byte, 52)
	copy(d, "\x7fELF\x01\x02\x01")
	be := binary.BigEndian
	be.PutUint16(d[16:], 2)  // ET_EXEC
	be.PutUint16(d[18:], 8)  // EM_MIPS
	be.PutUint16(d[40:], 52) // e_ehsize
	f, err := Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	if f.Endian != "be" || f.Arch != "mips" || !slices.Equal(parsetest.Feature(f, "sb.elf.machine"), []string{"EM_MIPS"}) {
		t.Errorf("got %s %s %v", f.Endian, f.Arch, parsetest.Feature(f, "sb.elf.machine"))
	}
}

func TestSymbolKinds(t *testing.T) {
	f, err := Parse(gen.ELF(gen.ELF64, gen.Symbols("s")))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Symbols) != 1 || f.Symbols[0].Kind != obj.SymDefined || f.Symbols[0].Offset < 0 {
		t.Errorf("symbols %+v", f.Symbols)
	}
}
