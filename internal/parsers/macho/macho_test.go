package macho

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"testing"

	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestWellformed(t *testing.T) { parsetest.Wellformed(t, Parse, "macho", "macho-fat") }

func TestMalformedRejected(t *testing.T) { parsetest.Malformed(t, Parse, "macho", "macho-fat") }

func FuzzParseMachO(f *testing.F) {
	parsetest.Seed(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

// FuzzParseFat mutates universal binaries only, so the fat header, its
// arch table and the slices behind it get the fuzzer's attention.
func FuzzParseFat(f *testing.F) {
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		if v.Format == "macho-fat" {
			f.Add(v.Data)
		}
	}
	lib := "/usr/lib/libSystem.B.dylib"
	f.Add(gen.Fat(gen.MachO(gen.X86_64, gen.Imports(lib, "_malloc")), gen.MachO(gen.ARM64, gen.Imports(lib, "_free"), gen.Symbols("_x"))))
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

// A fat file lists each library once, though each slice loads it; each
// slice keeps its own list and its own imports.
func TestFatLibrariesOnce(t *testing.T) {
	lib := "/usr/lib/libSystem.B.dylib"
	f, err := Parse(gen.Fat(gen.MachO(gen.X86_64, gen.Imports(lib, "_malloc", "_free")), gen.MachO(gen.ARM64, gen.Imports(lib, "_malloc"))))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Libraries, []string{lib}) {
		t.Errorf("fat libraries %q", f.Libraries)
	}
	for i, want := range []int{2, 1} {
		sl := f.Slices[i]
		n := 0
		for _, s := range sl.Symbols {
			if s.Kind == obj.SymImport && s.Library == lib {
				n++
			}
		}
		if !slices.Equal(sl.Libraries, []string{lib}) || n != want {
			t.Errorf("slice %s: libraries %q, %d imports from %s", sl.Arch, sl.Libraries, n, lib)
		}
	}
}

func TestLayoutAndMapping(t *testing.T) {
	var lay gen.Layout
	data := gen.MachO(gen.X86_64, gen.Section(".cstring", []byte("cstring probe\x00")), gen.Overlay(24), gen.Record(&lay))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if f.EntryOffset != lay.EntryOffset || f.Arch != "x86_64" || f.ImageBase != 0x100000000 {
		t.Errorf("entry %d want %d, arch %s, base %#x", f.EntryOffset, lay.EntryOffset, f.Arch, f.ImageBase)
	}
	for _, want := range lay.Sections {
		s, ok := f.Section(want.Name)
		if !ok || s.Offset != want.Offset || s.Addr != want.Addr || s.Segment != "__TEXT" {
			t.Errorf("%s: got %+v want %+v", want.Name, s, want)
		}
		if off, ok := f.Space().VAToOffset(want.Addr + 2); !ok || off != want.Offset+2 {
			t.Errorf("%s: VA+2 -> %d %v", want.Name, off, ok)
		}
	}
	if got := parsetest.Feature(f, "sb.macho.overlay.size"); !slices.Equal(got, []string{"24"}) {
		t.Errorf("overlay %v", got)
	}
}

func TestSymbolsAndDylibs(t *testing.T) {
	var lay gen.Layout
	data := gen.MachO(gen.ARM64, gen.Symbols("_a", "_b"), gen.Imports("/usr/lib/libSystem.B.dylib", "_malloc"),
		gen.Needed("/usr/lib/libz.1.dylib"), gen.Record(&lay))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Libraries, []string{"/usr/lib/libz.1.dylib", "/usr/lib/libSystem.B.dylib"}) {
		t.Errorf("libraries %v", f.Libraries)
	}
	if got := parsetest.Feature(f, "sb.macho.exports"); !slices.Equal(got, []string{"_a", "_b"}) {
		t.Errorf("exports %v", got)
	}
	if got := parsetest.Feature(f, "sb.macho.imports"); !slices.Equal(got, []string{"_malloc"}) {
		t.Errorf("imports %v", got)
	}
	text, _ := lay.Section("__text")
	for _, s := range f.Symbols {
		switch s.Name {
		case "_b":
			if s.Kind != obj.SymExport || s.Offset != text.Offset+16 {
				t.Errorf("_b %+v (text at %d)", s, text.Offset)
			}
		case "_malloc":
			if s.Kind != obj.SymImport || s.Library != "/usr/lib/libSystem.B.dylib" {
				t.Errorf("_malloc %+v", s)
			}
		}
	}
	sp := parsetest.Spans(f, "sb.macho.imports", "_malloc")
	if string(data[sp[1].Offset:sp[1].End()]) != "_malloc" {
		t.Errorf("import name span %v", sp)
	}
}

func TestFatSlicesAbsolute(t *testing.T) {
	x := gen.MachO(gen.X86_64, gen.Symbols("_x"))
	a := gen.MachO(gen.ARM64)
	data := gen.Fat(x, a)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if f.Format != "macho-fat" || len(f.Slices) != 2 || f.Slices[0].Arch != "x86_64" || f.Slices[1].Arch != "arm64" {
		t.Fatalf("slices %+v", f.Slices)
	}
	const align = 1 << 14
	sl := f.Slices[0]
	thin, _ := Parse(x)
	if sl.EntryOffset != align+thin.EntryOffset {
		t.Errorf("slice entry %d, thin %d", sl.EntryOffset, thin.EntryOffset)
	}
	// Values match the thin file (slice-relative, as YARA-X's macho.file[]),
	// spans are absolute, mirrors name macho.file.*.
	if ep := parsetest.Feature(f, "sb.macho.entry_point"); len(ep) != 2 || ep[0] != strconv.FormatInt(thin.EntryOffset, 10) {
		t.Errorf("entry_point values %v, thin x86_64 %d", ep, thin.EntryOffset)
	}
	for _, ft := range f.Features {
		if ft.Mirror != "" && ft.Path != "sb.macho.fat_arch.cputype" && ft.Mirror[:11] != "macho.file." {
			t.Errorf("%s mirror %s", ft.Path, ft.Mirror)
		}
	}
	sp := parsetest.Spans(f, "sb.macho.exports", "_x")
	if len(sp) < 2 || string(data[sp[1].Offset:sp[1].End()]) != "_x" {
		t.Errorf("export name span %v", sp)
	}
	if got := parsetest.Feature(f, "sb.macho.fat_arch.cputype"); !slices.Equal(got, []string{"16777223", "16777228"}) {
		t.Errorf("fat cputypes %v", got)
	}
}

func TestUnixThreadEntry(t *testing.T) {
	// Replace LC_MAIN (cmd 2, 24 bytes) with a too-short LC_UNIXTHREAD: the
	// file still parses, with no entry point.
	data := gen.MachO(gen.X86_64)
	o := 32 + 72 + 80 // header + __TEXT with one section
	data[o], data[o+1], data[o+2], data[o+3] = 0x5, 0, 0, 0
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if f.EntryOffset != -1 {
		t.Errorf("entry %d", f.EntryOffset)
	}
	if !slices.Contains(parsetest.Feature(f, "sb.macho.load_commands"), "LC_UNIXTHREAD") {
		t.Error("LC_UNIXTHREAD not listed")
	}
}

// TestIndirectSymbols: LC_DYSYMTAB's indirect symbol table names the
// __stubs entries and __got slots, on arm64 and x86_64; a
// bad table is an anomaly, never a fault.
func TestIndirectSymbols(t *testing.T) {
	for _, arch := range []gen.Arch{gen.ARM64, gen.X86_64} {
		var lay gen.Layout
		data := gen.MachO(arch, gen.Imports("/usr/lib/libSystem.B.dylib", "_malloc", "_free"), gen.MachOStubs, gen.Record(&lay))
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		stubs, _ := lay.Section("__stubs")
		got, _ := lay.Section("__got")
		size := 12
		if arch == gen.X86_64 {
			size = 6
		}
		want := []obj.IndirectSym{
			{VA: stubs.Addr, Offset: stubs.Offset, Size: size, Name: "_malloc", Library: "/usr/lib/libSystem.B.dylib", Stub: true},
			{VA: stubs.Addr + uint64(size), Offset: stubs.Offset + int64(size), Size: size, Name: "_free", Library: "/usr/lib/libSystem.B.dylib", Stub: true},
			{VA: got.Addr, Offset: got.Offset, Size: 8, Name: "_malloc", Library: "/usr/lib/libSystem.B.dylib"},
			{VA: got.Addr + 8, Offset: got.Offset + 8, Size: 8, Name: "_free", Library: "/usr/lib/libSystem.B.dylib"},
		}
		if !slices.Equal(f.Indirect, want) {
			t.Errorf("%s: indirect\n got %+v\nwant %+v", arch, f.Indirect, want)
		}
		if len(f.Anomalies) > 0 {
			t.Errorf("%s: anomalies %+v", arch, f.Anomalies)
		}
	}
	// Point the indirect table past the end of the file, then give
	// __got a first index past the table: anomalies, no slots.
	var lay gen.Layout
	data := gen.MachO(gen.ARM64, gen.Imports("/usr/lib/libSystem.B.dylib", "_malloc"), gen.MachOStubs, gen.Record(&lay))
	dys := bytes.Index(data, []byte{0x0b, 0, 0, 0, 80, 0, 0, 0}) // LC_DYSYMTAB, cmdsize 80
	if dys < 0 {
		t.Fatal("no LC_DYSYMTAB")
	}
	bad := slices.Clone(data)
	binary.LittleEndian.PutUint32(bad[dys+56:], uint32(len(bad))) // indirectsymoff
	if f, _ := Parse(bad); len(f.Indirect) != 0 || !hasAnomaly(f, "indirect-symbols-past-eof") {
		t.Errorf("past eof: %+v %+v", f.Indirect, f.Anomalies)
	}
	bad = slices.Clone(data)
	binary.LittleEndian.PutUint32(bad[dys+60:], 1) // nindirectsyms: only the stub's entry
	if f, _ := Parse(bad); len(f.Indirect) != 1 || !hasAnomaly(f, "indirect-index-out-of-range") {
		t.Errorf("short table: %+v %+v", f.Indirect, f.Anomalies)
	}
}

func hasAnomaly(f *obj.File, code string) bool {
	for _, a := range f.Anomalies {
		if a.Code == code {
			return true
		}
	}
	return false
}
