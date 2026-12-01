package obj

import (
	"reflect"
	"testing"

	"staticbench/internal/format"
)

// TestStringBars: what each format bars.
func TestStringBars(t *testing.T) {
	code := Section{Name: ".text", Offset: 0x100, Size: 0x200}
	data := Section{Name: ".data", Offset: 0x300, Size: 0x100}
	elf := func(endian string) *File {
		c := code
		c.Flags = elfSHFExecInstr
		bss := Section{Name: ".bss", Offset: 0x400, Size: 0x80, Flags: elfSHFExecInstr, Type: elfSHTNoBits}
		return &File{Format: format.ELF, Endian: endian, Sections: []Section{data, c, bss}}
	}
	pe := func(clr bool) *File {
		c, init := code, Section{Name: "INIT", Offset: 0x280, Size: 0x100, Flags: peSCNCode}
		c.Flags = peSCNExecute
		return &File{Format: format.PE, Endian: "le", CLR: clr, Sections: []Section{c, data, init}}
	}
	text := [][2]int64{{0x100, 0x300}}
	for _, tc := range []struct {
		name string
		f    *File
		want StringBars
	}{
		{"nil", nil, StringBars{}},
		{"document", &File{Format: format.OLE, Endian: "le"}, StringBars{}},
		{"elf le", elf("le"), StringBars{NoWide: text, WideNUL: true, NoUTF8: text}},
		{"elf be", elf("be"), StringBars{SkipWide: true, WideNUL: true, NoUTF8: text}},
		{"pe", pe(false), StringBars{NoUTF8: [][2]int64{{0x100, 0x380}}}},
		{"pe .NET", pe(true), StringBars{}},
		{"macho le", &File{Format: format.MachO, Endian: "le", Sections: []Section{code}}, StringBars{WideNUL: true}},
		{"macho be", &File{Format: format.MachO, Endian: "be"}, StringBars{SkipWide: true, WideNUL: true}},
		// The fat header is big-endian; its slices decide (3d3abe0 gave
		// every fat file no wide string).
		{"fat, le slices", &File{Format: format.MachOFat, Endian: "be", Slices: []*File{
			{Format: format.MachO, Endian: "le", SliceRange: Range{Offset: 0x4000, Length: 0x1000}},
			{Format: format.MachO, Endian: "le", SliceRange: Range{Offset: 0x8000, Length: 0x1000}},
		}}, StringBars{WideNUL: true}},
		{"fat, a ppc slice", &File{Format: format.MachOFat, Endian: "be", Slices: []*File{
			{Format: format.MachO, Endian: "le", SliceRange: Range{Offset: 0x8000, Length: 0x1000}},
			{Format: format.MachO, Endian: "be", SliceRange: Range{Offset: 0x4000, Length: 0x1000}},
		}}, StringBars{WideNUL: true, NoWide: [][2]int64{{0x4000, 0x5000}}}},
		{"fat, no slice parsed", &File{Format: format.MachOFat, Endian: "be"}, StringBars{WideNUL: true}},
	} {
		if got := tc.f.StringBars(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
