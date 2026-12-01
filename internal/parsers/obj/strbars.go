package obj

import (
	"slices"

	"staticbench/internal/format"
)

// Section header values StringBars reads.
const (
	elfSHFExecInstr = 0x4
	elfSHTNoBits    = 8
	peSCNCode       = 0x00000020 // IMAGE_SCN_CNT_CODE
	peSCNExecute    = 0x20000000 // IMAGE_SCN_MEM_EXECUTE
)

// StringBars is what a string extractor should know of a file before it
// reads UTF-16LE and UTF-8 in it: strx.Options' fields of the same names.
type StringBars struct {
	// SkipWide: the file is big-endian, so nothing in it is UTF-16LE and
	// its 16-bit tables read one byte off as wide strings (a ctype table
	// is " !\"#$%&'()…").
	SkipWide bool
	// NoWide are file ranges where no wide string starts, sorted and
	// merged: an ELF's executable sections, whose instruction words read
	// as CJK text, and the big-endian slices of a fat Mach-O. A PE's code
	// sections are not barred: Delphi and old Visual C++ linkers keep
	// real wide strings in them.
	NoWide [][2]int64
	// WideNUL: a wide string here is a C string, with a zero code unit
	// after it (an ELF, a Mach-O). A PE's resources hold counted ones.
	WideNUL bool
	// NoUTF8 are file ranges where no UTF-8 string starts: the executable
	// sections of an ELF and of a PE that is not a .NET assembly, whose
	// opcode bytes read as a Latin letter before ASCII text
	// ("ÐRPC_E_FAULT"). An assembly's .text holds its metadata, UTF-8.
	NoUTF8 [][2]int64
}

// StringBars is f's StringBars. A nil File, a document, or a file with no
// section headers bars nothing. A fat Mach-O is decided slice by slice:
// its own header is big-endian whatever its slices are.
func (f *File) StringBars() StringBars {
	var b StringBars
	if f == nil || f.Document() {
		return b
	}
	switch f.Format {
	case format.MachOFat:
		b.WideNUL = true
		var be [][2]int64
		for _, s := range f.Slices {
			if r := s.SliceRange; s.Endian == "be" && r.Length > 0 && r.Offset >= 0 && r.End() > r.Offset {
				be = append(be, [2]int64{r.Offset, r.End()})
			}
		}
		b.NoWide = mergeRanges(be)
	case format.MachO:
		b.SkipWide, b.WideNUL = f.Endian == "be", true
	case format.ELF:
		code := f.codeRanges(func(s Section) bool { return s.Flags&elfSHFExecInstr != 0 && s.Type != elfSHTNoBits })
		b.SkipWide, b.WideNUL, b.NoUTF8 = f.Endian == "be", true, code
		if !b.SkipWide {
			b.NoWide = code
		}
	case format.PE:
		if !f.CLR {
			b.NoUTF8 = f.codeRanges(func(s Section) bool { return s.Flags&(peSCNCode|peSCNExecute) != 0 })
		}
	default:
		b.SkipWide = f.Endian == "be"
	}
	return b
}

// codeRanges are the file ranges of the sections code says yes to, sorted
// and merged.
func (f *File) codeRanges(code func(Section) bool) [][2]int64 {
	var out [][2]int64
	for _, s := range f.Sections {
		if s.Size <= 0 || s.Offset < 0 || !code(s) {
			continue
		}
		if end := s.Offset + s.Size; end > s.Offset {
			out = append(out, [2]int64{s.Offset, end})
		}
	}
	return mergeRanges(out)
}

func mergeRanges(rs [][2]int64) [][2]int64 {
	slices.SortFunc(rs, func(a, b [2]int64) int {
		switch {
		case a[0] < b[0]:
			return -1
		case a[0] > b[0]:
			return 1
		}
		return 0
	})
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 && r[0] <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
}
