package finder

import (
	"cmp"
	"slices"
	"sort"
	"strings"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers/obj"
)

// Junk strings. strx reports any
// run of six printable characters, and two kinds of bytes produce such
// runs without being text: a relocation table, whose 16-bit entries are
// often two printable characters each ("6W6d6C7R7P9V9[9a9h"), and machine
// code, where a few instructions in a row happen to be printable
// (";l$ t}" is cmp ebp, [esp+0x20]; jz). A cluster of builds shares them
// byte for byte, goodware does not have them, and so they ranked as rule
// material.
//
// A string is junk when it lies in a relocation table, or when it lies
// in a section the headers call executable and is not delimited the way
// a compiler lays down data there: a terminator after it (NUL; two for
// UTF-16LE) and, before it, the start of the section, a NUL (the end of
// the string before, alignment, the high byte of a Delphi length), int3
// or nop padding, or a Pascal length byte equal to its length. Strings
// that Delphi, a merged .rdata or a literal pool put in a code section
// pass; a printable run in the middle of instructions does not, since
// what follows it is the next opcode.
//
// The linear disassembly cannot make this call: it decodes a real string
// in .text as instructions like everything else in the range.

const (
	elfSHTRela = 4
	elfSHTRel  = 9
	elfSHTRelr = 19
	// maxJunkSections bounds the sections read for relocation tables, as
	// funcmap bounds the executable ones.
	maxJunkSections = 4096
)

// junkSet is where a sample's strings are suspect: its relocation
// tables, and its executable sections. Both are sorted and disjoint.
type junkSet struct {
	reloc, exec []obj.Range
}

// junkRanges reads f's section table (nil: a raw buffer has neither
// kind of range, so nothing in it is junk).
func junkRanges(f *obj.File) junkSet {
	var j junkSet
	if f == nil || f.Document() {
		return j
	}
	add := func(f *obj.File) {
		for _, s := range f.Sections[:min(len(f.Sections), maxJunkSections)] {
			if s.Size <= 0 || s.Offset < 0 {
				continue
			}
			switch f.Format {
			case "pe":
				// The base relocation directory is this section in every
				// linker's output; a directory elsewhere is not followed.
				if !strings.EqualFold(s.Name, ".reloc") {
					continue
				}
			case "elf":
				if s.Type != elfSHTRela && s.Type != elfSHTRel && s.Type != elfSHTRelr {
					continue
				}
			default:
				continue
			}
			j.reloc = append(j.reloc, obj.Range{Offset: s.Offset, Length: s.Size})
		}
		j.exec = append(j.exec, funcmap.ExecSections(f)...)
	}
	if len(f.Slices) > 0 {
		for _, sl := range f.Slices {
			add(sl)
		}
	} else {
		add(f)
	}
	j.reloc, j.exec = union(j.reloc), union(j.exec)
	return j
}

// union sorts rs and merges the ranges that overlap or touch.
func union(rs []obj.Range) []obj.Range {
	slices.SortFunc(rs, func(a, b obj.Range) int { return cmp.Compare(a.Offset, b.Offset) })
	out := rs[:0]
	for _, r := range rs {
		if r.Length <= 0 || r.Offset < 0 {
			continue
		}
		if k := len(out); k > 0 && r.Offset <= out[k-1].End() {
			out[k-1].Length = max(out[k-1].End(), r.End()) - out[k-1].Offset
			continue
		}
		out = append(out, r)
	}
	return out
}

// holds is the range of rs that holds off.
func holds(rs []obj.Range, off int64) (obj.Range, bool) {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].Offset > off }) - 1
	if i < 0 || off >= rs[i].End() {
		return obj.Range{}, false
	}
	return rs[i], true
}

// junk reports whether the string at [off, off+n) of data is not text.
func (j *junkSet) junk(data []byte, off, n int64, wide bool) bool {
	if n <= 0 || off < 0 || off+n > int64(len(data)) {
		return false
	}
	if _, ok := holds(j.reloc, off); ok {
		return true
	}
	if _, ok := holds(j.reloc, off+n-1); ok {
		return true
	}
	r, ok := holds(j.exec, off)
	if !ok {
		return false
	}
	// After: a terminator, or the end of the section or the file.
	end := off + n
	term := int64(1)
	if wide {
		term = 2
	}
	for k := range term {
		if p := end + k; p < r.End() && p < int64(len(data)) && data[p] != 0 {
			return true
		}
	}
	// Before: the start of the section, or a boundary byte.
	if off == r.Offset {
		return false
	}
	chars := n
	if wide {
		chars = n / 2
	}
	switch b := data[off-1]; {
	case b == 0x00, b == 0xCC, b == 0x90:
		return false
	case !wide && chars < 256 && int64(b) == chars:
		return false
	}
	return true
}
