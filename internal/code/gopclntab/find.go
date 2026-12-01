package gopclntab

import (
	"bytes"
	"staticbench/internal/parsers/obj"
)

// maxCandidates bounds the magic scan: candidate headers past the cheap
// Header test that are fully parsed.
const maxCandidates = 4096

// Found is a pclntab located in a file.
type Found struct {
	Table  *Table
	Offset int64  // file offset of the header
	VA     uint64 // its VA, 0 when it is not mapped
	// How is the section name it was found in, or "magic".
	How string
	// Candidates counts the headers the magic scan parsed; Capped is set
	// when it stopped at maxCandidates.
	Candidates int
	Capped     bool
	// Rejected counts candidates that parsed but whose functions are not
	// this file's code (an embedded Go payload, a stray magic).
	Rejected int
}

// sectionNames are where toolchains put the table: ELF and Mach-O keep a
// section of their own (Go has no section of its own on PE).
var sectionNames = []string{".gopclntab", "__gopclntab"}

// Find locates f's pclntab in data, the bytes f was parsed from. exec
// says whether a VA is in this file's executable code; a table most of
// whose functions are not is rejected (it belongs to an embedded
// payload). The second result is false when there is none.
func Find(data []byte, f *obj.File, exec func(va uint64) bool) (Found, bool) {
	if f == nil {
		return Found{}, false
	}
	sp := f.Space()
	text := textStart(f)
	try := func(off int64, end int64, how string) (Found, bool) {
		if off < 0 || end > int64(len(data)) || off >= end {
			return Found{}, false
		}
		t, err := Parse(data[off:end], Options{TextStart: text, Entry: f.Entry, Usable: exec})
		if err != nil {
			return Found{}, false
		}
		if len(t.Funcs) == 0 {
			return Found{Rejected: 1}, false // a table, but none of it is this file's code
		}
		// Most of the table must be this file's code: anything else is a
		// Go binary embedded in this one, or a stray magic that parsed.
		if len(t.Funcs)*4 < (len(t.Funcs)+countCode(t.Anomalies))*3 {
			return Found{Rejected: 1}, false
		}
		va, _ := sp.OffsetToVA(off)
		return Found{Table: t, Offset: off, VA: va, How: how}, true
	}
	for _, s := range f.Sections {
		if s.Size <= 0 || !matchSection(s.Name) {
			continue
		}
		if fd, ok := try(s.Offset, s.Offset+s.Size, s.Name); ok {
			return fd, true
		}
	}
	return scan(data, f, try)
}

func matchSection(name string) bool {
	for _, n := range sectionNames {
		if name == n {
			return true
		}
	}
	return false
}

// countCode counts the entries Parse skipped because they are not code.
func countCode(as []Anomaly) int {
	n := 0
	for _, a := range as {
		if a.Code == "pclntab-func-not-in-code" {
			n++
		}
	}
	return n
}

// scan looks for a header by its magic in the file bytes of every mapping
// (or the whole file when nothing maps): little-endian first, then
// big-endian, each in file order.
func scan(data []byte, f *obj.File, try func(off, end int64, how string) (Found, bool)) (Found, bool) {
	type rng struct{ lo, hi int64 }
	var rs []rng
	for _, m := range f.Mappings {
		lo, hi := m.Offset, m.Offset+m.Size
		lo, hi = max(lo, 0), min(hi, int64(len(data)))
		if hi > lo {
			rs = append(rs, rng{lo, hi})
		}
	}
	if len(rs) == 0 {
		rs = append(rs, rng{0, int64(len(data))})
	}
	var out Found
	for _, pat := range patterns {
		for _, r := range rs {
			b := data[r.lo:r.hi]
			for i := 0; i+8 <= len(b); {
				j := bytes.Index(b[i:], pat.b)
				if j < 0 {
					break
				}
				h := i + j - pat.back
				i += j + 1
				if h < 0 || h+8 > len(b) {
					continue
				}
				if _, _, _, _, ok := Header(b[h:]); !ok {
					continue
				}
				if out.Candidates >= maxCandidates {
					out.Capped = true
					return out, false
				}
				out.Candidates++
				fd, ok := try(r.lo+int64(h), r.hi, "magic")
				if ok {
					fd.Candidates, fd.Rejected = out.Candidates, out.Rejected
					return fd, true
				}
				out.Rejected += fd.Rejected
			}
		}
	}
	return out, false
}

// patterns are what the scan looks for: a little-endian magic is
// <m> ff ff ff 00 00 (one pattern for all four, the magic byte checked
// by Header), a big-endian one ff ff ff <m> 00 00. Requiring the two zero
// pad bytes keeps a run of 0xff from stopping the scan at every byte.
var patterns = []struct {
	b    []byte
	back int // bytes from the header's start to the pattern's
}{
	{[]byte{0xff, 0xff, 0xff, 0, 0}, 1},
	{[]byte{0xff, 0xff, 0xff, 0xfb, 0, 0}, 0},
	{[]byte{0xff, 0xff, 0xff, 0xfa, 0, 0}, 0},
	{[]byte{0xff, 0xff, 0xff, 0xf0, 0, 0}, 0},
	{[]byte{0xff, 0xff, 0xff, 0xf1, 0, 0}, 0},
}

// textStart is where f's Go text starts, for a 1.18+ header whose
// runtime.text is unrelocated: the .text (or __text) section.
func textStart(f *obj.File) uint64 {
	for _, s := range f.Sections {
		if (s.Name == ".text" || s.Name == "__text") && s.Addr != 0 {
			return s.Addr
		}
	}
	return 0
}
