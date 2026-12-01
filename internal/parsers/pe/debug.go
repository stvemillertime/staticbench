package pe

import (
	"bytes"

	"staticbench/internal/parsers/obj"
)

const (
	dirDebug       = 6
	debugEntrySize = 28
	debugCodeView  = 2 // IMAGE_DEBUG_TYPE_CODEVIEW
	// maxPDBPath is the longest path given a feature: a longer one has
	// no key (evidence.FeatureKey), from YARA-X either.
	maxPDBPath = 4096
	// yrPDBPath is YARA-X's MAX_PDB_PATH_LENGTH (1.25.0): its pe.pdb_path
	// is the first 1,024 bytes of a longer path, so the whole path is the
	// parser's own and mirrors nothing.
	yrPDBPath = 1024
)

// pdbPath emits sb.pe.pdb_path at the path's bytes, found as YARA-X finds
// pe.pdb_path (parser.rs parse_dbg, checked against 1.25.0): the first
// CodeView entry of the debug directory whose data starts "RSDS" (the
// path follows a GUID and an age, 24 bytes in), "NB10" (16 bytes in) or
// "MTOC" (20 bytes in). The data is at the entry's RVA, or at its file
// pointer when the RVA is 0 or maps nowhere. The path ends at its NUL or
// at the end of the file.
func (p *parser) pdbPath() {
	p.apart = false
	if p.ndirs <= dirDebug {
		return
	}
	d := p.dirs[dirDebug]
	if d.rva == 0 || d.size == 0 {
		return
	}
	start, ok := p.rva(d.rva)
	if !ok {
		return
	}
	end := min(p.size, start+int64(d.size))
	for at := start; at+debugEntrySize <= end; at += debugEntrySize {
		if p.f.Tick() { // the interrupt
			return
		}
		e := p.data[at : at+debugEntrySize]
		if le.Uint32(e[12:]) != debugCodeView {
			continue
		}
		off := int64(-1)
		if va := le.Uint32(e[20:]); va != 0 {
			if o, ok := p.rva(va); ok {
				off = o
			}
		}
		if off < 0 {
			off = int64(le.Uint32(e[24:]))
		}
		if off <= 0 || off > p.size-4 {
			continue
		}
		var skip int64
		switch string(p.data[off : off+4]) {
		case "RSDS":
			skip = 24
		case "NB10":
			skip = 16
		case "MTOC":
			skip = 20
		default:
			continue
		}
		if off+skip > p.size {
			continue
		}
		path := p.data[off+skip:]
		if i := bytes.IndexByte(path, 0); i >= 0 {
			path = path[:i]
		}
		if len(path) > 0 && len(path) <= maxPDBPath {
			m := p.mirror("pe.pdb_path")
			if len(path) > yrPDBPath {
				m = ""
			}
			p.f.Add("sb.pe.pdb_path", string(path), m, obj.L(off+skip, int64(len(path)), "PdbFileName"))
		}
		return
	}
}
