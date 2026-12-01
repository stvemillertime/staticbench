package pe

import "staticbench/internal/parsers/obj"

// YARA-X 1.25.0's map from an RVA to a file offset (modules/pe/rva2off.rs,
// rva_to_offset; its sections are parser.rs's PE::parse), ported rule by
// rule. It is not the file's own map (obj.File's Space), and where the two
// part YARA-X reads a directory from other bytes than the section table
// names. The rules that part them:
//
//   - a section's PointerToRawData is rounded down to FileAlignment (512
//     at most), and to 512 when SectionAlignment is 0x1000 or more
//     (align_section_offset). 8ba1fd93…, a compiled help title, has its
//     resources at offset 0x188 with FileAlignment 0x200: YARA-X reads the
//     resource directory at offset 0, the DOS header, and so no resource;
//   - an RVA under every section's is its own file offset;
//   - an RVA is in a section up to the larger of its VirtualSize and
//     SizeOfRawData, and has an offset only inside SizeOfRawData; of two
//     sections that hold it, the one with the higher address is taken;
//   - only the first 96 sections are known, and with none nothing maps;
//   - the offset is not checked against the file's size.
//
// A value mirrors a pe.* path only when YARA-X's reading holds it, so a
// row marked "yara-x differs" means this port is wrong, not the file
// (TestMirrorsMatchYARAX checks both ways).

// ysec is one section as YARA-X keeps it: the header's four numbers.
type ysec struct{ va, vsize, rawPtr, rawSize uint32 }

// maxYARAXSections is parser.rs's MAX_PE_SECTIONS.
const maxYARAXSections = 96

// yaraxSections reads the section table as PE::parse does: at most 96
// headers, as many as are whole in the file.
func (p *parser) yaraxSections(off int64, n int) {
	for i := range min(n, maxYARAXSections) {
		h, ok := obj.Bytes(p.data, obj.U64(off+int64(40*i)), 40)
		if !ok {
			return
		}
		p.ysecs = append(p.ysecs, ysec{
			vsize: le.Uint32(h[8:]), va: le.Uint32(h[12:]),
			rawSize: le.Uint32(h[16:]), rawPtr: le.Uint32(h[20:]),
		})
	}
}

// yrva is rva_to_offset: the file offset YARA-X reads rva at. The offset
// may be past the end of the file.
func (p *parser) yrva(rva uint32) (int64, bool) {
	if len(p.ysecs) == 0 {
		return -1, false
	}
	lowest := p.ysecs[0].va
	for _, s := range p.ysecs {
		lowest = min(lowest, s.va)
	}
	if rva < lowest {
		return int64(rva), true
	}
	var secRVA, secOff, secRaw uint32
	for _, s := range p.ysecs {
		end := uint64(s.va) + uint64(max(s.vsize, s.rawSize))
		if secRVA <= s.va && rva >= s.va && uint64(rva) < min(end, 1<<32-1) {
			secRVA, secOff, secRaw = s.va, p.yaraxAlign(s.rawPtr), s.rawSize
		}
	}
	if rva-min(rva, secRVA) >= secRaw {
		return -1, false
	}
	return int64(min(uint64(secOff)+uint64(rva-secRVA), 1<<32-1)), true //nolint:gosec // 32 bits
}

// yaraxAlign is align_section_offset.
func (p *parser) yaraxAlign(off uint32) uint32 {
	if a := min(p.fileAlign, 0x200); a != 0 {
		off -= off % a
	}
	if p.sectAlign >= 0x1000 {
		off -= off % 0x200
	}
	return off
}
