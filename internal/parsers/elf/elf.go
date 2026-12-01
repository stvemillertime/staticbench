// Package elf is the native ELF32/ELF64 parser (either byte order):
// headers, sections, segments, VA <-> offset through PT_LOAD, the static and
// dynamic symbol tables, DT_NEEDED, the interpreter, overlay and regions,
// emitted as sb.elf.* features located by file offset.
//
// Parsing is strict: a table, section or segment past the end of the file,
// an out-of-range string table index or a bad entry size is an Anomaly, and
// Parse then returns an error wrapping obj.ErrMalformed along with what it
// could parse. Nothing here panics on bad input or executes anything.
package elf

import (
	"context"
	"encoding/binary"
	"strconv"

	"staticbench/internal/buffer"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

const (
	shtNull    = 0
	shtSymtab  = 2
	shtStrtab  = 3
	shtNobits  = 8
	shtDynamic = 6
	shtDynsym  = 11

	ptLoad    = 1
	ptDynamic = 2
	ptInterp  = 3

	etRel = 1

	sttFunc     = 2
	sttGNUIFunc = 10

	dtNull   = 0
	dtNeeded = 1
	dtStrtab = 5
	dtStrsz  = 10
	dtSoname = 14

	maxNameLen    = 1024
	maxDynEntries = 65536
)

// Parse parses data as an ELF file. It returns a nil File only when the
// ELF header is unreadable; otherwise err (wrapping obj.ErrMalformed) lists
// the anomalies of a File still useful for display. A fault while reading
// a truncated mapping is returned as a *buffer.FaultError.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	var f *obj.File
	if gerr := buffer.Guard(func() { f = parse(data, obj.Stop(ctx)); f.Finish() }); gerr != nil {
		return nil, gerr
	}
	if f.Format == "" {
		return nil, &obj.MalformedError{Format: format.ELF, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type section struct {
	obj.Section
	hdr        int64 // offset of the section header
	name       uint32
	link, info uint32
	entsize    uint64
	rawSize    uint64 // sh_size as stated
}

type parser struct {
	f     *obj.File
	data  []byte
	size  int64
	is64  bool
	order binary.ByteOrder
	etype uint16
	secs  []section
	// dynamic segment, for DT_NEEDED when there is no SHT_DYNAMIC section
	dynOff, dynSize int64
}

func (p *parser) word(b []byte) uint64 {
	if p.is64 {
		return p.order.Uint64(b)
	}
	return uint64(p.order.Uint32(b))
}

func parse(data []byte, stop func() bool) *obj.File {
	p := &parser{f: obj.NewFileStop(int64(len(data)), stop), data: data, size: int64(len(data))}
	f := p.f
	if len(data) < 16 || string(data[:4]) != "\x7fELF" {
		f.Anomaly("truncated-elf-header", 0, "%d bytes", len(data))
		return f
	}
	ehsize := int64(52)
	switch data[4] {
	case 1:
	case 2:
		p.is64, ehsize = true, 64
	default:
		f.Anomaly("bad-class", 4, "EI_CLASS %d", data[4])
		return f
	}
	switch data[5] {
	case 1:
		p.order = binary.LittleEndian
	case 2:
		p.order = binary.BigEndian
	default:
		f.Anomaly("bad-data-encoding", 5, "EI_DATA %d", data[5])
		return f
	}
	if p.size < ehsize {
		f.Anomaly("truncated-elf-header", 0, "%d bytes, need %d", len(data), ehsize)
		return f
	}
	o := p.order
	p.etype = o.Uint16(data[16:])
	machine := o.Uint16(data[18:])
	var entry, phoff, shoff uint64
	var tail []byte // e_ehsize onwards
	if p.is64 {
		entry, phoff, shoff, tail = o.Uint64(data[24:]), o.Uint64(data[32:]), o.Uint64(data[40:]), data[52:]
	} else {
		entry, phoff, shoff, tail = uint64(o.Uint32(data[24:])), uint64(o.Uint32(data[28:])), uint64(o.Uint32(data[32:])), data[40:]
	}
	phentsize, phnum := uint64(o.Uint16(tail[2:])), uint64(o.Uint16(tail[4:]))
	shentsize, shnum, shstrndx := uint64(o.Uint16(tail[6:])), uint64(o.Uint16(tail[8:])), uint64(o.Uint16(tail[10:]))
	shentOff := ehsize - 6 // e_shentsize, for anomaly offsets

	fi := format.Sniff(data)
	f.Format, f.Arch, f.Bits, f.Endian = format.ELF, fi.Arch, 32, fi.Endian
	if p.is64 {
		f.Bits = 64
	}
	f.Entry = entry
	f.AddRegion("header", "ELF header", 0, ehsize)

	minPh, minSh := uint64(32), uint64(40)
	if p.is64 {
		minPh, minSh = 56, 64
	}
	end := ehsize // furthest byte any header or table claims, for the overlay

	// Program headers.
	if phnum > 0 {
		switch {
		case phentsize < minPh:
			f.Anomaly("bad-phentsize", shentOff-4, "e_phentsize %d", phentsize)
		case !obj.Fits(p.size, phoff, phnum*phentsize):
			f.Anomaly("program-headers-past-eof", ehsize-24, "e_phoff %#x, %d entries", phoff, phnum)
			if size := obj.U64(p.size); phoff < size {
				p.segments(phoff, (size-phoff)/phentsize, phentsize, &end)
			}
		default:
			p.segments(phoff, phnum, phentsize, &end)
			f.AddRegion("header", "program headers", obj.I64(phoff), obj.I64(phnum*phentsize))
		}
	}

	// Section headers; e_shnum 0 with a table means the count is in
	// section 0's sh_size (and SHN_XINDEX means e_shstrndx is in sh_link).
	if shoff != 0 && shentsize >= minSh && shnum == 0 && obj.Fits(p.size, shoff, shentsize) {
		h := data[shoff:]
		link := 24
		if p.is64 {
			shnum, link = o.Uint64(h[32:]), 40
		} else {
			shnum = uint64(o.Uint32(h[20:]))
		}
		if shstrndx == 0xffff { // SHN_XINDEX
			shstrndx = uint64(o.Uint32(h[link:]))
		}
	}
	if shoff != 0 && shnum > 0 {
		switch {
		case shentsize < minSh:
			f.Anomaly("bad-shentsize", shentOff, "e_shentsize %d", shentsize)
		case shnum > obj.U64(p.size)/minSh || !obj.Fits(p.size, shoff, shnum*shentsize):
			f.Anomaly("section-headers-past-eof", ehsize-12, "e_shoff %#x, %d entries", shoff, shnum)
			if size := obj.U64(p.size); shoff < size {
				p.sections(shoff, (size-shoff)/shentsize, shentsize, shstrndx, &end)
			}
		default:
			p.sections(shoff, shnum, shentsize, shstrndx, &end)
			f.AddRegion("header", "section headers", obj.I64(shoff), obj.I64(shnum*shentsize))
		}
	}

	// VA -> offset: PT_LOAD segments, else allocated sections (ET_REL).
	if len(f.Mappings) == 0 && p.etype != etRel {
		for _, s := range p.secs {
			if s.Addr != 0 && s.Size > 0 {
				f.Mappings = append(f.Mappings, obj.Mapping{Addr: s.Addr, Offset: s.Offset, Size: s.Size})
			}
		}
	}
	for _, m := range f.Mappings {
		if f.ImageBase == 0 || m.Addr < f.ImageBase {
			f.ImageBase = m.Addr
		}
	}
	f.SealSpace()

	f.Add("sb.elf.type", enumName(typeNames, int64(p.etype)), "elf.type", obj.L(16, 2, "e_type"))
	f.Add("sb.elf.machine", enumName(machineNames, int64(machine)), "elf.machine", obj.L(18, 2, "e_machine"))
	f.Add("sb.elf.osabi", enumName(osAbiNames, int64(data[7])), "elf.osabi", obj.L(7, 1, "EI_OSABI"))
	if entry != 0 {
		entryField := obj.L(24, int64(f.Bits/8), "e_entry")
		if off, ok := f.Space().VAToOffset(entry); ok {
			f.EntryOffset = off
			f.Add("sb.elf.entry_point", strconv.FormatInt(off, 10), "elf.entry_point", entryField, obj.L(off, 1, "entry"))
		} else if p.etype != etRel {
			f.Anomaly("entry-point-unmapped", 24, "e_entry %#x", entry)
		}
	}

	p.symbols()
	p.dynamic()

	if end < p.size {
		n := p.size - end
		f.Add("sb.elf.overlay.offset", strconv.FormatInt(end, 10), "", obj.L(end, n, "overlay"))
		f.Add("sb.elf.overlay.size", strconv.FormatInt(n, 10), "", obj.L(end, n, "overlay"))
		f.AddRegion("overlay", "overlay", end, n)
	}
	f.AddAnomalyFeatures("sb.elf.anomaly", 0, p.size)
	return f
}

func (p *parser) segments(off, n, entsize uint64, end *int64) {
	f, o := p.f, p.order
	*end = max(*end, obj.I64(off+n*entsize))
	for i := range n {
		at := off + i*entsize
		h := p.data[at:]
		typ := o.Uint32(h)
		var foff, vaddr, filesz, memsz uint64
		if p.is64 {
			foff, vaddr, filesz, memsz = o.Uint64(h[8:]), o.Uint64(h[16:]), o.Uint64(h[32:]), o.Uint64(h[40:])
		} else {
			foff, vaddr, filesz, memsz = uint64(o.Uint32(h[4:])), uint64(o.Uint32(h[8:])), uint64(o.Uint32(h[16:])), uint64(o.Uint32(h[20:]))
		}
		f.Add("sb.elf.segments.type", enumName(segmentTypeNames, int64(typ)), "elf.segments.type", obj.L(obj.I64(at), obj.I64(entsize), "program header"))
		if filesz == 0 {
			continue
		}
		if !obj.Fits(p.size, foff, filesz) {
			f.Anomaly("segment-past-eof", obj.I64(at), "type %#x: %#x+%#x, file %#x", typ, foff, filesz, p.size)
			continue
		}
		*end = max(*end, obj.I64(foff+filesz))
		switch typ {
		case ptLoad:
			f.Mappings = append(f.Mappings, obj.Mapping{Addr: vaddr, Offset: obj.I64(foff), Size: obj.I64(min(filesz, memsz)), MemSize: memsz})
		case ptInterp:
			s, _ := obj.CString(p.data[:foff+filesz], foff, maxNameLen)
			if s != "" {
				f.Add("sb.elf.interpreter", s, "", obj.L(obj.I64(foff), int64(len(s)), "PT_INTERP"))
			}
		case ptDynamic:
			p.dynOff, p.dynSize = obj.I64(foff), obj.I64(filesz)
		}
	}
}

func (p *parser) sections(off, n, entsize, shstrndx uint64, end *int64) {
	f, o := p.f, p.order
	*end = max(*end, obj.I64(off+n*entsize))
	if shstrndx != 0 && shstrndx >= n {
		f.Anomaly("shstrndx-out-of-range", 0, "e_shstrndx %d of %d sections", shstrndx, n)
		shstrndx = 0
	}
	for i := range n {
		at := off + i*entsize
		h := p.data[at:]
		s := section{hdr: obj.I64(at), name: o.Uint32(h)}
		s.Type = o.Uint32(h[4:])
		if p.is64 {
			s.Flags, s.Addr = o.Uint64(h[8:]), o.Uint64(h[16:])
			s.Offset, s.rawSize = obj.I64(o.Uint64(h[24:])), o.Uint64(h[32:])
			s.link, s.info, s.entsize = o.Uint32(h[40:]), o.Uint32(h[44:]), o.Uint64(h[56:])
		} else {
			s.Flags, s.Addr = uint64(o.Uint32(h[8:])), uint64(o.Uint32(h[12:]))
			s.Offset, s.rawSize = int64(o.Uint32(h[16:])), uint64(o.Uint32(h[20:]))
			s.link, s.info, s.entsize = o.Uint32(h[24:]), o.Uint32(h[28:]), uint64(o.Uint32(h[36:]))
		}
		s.VSize = s.rawSize
		s.Link, s.EntSize = s.link, s.entsize
		if s.Type != shtNull && s.Type != shtNobits && s.rawSize > 0 {
			if !obj.Fits(p.size, obj.U64(s.Offset), s.rawSize) {
				f.Anomaly("section-past-eof", obj.I64(at), "section %d: %#x+%#x, file %#x", i, s.Offset, s.rawSize, p.size)
				s.Size = max(0, p.size-s.Offset)
			} else {
				s.Size = obj.I64(s.rawSize)
				*end = max(*end, s.Offset+s.Size)
			}
		}
		p.secs = append(p.secs, s)
	}
	var strtab []byte
	if shstrndx != 0 {
		ss := p.secs[shstrndx]
		strtab = p.bytes(ss)
	}
	for i := range p.secs {
		s := &p.secs[i]
		s.Name, _ = obj.CString(strtab, uint64(s.name), maxNameLen)
		if !f.AddSection(s.Section) {
			break
		}
		if s.Type == shtNull {
			continue
		}
		f.Add("sb.elf.sections.name", s.Name, "elf.sections.name", obj.L(s.hdr, obj.I64(entsize), "section header"), obj.L(s.Offset, s.Size, "data"))
		if s.Size > 0 {
			if h := f.MD5(p.data[s.Offset:s.Offset+s.Size], obj.Range{Offset: s.Offset, Length: s.Size}); h != "" {
				f.Add("sb.elf.sections.md5", h, "", obj.L(s.Offset, s.Size, s.Name))
			}
			f.AddRegion("section", s.Name, s.Offset, s.Size)
		}
	}
}

// sectionData returns section i's bytes, or nil when i is not a section.
func (p *parser) sectionData(i uint32) []byte {
	if int(i) >= len(p.secs) {
		return nil
	}
	return p.bytes(p.secs[i])
}

// bytes returns a section's raw data. A section with no bytes in the file
// may still carry a huge sh_offset, so it is never sliced.
func (p *parser) bytes(s section) []byte {
	if s.Size <= 0 {
		return nil
	}
	return p.data[s.Offset : s.Offset+s.Size]
}

// symbols reads SHT_SYMTAB and SHT_DYNSYM: sb.elf.symtab.name and
// sb.elf.dynsym.name (spans on the entry and, for a defined symbol that
// maps, its bytes), and sb.elf.stripped.
func (p *parser) symbols() {
	f, o := p.f, p.order
	entsize := uint64(16)
	if p.is64 {
		entsize = 24
	}
	stripped := true
	seen := map[obj.Range]bool{} // a table many section headers name is read once
	for _, s := range p.secs {
		if s.Type != shtSymtab && s.Type != shtDynsym {
			continue
		}
		if r := (obj.Range{Offset: s.Offset, Length: s.Size}); seen[r] {
			f.Anomaly("symbol-table-repeated", s.hdr, "a second section names the table at %#x+%#x", s.Offset, s.Size)
			continue
		} else {
			seen[r] = true
		}
		table, mirror := "symtab", "elf.symtab.name"
		if s.Type == shtDynsym {
			table, mirror = "dynsym", "elf.dynsym.name"
		} else {
			stripped = false
		}
		if s.entsize != 0 && s.entsize != entsize {
			f.Anomaly("bad-symbol-entsize", s.hdr, "%s sh_entsize %d", table, s.entsize)
			continue
		}
		strtab := p.sectionData(s.link)
		if strtab == nil || p.secs[s.link].Type != shtStrtab {
			f.Anomaly("symbol-strtab-invalid", s.hdr, "%s sh_link %d", table, s.link)
			continue
		}
		path := "sb.elf." + table + ".name"
		n, nfeat := uint64(s.Size)/entsize, 0 //nolint:gosec // Size >= 0
		for i := uint64(1); i < n; i++ {
			at := s.Offset + obj.I64(i*entsize)
			e := p.data[at:]
			var value, size uint64
			var shndx uint16
			var info byte
			if p.is64 {
				info, shndx, value, size = e[4], o.Uint16(e[6:]), o.Uint64(e[8:]), o.Uint64(e[16:])
			} else {
				value, size, info, shndx = uint64(o.Uint32(e[4:])), uint64(o.Uint32(e[8:])), e[12], o.Uint16(e[14:])
			}
			name, _ := obj.CString(strtab, uint64(o.Uint32(e)), maxNameLen)
			if name == "" {
				continue
			}
			sym := obj.Symbol{Kind: obj.SymDefined, Name: name, Addr: value, Offset: -1, Size: obj.I64(size),
				Entry: obj.Range{Offset: at, Length: obj.I64(entsize)}, Code: isCode(info)}
			code := obj.Loc{}
			if shndx == 0 {
				sym.Kind = obj.SymImport
			} else if p.etype != etRel && value != 0 {
				if off, ok := f.Space().VAToOffset(value); ok {
					sym.Offset = off
					code = obj.L(off, min(max(obj.I64(size), 1), p.size-off), "symbol")
				}
			}
			if !f.AddSymbol(sym) {
				return
			}
			switch {
			case nfeat < obj.MaxFeatures:
				f.Add(path, name, mirror, obj.L(at, obj.I64(entsize), table+" entry"), code)
			case nfeat == obj.MaxFeatures:
				f.Capped = append(f.Capped, path)
			}
			nfeat++
		}
	}
	f.Add("sb.elf.stripped", strconv.FormatBool(stripped), "")
}

// dynamic reads DT_NEEDED and DT_SONAME from the SHT_DYNAMIC section, or
// from PT_DYNAMIC and DT_STRTAB when the section headers are gone.
func (p *parser) dynamic() {
	f := p.f
	var dyn, strtab []byte
	var strtabOff int64
	for _, s := range p.secs {
		if s.Type == shtDynamic {
			dyn = p.bytes(s)
			strtab = p.sectionData(s.link)
			if strtab != nil {
				strtabOff = p.secs[s.link].Offset
			}
			break
		}
	}
	dynOff := int64(-1)
	if dyn == nil && p.dynSize > 0 {
		dyn, dynOff = p.data[p.dynOff:p.dynOff+p.dynSize], p.dynOff
	}
	if dyn == nil {
		return
	}
	ent := 8
	if p.is64 {
		ent = 16
	}
	type ref struct {
		tag uint64
		off uint64
	}
	var refs []ref
	var dtStr, dtStrSz uint64
	for i := 0; i+ent <= len(dyn) && i/ent < maxDynEntries; i += ent {
		tag, val := p.word(dyn[i:]), p.word(dyn[i+ent/2:])
		if tag == dtNull {
			break
		}
		switch tag {
		case dtNeeded, dtSoname:
			refs = append(refs, ref{tag, val})
		case dtStrtab:
			dtStr = val
		case dtStrsz:
			dtStrSz = val
		}
	}
	if strtab == nil && dtStr != 0 {
		if off, ok := f.Space().VAToOffset(dtStr); ok {
			if b, ok := obj.Bytes(p.data, uint64(off), dtStrSz); ok { //nolint:gosec // off >= 0
				strtab, strtabOff = b, off
			}
		}
	}
	if strtab == nil {
		if len(refs) > 0 {
			f.Anomaly("dynamic-strtab-missing", dynOff, "")
		}
		return
	}
	for _, r := range refs {
		s, ok := obj.CString(strtab, r.off, maxNameLen)
		if !ok || s == "" {
			f.Anomaly("dynamic-name-out-of-range", dynOff, "tag %d offset %#x", r.tag, r.off)
			continue
		}
		loc := obj.L(strtabOff+obj.I64(r.off), int64(len(s)), "dynstr")
		if r.tag == dtNeeded {
			f.AddLibrary(s)
			f.Add("sb.elf.needed", s, "", loc)
		} else {
			f.Add("sb.elf.soname", s, "", loc)
		}
	}
}

// isCode reports whether st_info's type is STT_FUNC or STT_GNU_IFUNC.
func isCode(info byte) bool {
	t := info & 0xf
	return t == sttFunc || t == sttGNUIFunc
}

func enumName(names map[int64]string, v int64) string {
	if n, ok := names[v]; ok {
		return n
	}
	return strconv.FormatInt(v, 10)
}
