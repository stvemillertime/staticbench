// Package pe is the native PE32/PE32+ parser: headers, sections, RVA <->
// offset, imports (with imphash), exports, resources, the Rich header,
// overlay and regions, emitted as sb.pe.* features located by file offset.
//
// Parsing is strict. Any structural violation (a table or section past the
// end of the file, an unmapped directory, overlapping section VAs, a
// count the header cannot hold) is an Anomaly, and Parse then returns an
// error wrapping obj.ErrMalformed, together with whatever it could parse.
// Nothing here panics on bad input or executes anything.
package pe

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/format"
	"staticbench/internal/parsers/dotnet"
	"staticbench/internal/parsers/obj"
)

var le = binary.LittleEndian

// Directory indexes.
const (
	dirExport   = 0
	dirImport   = 1
	dirResource = 2
	dirSecurity = 4
	dirCLR      = 14
	numDirs     = 16
)

var dirNames = [numDirs]string{
	"export", "import", "resource", "exception", "security", "basereloc", "debug", "architecture",
	"globalptr", "tls", "load-config", "bound-import", "iat", "delay-import", "clr", "reserved",
}

// Parse parses data as a PE image. It returns a nil File only when the
// headers are unreadable; otherwise err (wrapping obj.ErrMalformed) lists
// the anomalies of a File that is still useful for display. A fault while
// reading a truncated mapping is returned as a *buffer.FaultError.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	var f *obj.File
	gerr := buffer.Guard(func() { f = parse(data, obj.Stop(ctx)); f.Finish() })
	if gerr != nil {
		return nil, gerr
	}
	if f.Format == "" { // headers unreadable
		return nil, &obj.MalformedError{Format: format.PE, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

// parser holds the state of one parse.
type parser struct {
	f      *obj.File
	data   []byte
	size   int64
	is64   bool
	base   uint64
	lfanew int64
	opt    int64 // offset of the optional header
	fixed  int64 // size of its fixed part; data directories follow
	dirs   [numDirs]struct{ rva, size uint32 }
	ndirs  int
	// What YARA-X's RVA map goes by (yarax.go).
	ysecs                []ysec
	fileAlign, sectAlign uint32
	// apart says an RVA the walk in hand read from has another offset in
	// YARA-X's map, or none: what it reads from there on is not what
	// YARA-X holds, and mirrors nothing (mirror). Each walk clears it.
	apart bool
}

func parse(data []byte, stop func() bool) *obj.File {
	p := &parser{f: obj.NewFileStop(int64(len(data)), stop), data: data, size: int64(len(data))}
	f := p.f
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		f.Anomaly("truncated-dos-header", 0, "%d bytes", len(data))
		return f
	}
	lfanew := uint64(le.Uint32(data[0x3c:]))
	if !obj.Fits(p.size, lfanew, 24) {
		f.Anomaly("lfanew-past-eof", 0x3c, "e_lfanew %#x, file %#x", lfanew, len(data))
		return f
	}
	if string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		f.Anomaly("bad-pe-signature", obj.I64(lfanew), "")
		return f
	}
	p.lfanew = obj.I64(lfanew)
	fh := p.lfanew + 4
	machine := le.Uint16(data[fh:])
	nsec := int(le.Uint16(data[fh+2:]))
	timestamp := le.Uint32(data[fh+4:])
	optSize := int64(le.Uint16(data[fh+16:]))
	chars := le.Uint16(data[fh+18:])
	p.opt = fh + 20

	// Optional header: magic plus the fixed fields must be readable.
	if !obj.Fits(p.size, obj.U64(p.opt), 2) || optSize < 2 {
		f.Anomaly("optional-header-truncated", p.opt, "SizeOfOptionalHeader %d", optSize)
		return f
	}
	fixed := int64(96)
	switch magic := le.Uint16(data[p.opt:]); magic {
	case 0x10b:
	case 0x20b:
		p.is64, fixed = true, 112
	default:
		f.Anomaly("bad-optional-magic", p.opt, "%#x", magic)
		return f
	}
	p.fixed = fixed
	if optSize < fixed || !obj.Fits(p.size, obj.U64(p.opt), obj.U64(fixed)) {
		f.Anomaly("optional-header-truncated", p.opt, "SizeOfOptionalHeader %d, need %d", optSize, fixed)
		return f
	}
	if !obj.Fits(p.size, obj.U64(p.opt), obj.U64(optSize)) {
		f.Anomaly("optional-header-past-eof", p.opt, "SizeOfOptionalHeader %d", optSize)
	}

	fi := format.Sniff(data)
	f.Format, f.Arch, f.Endian, f.Bits = format.PE, fi.Arch, "le", 32
	if p.is64 {
		f.Bits = 64
	}
	o := data[p.opt:]
	entryRVA := le.Uint32(o[16:])
	var numRva uint32
	if p.is64 {
		p.base = le.Uint64(o[24:])
		numRva = le.Uint32(o[108:])
	} else {
		p.base = uint64(le.Uint32(o[28:]))
		numRva = le.Uint32(o[92:])
	}
	f.ImageBase = p.base
	sectAlign := le.Uint32(o[32:])
	p.sectAlign, p.fileAlign = sectAlign, le.Uint32(o[36:])
	sizeOfHeaders := int64(le.Uint32(o[60:]))
	subsystem := le.Uint16(o[68:])
	dllChars := le.Uint16(o[70:])

	// Data directories: as many as NumberOfRvaAndSizes says, the optional
	// header holds, and the file contains.
	dirsFit := (optSize - fixed) / 8
	if int64(numRva) > dirsFit {
		f.Anomaly("rva-count-exceeds-optional-header", p.opt+fixed-4, "NumberOfRvaAndSizes %d, room for %d", numRva, dirsFit)
	}
	p.ndirs = int(min(int64(numRva), dirsFit, numDirs))
	for i := range p.ndirs {
		d, ok := obj.Bytes(data, obj.U64(p.opt+fixed+int64(8*i)), 8)
		if !ok {
			p.ndirs = i
			break
		}
		p.dirs[i].rva, p.dirs[i].size = le.Uint32(d), le.Uint32(d[4:])
	}

	if sizeOfHeaders > p.size {
		f.Anomaly("headers-past-eof", p.opt+60, "SizeOfHeaders %#x, file %#x", sizeOfHeaders, p.size)
	}
	p.sections(p.opt+optSize, nsec, sectAlign)
	p.yaraxSections(p.opt+optSize, nsec)
	f.Mappings = append(f.Mappings, obj.Mapping{Addr: p.base, Offset: 0, Size: min(sizeOfHeaders, p.size)})
	f.SealSpace()

	// Header features. Values follow yarax.Tree: enum names, decimal ints.
	f.Add("sb.pe.machine", enumName(machineNames, int64(machine)), "pe.machine", obj.L(fh, 2, "Machine"))
	f.Add("sb.pe.timestamp", strconv.FormatUint(uint64(timestamp), 10), "pe.timestamp", obj.L(fh+4, 4, "TimeDateStamp"))
	f.Add("sb.pe.characteristics", strconv.Itoa(int(chars)), "pe.characteristics", obj.L(fh+18, 2, "Characteristics"))
	magicName := enumName(optionalMagicNames, int64(le.Uint16(o)))
	f.Add("sb.pe.opthdr_magic", magicName, "pe.opthdr_magic", obj.L(p.opt, 2, "Magic"))
	f.Add("sb.pe.linker_version.major", strconv.Itoa(int(o[2])), "pe.linker_version.major", obj.L(p.opt+2, 1, "MajorLinkerVersion"))
	f.Add("sb.pe.linker_version.minor", strconv.Itoa(int(o[3])), "pe.linker_version.minor", obj.L(p.opt+3, 1, "MinorLinkerVersion"))
	if p.is64 {
		f.Add("sb.pe.image_base", strconv.FormatInt(int64(p.base), 10), "pe.image_base", obj.L(p.opt+24, 8, "ImageBase")) //nolint:gosec // wraps like yr
	} else {
		f.Add("sb.pe.image_base", strconv.FormatUint(p.base, 10), "pe.image_base", obj.L(p.opt+28, 4, "ImageBase"))
	}
	f.Add("sb.pe.subsystem", enumName(subsystemNames, int64(subsystem)), "pe.subsystem", obj.L(p.opt+68, 2, "Subsystem"))
	f.Add("sb.pe.dll_characteristics", strconv.Itoa(int(dllChars)), "pe.dll_characteristics", obj.L(p.opt+70, 2, "DllCharacteristics"))

	p.headerFields(fh)

	if entryRVA != 0 {
		// pe.entry_point is the offset YARA-X's RVA map gives (yarax.go):
		// where that is not the file's, each is a row, YARA-X's the mirror.
		f.Entry = p.base + uint64(entryRVA)
		yoff, yok := p.yrva(entryRVA)
		off, ok := f.Space().VAToOffset(f.Entry)
		if ok {
			f.EntryOffset = off
			mirror := ""
			if yok && yoff == off {
				mirror = "pe.entry_point"
			}
			f.Add("sb.pe.entry_point", strconv.FormatInt(off, 10), mirror,
				obj.L(p.opt+16, 4, "AddressOfEntryPoint"), obj.L(off, 1, "entry"))
		} else {
			f.Anomaly("entry-point-unmapped", p.opt+16, "RVA %#x", entryRVA)
		}
		if yok && !(ok && yoff == off) {
			entry := obj.Loc{}
			if yoff < p.size {
				entry = obj.L(yoff, 1, "entry")
			}
			f.Add("sb.pe.entry_point", strconv.FormatInt(yoff, 10), "pe.entry_point",
				obj.L(p.opt+16, 4, "AddressOfEntryPoint"), entry)
		}
	}

	p.directories()
	p.imports()
	p.delayedImports()
	p.exports()
	p.resources()
	p.pdbPath()
	p.rich()
	p.overlay()
	if p.ndirs <= dirCLR {
		// The CLR directory is read where it would be even when
		// NumberOfRvaAndSizes stops short of it: the runtime does, and so
		// does YARA-X (get_dir_entry_data), and protectors lower the count
		// to hide the metadata from readers that trust it.
		if d, ok := obj.Bytes(data, obj.U64(p.opt+fixed+8*dirCLR), 8); ok && le.Uint32(d) != 0 && le.Uint32(d[4:]) != 0 {
			if _, mapped := f.Space().RVAToOffset(uint64(le.Uint32(d))); mapped {
				p.dirs[dirCLR].rva, p.dirs[dirCLR].size = le.Uint32(d), le.Uint32(d[4:])
				f.Anomaly("clr-directory-past-rva-count", p.opt+fixed+8*dirCLR, "NumberOfRvaAndSizes %d, a CLR header at RVA %#x", numRva, le.Uint32(d))
			}
		}
	}
	if d := p.dirs[dirCLR]; d.rva != 0 && d.size != 0 {
		f.CLR = true
		dotnet.Parse(f, data, d.rva, d.size)
	}
	f.AddRegion("header", "headers", 0, min(sizeOfHeaders, p.size))
	f.AddAnomalyFeatures("sb.pe.anomaly", 0, p.size)
	return f
}

// sections reads the section table at off and checks raw bounds and VA
// overlap.
func (p *parser) sections(off int64, n int, sectAlign uint32) {
	f := p.f
	if !obj.Fits(p.size, obj.U64(off), obj.U64(int64(n))*40) {
		fit := 0
		if off < p.size {
			fit = int((p.size - off) / 40)
		}
		f.Anomaly("section-table-past-eof", off, "%d sections, %d fit", n, fit)
		n = fit
	}
	type ext struct {
		lo, hi uint64
		name   string
		off    int64
	}
	var exts []ext
	for i := range n {
		if p.f.Tick() { // the interrupt
			break
		}
		h := p.data[off+int64(40*i):]
		hoff := off + int64(40*i)
		name := obj.FixedString(h[:8])
		vsize := le.Uint32(h[8:])
		va := le.Uint32(h[12:])
		rawSize := le.Uint32(h[16:])
		rawPtr := le.Uint32(h[20:])
		chars := le.Uint32(h[36:])
		s := obj.Section{Name: name, Addr: p.base + uint64(va), VSize: uint64(vsize), Offset: int64(rawPtr), Flags: uint64(chars)}
		if rawSize > 0 {
			if !obj.Fits(p.size, uint64(rawPtr), uint64(rawSize)) {
				f.Anomaly("section-raw-past-eof", hoff+16, "%s: raw %#x+%#x, file %#x", name, rawPtr, rawSize, p.size)
				s.Size = max(0, min(int64(rawSize), p.size-int64(rawPtr)))
			} else {
				s.Size = int64(rawSize)
			}
		}
		if !f.AddSection(s) {
			break
		}
		if s.Size == 0 && vsize > 0 { // uninitialized: loaded, not in the file
			f.Mappings = append(f.Mappings, obj.Mapping{Addr: s.Addr, MemSize: uint64(vsize)})
		}
		if s.Size > 0 {
			m := s.Size
			if vsize > 0 && int64(vsize) < m {
				m = int64(vsize)
			}
			f.Mappings = append(f.Mappings, obj.Mapping{Addr: s.Addr, Offset: s.Offset, Size: m, MemSize: max(uint64(vsize), uint64(m))})
		}
		// YARA-X's name is the eight bytes without their trailing NULs
		// (parse_section), the parser's stops at the first NUL, as Windows
		// shows it. Where they are not the same text (a NUL inside the
		// name), YARA-X's value is the mirror and the parser's its own row.
		// A section with no name is the parser's row only: an empty value
		// is no evidence of YARA-X's module.
		yname := string(bytes.TrimRight(h[:8], "\x00"))
		mirror, fullMirror := "pe.sections.name", "pe.sections.full_name"
		if name == "" || name != yname {
			mirror, fullMirror = "", ""
		}
		full := i < fieldSections && !strings.HasPrefix(name, "/") // "/N" is a name in the string table: YARA-X's full_name is that one
		if name != yname {
			f.Add("sb.pe.sections.name", yname, "pe.sections.name", obj.L(hoff, 8, "header"), obj.L(s.Offset, s.Size, "data"))
			if full {
				f.Add("sb.pe.sections.full_name", yname, "pe.sections.full_name", obj.L(hoff, 8, "Name"))
			}
		}
		f.Add("sb.pe.sections.name", name, mirror, obj.L(hoff, 8, "header"), obj.L(s.Offset, s.Size, "data"))
		if i < fieldSections {
			if full {
				f.Add("sb.pe.sections.full_name", name, fullMirror, obj.L(hoff, 8, "Name"))
			}
			p.field("sections.virtual_size", hoff+8, 4, "VirtualSize")
			p.field("sections.raw_data_size", hoff+16, 4, "SizeOfRawData")
			p.field("sections.number_of_relocations", hoff+32, 2, "NumberOfRelocations")
			p.field("sections.number_of_line_numbers", hoff+34, 2, "NumberOfLinenumbers")
			p.field("sections.characteristics", hoff+36, 4, "Characteristics")
		}
		if s.Size > 0 {
			if h := f.MD5(p.data[s.Offset:s.Offset+s.Size], obj.Range{Offset: s.Offset, Length: s.Size}); h != "" {
				f.Add("sb.pe.sections.md5", h, "", obj.L(s.Offset, s.Size, name))
			}
			f.AddRegion("section", name, s.Offset, s.Size)
		}
		span := uint64(max(vsize, rawSize))
		if span == 0 {
			continue
		}
		if sectAlign != 0 && sectAlign&(sectAlign-1) == 0 {
			span = (span + uint64(sectAlign) - 1) &^ (uint64(sectAlign) - 1)
		}
		exts = append(exts, ext{uint64(va), uint64(va) + span, name, hoff})
	}
	// One sweep in address order, not every pair: a table of 65,535
	// sections over one range was 2 billion comparisons.
	// Each section that starts inside an earlier one is reported once,
	// against the one that reaches furthest.
	slices.SortStableFunc(exts, func(a, b ext) int { return cmp.Compare(a.lo, b.lo) })
	for i := 1; i < len(exts) && len(f.Anomalies) <= obj.MaxAnomalies; i++ {
		if cover := exts[i-1]; exts[i].lo < cover.hi {
			b := exts[i]
			f.Anomaly("overlapping-sections", b.off+12, "%s and %s", cover.name, b.name)
			if cover.hi > b.hi {
				exts[i] = cover // the next is checked against the one reaching furthest
			}
		}
	}
}

// fieldSections is how many sections have their header's other fields
// located (sections.virtual_size, .characteristics…): the 96 the Windows
// loader takes. A file made of 65,535 section headers would cost six
// more features each for rows nobody reads.
const fieldSections = 96

// field records the little-endian integer of n bytes at off as
// sb.pe.<path>, mirroring pe.<path>: a header field YARA-X reports, at
// its bytes, so its row jumps there as the others do.
// The value is YARA-X's: a decimal int64.
func (p *parser) field(path string, off, n int64, label string) {
	p.fieldMirror(path, off, n, label, true)
}

// fieldMirror is field, with no mirror when YARA-X does not hold the
// value: the row is then the parser's own.
func (p *parser) fieldMirror(path string, off, n int64, label string, mirror bool) {
	b, ok := obj.Bytes(p.data, obj.U64(off), obj.U64(n))
	if !ok {
		return
	}
	var v uint64
	switch n {
	case 1:
		v = uint64(b[0])
	case 2:
		v = uint64(le.Uint16(b))
	case 4:
		v = uint64(le.Uint32(b))
	case 8:
		v = le.Uint64(b)
	}
	m := ""
	if mirror {
		m = "pe." + path
	}
	p.f.Add("sb.pe."+path, strconv.FormatInt(int64(v), 10), m, obj.L(off, n, label)) //nolint:gosec // wraps like yr
}

// headerFields are the COFF and optional header fields that have no
// feature of their own above. fh is the COFF header's offset.
func (p *parser) headerFields(fh int64) {
	o := p.opt
	p.field("number_of_sections", fh+2, 2, "NumberOfSections")
	p.field("number_of_symbols", fh+12, 4, "NumberOfSymbols")
	p.field("size_of_optional_header", fh+16, 2, "SizeOfOptionalHeader")
	p.field("size_of_code", o+4, 4, "SizeOfCode")
	p.field("size_of_initialized_data", o+8, 4, "SizeOfInitializedData")
	p.field("size_of_uninitialized_data", o+12, 4, "SizeOfUninitializedData")
	p.field("entry_point_raw", o+16, 4, "AddressOfEntryPoint")
	p.field("base_of_code", o+20, 4, "BaseOfCode")
	if !p.is64 {
		p.field("base_of_data", o+24, 4, "BaseOfData")
	}
	p.field("section_alignment", o+32, 4, "SectionAlignment")
	p.field("file_alignment", o+36, 4, "FileAlignment")
	p.field("os_version.major", o+40, 2, "MajorOperatingSystemVersion")
	p.field("os_version.minor", o+42, 2, "MinorOperatingSystemVersion")
	p.field("image_version.major", o+44, 2, "MajorImageVersion")
	p.field("image_version.minor", o+46, 2, "MinorImageVersion")
	p.field("subsystem_version.major", o+48, 2, "MajorSubsystemVersion")
	p.field("subsystem_version.minor", o+50, 2, "MinorSubsystemVersion")
	p.field("win32_version_value", o+52, 4, "Win32VersionValue")
	p.field("size_of_image", o+56, 4, "SizeOfImage")
	p.field("size_of_headers", o+60, 4, "SizeOfHeaders")
	p.field("checksum", o+64, 4, "CheckSum")
	if p.is64 {
		p.field("size_of_stack_reserve", o+72, 8, "SizeOfStackReserve")
		p.field("size_of_stack_commit", o+80, 8, "SizeOfStackCommit")
		p.field("size_of_heap_reserve", o+88, 8, "SizeOfHeapReserve")
		p.field("size_of_heap_commit", o+96, 8, "SizeOfHeapCommit")
		p.field("loader_flags", o+104, 4, "LoaderFlags")
		p.field("number_of_rva_and_sizes", o+108, 4, "NumberOfRvaAndSizes")
	} else {
		p.field("size_of_stack_reserve", o+72, 4, "SizeOfStackReserve")
		p.field("size_of_stack_commit", o+76, 4, "SizeOfStackCommit")
		p.field("size_of_heap_reserve", o+80, 4, "SizeOfHeapReserve")
		p.field("size_of_heap_commit", o+84, 4, "SizeOfHeapCommit")
		p.field("loader_flags", o+88, 4, "LoaderFlags")
		p.field("number_of_rva_and_sizes", o+92, 4, "NumberOfRvaAndSizes")
	}
	for i := range p.ndirs {
		p.field("data_directories.size", o+p.fixed+int64(8*i)+4, 4, dirNames[i]+" Size")
	}
}

// directories checks that every present data directory is mapped.
func (p *parser) directories() {
	for i := range p.ndirs {
		d := p.dirs[i]
		if d.rva == 0 || d.size == 0 {
			continue
		}
		at := p.opt + p.fixed + int64(8*i)
		if i == dirSecurity { // a file offset, not an RVA
			if !obj.Fits(p.size, uint64(d.rva), uint64(d.size)) {
				p.f.Anomaly("security-directory-past-eof", at, "%#x+%#x", d.rva, d.size)
				continue
			}
			p.f.AddRegion("cert", "security directory", int64(d.rva), int64(d.size))
			continue
		}
		if _, ok := p.rva(d.rva); !ok {
			p.f.Anomaly(dirNames[i]+"-directory-unmapped", at, "RVA %#x", d.rva)
			p.dirs[i] = struct{ rva, size uint32 }{} // not parsed further
		}
	}
}

// rva maps an RVA to a file offset.
func (p *parser) rva(rva uint32) (int64, bool) {
	off, ok := p.f.Space().RVAToOffset(uint64(rva))
	if ok && !p.apart {
		if yoff, yok := p.yrva(rva); !yok || yoff != off {
			p.apart = true
		}
	}
	return off, ok
}

// mirror is path while the walk in hand has read only bytes YARA-X reads
// too (apart), and no mirror after: the row is then the parser's own.
func (p *parser) mirror(path string) string {
	if p.apart {
		return ""
	}
	return path
}

// read returns n bytes at rva when they are all in the file.
func (p *parser) read(rva uint32, n int) ([]byte, int64, bool) {
	off, ok := p.rva(rva)
	if !ok {
		return nil, -1, false
	}
	b, ok := obj.Bytes(p.data, obj.U64(off), obj.U64(int64(n)))
	return b, off, ok
}

// cstring reads a NUL-terminated string of at most maxNameLen bytes at rva.
func (p *parser) cstring(rva uint32) (string, int64, bool) {
	off, ok := p.rva(rva)
	if !ok {
		return "", -1, false
	}
	s, ok := obj.CString(p.data, obj.U64(off), maxNameLen)
	return s, off, ok
}

// overlay is everything after the furthest section raw data. YARA-X's
// is after the furthest end the first 96 section headers state, in the
// file or not (f50a2f3d…: headers overwritten with text, an end past the
// file, and so no overlay): the mirrors are of that one.
func (p *parser) overlay() {
	var end, yend int64
	for _, s := range p.f.Sections {
		if s.Size > 0 {
			end = max(end, s.Offset+s.Size)
		}
	}
	for _, s := range p.ysecs {
		yend = max(yend, int64(s.rawPtr)+int64(s.rawSize))
	}
	if len(p.ysecs) > 0 && yend < p.size && yend != end {
		n := p.size - yend
		p.f.Add("sb.pe.overlay.offset", strconv.FormatInt(yend, 10), "pe.overlay.offset", obj.L(yend, n, "overlay"))
		p.f.Add("sb.pe.overlay.size", strconv.FormatInt(n, 10), "pe.overlay.size", obj.L(yend, n, "overlay"))
	}
	if end == 0 || end >= p.size {
		return
	}
	n := p.size - end
	offM, sizeM := "pe.overlay.offset", "pe.overlay.size"
	if yend != end {
		offM, sizeM = "", ""
	}
	p.f.Add("sb.pe.overlay.offset", strconv.FormatInt(end, 10), offM, obj.L(end, n, "overlay"))
	p.f.Add("sb.pe.overlay.size", strconv.FormatInt(n, 10), sizeM, obj.L(end, n, "overlay"))
	p.f.AddRegion("overlay", "overlay", end, n)
}

// enumName is the YARA-X enum name for v, or v in decimal when the enum has
// no name for it (yarax.Tree then carries the int64).
func enumName(names map[int64]string, v int64) string {
	if n, ok := names[v]; ok {
		return n
	}
	return strconv.FormatInt(v, 10)
}

func ordName(ord uint32) string { return fmt.Sprintf("ord%d", ord) }
