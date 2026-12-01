// Package macho is the native Mach-O parser: thin 32/64-bit files in
// either byte order and fat/universal binaries (fat32 and fat64) with every
// slice parsed. It reads the header, load commands, segments and sections,
// VA <-> offset through the segments, the entry point (LC_MAIN or
// LC_UNIXTHREAD), dylibs, the symbol table, the code-signature blob's
// location, overlay and regions, and emits sb.macho.* features located by
// file offset in the whole buffer (so a fat slice's spans are absolute).
//
// Parsing is strict: commands or tables past their bounds, a bad cmdsize,
// overlapping or duplicate fat slices are Anomalies, and Parse then returns
// an error wrapping obj.ErrMalformed together with what it could parse.
// Nothing here panics on bad input or executes anything.
package macho

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"

	"staticbench/internal/buffer"
	"staticbench/internal/format"
	"staticbench/internal/parsers/obj"
)

// Load commands this parser reads.
const (
	lcSegment       = 0x1
	lcSymtab        = 0x2
	lcDysymtab      = 0xb
	lcUnixThread    = 0x5
	lcLoadDylib     = 0xc
	lcIDDylib       = 0xd
	lcLoadDylinker  = 0xe
	lcSegment64     = 0x19
	lcUUID          = 0x1b
	lcCodeSignature = 0x1d
	lcLazyLoadDylib = 0x20
	lcLoadWeakDylib = 0x80000018
	lcReexportDylib = 0x8000001f
	lcLoadUpwardDyl = 0x80000023
	lcMain          = 0x80000028
	cpuX86          = 7
	cpuX86_64       = 0x01000007
	cpuARM          = 12
	cpuARM64        = 0x0100000c
	maxNameLen      = 1024
	maxFatSlices    = 4096
	sectionTypeMask = 0xff
	nStab           = 0xe0
	nTypeMask       = 0x0e
	nExt            = 0x01
	nUndf           = 0x0
	nSect           = 0xe
	// Section types with indirect symbols.
	sNonLazyPtrs   = 0x6
	sLazyPtrs      = 0x7
	sSymbolStubs   = 0x8
	sLazyDylibPtrs = 0x10
	indirectLocal  = 0x80000000
	indirectAbs    = 0x40000000
	maxIndirect    = 1 << 16
	maxIndexedSyms = 1 << 20
	maxStubSize    = 64
)

var cmdNames = map[uint32]string{
	0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG", 0x4: "LC_THREAD", 0x5: "LC_UNIXTHREAD",
	0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB", 0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xa: "LC_PREPAGE",
	0xb: "LC_DYSYMTAB", 0xc: "LC_LOAD_DYLIB", 0xd: "LC_ID_DYLIB", 0xe: "LC_LOAD_DYLINKER",
	0xf: "LC_ID_DYLINKER", 0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES", 0x12: "LC_SUB_FRAMEWORK",
	0x13: "LC_SUB_UMBRELLA", 0x14: "LC_SUB_CLIENT", 0x15: "LC_SUB_LIBRARY", 0x16: "LC_TWOLEVEL_HINTS",
	0x17: "LC_PREBIND_CKSUM", 0x19: "LC_SEGMENT_64", 0x1a: "LC_ROUTINES_64", 0x1b: "LC_UUID",
	0x1d: "LC_CODE_SIGNATURE", 0x1e: "LC_SEGMENT_SPLIT_INFO", 0x20: "LC_LAZY_LOAD_DYLIB",
	0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX",
	0x25: "LC_VERSION_MIN_IPHONEOS", 0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT",
	0x29: "LC_DATA_IN_CODE", 0x2a: "LC_SOURCE_VERSION", 0x2b: "LC_DYLIB_CODE_SIGN_DRS",
	0x2c: "LC_ENCRYPTION_INFO_64", 0x2d: "LC_LINKER_OPTION", 0x2e: "LC_LINKER_OPTIMIZATION_HINT",
	0x2f: "LC_VERSION_MIN_TVOS", 0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION",
	0x80000018: "LC_LOAD_WEAK_DYLIB", 0x8000001c: "LC_RPATH", 0x8000001f: "LC_REEXPORT_DYLIB",
	0x80000022: "LC_DYLD_INFO_ONLY", 0x80000023: "LC_LOAD_UPWARD_DYLIB", 0x80000028: "LC_MAIN",
	0x80000033: "LC_DYLD_EXPORTS_TRIE", 0x80000034: "LC_DYLD_CHAINED_FIXUPS",
}

// Parse parses data as a thin or fat Mach-O. It returns a nil File only
// when the header is unreadable; otherwise err (wrapping obj.ErrMalformed)
// lists the anomalies of a File still useful for display. A fault while
// reading a truncated mapping is returned as a *buffer.FaultError.
func Parse(data []byte) (*obj.File, error) { return ParseCtx(context.Background(), data) }

// ParseCtx is Parse that stops when ctx ends: the File
// holds what was read by then and is marked Capped "deadline".
func ParseCtx(ctx context.Context, data []byte) (*obj.File, error) {
	stop := obj.Stop(ctx)
	var f *obj.File
	if gerr := buffer.Guard(func() {
		if len(data) >= 4 {
			switch binary.BigEndian.Uint32(data) {
			case 0xcafebabe, 0xcafebabf:
				f = parseFat(data, stop)
				return
			}
		}
		f = parseThin(data, 0, int64(len(data)), "macho.", stop)
	}); gerr != nil {
		return nil, gerr
	}
	f.Finish()
	if f.Format == "" {
		fm := format.MachO
		if len(data) >= 4 && binary.BigEndian.Uint32(data)&^1 == 0xcafebabe {
			fm = format.MachOFat
		}
		return nil, &obj.MalformedError{Format: fm, Anomalies: f.Anomalies}
	}
	return f, f.Err()
}

type parser struct {
	f      *obj.File
	d      []byte // the slice's bytes
	base   int64  // offset of d in the whole buffer
	n      int64  // len(d)
	is64   bool
	order  binary.ByteOrder
	cpu    uint32
	mirror string // "macho." or "macho.file."
	end    int64  // furthest byte claimed, slice-relative
	dylibs []string
	// syms are the first LC_SYMTAB's entries by index (name, library),
	// for the indirect symbol table.
	syms []indSym
	// symtabs are the tables read, so one that many LC_SYMTAB commands
	// name is read once; nImp and nExp count imports and exports over
	// all of them, for the MaxFeatures caps.
	symtabs    map[[3]uint64]bool
	nImp, nExp int
}

type indSym struct{ name, lib string }

// abs converts a slice-relative offset to a buffer offset.
func (p *parser) abs(off int64) int64 { return p.base + off }

// loc is a span at a slice-relative offset.
func (p *parser) loc(off, n int64, label string) obj.Loc { return obj.L(p.base+off, n, label) }

func parseThin(data []byte, base, n int64, mirror string, stop func() bool) *obj.File {
	d := data[base : base+n]
	p := &parser{f: obj.NewFileStop(n, stop), d: d, base: base, n: n, mirror: mirror}
	f := p.f
	if n < 28 {
		f.Anomaly("truncated-macho-header", base, "%d bytes", n)
		return f
	}
	switch {
	case binary.LittleEndian.Uint32(d)&^1 == 0xfeedface:
		p.order = binary.LittleEndian
	case binary.BigEndian.Uint32(d)&^1 == 0xfeedface:
		p.order = binary.BigEndian
	default:
		f.Anomaly("bad-macho-magic", base, "%#x", binary.BigEndian.Uint32(d))
		return f
	}
	o := p.order
	p.is64 = o.Uint32(d)&1 == 1
	hdr := int64(28)
	if p.is64 {
		hdr = 32
	}
	if n < hdr {
		f.Anomaly("truncated-macho-header", base, "%d bytes, need %d", n, hdr)
		return f
	}
	p.cpu = o.Uint32(d[4:])
	subcpu, ftype := o.Uint32(d[8:]), o.Uint32(d[12:])
	ncmds, sizeofcmds, flags := uint64(o.Uint32(d[16:])), uint64(o.Uint32(d[20:])), o.Uint32(d[24:])

	fi := format.Sniff(d)
	f.Format, f.Arch, f.Endian, f.Bits = format.MachO, fi.Arch, fi.Endian, 32
	if p.is64 {
		f.Bits = 64
	}
	f.AddRegion("header", "Mach-O header and load commands", base, min(hdr+obj.I64(sizeofcmds), n))
	p.end = hdr

	cmdEnd := hdr + obj.I64(sizeofcmds)
	if !obj.Fits(n, uint64(hdr), sizeofcmds) {
		f.Anomaly("load-commands-past-eof", p.abs(20), "sizeofcmds %#x, slice %#x", sizeofcmds, n)
		cmdEnd = n
	}
	p.end = max(p.end, cmdEnd)
	if ncmds*8 > sizeofcmds {
		f.Anomaly("ncmds-exceeds-sizeofcmds", p.abs(16), "ncmds %d, sizeofcmds %d", ncmds, sizeofcmds)
	}

	f.Add("sb.macho.cputype", strconv.FormatUint(uint64(p.cpu), 10), p.mirror+"cputype", p.loc(4, 4, "cputype"))
	f.Add("sb.macho.cpusubtype", strconv.FormatUint(uint64(subcpu), 10), p.mirror+"cpusubtype", p.loc(8, 4, "cpusubtype"))
	f.Add("sb.macho.filetype", strconv.FormatUint(uint64(ftype), 10), p.mirror+"filetype", p.loc(12, 4, "filetype"))
	f.Add("sb.macho.flags", strconv.FormatUint(uint64(flags), 10), p.mirror+"flags", p.loc(24, 4, "flags"))

	type symtabCmd struct {
		at int64
		c  []byte
	}
	var symtabs, dysymtabs []symtabCmd
	var entryOff int64 = -1 // slice-relative, from LC_MAIN
	var entryVA uint64      // from LC_UNIXTHREAD
	var entryField obj.Loc
	cur := hdr
	for i := uint64(0); i < ncmds; i++ {
		if cur+8 > cmdEnd {
			f.Anomaly("load-commands-truncated", p.abs(cur), "command %d of %d", i, ncmds)
			break
		}
		cmd, size := o.Uint32(d[cur:]), int64(o.Uint32(d[cur+4:]))
		if size < 8 || size%4 != 0 {
			f.Anomaly("bad-cmdsize", p.abs(cur+4), "command %d: cmdsize %d", i, size)
			break
		}
		if size > cmdEnd-cur {
			f.Anomaly("load-command-past-end", p.abs(cur), "command %d: cmdsize %d", i, size)
			break
		}
		c := d[cur : cur+size]
		f.Add("sb.macho.load_commands", cmdName(cmd), "", p.loc(cur, size, "load command"))
		switch cmd {
		case lcSegment, lcSegment64:
			p.segment(cur, c, cmd == lcSegment64)
		case lcMain:
			if len(c) >= 24 {
				e := obj.I64(o.Uint64(c[8:]))
				if e >= n {
					f.Anomaly("entry-point-past-eof", p.abs(cur+8), "entryoff %#x", e)
				} else {
					entryOff, entryField = e, p.loc(cur+8, 8, "entryoff")
				}
			}
		case lcUnixThread:
			if va, at, ok := p.threadPC(c); ok {
				entryVA, entryField = va, p.loc(cur+at, int64(f.Bits/8), "pc")
			}
		case lcLoadDylib, lcLoadWeakDylib, lcReexportDylib, lcLazyLoadDylib, lcLoadUpwardDyl, lcIDDylib:
			name, at, ok := p.lcString(c, 8)
			if !ok {
				f.Anomaly("dylib-name-out-of-range", p.abs(cur+8), "command %d", i)
				break // out of the switch; cur still advances
			}
			l := p.loc(cur+at, int64(len(name)), "name")
			if cmd == lcIDDylib {
				f.Add("sb.macho.id_dylib", name, "", l)
				break
			}
			p.dylibs = append(p.dylibs, name)
			f.AddLibrary(name)
			f.Add("sb.macho.dylibs.name", name, p.mirror+"dylibs.name", l)
		case lcLoadDylinker:
			if name, at, ok := p.lcString(c, 8); ok {
				f.Add("sb.macho.dynamic_linker", name, p.mirror+"dynamic_linker", p.loc(cur+at, int64(len(name)), "name"))
			}
		case lcUUID:
			if len(c) >= 24 {
				u := c[8:24]
				f.Add("sb.macho.uuid", fmt.Sprintf("%X-%X-%X-%X-%X", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), "", p.loc(cur+8, 16, "uuid"))
			}
		case lcSymtab: // after the loop, once every segment is mapped
			symtabs = append(symtabs, symtabCmd{cur, c})
		case lcDysymtab: // after the symbol table
			dysymtabs = append(dysymtabs, symtabCmd{cur, c})
		case lcCodeSignature:
			if len(c) >= 16 {
				off, sz := uint64(o.Uint32(c[8:])), uint64(o.Uint32(c[12:]))
				if !obj.Fits(n, off, sz) {
					f.Anomaly("code-signature-past-eof", p.abs(cur+8), "%#x+%#x", off, sz)
				} else {
					f.AddRegion("cert", "code signature", p.abs(obj.I64(off)), obj.I64(sz))
					p.end = max(p.end, obj.I64(off+sz))
				}
			}
		}
		cur += size
	}

	for _, m := range f.Mappings {
		if f.ImageBase == 0 || m.Addr < f.ImageBase {
			f.ImageBase = m.Addr
		}
	}
	f.SealSpace()
	for _, st := range symtabs {
		p.symtab(st.at, st.c)
	}
	if len(dysymtabs) > 0 {
		p.indirect(dysymtabs[0].at, dysymtabs[0].c)
	}
	switch {
	case entryOff >= 0:
		f.EntryOffset = p.abs(entryOff)
		f.Entry, _ = f.Space().OffsetToVA(f.EntryOffset)
		f.Add("sb.macho.entry_point", strconv.FormatInt(entryOff, 10), p.mirror+"entry_point", entryField, p.loc(entryOff, 1, "entry"))
	case entryVA != 0:
		f.Entry = entryVA
		if off, ok := f.Space().VAToOffset(entryVA); ok {
			f.EntryOffset = off
			f.Add("sb.macho.entry_point", strconv.FormatInt(off-base, 10), p.mirror+"entry_point", entryField, obj.L(off, 1, "entry"))
		} else {
			f.Anomaly("entry-point-unmapped", entryField.Offset, "pc %#x", entryVA)
		}
	}

	if p.end < n {
		f.Add("sb.macho.overlay.offset", strconv.FormatInt(p.end, 10), "", p.loc(p.end, n-p.end, "overlay"))
		f.Add("sb.macho.overlay.size", strconv.FormatInt(n-p.end, 10), "", p.loc(p.end, n-p.end, "overlay"))
		f.AddRegion("overlay", "overlay", p.abs(p.end), n-p.end)
	}
	f.AddAnomalyFeatures("sb.macho.anomaly", 0, int64(len(data)))
	return f
}

func cmdName(cmd uint32) string {
	if n, ok := cmdNames[cmd]; ok {
		return n
	}
	return fmt.Sprintf("LC_%#X", cmd)
}

// segment reads an LC_SEGMENT(_64) at slice offset cur and its sections.
func (p *parser) segment(cur int64, c []byte, is64 bool) {
	f, o := p.f, p.order
	hdr, secSize := int64(56), int64(68)
	if is64 {
		hdr, secSize = 72, 80
	}
	if int64(len(c)) < hdr {
		f.Anomaly("segment-command-truncated", p.abs(cur), "cmdsize %d", len(c))
		return
	}
	segname := obj.FixedString(c[8:24])
	var vmaddr, vmsize, fileoff, filesize uint64
	var nsects uint64
	if is64 {
		vmaddr, vmsize, fileoff, filesize = o.Uint64(c[24:]), o.Uint64(c[32:]), o.Uint64(c[40:]), o.Uint64(c[48:])
		nsects = uint64(o.Uint32(c[64:]))
	} else {
		vmaddr, vmsize, fileoff, filesize = uint64(o.Uint32(c[24:])), uint64(o.Uint32(c[28:])), uint64(o.Uint32(c[32:])), uint64(o.Uint32(c[36:]))
		nsects = uint64(o.Uint32(c[48:]))
	}
	segLoc := p.loc(cur+8, 16, "segname")
	if filesize > 0 {
		if !obj.Fits(p.n, fileoff, filesize) {
			f.Anomaly("segment-past-eof", p.abs(cur), "%s: %#x+%#x, slice %#x", segname, fileoff, filesize, p.n)
		} else {
			f.Mappings = append(f.Mappings, obj.Mapping{Addr: vmaddr, Offset: p.abs(obj.I64(fileoff)), Size: obj.I64(min(filesize, vmsize)), MemSize: vmsize})
			p.end = max(p.end, obj.I64(fileoff+filesize))
		}
	}
	f.Add("sb.macho.segments.segname", segname, p.mirror+"segments.segname", segLoc)
	if room := obj.U64(int64(len(c))-hdr) / obj.U64(secSize); nsects > room {
		f.Anomaly("nsects-exceeds-cmdsize", p.abs(cur), "%s: nsects %d, room for %d", segname, nsects, room)
		nsects = room
	}
	for i := range nsects {
		at := hdr + obj.I64(i)*secSize
		h := c[at:]
		hAbs := cur + at
		s := obj.Section{Name: obj.FixedString(h[:16]), Segment: obj.FixedString(h[16:32])}
		var off uint64
		if is64 {
			s.Addr, s.VSize, off = o.Uint64(h[32:]), o.Uint64(h[40:]), uint64(o.Uint32(h[48:]))
			s.Flags = uint64(o.Uint32(h[64:]))
			s.Link, s.EntSize = o.Uint32(h[68:]), uint64(o.Uint32(h[72:]))
		} else {
			s.Addr, s.VSize, off = uint64(o.Uint32(h[32:])), uint64(o.Uint32(h[36:])), uint64(o.Uint32(h[40:]))
			s.Flags = uint64(o.Uint32(h[56:]))
			s.Link, s.EntSize = o.Uint32(h[60:]), uint64(o.Uint32(h[64:]))
		}
		s.Type = uint32(s.Flags & sectionTypeMask)
		s.Offset = p.abs(obj.I64(off))
		zerofill := s.Type == 0x1 || s.Type == 0xc || s.Type == 0x12
		if !zerofill && s.VSize > 0 {
			if !obj.Fits(p.n, off, s.VSize) {
				f.Anomaly("section-past-eof", p.abs(hAbs), "%s,%s: %#x+%#x, slice %#x", s.Segment, s.Name, off, s.VSize, p.n)
				if obj.I64(off) < p.n {
					s.Size = p.n - obj.I64(off)
				}
			} else {
				s.Size = obj.I64(s.VSize)
				p.end = max(p.end, obj.I64(off)+s.Size)
			}
		}
		if !f.AddSection(s) {
			break
		}
		data := obj.L(s.Offset, s.Size, "data")
		f.Add("sb.macho.segments.sections.sectname", s.Name, p.mirror+"segments.sections.sectname", p.loc(hAbs, 16, "sectname"), data)
		if s.Size > 0 {
			rel := s.Offset - p.base
			if h := f.MD5(p.d[rel:rel+s.Size], obj.Range{Offset: s.Offset, Length: s.Size}); h != "" {
				f.Add("sb.macho.sections.md5", h, "", obj.L(s.Offset, s.Size, s.Segment+","+s.Name))
			}
			f.AddRegion("section", s.Segment+","+s.Name, s.Offset, s.Size)
		}
	}
}

// lcString reads an lc_str (an offset from the command's start) at c[at:].
func (p *parser) lcString(c []byte, at int) (string, int64, bool) {
	if len(c) < at+4 {
		return "", 0, false
	}
	off := uint64(p.order.Uint32(c[at:]))
	if off >= uint64(len(c)) {
		return "", 0, false
	}
	s, _ := obj.CString(c, off, maxNameLen) // a name may fill its command
	return s, obj.I64(off), s != ""
}

// threadPC returns the entry PC of an LC_UNIXTHREAD for the CPUs whose
// thread state layout is known, and its offset in the command.
func (p *parser) threadPC(c []byte) (uint64, int64, bool) {
	if len(c) < 16 {
		return 0, 0, false
	}
	flavor := p.order.Uint32(c[8:])
	var at, size int64
	switch {
	case p.cpu == cpuX86_64 && flavor == 4: // x86_THREAD_STATE64: rip is register 16
		at, size = 16+16*8, 8
	case p.cpu == cpuX86 && flavor == 1: // i386_THREAD_STATE: eip is register 10
		at, size = 16+10*4, 4
	case p.cpu == cpuARM64 && flavor == 6: // ARM_THREAD_STATE64: x0-x28, fp, lr, sp, pc
		at, size = 16+32*8, 8
	case p.cpu == cpuARM && flavor == 1: // ARM_THREAD_STATE: r15
		at, size = 16+15*4, 4
	default:
		return 0, 0, false
	}
	if int64(len(c)) < at+size {
		return 0, 0, false
	}
	if size == 8 {
		return p.order.Uint64(c[at:]), at, true
	}
	return uint64(p.order.Uint32(c[at:])), at, true
}

// symtab reads LC_SYMTAB: undefined externals are imports (sb.macho.imports,
// library from the two-level ordinal), defined externals are exports
// (sb.macho.exports), and every named non-stab entry is a Symbol.
func (p *parser) symtab(cur int64, c []byte) {
	f, o := p.f, p.order
	if len(c) < 24 {
		f.Anomaly("symtab-command-truncated", p.abs(cur), "")
		return
	}
	symoff, nsyms := uint64(o.Uint32(c[8:])), uint64(o.Uint32(c[12:]))
	stroff, strsize := uint64(o.Uint32(c[16:])), uint64(o.Uint32(c[20:]))
	nl := uint64(12)
	if p.is64 {
		nl = 16
	}
	if !obj.Fits(p.n, stroff, strsize) {
		f.Anomaly("string-table-past-eof", p.abs(cur+16), "%#x+%#x", stroff, strsize)
		return
	}
	if !obj.Fits(p.n, symoff, nsyms*nl) {
		f.Anomaly("symbol-table-past-eof", p.abs(cur+8), "%#x, %d symbols", symoff, nsyms)
		return
	}
	if k := [3]uint64{symoff, nsyms, stroff}; p.symtabs[k] {
		f.Anomaly("symbol-table-repeated", p.abs(cur), "a second LC_SYMTAB names the table at %#x", symoff)
		return
	} else {
		if p.symtabs == nil {
			p.symtabs = map[[3]uint64]bool{}
		}
		p.symtabs[k] = true
	}
	p.end = max(p.end, obj.I64(stroff+strsize), obj.I64(symoff+nsyms*nl))
	strtab := p.d[stroff : stroff+strsize]
	first := p.syms == nil
	if first {
		p.syms = make([]indSym, min(nsyms, maxIndexedSyms))
	}
	for i := range nsyms {
		at := obj.I64(symoff + i*nl)
		e := p.d[at:]
		typ := e[4]
		if typ&nStab != 0 {
			continue
		}
		strx := uint64(o.Uint32(e))
		name, _ := obj.CString(strtab, strx, maxNameLen)
		if name == "" {
			continue
		}
		var value uint64
		if p.is64 {
			value = o.Uint64(e[8:])
		} else {
			value = uint64(o.Uint32(e[8:]))
		}
		entry := p.loc(at, obj.I64(nl), "nlist")
		nameLoc := p.loc(obj.I64(stroff+strx), int64(len(name)), "name")
		sym := obj.Symbol{Kind: obj.SymDefined, Name: name, Addr: value, Offset: -1, Entry: entry.Range}
		ext, ntype := typ&nExt != 0, typ&nTypeMask
		switch {
		case ext && ntype == nUndf:
			sym.Kind, sym.Addr = obj.SymImport, 0
			if ord := int(o.Uint16(e[6:]) >> 8); ord >= 1 && ord <= len(p.dylibs) {
				sym.Library = p.dylibs[ord-1]
			}
			if first && i < uint64(len(p.syms)) {
				p.syms[i] = indSym{name, sym.Library}
			}
			if p.nImp < obj.MaxFeatures {
				f.Add("sb.macho.imports", name, p.mirror+"imports", entry, nameLoc)
			} else if p.nImp == obj.MaxFeatures {
				f.Capped = append(f.Capped, "sb.macho.imports")
			}
			p.nImp++
		case ext && ntype == nSect:
			sym.Kind = obj.SymExport
			code := obj.Loc{}
			if off, ok := f.Space().VAToOffset(value); ok {
				sym.Offset, code = off, obj.L(off, 1, "code")
			}
			if p.nExp < obj.MaxFeatures {
				f.Add("sb.macho.exports", name, p.mirror+"exports", entry, nameLoc, code)
			} else if p.nExp == obj.MaxFeatures {
				f.Capped = append(f.Capped, "sb.macho.exports")
			}
			p.nExp++
		case ntype == nSect:
			if off, ok := f.Space().VAToOffset(value); ok {
				sym.Offset = off
			}
		}
		if !f.AddSymbol(sym) {
			return
		}
	}
}

// indirect reads LC_DYSYMTAB's indirect symbol table (at slice offset
// cur) and names the import slots of every pointer section (__got,
// __la_symbol_ptr, __auth_got) and the stubs of every S_SYMBOL_STUBS
// section from it, through each section's reserved1 (first index) and
// reserved2 (stub size). Entries for local or absolute symbols, and for
// symbols that are not imports, are skipped.
func (p *parser) indirect(cur int64, c []byte) {
	f, o := p.f, p.order
	if len(c) < 80 {
		f.Anomaly("dysymtab-command-truncated", p.abs(cur), "cmdsize %d", len(c))
		return
	}
	ioff, n := uint64(o.Uint32(c[56:])), uint64(o.Uint32(c[60:]))
	if n == 0 {
		return
	}
	if !obj.Fits(p.n, ioff, n*4) {
		f.Anomaly("indirect-symbols-past-eof", p.abs(cur+56), "%#x, %d entries", ioff, n)
		return
	}
	p.end = max(p.end, obj.I64(ioff+n*4))
	tab := p.d[ioff : ioff+n*4]
	ptr := uint64(4)
	if p.is64 {
		ptr = 8
	}
	bad := false
	for _, s := range f.Sections {
		var step uint64
		switch s.Type {
		case sNonLazyPtrs, sLazyPtrs, sLazyDylibPtrs:
			step = ptr
		case sSymbolStubs:
			step = s.EntSize
			if step == 0 || step > maxStubSize {
				f.Anomaly("stub-size-invalid", s.Offset, "%s,%s: reserved2 %d", s.Segment, s.Name, step)
				continue
			}
		default:
			continue
		}
		count := s.VSize / step
		for k := uint64(0); k < count; k++ {
			idx := uint64(s.Link) + k
			if idx >= n {
				if !bad {
					f.Anomaly("indirect-index-out-of-range", s.Offset, "%s,%s: index %d of %d", s.Segment, s.Name, idx, n)
					bad = true
				}
				break
			}
			if len(f.Indirect) == maxIndirect {
				f.Capped = append(f.Capped, "macho.indirect")
				return
			}
			sym := uint64(o.Uint32(tab[idx*4:]))
			if sym&(indirectLocal|indirectAbs) != 0 || sym >= uint64(len(p.syms)) || p.syms[sym].name == "" {
				continue
			}
			va := s.Addr + k*step
			off, ok := f.Space().VAToOffset(va)
			if !ok {
				off = -1
			}
			if !f.AddIndirect(obj.IndirectSym{
				VA: va, Offset: off, Size: int(step), Name: p.syms[sym].name, Library: p.syms[sym].lib, Stub: s.Type == sSymbolStubs, //nolint:gosec // step <= 64
			}) {
				return
			}
		}
	}
}

// fat parsing ---------------------------------------------------------------

func parseFat(data []byte, stop func() bool) *obj.File {
	f := obj.NewFileStop(int64(len(data)), stop)
	size := int64(len(data))
	be := binary.BigEndian
	if size < 8 {
		f.Anomaly("truncated-fat-header", 0, "%d bytes", size)
		return f
	}
	fat64 := be.Uint32(data) == 0xcafebabf
	ent := uint64(20)
	if fat64 {
		ent = 32
	}
	nfat := uint64(be.Uint32(data[4:]))
	f.Format, f.Endian = format.MachOFat, "be"
	if nfat == 0 {
		f.Anomaly("fat-no-slices", 4, "")
	}
	if nfat > maxFatSlices || !obj.Fits(size, 8, nfat*ent) {
		fit := min(uint64(size-8)/ent, maxFatSlices)
		f.Anomaly("fat-arch-table-past-eof", 4, "nfat_arch %d, %d fit", nfat, fit)
		nfat = fit
	}
	tableEnd := 8 + obj.I64(nfat*ent)
	f.AddRegion("header", "fat header", 0, tableEnd)
	type slice struct {
		cpu, sub  uint32
		off, size int64
	}
	var ok []slice
	end := tableEnd
	for i := range nfat {
		at := 8 + obj.I64(i*ent)
		a := data[at:]
		s := slice{cpu: be.Uint32(a), sub: be.Uint32(a[4:])}
		var off, sz uint64
		if fat64 {
			off, sz = be.Uint64(a[8:]), be.Uint64(a[16:])
		} else {
			off, sz = uint64(be.Uint32(a[8:])), uint64(be.Uint32(a[12:]))
		}
		f.Add("sb.macho.fat_arch.cputype", strconv.FormatUint(uint64(s.cpu), 10), "macho.fat_arch.cputype", obj.L(at, obj.I64(ent), "fat_arch"))
		if !obj.Fits(size, off, sz) {
			f.Anomaly("slice-past-eof", at, "slice %d: %#x+%#x, file %#x", i, off, sz, size)
			continue
		}
		s.off, s.size = obj.I64(off), obj.I64(sz)
		if s.off < tableEnd {
			f.Anomaly("slice-overlaps-header", at, "slice %d at %#x", i, off)
			continue
		}
		bad := false
		for _, o := range ok {
			if s.off < o.off+o.size && o.off < s.off+s.size {
				f.Anomaly("overlapping-slices", at, "slice %d", i)
				bad = true
			}
			if s.cpu == o.cpu && s.sub&0x00ffffff == o.sub&0x00ffffff {
				f.Anomaly("duplicate-arch", at, "slice %d: cputype %#x", i, s.cpu)
				bad = true
			}
		}
		if bad {
			continue
		}
		ok = append(ok, s)
		end = max(end, s.off+s.size)
	}
	// Fat-level anomalies, and those of slices too broken to parse, become
	// features here; a parsed slice's anomalies are already in its features.
	featured := 0
	own := func() {
		f.AddAnomalyFeatures("sb.macho.anomaly", featured, size)
		featured = len(f.Anomalies)
	}
	own()
	libs := map[string]bool{}
	for i, s := range ok {
		if f.Tick() {
			break
		}
		sl := parseThin(data, s.off, s.size, "macho.file.", stop)
		if sl.Format == "" {
			for _, a := range sl.Anomalies {
				f.Anomaly(a.Code, a.Offset, "slice %d: %s", i, a.Detail)
			}
			own()
			continue
		}
		for _, a := range sl.Anomalies {
			f.Anomaly(a.Code, a.Offset, "slice %d (%s): %s", i, sl.Arch, a.Detail)
		}
		featured = len(f.Anomalies) // already features of the slice
		sl.SliceRange = obj.Range{Offset: s.off, Length: s.size}
		f.Slices = append(f.Slices, sl)
		f.Features = append(f.Features, sl.Features...)
		f.Regions = append(f.Regions, sl.Regions...)
		for _, l := range sl.Libraries { // each library once, though every slice loads it
			if !libs[l] {
				libs[l] = true
				f.Libraries = append(f.Libraries, l)
			}
		}
		f.Capped = append(f.Capped, sl.Capped...)
		f.AddRegion("slice", sl.Arch, s.off, s.size)
		if sl.Stopped() {
			f.Halt() // the slice stopped at the interrupt: so does the fat parse
			break
		}
	}
	if len(f.Slices) == 1 {
		f.Arch = f.Slices[0].Arch
	}
	f.SealSpace()
	if end < size {
		f.AddRegion("overlay", "overlay", end, size-end)
	}
	return f
}
