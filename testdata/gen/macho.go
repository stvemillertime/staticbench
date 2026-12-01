package gen

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"slices"
	"strings"
)

const (
	machoHeaderSize64 = 32
	machoSegSize64    = 72
	machoSecSize64    = 80
	machoLCMain       = 0x80000028
	machoLCMainSize   = 24
	machoLCLoadDylib  = 0xc
	machoLCSymtab     = 0x2
	machoLCDysymtab   = 0xb
	machoDysymtabSize = 80
	machoNlistSize64  = 16
	machoFatAlign     = 14 // 2^14 = 16 KiB slice alignment
)

// Mach-O header field offsets, for patching malformed variants.
const (
	machoOffNcmds      = 16
	machoOffSizeofcmds = 20
	machoOffFirstCmd   = machoHeaderSize64
)

// MachO builds a 64-bit little-endian Mach-O (x86_64 or arm64; default
// arm64) with one __TEXT segment holding the sections and an LC_MAIN whose
// entry lands on the int3 at the start of __text. Section names ".foo" are
// written as "__foo". Needed and Imports add LC_LOAD_DYLIB commands; Symbols
// and Imports add an LC_SYMTAB whose tables sit in a __LINKEDIT segment
// after the sections (defined symbols first, then undefined ones).
func MachO(opts ...Option) []byte {
	s := newSpec(opts)
	arch := s.arch
	if arch == archDefault {
		arch = AArch64
	}
	var cpu macho.Cpu
	var sub uint32
	switch arch {
	case X86_64:
		cpu, sub = macho.CpuAmd64, 3 // CPU_SUBTYPE_X86_64_ALL
	case AArch64:
		cpu, sub = macho.CpuArm64, 0 // CPU_SUBTYPE_ARM64_ALL
	default:
		panic("gen.MachO: only X86_64 and ARM64 are supported")
	}

	secs := slices.Clone(s.withText("__text"))

	// Dylibs: Needed first, then each Imports DLL (ordinal = index + 1).
	dylibs := slices.Clone(s.needed)
	type undef struct {
		name    string
		ordinal int
	}
	var undefs []undef
	for _, imp := range s.imports {
		i := slices.Index(dylibs, imp.dll)
		if i < 0 {
			i = len(dylibs)
			dylibs = append(dylibs, imp.dll)
		}
		for _, f := range imp.funcs {
			undefs = append(undefs, undef{f, i + 1})
		}
	}
	// MachOStubs: a __stubs entry and a __got slot per import, named by
	// the indirect symbol table (stubs first, then the slots).
	stubIdx, gotIdx := -1, -1
	stubSize := 12
	if arch == X86_64 {
		stubSize = 6
	}
	if s.machoStubs && len(undefs) > 0 {
		stubIdx, gotIdx = len(secs), len(secs)+1
		secs = append(secs, section{name: "__stubs", data: make([]byte, stubSize*len(undefs))}, section{name: "__got", data: make([]byte, 8*len(undefs))})
	}
	nsec := len(secs)
	segSize := machoSegSize64 + nsec*machoSecSize64
	hasSymtab := len(s.symbols)+len(undefs) > 0
	ncmd := 2 + len(dylibs)
	cmdsSize := segSize + machoLCMainSize
	for _, d := range dylibs {
		cmdsSize += alignUp(24+len(d)+1, 8)
	}
	if hasSymtab {
		ncmd += 2
		cmdsSize += machoSegSize64 + 24
	}
	if stubIdx >= 0 {
		ncmd++
		cmdsSize += machoDysymtabSize
	}
	off := machoHeaderSize64 + cmdsSize
	const vmBase = 0x100000000

	offs := make([]int, nsec)
	for i, sec := range secs {
		off = alignUp(off, 16)
		offs[i] = off
		off += len(sec.data)
	}
	fileEnd := off
	if stubIdx >= 0 {
		for k := range undefs {
			va := vmBase + uint64(offs[stubIdx]+k*stubSize)
			slot := vmBase + uint64(offs[gotIdx]+8*k)
			stub := machoStubARM64(va, slot)
			if arch == X86_64 {
				stub = machoStubX64(va, slot)
			}
			copy(secs[stubIdx].data[k*stubSize:], stub)
		}
	}

	// __LINKEDIT: nlist_64 entries, then the string table.
	var symtab, strtab []byte
	linkOff := alignUp(fileEnd, 8)
	if hasSymtab {
		strtab = []byte{' ', 0}
		textIdx := slices.IndexFunc(secs, func(sec section) bool { return machoName(sec.name) == "__text" })
		textLen := len(secs[textIdx].data)
		addSym := func(name string, typ, sect byte, desc uint16, value uint64) {
			e := make([]byte, machoNlistSize64)
			binary.LittleEndian.PutUint32(e, uint32(len(strtab)))
			e[4], e[5] = typ, sect
			binary.LittleEndian.PutUint16(e[6:], desc)
			binary.LittleEndian.PutUint64(e[8:], value)
			symtab = append(symtab, e...)
			strtab = append(strtab, name...)
			strtab = append(strtab, 0)
		}
		for i, n := range s.symbols {
			o := 0
			if textLen > 0 {
				o = (16 * i) % textLen
			}
			addSym(n, 0x0f, byte(textIdx+1), 0, vmBase+uint64(offs[textIdx]+o)) // N_SECT|N_EXT
		}
		for _, u := range undefs {
			addSym(u.name, 0x01, 0, uint16(u.ordinal)<<8, 0) // N_UNDF|N_EXT, library ordinal in n_desc
		}
		strtab = append(strtab, make([]byte, alignUp(len(strtab), 8)-len(strtab))...)
	}
	var indirect []byte
	if stubIdx >= 0 {
		for range 2 {
			for k := range undefs {
				indirect = binary.LittleEndian.AppendUint32(indirect, uint32(len(s.symbols)+k))
			}
		}
	}
	textVMSize := uint64(alignUp(fileEnd, 0x4000))

	ftype := macho.TypeExec
	if s.dll {
		ftype = macho.TypeDylib
	}
	order := binary.LittleEndian
	var w bytes.Buffer
	mustWrite(&w, order, macho.FileHeader{
		Magic: macho.Magic64, Cpu: cpu, SubCpu: sub, Type: ftype,
		Ncmd: uint32(ncmd), Cmdsz: uint32(cmdsSize),
		Flags: macho.FlagNoUndefs | macho.FlagDyldLink | macho.FlagTwoLevel | macho.FlagPIE,
	})
	w.Write(make([]byte, 4)) // reserved (64-bit)

	var seg macho.Segment64
	seg.Cmd = macho.LoadCmdSegment64
	seg.Len = uint32(segSize)
	copy(seg.Name[:], "__TEXT")
	seg.Addr = vmBase
	seg.Memsz = textVMSize
	seg.Filesz = uint64(fileEnd)
	seg.Maxprot, seg.Prot = 5, 5 // r-x
	seg.Nsect = uint32(nsec)
	mustWrite(&w, order, seg)

	lay := Layout{}
	var entry int
	for i, sec := range secs {
		name := machoName(sec.name)
		var h macho.Section64
		copy(h.Name[:], name)
		copy(h.Seg[:], "__TEXT")
		h.Addr = vmBase + uint64(offs[i])
		h.Size = uint64(len(sec.data))
		h.Offset = uint32(offs[i])
		h.Align = 4
		switch {
		case name == "__text":
			h.Flags = 0x80000400 // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
			if entry == 0 {
				entry = offs[i]
			}
		case i == stubIdx:
			h.Flags = 0x80000408 // S_SYMBOL_STUBS, pure instructions
			h.Reserve1, h.Reserve2 = 0, uint32(stubSize)
		case i == gotIdx:
			h.Flags = 0x6 // S_NON_LAZY_SYMBOL_POINTERS
			h.Reserve1 = uint32(len(undefs))
		}
		mustWrite(&w, order, h)
		lay.Sections = append(lay.Sections, SectionInfo{Name: name, Offset: int64(offs[i]), Size: int64(len(sec.data)), Addr: h.Addr})
	}
	lay.EntryOffset = int64(entry)

	if hasSymtab {
		var le macho.Segment64
		le.Cmd = macho.LoadCmdSegment64
		le.Len = machoSegSize64
		copy(le.Name[:], "__LINKEDIT")
		le.Addr = vmBase + textVMSize
		le.Memsz = uint64(alignUp(len(symtab)+len(strtab)+len(indirect), 0x4000))
		le.Offset = uint64(linkOff)
		le.Filesz = uint64(len(symtab) + len(strtab) + len(indirect))
		le.Maxprot, le.Prot = 1, 1 // r--
		mustWrite(&w, order, le)
	}

	main := make([]byte, machoLCMainSize)
	order.PutUint32(main[0:], machoLCMain)
	order.PutUint32(main[4:], machoLCMainSize)
	order.PutUint64(main[8:], uint64(entry))
	w.Write(main)

	for _, d := range dylibs {
		size := alignUp(24+len(d)+1, 8)
		c := make([]byte, size)
		order.PutUint32(c[0:], machoLCLoadDylib)
		order.PutUint32(c[4:], uint32(size))
		order.PutUint32(c[8:], 24)       // name offset
		order.PutUint32(c[12:], 2)       // timestamp
		order.PutUint32(c[16:], 0x10000) // current_version 1.0.0
		order.PutUint32(c[20:], 0x10000) // compatibility_version 1.0.0
		copy(c[24:], d)
		w.Write(c)
	}
	if hasSymtab {
		c := make([]byte, 24)
		order.PutUint32(c[0:], machoLCSymtab)
		order.PutUint32(c[4:], 24)
		order.PutUint32(c[8:], uint32(linkOff))
		order.PutUint32(c[12:], uint32(len(symtab)/machoNlistSize64))
		order.PutUint32(c[16:], uint32(linkOff+len(symtab)))
		order.PutUint32(c[20:], uint32(len(strtab)))
		w.Write(c)
	}
	if stubIdx >= 0 {
		c := make([]byte, machoDysymtabSize)
		order.PutUint32(c[0:], machoLCDysymtab)
		order.PutUint32(c[4:], machoDysymtabSize)
		order.PutUint32(c[8+4*4:], uint32(len(s.symbols)))               // iundefsym
		order.PutUint32(c[8+5*4:], uint32(len(undefs)))                  // nundefsym
		order.PutUint32(c[56:], uint32(linkOff+len(symtab)+len(strtab))) // indirectsymoff
		order.PutUint32(c[60:], uint32(len(indirect)/4))                 // nindirectsyms
		w.Write(c)
	}

	for i, sec := range secs {
		w.Write(make([]byte, offs[i]-w.Len()))
		w.Write(sec.data)
	}
	if hasSymtab {
		w.Write(make([]byte, linkOff-w.Len()))
		w.Write(symtab)
		w.Write(strtab)
		w.Write(indirect)
	}
	b := appendOverlay(w.Bytes(), s, &lay)
	s.record(lay)
	return b
}

// Fat wraps Mach-O slices in a universal (fat) binary, slices 16 KiB aligned.
// The CPU type of each slice is read from its own header.
func Fat(slices ...[]byte) []byte {
	order := binary.BigEndian
	hdr := 8 + 20*len(slices)
	off := hdr
	type arch struct {
		h    macho.FatArchHeader
		data []byte
	}
	archs := make([]arch, 0, len(slices))
	for _, sl := range slices {
		off = alignUp(off, 1<<machoFatAlign)
		var cpu, sub uint32
		if len(sl) >= 12 {
			cpu = binary.LittleEndian.Uint32(sl[4:])
			sub = binary.LittleEndian.Uint32(sl[8:])
		}
		archs = append(archs, arch{macho.FatArchHeader{
			Cpu: macho.Cpu(cpu), SubCpu: sub, Offset: uint32(off), Size: uint32(len(sl)), Align: machoFatAlign,
		}, sl})
		off += len(sl)
	}
	var w bytes.Buffer
	mustWrite(&w, order, macho.MagicFat)
	mustWrite(&w, order, uint32(len(slices)))
	for _, a := range archs {
		mustWrite(&w, order, a.h)
	}
	for _, a := range archs {
		w.Write(make([]byte, int(a.h.Offset)-w.Len()))
		w.Write(a.data)
	}
	return w.Bytes()
}

func machoName(n string) string {
	if strings.HasPrefix(n, "__") {
		return n
	}
	return "__" + strings.TrimPrefix(n, ".")
}
