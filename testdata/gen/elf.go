package gen

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"slices"
)

// ELF header field offsets (64-bit), for patching malformed variants.
const (
	elfOff64Phoff = 0x20
	elfOff64Shoff = 0x28
	elfOff64Shnum = 0x3c
	elfOff64Shstr = 0x3e
	elfOff32Shoff = 0x20
)

// ELF builds an ELF32 or ELF64 image (little-endian, or big-endian for
// PPC64 and S390X): one PT_LOAD mapping the
// whole file, the given PROGBITS sections, and .shstrtab. Defaults: ELF64,
// x86_64 (x86 for ELF32), ET_EXEC (ET_DYN with DLL). Interp adds .interp
// and PT_INTERP, Needed adds .dynstr, .dynamic and PT_DYNAMIC, and Symbols
// adds .strtab and .symtab; these follow the caller's sections.
func ELF(opts ...Option) []byte {
	s := newSpec(opts)
	is64 := s.bits == 64
	arch := s.arch
	if arch == archDefault {
		arch = X86_64
		if !is64 {
			arch = X86
		}
	}
	var order binary.ByteOrder = binary.LittleEndian
	if arch.bigEndian() {
		order = binary.BigEndian
	}
	ehsize, phsize, shsize, symsize, dynsize := 52, 32, 40, 16, 8
	if is64 {
		ehsize, phsize, shsize, symsize, dynsize = 64, 56, 64, 24, 16
	}
	var base uint64 = 0x400000
	if s.dll {
		base = 0
	}

	var secs []elfSec
	for _, sec := range s.withText(".text") {
		e := elfSec{name: sec.name, data: sec.data, typ: elf.SHT_PROGBITS, flags: elfSectionFlags(sec.name)}
		if sec.name == ".rela.dyn" { // caller-built Elf_Rela entries (RustELF)
			e.typ, e.entsize = elf.SHT_RELA, 24
			if !is64 {
				e.entsize = 12
			}
		}
		secs = append(secs, e)
	}
	textIdx := slices.IndexFunc(secs, func(e elfSec) bool { return e.name == ".text" })
	interpIdx, dynIdx := -1, -1
	if s.interp != "" {
		interpIdx = len(secs)
		secs = append(secs, elfSec{name: ".interp", data: append([]byte(s.interp), 0), typ: elf.SHT_PROGBITS, flags: uint64(elf.SHF_ALLOC)})
	}
	if len(s.needed) > 0 {
		dynstr := []byte{0}
		nameOffs := make([]uint64, len(s.needed))
		for i, l := range s.needed {
			nameOffs[i] = uint64(len(dynstr))
			dynstr = append(dynstr, l...)
			dynstr = append(dynstr, 0)
		}
		strIdx := len(secs)
		secs = append(secs, elfSec{name: ".dynstr", data: dynstr, typ: elf.SHT_STRTAB, flags: uint64(elf.SHF_ALLOC)})
		dynIdx = len(secs)
		n := len(s.needed) + 3 // + DT_STRTAB, DT_STRSZ, DT_NULL
		secs = append(secs, elfSec{
			name: ".dynamic", data: make([]byte, n*dynsize), typ: elf.SHT_DYNAMIC,
			flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE), link: uint32(strIdx + 1), entsize: dynsize,
			fill: func(all []elfSec, idx int) {
				d := all[idx].data
				put := func(i int, tag elf.DynTag, v uint64) {
					if is64 {
						order.PutUint64(d[i*16:], uint64(tag))
						order.PutUint64(d[i*16+8:], v)
					} else {
						order.PutUint32(d[i*8:], uint32(tag))
						order.PutUint32(d[i*8+4:], uint32(v))
					}
				}
				for i, o := range nameOffs {
					put(i, elf.DT_NEEDED, o)
				}
				put(len(nameOffs), elf.DT_STRTAB, all[strIdx].addr(base))
				put(len(nameOffs)+1, elf.DT_STRSZ, uint64(len(all[strIdx].data)))
			},
		})
	}
	if len(s.symbols) > 0 {
		strtab := []byte{0}
		nameOffs := make([]uint32, len(s.symbols))
		for i, n := range s.symbols {
			nameOffs[i] = uint32(len(strtab))
			strtab = append(strtab, n...)
			strtab = append(strtab, 0)
		}
		strIdx := len(secs)
		secs = append(secs, elfSec{name: ".strtab", data: strtab, typ: elf.SHT_STRTAB})
		secs = append(secs, elfSec{
			name: ".symtab", data: make([]byte, (len(s.symbols)+1)*symsize), typ: elf.SHT_SYMTAB,
			link: uint32(strIdx + 1), info: 1, entsize: symsize,
			fill: func(all []elfSec, idx int) {
				d := all[idx].data
				text := all[textIdx]
				info := byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
				for i, o := range nameOffs {
					e := d[(i+1)*symsize:]
					off := 0
					if len(text.data) > 0 {
						off = (16 * i) % len(text.data)
					}
					value := text.addr(base) + uint64(off)
					shndx := uint16(textIdx + 1)
					order.PutUint32(e, o)
					if is64 {
						e[4], e[5] = info, 0
						order.PutUint16(e[6:], shndx)
						order.PutUint64(e[8:], value)
						order.PutUint64(e[16:], 16)
					} else {
						order.PutUint32(e[4:], uint32(value))
						order.PutUint32(e[8:], 16)
						e[12], e[13] = info, 0
						order.PutUint16(e[14:], shndx)
					}
				}
			},
		})
	}

	ehHdrIdx := -1
	if len(s.funcs) > 0 {
		fns := s.funcs
		ehIdx := len(secs)
		secs = append(secs, elfSec{name: ".eh_frame", data: buildEHFrame(fns, 0, 0), typ: elf.SHT_PROGBITS, flags: uint64(elf.SHF_ALLOC),
			fill: func(all []elfSec, idx int) {
				all[idx].data = buildEHFrame(fns, all[idx].addr(base), all[textIdx].addr(base))
			}})
		// .eh_frame_hdr: version 1, eh_frame_ptr pcrel sdata4, no search
		// table (fde_count and table encodings omitted).
		ehHdrIdx = len(secs)
		secs = append(secs, elfSec{name: ".eh_frame_hdr", data: make([]byte, 8), typ: elf.SHT_PROGBITS, flags: uint64(elf.SHF_ALLOC),
			fill: func(all []elfSec, idx int) {
				d := all[idx].data
				d[0], d[1], d[2], d[3] = 1, 0x1b, 0xff, 0xff
				order.PutUint32(d[4:], uint32(all[ehIdx].addr(base)-(all[idx].addr(base)+4)))
			}})
	}
	if len(s.plt) > 0 {
		secs = append(secs, pltSecs(s.plt, is64, arch, base, len(secs))...)
	}

	// .shstrtab
	shstr := []byte{0}
	nameOff := make([]uint32, len(secs)+1)
	for i, sec := range secs {
		nameOff[i] = uint32(len(shstr))
		shstr = append(shstr, sec.name...)
		shstr = append(shstr, 0)
	}
	nameOff[len(secs)] = uint32(len(shstr))
	shstr = append(shstr, ".shstrtab\x00"...)

	phnum := 1
	if interpIdx >= 0 {
		phnum++
	}
	if ehHdrIdx >= 0 {
		phnum++
	}
	if dynIdx >= 0 {
		phnum++
	}
	off := ehsize + phnum*phsize
	for i := range secs {
		off = alignUp(off, 16)
		secs[i].off = off
		off += len(secs[i].data)
	}
	for i := range secs {
		if secs[i].fill != nil {
			secs[i].fill(secs, i)
		}
	}
	shstrOff := off
	off += len(shstr)
	shoff := alignUp(off, 8)
	shnum := len(secs) + 2 // null + secs + shstrtab
	fileEnd := shoff + shnum*shsize

	lay := Layout{}
	var entry uint64
	for _, sec := range secs {
		lay.Sections = append(lay.Sections, SectionInfo{
			Name: sec.name, Offset: int64(sec.off), Size: int64(len(sec.data)), Addr: sec.addr(base),
		})
		if sec.name == ".text" && entry == 0 {
			entry = sec.addr(base)
			lay.EntryOffset = int64(sec.off)
		}
	}

	etype := elf.ET_EXEC
	if s.dll {
		etype = elf.ET_DYN
	}
	var ident [elf.EI_NIDENT]byte
	copy(ident[:], elf.ELFMAG)
	ident[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	if is64 {
		ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	}
	ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	if arch.bigEndian() {
		ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var eflags uint32
	if arch == ARM {
		eflags = 0x05000000 // EF_ARM_EABI_VER5
	}

	type ph struct {
		typ          elf.ProgType
		flags        elf.ProgFlag
		off, vaddr   uint64
		filesz, algn uint64
	}
	var phs []ph
	if interpIdx >= 0 {
		e := secs[interpIdx]
		phs = append(phs, ph{elf.PT_INTERP, elf.PF_R, uint64(e.off), e.addr(base), uint64(len(e.data)), 1})
	}
	phs = append(phs, ph{elf.PT_LOAD, elf.PF_R | elf.PF_X, 0, base, uint64(fileEnd), 0x1000})
	if dynIdx >= 0 {
		e := secs[dynIdx]
		phs = append(phs, ph{elf.PT_DYNAMIC, elf.PF_R | elf.PF_W, uint64(e.off), e.addr(base), uint64(len(e.data)), 8})
	}
	if ehHdrIdx >= 0 {
		e := secs[ehHdrIdx]
		phs = append(phs, ph{elf.PT_GNU_EH_FRAME, elf.PF_R, uint64(e.off), e.addr(base), uint64(len(e.data)), 4})
	}

	var w bytes.Buffer
	if is64 {
		mustWrite(&w, order, elf.Header64{
			Ident: ident, Type: uint16(etype), Machine: uint16(elfMachine(arch)), Version: uint32(elf.EV_CURRENT),
			Entry: entry, Phoff: uint64(ehsize), Shoff: uint64(shoff), Flags: eflags,
			Ehsize: uint16(ehsize), Phentsize: uint16(phsize), Phnum: uint16(phnum),
			Shentsize: uint16(shsize), Shnum: uint16(shnum), Shstrndx: uint16(shnum - 1),
		})
		for _, p := range phs {
			mustWrite(&w, order, elf.Prog64{
				Type: uint32(p.typ), Flags: uint32(p.flags), Off: p.off,
				Vaddr: p.vaddr, Paddr: p.vaddr, Filesz: p.filesz, Memsz: p.filesz, Align: p.algn,
			})
		}
	} else {
		mustWrite(&w, order, elf.Header32{
			Ident: ident, Type: uint16(etype), Machine: uint16(elfMachine(arch)), Version: uint32(elf.EV_CURRENT),
			Entry: uint32(entry), Phoff: uint32(ehsize), Shoff: uint32(shoff), Flags: eflags,
			Ehsize: uint16(ehsize), Phentsize: uint16(phsize), Phnum: uint16(phnum),
			Shentsize: uint16(shsize), Shnum: uint16(shnum), Shstrndx: uint16(shnum - 1),
		})
		for _, p := range phs {
			mustWrite(&w, order, elf.Prog32{
				Type: uint32(p.typ), Flags: uint32(p.flags), Off: uint32(p.off),
				Vaddr: uint32(p.vaddr), Paddr: uint32(p.vaddr), Filesz: uint32(p.filesz), Memsz: uint32(p.filesz), Align: uint32(p.algn),
			})
		}
	}
	for _, sec := range secs {
		w.Write(make([]byte, sec.off-w.Len()))
		w.Write(sec.data)
	}
	w.Write(shstr)
	w.Write(make([]byte, shoff-w.Len()))

	type sh struct {
		name, typ   uint32
		flags       uint64
		addr, off   uint64
		size, align uint64
		link, info  uint32
		entsize     uint64
	}
	hdrs := []sh{{}}
	for i, sec := range secs {
		align := uint64(16)
		if sec.typ != elf.SHT_PROGBITS {
			align = 8
		}
		var addr uint64
		if sec.flags&uint64(elf.SHF_ALLOC) != 0 {
			addr = sec.addr(base)
		}
		hdrs = append(hdrs, sh{
			name: nameOff[i], typ: uint32(sec.typ), flags: sec.flags,
			addr: addr, off: uint64(sec.off), size: uint64(len(sec.data)), align: align,
			link: sec.link, info: sec.info, entsize: uint64(sec.entsize),
		})
	}
	hdrs = append(hdrs, sh{name: nameOff[len(secs)], typ: uint32(elf.SHT_STRTAB),
		off: uint64(shstrOff), size: uint64(len(shstr)), align: 1})
	for _, h := range hdrs {
		if is64 {
			mustWrite(&w, order, elf.Section64{Name: h.name, Type: h.typ, Flags: h.flags, Addr: h.addr,
				Off: h.off, Size: h.size, Link: h.link, Info: h.info, Addralign: h.align, Entsize: h.entsize})
		} else {
			mustWrite(&w, order, elf.Section32{Name: h.name, Type: h.typ, Flags: uint32(h.flags), Addr: uint32(h.addr),
				Off: uint32(h.off), Size: uint32(h.size), Link: h.link, Info: h.info, Addralign: uint32(h.align), Entsize: uint32(h.entsize)})
		}
	}
	b := appendOverlay(w.Bytes(), s, &lay)
	s.record(lay)
	return b
}

// elfSec is one section as ELF() lays it out.
type elfSec struct {
	name       string
	data       []byte
	typ        elf.SectionType
	flags      uint64
	link, info uint32
	entsize    int
	off        int
	fill       func(all []elfSec, idx int) // writes data once offsets are known
}

func (e elfSec) addr(base uint64) uint64 { return base + uint64(e.off) }

func elfMachine(a Arch) elf.Machine {
	switch a {
	case X86:
		return elf.EM_386
	case ARM:
		return elf.EM_ARM
	case AArch64:
		return elf.EM_AARCH64
	case PPC64, PPC64LE:
		return elf.EM_PPC64
	case RISCV64:
		return elf.EM_RISCV
	case S390X:
		return elf.EM_S390
	}
	return elf.EM_X86_64
}

// bigEndian reports the architectures ELF writes most-significant byte
// first (headers, tables; the caller's section bytes are as given).
func (a Arch) bigEndian() bool { return a == PPC64 || a == S390X }

func elfSectionFlags(name string) uint64 {
	switch name {
	case ".text", ".init", ".fini", ".plt":
		return uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR)
	case ".data", ".bss", ".got":
		return uint64(elf.SHF_ALLOC | elf.SHF_WRITE)
	}
	return uint64(elf.SHF_ALLOC)
}
