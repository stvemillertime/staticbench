package gen

import (
	"debug/elf"
	"encoding/binary"
	"slices"
)

// Func is one function for Functions: a range of .text, given as an offset
// and a length inside it.
type Func struct {
	Off, Size uint32
	// Chain is 1 + the index (in the Functions list) of the function this
	// one is a fragment of: its PE unwind info has UNW_FLAG_CHAININFO and
	// chains to that function's RUNTIME_FUNCTION. 0 for a primary. PE only.
	Chain int
	// Handler is the .text offset of an exception handler
	// (UNW_FLAG_EHANDLER), or 0 for none. PE only.
	Handler uint32
}

// Functions describes function ranges in .text the way a toolchain does:
// on a PE, a .pdata exception directory of RUNTIME_FUNCTIONs with their
// UNWIND_INFO in .xdata (chained and handler unwind info as Func says);
// on an ELF, an .eh_frame with one CIE (augmentation "zR", pc-relative
// sdata4 pointers) and one FDE per function. The sections follow the
// caller's sections. Ignored for Mach-O.
func Functions(fns ...Func) Option {
	return optFunc(func(s *spec) { s.funcs = append(s.funcs, fns...) })
}

// TLSCallbacks adds a PE TLS directory in a .tls section whose callback
// array points at these .text offsets (PE only).
func TLSCallbacks(textOffs ...uint32) Option {
	return optFunc(func(s *spec) { s.tls = append(s.tls, textOffs...) })
}

// Relocs adds a PE .reloc section (the last section) with a base
// relocation for the pointer slot at each RVA (PE only). The caller
// writes the pointers themselves; the layout is fixed by the section
// sizes, so a first build with Record gives the RVAs to use.
func Relocs(rvas ...uint32) Option {
	return optFunc(func(s *spec) { s.relocs = append(s.relocs, rvas...) })
}

// PLT adds lazy-binding PLT stubs for imported functions (ELF only): a
// .plt (PLT0 plus one 16-byte stub per name; x86-64 stubs jmp
// [rip+slot], x86 stubs jmp [slot], AArch64 stubs adrp x16 / ldr x17 / add
// x16 / br x17 through their slot), a .got.plt,
// a .rela.plt (.rel.plt for ELF32) of JUMP_SLOT relocations, and the
// .dynsym and .dynstr naming them.
func PLT(names ...string) Option {
	return optFunc(func(s *spec) { s.plt = append(s.plt, names...) })
}

const (
	unwFlagEHandler  = 1
	unwFlagChainInfo = 4
	xdataSlot        = 16 // bytes of .xdata per function: header, then a chain or a handler
)

// buildPdata lays out .pdata (sorted by start) at pdataRVA and .xdata at
// xdataRVA for fns in a .text at textRVA.
func buildPdata(fns []Func, textRVA, xdataRVA uint32) (pdata, xdata []byte) {
	le := binary.LittleEndian
	order := make([]int, len(fns))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return int(fns[a].Off) - int(fns[b].Off) })
	pdata = make([]byte, 12*len(fns))
	xdata = make([]byte, xdataSlot*len(fns))
	rf := func(b []byte, i int) {
		le.PutUint32(b, textRVA+fns[i].Off)
		le.PutUint32(b[4:], textRVA+fns[i].Off+fns[i].Size)
		le.PutUint32(b[8:], xdataRVA+uint32(xdataSlot*i))
	}
	for k, i := range order {
		rf(pdata[12*k:], i)
		u := xdata[xdataSlot*i:]
		u[0] = 1 // version 1, no flags, no prolog, no codes
		switch {
		case fns[i].Chain > 0 && fns[i].Chain <= len(fns):
			u[0] |= unwFlagChainInfo << 3
			rf(u[4:], fns[i].Chain-1)
		case fns[i].Handler != 0:
			u[0] |= unwFlagEHandler << 3
			le.PutUint32(u[4:], textRVA+fns[i].Handler)
		}
	}
	return pdata, xdata
}

// buildTLS lays out an IMAGE_TLS_DIRECTORY at the start of .tls, with the
// callback array (VAs, zero-terminated) after it.
func buildTLS(is64 bool, base uint64, tlsRVA, textRVA uint32, cbs []uint32) []byte {
	le := binary.LittleEndian
	const arr = 64
	ptr := 4
	if is64 {
		ptr = 8
	}
	b := make([]byte, arr+ptr*(len(cbs)+1)+8)
	put := func(at int, v uint64) {
		if is64 {
			le.PutUint64(b[at:], v)
		} else {
			le.PutUint32(b[at:], uint32(v))
		}
	}
	idx := uint64(tlsRVA) + uint64(len(b)) - 8 // AddressOfIndex: the last 8 bytes
	put(2*ptr, base+idx)
	put(3*ptr, base+uint64(tlsRVA)+arr) // AddressOfCallBacks
	for i, c := range cbs {
		put(arr+ptr*i, base+uint64(textRVA+c))
	}
	return b
}

// tlsDirSize is IMAGE_TLS_DIRECTORY32/64's size.
func tlsDirSize(is64 bool) uint32 {
	if is64 {
		return 40
	}
	return 24
}

// buildEHFrame lays out an .eh_frame at ehVA for fns in a .text at textVA:
// one CIE, one FDE per function, then a zero terminator.
func buildEHFrame(fns []Func, ehVA, textVA uint64) []byte {
	le := binary.LittleEndian
	cie := []byte{
		0, 0, 0, 0, // length, below
		0, 0, 0, 0, // CIE id
		1,           // version
		'z', 'R', 0, // augmentation
		1,          // code alignment
		0x78,       // data alignment -8
		16,         // return address register
		1,          // augmentation length
		0x1b,       // FDE encoding: pcrel | sdata4
		0x0c, 7, 8, // DW_CFA_def_cfa rsp+8
		0x90, 1, // DW_CFA_offset r16, cfa-8
	}
	for len(cie)%4 != 0 {
		cie = append(cie, 0) // DW_CFA_nop
	}
	le.PutUint32(cie, uint32(len(cie)-4))
	out := cie
	for _, f := range fns {
		at := len(out)
		fde := make([]byte, 20)
		le.PutUint32(fde, 16)
		le.PutUint32(fde[4:], uint32(at+4)) // back to the CIE at 0
		field := ehVA + uint64(at+8)
		le.PutUint32(fde[8:], uint32(int32(int64(textVA)+int64(f.Off)-int64(field)))) //nolint:gosec // pcrel sdata4
		le.PutUint32(fde[12:], f.Size)
		// fde[16] augmentation length 0, then three DW_CFA_nop.
		out = append(out, fde...)
	}
	return append(out, 0, 0, 0, 0)
}

// pltSecs are the sections PLT adds to an ELF, filled once offsets are
// known. idx is the index of the first one in secs (.plt).
func pltSecs(names []string, is64 bool, arch Arch, base uint64, idx int) []elfSec {
	order := binary.LittleEndian
	n := len(names)
	ptr, symsize := 4, 16
	relName, relType, relEnt := ".rel.plt", elf.SHT_REL, 8
	if is64 {
		ptr, symsize = 8, 24
		relName, relType, relEnt = ".rela.plt", elf.SHT_RELA, 24 //nolint:misspell // ELF names
	}
	pltHdr := 16
	if arch == AArch64 {
		pltHdr = 32
	}
	iPlt, iGot, iRel, iSym, iStr := idx, idx+1, idx+2, idx+3, idx+4
	dynstr := []byte{0}
	nameOffs := make([]uint32, n)
	for i, nm := range names {
		nameOffs[i] = uint32(len(dynstr))
		dynstr = append(dynstr, nm...)
		dynstr = append(dynstr, 0)
	}
	slot := func(all []elfSec, i int) uint64 { return all[iGot].addr(base) + uint64(ptr*(3+i)) }
	return []elfSec{
		{name: ".plt", data: make([]byte, pltHdr+16*n), typ: elf.SHT_PROGBITS, flags: elfSectionFlags(".plt"), entsize: 16,
			fill: func(all []elfSec, _ int) {
				d := all[iPlt].data
				pltVA := all[iPlt].addr(base)
				for i := range n {
					e := d[pltHdr+16*i:]
					va := pltVA + uint64(pltHdr+16*i)
					switch {
					case arch == AArch64:
						copy(e, pltStubARM64(va, slot(all, i)))
					case is64:
						e[0], e[1] = 0xff, 0x25 // jmp [rip+disp32]
						order.PutUint32(e[2:], uint32(slot(all, i)-(va+6)))
						e[6] = 0x68 // push i
						order.PutUint32(e[7:], uint32(i))
						e[11] = 0xe9 // jmp PLT0
						order.PutUint32(e[12:], uint32(pltVA-(va+16)))
					default:
						e[0], e[1] = 0xff, 0x25 // jmp [abs32]
						order.PutUint32(e[2:], uint32(slot(all, i)))
						e[6] = 0x68
						order.PutUint32(e[7:], uint32(8*i))
						e[11] = 0xe9
						order.PutUint32(e[12:], uint32(pltVA-(va+16)))
					}
				}
			}},
		{name: ".got.plt", data: make([]byte, ptr*(3+n)), typ: elf.SHT_PROGBITS, flags: elfSectionFlags(".got")},
		{name: relName, data: make([]byte, relEnt*n), typ: relType, flags: uint64(elf.SHF_ALLOC),
			link: uint32(iSym + 1), info: uint32(iGot + 1), entsize: relEnt,
			fill: func(all []elfSec, _ int) {
				d := all[iRel].data
				for i := range n {
					e := d[relEnt*i:]
					if is64 {
						typ := uint64(elf.R_X86_64_JMP_SLOT)
						if arch == AArch64 {
							typ = uint64(elf.R_AARCH64_JUMP_SLOT)
						}
						order.PutUint64(e, slot(all, i))
						order.PutUint64(e[8:], uint64(i+1)<<32|typ)
					} else {
						order.PutUint32(e, uint32(slot(all, i)))
						order.PutUint32(e[4:], uint32(i+1)<<8|uint32(elf.R_386_JMP_SLOT))
					}
				}
			}},
		{name: ".dynsym", data: make([]byte, symsize*(n+1)), typ: elf.SHT_DYNSYM, flags: uint64(elf.SHF_ALLOC),
			link: uint32(iStr + 1), info: 1, entsize: symsize,
			fill: func(all []elfSec, _ int) {
				d := all[iSym].data
				info := byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC)
				for i, o := range nameOffs {
					e := d[symsize*(i+1):]
					order.PutUint32(e, o)
					if is64 {
						e[4] = info
					} else {
						e[12] = info
					}
				}
			}},
		{name: ".dynstr", data: dynstr, typ: elf.SHT_STRTAB, flags: uint64(elf.SHF_ALLOC)},
	}
}

// EHFrame is the .eh_frame Functions writes, for fuzz seeds: fns in a
// .text at textVA, the section at ehVA.
func EHFrame(fns []Func, ehVA, textVA uint64) []byte { return buildEHFrame(fns, ehVA, textVA) }
