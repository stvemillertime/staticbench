package gen

import (
	"encoding/binary"
	"fmt"
)

// Tables that name one range many times: each entry
// is valid alone, so only the parser's own memory of what it has read
// keeps the work in proportion to the file.

// PERepeatedSections is a PE32 whose n section headers all cover the
// whole file: before the md5 memo, n full-file hashes.
func PERepeatedSections(n int) []byte {
	base := PE(PE32)
	le := binary.LittleEndian
	secTab := peOffOptHeader + peOptSize32
	size := secTab + n*peSecHdrSize
	out := make([]byte, size)
	copy(out, base[:secTab])
	le.PutUint16(out[peOffFileHeader+2:], uint16(min(n, 0xFFFF))) //nolint:gosec // capped
	for i := range n {
		h := out[secTab+i*peSecHdrSize:]
		copy(h, ".x")
		le.PutUint32(h[8:], uint32(size))  // VirtualSize
		le.PutUint32(h[12:], 0x1000)       // VirtualAddress
		le.PutUint32(h[16:], uint32(size)) // SizeOfRawData
		le.PutUint32(h[20:], 0)            // PointerToRawData
		le.PutUint32(h[36:], 0x40000040)   // initialized data, readable
	}
	return out
}

// ELFRepeatedSymtab is an ELF64 with syms defined symbols whose
// .symtab section header is repeated copies more times: before, every
// copy listed every symbol again.
func ELFRepeatedSymtab(syms, copies int) []byte {
	names := make([]string, syms)
	for i := range names {
		names[i] = fmt.Sprintf("f%05d", i)
	}
	e := ELF(ELF64, Symbols(names...))
	le := binary.LittleEndian
	shoff := int(le.Uint64(e[elfOff64Shoff:]))
	shnum := int(le.Uint16(e[elfOff64Shnum:]))
	const shsize = 64
	var symtab []byte
	for i := range shnum {
		h := e[shoff+i*shsize : shoff+(i+1)*shsize]
		if le.Uint32(h[4:]) == 2 { // SHT_SYMTAB
			symtab = h
		}
	}
	if symtab == nil || shoff+shnum*shsize != len(e) {
		panic("gen: ELFRepeatedSymtab: no .symtab, or headers not last")
	}
	copies = min(copies, 0xFF00-shnum)
	out := clone(e)
	for range copies {
		out = append(out, symtab...)
	}
	le.PutUint16(out[elfOff64Shnum:], uint16(shnum+copies)) //nolint:gosec // capped
	return out
}

// MachORepeatedSymtab is an x86_64 Mach-O with no segments and cmds
// LC_SYMTAB commands that all name one table of syms undefined
// (imported) symbols: before, every command listed every symbol again.
func MachORepeatedSymtab(syms, cmds int) []byte {
	le := binary.LittleEndian
	cmdsEnd := machoHeaderSize64 + cmds*24
	symoff := cmdsEnd
	var strtab []byte
	strtab = append(strtab, 0)
	nl := make([]byte, syms*machoNlistSize64)
	for i := range syms {
		e := nl[i*machoNlistSize64:]
		le.PutUint32(e, uint32(len(strtab))) //nolint:gosec // small
		e[4] = 0x01                          // N_EXT | N_UNDF: an import
		strtab = append(strtab, fmt.Sprintf("_f%05d", i)...)
		strtab = append(strtab, 0)
	}
	stroff := symoff + len(nl)
	out := make([]byte, cmdsEnd, stroff+len(strtab))
	le.PutUint32(out[0:], 0xfeedfacf)
	le.PutUint32(out[4:], 0x01000007) // CPU_TYPE_X86_64
	le.PutUint32(out[8:], 3)
	le.PutUint32(out[12:], 2)                               // MH_EXECUTE
	le.PutUint32(out[machoOffNcmds:], uint32(cmds))         //nolint:gosec // small
	le.PutUint32(out[machoOffSizeofcmds:], uint32(cmds*24)) //nolint:gosec // small
	for i := range cmds {
		c := out[machoHeaderSize64+i*24:]
		le.PutUint32(c[0:], machoLCSymtab)
		le.PutUint32(c[4:], 24)
		le.PutUint32(c[8:], uint32(symoff))       //nolint:gosec // small
		le.PutUint32(c[12:], uint32(syms))        //nolint:gosec // small
		le.PutUint32(c[16:], uint32(stroff))      //nolint:gosec // small
		le.PutUint32(c[20:], uint32(len(strtab))) //nolint:gosec // small
	}
	out = append(out, nl...)
	return append(out, strtab...)
}
