package similarity

import (
	"encoding/binary"
	"slices"
	"strings"

	"staticbench/internal/parsers/obj"
)

// telfhash (sb.elf.telfhash) is Trend Micro's ELF similarity hash: the
// TLSH of the file's function symbol names, so two builds of one program
// for different architectures, or one stripped of everything but its
// dynamic symbols, land close. This follows telfhash 0.9.8:
//
//   - the symbol table is the first SHT_DYNSYM or SHT_SYMTAB section
//     with any size, in section order;
//   - a symbol counts when it is a global function of default
//     visibility with a name;
//   - names starting with "_" or ".", ending in "64", or starting with
//     "str" or "mem" are left out, with eight more that compilers add or
//     swap (__libc_start_main, main, abort, cachectl, cacheflush, puts,
//     atol, malloc_trim);
//   - what is left is lower-cased, sorted, joined with commas and hashed.
//
// The value is printed as telfhash prints it (lower case, "t1" first),
// and compares with the TLSH distance. A file with no symbol table gets
// none: telfhash falls back to the call targets of a disassembly there,
// which is not built.

const (
	shtSymtab, shtDynsym = 2, 11
	telfMaxSymbols       = 1 << 20
)

var telfExcluded = []string{"__libc_start_main", "main", "abort", "cachectl", "cacheflush", "puts", "atol", "malloc_trim"}

func telfExclude(name string) bool {
	if slices.Contains(telfExcluded, name) {
		return true
	}
	return name[0] == '_' || name[0] == '.' || strings.HasSuffix(name, "64") ||
		strings.HasPrefix(name, "str") || strings.HasPrefix(name, "mem")
}

func (b *builder) telfhash(f *obj.File) {
	names, loc, ok := telfSymbols(b.data, f)
	if !ok {
		return
	}
	if t := TLSH([]byte(strings.Join(names, ","))); t != "" {
		b.add("sb.elf.telfhash", strings.ToLower(t), "", loc)
	}
}

// telfSymbols is the sorted name list telfhash hashes and the symbol
// table it came from. ok is false when there is no table, or when a name
// is not ASCII (telfhash fails on those).
func telfSymbols(data []byte, f *obj.File) (names []string, loc obj.Loc, ok bool) {
	var tab obj.Section
	found := false
	for _, s := range f.Sections {
		if s.Size > 0 && (s.Type == shtDynsym || s.Type == shtSymtab) {
			tab, found = s, true
			break
		}
	}
	if !found || int(tab.Link) >= len(f.Sections) {
		return nil, loc, false
	}
	syms, ok1 := obj.Bytes(data, obj.U64(tab.Offset), obj.U64(tab.Size))
	str := f.Sections[tab.Link]
	strtab, ok2 := obj.Bytes(data, obj.U64(str.Offset), obj.U64(str.Size))
	if !ok1 || !ok2 {
		return nil, loc, false
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if f.Endian == "be" {
		bo = binary.BigEndian
	}
	ent, infoAt := 16, 12
	if f.Bits == 64 {
		ent, infoAt = 24, 4
	}
	for i := 0; i+ent <= len(syms) && i/ent < telfMaxSymbols; i += ent {
		e := syms[i:]
		info, other := e[infoAt], e[infoAt+1]
		if info&15 != 2 || info>>4 != 1 || other&3 != 0 { // STT_FUNC, STB_GLOBAL, STV_DEFAULT
			continue
		}
		name, okn := obj.CString(strtab, uint64(bo.Uint32(e)), 4096)
		if !okn || name == "" || telfExclude(name) {
			continue
		}
		for j := range len(name) {
			if name[j] >= 0x80 {
				return nil, loc, false
			}
		}
		names = append(names, strings.ToLower(name))
	}
	slices.Sort(names)
	return names, obj.L(tab.Offset, tab.Size, tab.Name), true
}
