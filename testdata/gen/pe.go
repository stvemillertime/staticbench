package gen

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"math/bits"
	"slices"
	"strconv"
)

const (
	peLfanew     = 0x80
	peFileAlign  = 0x200
	peSectAlign  = 0x1000
	peNumDirs    = 16
	peOptSize32  = 224
	peOptSize64  = 240
	peSecHdrSize = 40
)

// PE offsets inside a PE() image without a Rich header, for patching
// malformed variants.
const (
	peOffFileHeader = peLfanew + 4
	peOffOptHeader  = peOffFileHeader + 20
)

// peRichOffset is where Rich() puts the Rich header: right after a 64-byte
// DOS stub, as MSVC's linker does.
const peRichOffset = 0x80

// dosStubMessage is DOSStub's text, and dosStubAt where it goes.
const (
	dosStubMessage = "This program cannot be run in DOS mode.\r\r\n$"
	dosStubAt      = 0x4e
)

// PE builds a PE32 or PE32+ image. Defaults: PE64, x86_64 (x86 for PE32), an
// exe, one inert .text. Imports, exports and resources go into trailing
// .idata, .edata and .rsrc sections, in that order.
func PE(opts ...Option) []byte {
	s := newSpec(opts)
	is64 := s.bits == 64
	arch := s.arch
	if arch == archDefault {
		arch = X86_64
		if !is64 {
			arch = X86
		}
	}
	optSize := peOptSize32
	if is64 {
		optSize = peOptSize64
	}

	lfanew := peLfanew
	if len(s.rich) > 0 {
		lfanew = alignUp(peRichOffset+16+8*len(s.rich)+8, 16)
	}
	offOpt := lfanew + 4 + 20

	secs := s.withText(".text")
	hasIdata := len(s.imports) > 0 || s.hostileImp != nil
	nsec := len(secs)
	hasRsrc := len(s.resources) > 0 || s.hostileRsrc != nil
	if len(s.funcs) > 0 {
		nsec += 2 // .pdata, .xdata
	}
	if len(s.tls) > 0 {
		nsec++
	}
	for _, has := range []bool{hasIdata, len(s.delays) > 0, s.exports != nil, hasRsrc, len(s.relocs) > 0, s.pdb != ""} {
		if has {
			nsec++
		}
	}
	hdrEnd := offOpt + optSize + nsec*peSecHdrSize
	sizeOfHeaders := alignUp(hdrEnd, peFileAlign)

	type placed struct {
		hdr  pe.SectionHeader32
		data []byte
	}
	var out []placed
	rva := peSectAlign
	raw := sizeOfHeaders
	place := func(name string, data []byte) {
		var h pe.SectionHeader32
		copy(h.Name[:], name)
		h.VirtualSize = uint32(len(data))
		h.VirtualAddress = uint32(rva)
		if len(data) > 0 {
			h.SizeOfRawData = uint32(alignUp(len(data), peFileAlign))
			h.PointerToRawData = uint32(raw)
		}
		h.Characteristics = peSectionFlags(name)
		out = append(out, placed{h, data})
		rva = alignUp(rva+max(len(data), 1), peSectAlign)
		raw += int(h.SizeOfRawData)
	}
	for _, sec := range secs {
		place(sec.name, sec.data)
	}
	var textRVA uint32
	if i := slices.IndexFunc(out, func(p placed) bool { return trimName(p.hdr.Name[:]) == ".text" }); i >= 0 {
		textRVA = out[i].hdr.VirtualAddress
	}
	var exceptionDir, tlsDir pe.DataDirectory
	if len(s.funcs) > 0 {
		pdataRVA := uint32(rva)
		xdataRVA := uint32(alignUp(rva+12*len(s.funcs), peSectAlign))
		pdata, xdata := buildPdata(s.funcs, textRVA, xdataRVA)
		exceptionDir = pe.DataDirectory{VirtualAddress: pdataRVA, Size: uint32(len(pdata))}
		place(".pdata", pdata)
		place(".xdata", xdata)
	}
	if len(s.tls) > 0 {
		tlsDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: tlsDirSize(is64)}
		place(".tls", buildTLS(is64, peImageBase(is64, s.dll), uint32(rva), textRVA, s.tls))
	}
	var importDir, iatDir, exportDir, rsrcDir pe.DataDirectory
	if hasIdata {
		var data []byte
		var imp, iat pe.DataDirectory
		if s.hostileImp != nil {
			data, imp, iat = buildHostileIdata(uint32(rva), is64, *s.hostileImp)
		} else {
			data, imp, iat = buildIdata(uint32(rva), is64, s.imports)
		}
		importDir, iatDir = imp, iat
		place(".idata", data)
	}
	var delayDir pe.DataDirectory
	if len(s.delays) > 0 {
		var base uint64
		if s.delayVA {
			base = peImageBase(is64, s.dll)
		}
		data := buildDidat(uint32(rva), is64, s.delays, base)
		delayDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: uint32(32 * (len(s.delays) + 1))}
		place(".didat", data)
	}
	if s.exports != nil {
		tx := out[slices.IndexFunc(out, func(p placed) bool { return trimName(p.hdr.Name[:]) == ".text" })]
		data := buildEdata(uint32(rva), s.exports, tx.hdr.VirtualAddress, len(tx.data), s.exportBase, s.exportUnnamed)
		exportDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: uint32(len(data))}
		place(".edata", data)
	}
	if hasRsrc {
		var data []byte
		if s.hostileRsrc != nil {
			data = buildHostileRsrc(uint32(rva), *s.hostileRsrc)
		} else {
			data = buildRsrc(uint32(rva), s.resources, s.rsrcNameUnits)
		}
		rsrcDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: uint32(len(data))}
		place(".rsrc", data)
	}
	var relocDir pe.DataDirectory
	if len(s.relocs) > 0 {
		data := buildReloc(s.relocs, is64)
		relocDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: uint32(len(data))}
		place(".reloc", data)
	}
	var debugDir pe.DataDirectory
	if s.pdb != "" {
		// IMAGE_DEBUG_DIRECTORY, then the CodeView record it points at.
		data := make([]byte, 28+24, 28+24+len(s.pdb)+1)
		le := binary.LittleEndian
		le.PutUint32(data[12:], 2) // IMAGE_DEBUG_TYPE_CODEVIEW
		le.PutUint32(data[16:], uint32(24+len(s.pdb)+1))
		le.PutUint32(data[20:], uint32(rva)+28)
		le.PutUint32(data[24:], uint32(raw)+28)
		copy(data[28:], "RSDS")
		copy(data[32:48], "sbgen-pdb-guid!!")
		le.PutUint32(data[48:], 1)
		data = append(append(data, s.pdb...), 0)
		debugDir = pe.DataDirectory{VirtualAddress: uint32(rva), Size: 28}
		place(".debug", data)
	}
	sizeOfImage := uint32(rva)

	var text *pe.SectionHeader32
	var sizeCode, sizeData uint32
	for i := range out {
		h := &out[i].hdr
		if h.Characteristics&pe.IMAGE_SCN_CNT_CODE != 0 {
			sizeCode += h.SizeOfRawData
			if text == nil {
				text = h
			}
		} else {
			sizeData += h.SizeOfRawData
		}
	}
	if text == nil {
		text = &out[0].hdr
	}

	chars := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE)
	if is64 {
		chars |= pe.IMAGE_FILE_LARGE_ADDRESS_AWARE
	} else {
		chars |= pe.IMAGE_FILE_32BIT_MACHINE
	}
	if s.dll {
		chars |= pe.IMAGE_FILE_DLL
	}
	fh := pe.FileHeader{
		Machine:              peMachine(arch),
		NumberOfSections:     uint16(nsec),
		SizeOfOptionalHeader: uint16(optSize),
		Characteristics:      chars,
	}

	var dirs [peNumDirs]pe.DataDirectory
	dirs[pe.IMAGE_DIRECTORY_ENTRY_EXPORT] = exportDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = importDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE] = rsrcDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_IAT] = iatDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT] = delayDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION] = exceptionDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_TLS] = tlsDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC] = relocDir
	dirs[pe.IMAGE_DIRECTORY_ENTRY_DEBUG] = debugDir
	dllChars := uint16(pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT |
		pe.IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE)
	var opt any
	if is64 {
		base := peImageBase(true, s.dll)
		opt = &pe.OptionalHeader64{
			Magic: 0x20b, MajorLinkerVersion: 14,
			SizeOfCode: sizeCode, SizeOfInitializedData: sizeData,
			AddressOfEntryPoint: text.VirtualAddress, BaseOfCode: text.VirtualAddress,
			ImageBase: base, SectionAlignment: peSectAlign, FileAlignment: peFileAlign,
			MajorOperatingSystemVersion: 6, MajorSubsystemVersion: 6,
			SizeOfImage: sizeOfImage, SizeOfHeaders: uint32(sizeOfHeaders),
			Subsystem:          pe.IMAGE_SUBSYSTEM_WINDOWS_CUI,
			DllCharacteristics: dllChars | pe.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
			SizeOfStackReserve: 0x100000, SizeOfStackCommit: 0x1000,
			SizeOfHeapReserve: 0x100000, SizeOfHeapCommit: 0x1000,
			NumberOfRvaAndSizes: peNumDirs, DataDirectory: dirs,
		}
	} else {
		base := uint32(peImageBase(false, s.dll))
		opt = &pe.OptionalHeader32{
			Magic: 0x10b, MajorLinkerVersion: 14,
			SizeOfCode: sizeCode, SizeOfInitializedData: sizeData,
			AddressOfEntryPoint: text.VirtualAddress, BaseOfCode: text.VirtualAddress,
			ImageBase: base, SectionAlignment: peSectAlign, FileAlignment: peFileAlign,
			MajorOperatingSystemVersion: 6, MajorSubsystemVersion: 6,
			SizeOfImage: sizeOfImage, SizeOfHeaders: uint32(sizeOfHeaders),
			Subsystem:          pe.IMAGE_SUBSYSTEM_WINDOWS_CUI,
			DllCharacteristics: dllChars,
			SizeOfStackReserve: 0x100000, SizeOfStackCommit: 0x1000,
			SizeOfHeapReserve: 0x100000, SizeOfHeapCommit: 0x1000,
			NumberOfRvaAndSizes: peNumDirs, DataDirectory: dirs,
		}
	}

	var w bytes.Buffer
	dos := make([]byte, lfanew)
	dos[0], dos[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(dos[0x3c:], uint32(lfanew))
	if s.dosStub {
		copy(dos[dosStubAt:], dosStubMessage)
	}
	if len(s.rich) > 0 {
		putRich(dos, s.rich)
	}
	w.Write(dos)
	w.WriteString("PE\x00\x00")
	mustWrite(&w, binary.LittleEndian, fh)
	mustWrite(&w, binary.LittleEndian, opt)
	for _, p := range out {
		mustWrite(&w, binary.LittleEndian, p.hdr)
	}
	w.Write(make([]byte, sizeOfHeaders-w.Len()))

	lay := Layout{EntryOffset: int64(text.PointerToRawData)}
	for _, p := range out {
		if p.hdr.SizeOfRawData == 0 {
			lay.Sections = append(lay.Sections, SectionInfo{Name: trimName(p.hdr.Name[:]), Addr: uint64(p.hdr.VirtualAddress)})
			continue
		}
		lay.Sections = append(lay.Sections, SectionInfo{
			Name: trimName(p.hdr.Name[:]), Offset: int64(w.Len()), Size: int64(len(p.data)),
			Addr: uint64(p.hdr.VirtualAddress),
		})
		w.Write(p.data)
		w.Write(make([]byte, int(p.hdr.SizeOfRawData)-len(p.data)))
	}
	b := appendOverlay(w.Bytes(), s, &lay)
	s.record(lay)
	return b
}

// SizedPE builds a PE padded with a seeded random .data section so the file
// is exactly size bytes when size is a multiple of 0x200 and at least a few
// KiB (otherwise the smallest such PE not below size). Used for the 2 MB
// open benchmark and `sbgen pe`.
func SizedPE(size int, seed uint64, opts ...Option) []byte {
	opts = append([]Option{Seed(seed)}, opts...)
	base := PE(append(opts, Section(".data", nil))...)
	n := max(size-len(base), 1)
	for range 4 {
		b := PE(append(opts, Section(".data", Random(n, seed)))...)
		if len(b) >= size {
			return b
		}
		n += size - len(b)
	}
	return PE(append(opts, Section(".data", Random(n, seed)))...)
}

// putRich writes a Rich header at peRichOffset in dos. The key is the
// standard checksum: the offset of "DanS", plus every DOS header and stub
// byte before it rotated left by its index (e_lfanew skipped), plus each
// entry's comp ID rotated left by its count.
func putRich(dos []byte, tools []RichTool) {
	key := RichKey(dos[:peRichOffset], tools)
	le := binary.LittleEndian
	o := peRichOffset
	le.PutUint32(dos[o:], 0x536e6144^key) // "DanS"
	for i := 1; i < 4; i++ {
		le.PutUint32(dos[o+4*i:], key)
	}
	o += 16
	for _, t := range tools {
		le.PutUint32(dos[o:], (uint32(t.ID)<<16|uint32(t.Build))^key)
		le.PutUint32(dos[o+4:], t.Count^key)
		o += 8
	}
	copy(dos[o:], "Rich")
	le.PutUint32(dos[o+4:], key)
}

// RichKey computes the Rich header checksum for a header whose "DanS" sits
// at len(stub), stub being the bytes before it.
func RichKey(stub []byte, tools []RichTool) uint32 {
	key := uint32(len(stub))
	for i, b := range stub {
		if i >= 0x3c && i < 0x40 {
			continue
		}
		key += bits.RotateLeft32(uint32(b), i%32)
	}
	for _, t := range tools {
		key += bits.RotateLeft32(uint32(t.ID)<<16|uint32(t.Build), int(t.Count%32))
	}
	return key
}

// buildEdata lays out the export directory | EAT | name pointers | name
// ordinals | DLL name | function names, at rva. Export i points at
// textRVA + 16*i (wrapping inside .text). The address table has unnamed
// more functions after the named ones, and base (0 is 1) is the first
// one's ordinal.
func buildEdata(rva uint32, e *exportSpec, textRVA uint32, textLen int, base uint32, unnamed int) []byte {
	funcs := slices.Clone(e.funcs)
	slices.Sort(funcs)
	n := len(funcs)
	eat := 40
	namePtrs := eat + 4*(n+unnamed)
	ords := namePtrs + 4*n
	strs := ords + 2*n
	var names []byte
	names = append(names, e.dll...)
	names = append(names, 0)
	nameRVA := make([]uint32, n)
	for i, f := range funcs {
		nameRVA[i] = rva + uint32(strs+len(names))
		names = append(names, f...)
		names = append(names, 0)
	}
	data := make([]byte, strs+len(names))
	copy(data[strs:], names)
	le := binary.LittleEndian
	le.PutUint32(data[12:], rva+uint32(strs))  // Name
	le.PutUint32(data[16:], max(base, 1))      // Base
	le.PutUint32(data[20:], uint32(n+unnamed)) // NumberOfFunctions
	le.PutUint32(data[24:], uint32(n))         // NumberOfNames
	le.PutUint32(data[28:], rva+uint32(eat))
	le.PutUint32(data[32:], rva+uint32(namePtrs))
	le.PutUint32(data[36:], rva+uint32(ords))
	for i := range funcs {
		off := 0
		if textLen > 0 {
			off = (16 * i) % textLen
		}
		le.PutUint32(data[eat+4*i:], textRVA+uint32(off))
		le.PutUint32(data[namePtrs+4*i:], nameRVA[i])
		le.PutUint16(data[ords+2*i:], uint16(i))
	}
	for i := n; i < n+unnamed; i++ {
		off := 0
		if textLen > 0 {
			off = (16 * i) % textLen
		}
		le.PutUint32(data[eat+4*i:], textRVA+uint32(off))
	}
	return data
}

// buildDidat lays out delay-load descriptors | name tables | address
// tables | hint/names | dll names at rva. With base above 0 every
// address is a virtual address on that base and the attributes are 0
// (Visual C++ 6); else they are RVAs and the attributes 1.
func buildDidat(rva uint32, is64 bool, imps []importDLL, base uint64) []byte {
	le := binary.LittleEndian
	thunk := 4
	if is64 {
		thunk = 8
	}
	descSize := (len(imps) + 1) * 32
	thunkBytes := 0
	for _, d := range imps {
		thunkBytes += (len(d.funcs) + 1) * thunk
	}
	intOff := descSize
	iatOff := intOff + thunkBytes
	namesOff := iatOff + thunkBytes
	addr := func(off int) uint64 { return base + uint64(rva) + uint64(off) }
	var names []byte
	data := make([]byte, namesOff)
	nt, iat := intOff, iatOff
	for i, d := range imps {
		desc := data[i*32:]
		if base == 0 {
			le.PutUint32(desc, 1) // Attributes: RVAs
		}
		le.PutUint32(desc[12:], uint32(addr(iat))) // ImportAddressTableRVA
		le.PutUint32(desc[16:], uint32(addr(nt)))  // ImportNameTableRVA
		for _, f := range d.funcs {
			v, ok := ordinalThunk(f, is64)
			if !ok {
				v = addr(namesOff + len(names))
				names = append(append(append(names, 0, 0), f...), 0)
				if len(names)%2 != 0 {
					names = append(names, 0)
				}
			}
			if is64 {
				le.PutUint64(data[nt:], v)
				le.PutUint64(data[iat:], v)
			} else {
				le.PutUint32(data[nt:], uint32(v))
				le.PutUint32(data[iat:], uint32(v))
			}
			nt += thunk
			iat += thunk
		}
		nt += thunk
		iat += thunk
		le.PutUint32(data[i*32+4:], uint32(addr(namesOff+len(names)))) // DllNameRVA
		names = append(append(names, d.dll...), 0)
	}
	return append(data, names...)
}

// ordinalThunk is the thunk of a function written "#N": an import by
// ordinal N.
func ordinalThunk(f string, is64 bool) (uint64, bool) {
	if len(f) < 2 || f[0] != '#' {
		return 0, false
	}
	n, err := strconv.ParseUint(f[1:], 10, 16)
	if err != nil {
		return 0, false
	}
	if is64 {
		return 1<<63 | n, true
	}
	return 1<<31 | n, true
}

// buildRsrc lays out a three-level resource tree (type, name ID, language),
// IDs only and sorted, as rc.exe writes it: every directory, then the data
// entries, then the data, 8-aligned.
// With nameUnits > 0, every name-level entry is named by one shared
// IMAGE_RESOURCE_DIR_STRING_U placed after the data entries.
func buildRsrc(rva uint32, res []resource, nameUnits int) []byte {
	type dir struct {
		ids  []uint16
		kids []*dir // nil for a language directory
		leaf []int  // resource indexes, for a language directory
	}
	res = slices.Clone(res)
	slices.SortStableFunc(res, func(a, b resource) int {
		if a.typ != b.typ {
			return int(a.typ) - int(b.typ)
		}
		if a.id != b.id {
			return int(a.id) - int(b.id)
		}
		return int(a.lang) - int(b.lang)
	})
	root := &dir{}
	for i, r := range res {
		if len(root.ids) == 0 || root.ids[len(root.ids)-1] != r.typ {
			root.ids = append(root.ids, r.typ)
			root.kids = append(root.kids, &dir{})
		}
		td := root.kids[len(root.kids)-1]
		if len(td.ids) == 0 || td.ids[len(td.ids)-1] != r.id {
			td.ids = append(td.ids, r.id)
			td.kids = append(td.kids, &dir{})
		}
		ld := td.kids[len(td.kids)-1]
		ld.ids = append(ld.ids, r.lang)
		ld.leaf = append(ld.leaf, i)
	}
	// Breadth-first offsets for directories.
	order := []*dir{root}
	for i := 0; i < len(order); i++ {
		order = append(order, order[i].kids...)
	}
	dirOff := map[*dir]int{}
	off := 0
	for _, d := range order {
		dirOff[d] = off
		off += 16 + 8*len(d.ids)
	}
	entOff := off
	off += 16 * len(res)
	nameOff := off
	if nameUnits > 0 {
		off += 2 + 2*nameUnits
	}
	dataOff := make([]int, len(res))
	for i, r := range res {
		off = alignUp(off, 8)
		dataOff[i] = off
		off += len(r.data)
	}
	data := make([]byte, off)
	le := binary.LittleEndian
	for _, d := range order {
		o := dirOff[d]
		le.PutUint16(data[o+14:], uint16(len(d.ids))) // NumberOfIdEntries
		named := nameUnits > 0 && d.kids != nil && d != root && d.kids[0].kids == nil
		for j, id := range d.ids {
			e := o + 16 + 8*j
			le.PutUint32(data[e:], uint32(id))
			if named {
				le.PutUint32(data[e:], 0x80000000|uint32(nameOff))
			}
			if d.kids != nil {
				le.PutUint32(data[e+4:], 0x80000000|uint32(dirOff[d.kids[j]]))
			} else {
				le.PutUint32(data[e+4:], uint32(entOff+16*d.leaf[j]))
			}
		}
	}
	for i, r := range res {
		e := entOff + 16*i
		le.PutUint32(data[e:], rva+uint32(dataOff[i]))
		le.PutUint32(data[e+4:], uint32(len(r.data)))
		copy(data[dataOff[i]:], r.data)
	}
	if nameUnits > 0 {
		le.PutUint16(data[nameOff:], uint16(nameUnits))
		for i := range nameUnits {
			le.PutUint16(data[nameOff+2+2*i:], uint16('A'+i%26))
		}
	}
	return data
}

// buildHostileRsrc lays out HostileResources: a root directory of named
// entries, each pointing at its own data entry with an RVA past any image,
// then a run of the code unit h.units that every name points into.
func buildHostileRsrc(rva uint32, h hostileRsrc) []byte {
	le := binary.LittleEndian
	if h.odd {
		return buildOddRsrc(rva)
	}
	dirLen := 16 + 8*h.entries
	entOff := dirLen
	runOff := alignUp(entOff+16*h.entries, 8)
	data := make([]byte, runOff+2*h.distinct+2*int(h.units)+2)
	le.PutUint16(data[12:], uint16(h.entries)) // NumberOfNamedEntries
	for i := range h.entries {
		e := 16 + 8*i
		le.PutUint32(data[e:], 0x80000000|uint32(runOff+2*(i%h.distinct)))
		le.PutUint32(data[e+4:], uint32(entOff+16*i))          // a leaf at the type level
		le.PutUint32(data[entOff+16*i:], 0xfff00000+uint32(i)) // data RVA past the image
		if h.live {
			le.PutUint32(data[entOff+16*i:], rva) // the tree's own first bytes
		}
		if h.notDir {
			le.PutUint32(data, 0x6846) // Characteristics: an address, not 0
		}
		le.PutUint32(data[entOff+16*i+4:], 16)
	}
	for o := runOff; o+1 < len(data); o += 2 {
		le.PutUint16(data[o:], h.units)
	}
	return data
}

// buildHostileIdata lays out h.dlls descriptors that share one name and
// one array of h.thunks thunks (both the INT and the IAT), each thunk
// naming "f".
func buildHostileIdata(rva uint32, is64 bool, h hostileImp) (data []byte, importDir, iatDir pe.DataDirectory) {
	le := binary.LittleEndian
	tsize := 4
	if is64 {
		tsize = 8
	}
	descLen := 20 * (h.dlls + 1)
	nameOff := descLen
	hintOff := alignUp(nameOff+len(h.dll)+1, 2)
	thunkOff := alignUp(hintOff+4, 8)
	data = make([]byte, thunkOff+tsize*(h.thunks+1))
	copy(data[nameOff:], h.dll)
	copy(data[hintOff+2:], "f")
	for i := range h.dlls {
		d := data[20*i:]
		le.PutUint32(d, rva+uint32(thunkOff))      // OriginalFirstThunk
		le.PutUint32(d[12:], rva+uint32(nameOff))  // Name
		le.PutUint32(d[16:], rva+uint32(thunkOff)) // FirstThunk
	}
	for j := range h.thunks {
		le.PutUint32(data[thunkOff+tsize*j:], rva+uint32(hintOff))
	}
	importDir = pe.DataDirectory{VirtualAddress: rva, Size: uint32(descLen)}
	iatDir = pe.DataDirectory{VirtualAddress: rva + uint32(thunkOff), Size: uint32(tsize * (h.thunks + 1))}
	return data, importDir, iatDir
}

// buildIdata lays out descriptors | ILTs | IATs | hint/names | dll names,
// all inside one section at rva (which is how debug/pe expects them).
func buildIdata(rva uint32, is64 bool, imps []importDLL) (data []byte, importDir, iatDir pe.DataDirectory) {
	thunk := 4
	if is64 {
		thunk = 8
	}
	descSize := (len(imps) + 1) * 20
	thunkBytes := 0
	for _, d := range imps {
		thunkBytes += (len(d.funcs) + 1) * thunk
	}
	iltOff := descSize
	iatOff := iltOff + thunkBytes
	namesOff := iatOff + thunkBytes

	// Hint/name entries and DLL names.
	var names []byte
	hintRVA := make([][]uint32, len(imps))
	dllRVA := make([]uint32, len(imps))
	for i, d := range imps {
		for _, f := range d.funcs {
			if _, ok := ordinalThunk(f, is64); ok {
				hintRVA[i] = append(hintRVA[i], 0) // by ordinal: no hint/name
				continue
			}
			hintRVA[i] = append(hintRVA[i], rva+uint32(namesOff+len(names)))
			names = append(names, 0, 0)
			names = append(names, f...)
			names = append(names, 0)
			if len(names)%2 != 0 {
				names = append(names, 0)
			}
		}
	}
	for i, d := range imps {
		dllRVA[i] = rva + uint32(namesOff+len(names))
		names = append(names, d.dll...)
		names = append(names, 0)
	}

	data = make([]byte, namesOff+len(names))
	copy(data[namesOff:], names)
	ilt, iat := iltOff, iatOff
	for i := range imps {
		desc := data[i*20:]
		binary.LittleEndian.PutUint32(desc[0:], rva+uint32(ilt))  // OriginalFirstThunk
		binary.LittleEndian.PutUint32(desc[12:], dllRVA[i])       // Name
		binary.LittleEndian.PutUint32(desc[16:], rva+uint32(iat)) // FirstThunk
		for j, h := range hintRVA[i] {
			v := uint64(h)
			if o, ok := ordinalThunk(imps[i].funcs[j], is64); ok { //nolint:gosec // one hint per function
				v = o
			}
			if is64 {
				binary.LittleEndian.PutUint64(data[ilt:], v)
				binary.LittleEndian.PutUint64(data[iat:], v)
			} else {
				binary.LittleEndian.PutUint32(data[ilt:], uint32(v))
				binary.LittleEndian.PutUint32(data[iat:], uint32(v))
			}
			ilt += thunk
			iat += thunk
		}
		ilt += thunk // null terminator
		iat += thunk
	}
	importDir = pe.DataDirectory{VirtualAddress: rva, Size: uint32(descSize)}
	iatDir = pe.DataDirectory{VirtualAddress: rva + uint32(iatOff), Size: uint32(thunkBytes)}
	return data, importDir, iatDir
}

// buildReloc writes base relocation blocks, one per 4 KiB page, for the
// pointer slots at rvas: IMAGE_REL_BASED_DIR64 on PE32+, HIGHLOW on PE32,
// each block padded to 4 bytes with an ABSOLUTE entry.
func buildReloc(rvas []uint32, is64 bool) []byte {
	typ := uint16(3)
	if is64 {
		typ = 10
	}
	rs := slices.Clone(rvas)
	slices.Sort(rs)
	var out []byte
	for i := 0; i < len(rs); {
		page := rs[i] &^ 0xfff
		var ents []uint16
		for ; i < len(rs) && rs[i]&^0xfff == page; i++ {
			ents = append(ents, typ<<12|uint16(rs[i]&0xfff))
		}
		if len(ents)%2 != 0 {
			ents = append(ents, 0)
		}
		out = binary.LittleEndian.AppendUint32(out, page)
		out = binary.LittleEndian.AppendUint32(out, uint32(8+2*len(ents)))
		for _, e := range ents {
			out = binary.LittleEndian.AppendUint16(out, e)
		}
	}
	return out
}

func peMachine(a Arch) uint16 {
	switch a {
	case X86:
		return pe.IMAGE_FILE_MACHINE_I386
	case ARM:
		return pe.IMAGE_FILE_MACHINE_ARMNT
	case AArch64:
		return pe.IMAGE_FILE_MACHINE_ARM64
	}
	return pe.IMAGE_FILE_MACHINE_AMD64
}

// peImageBase is the image base PE() writes.
func peImageBase(is64, dll bool) uint64 {
	switch {
	case is64 && dll:
		return 0x180000000
	case is64:
		return 0x140000000
	case dll:
		return 0x10000000
	}
	return 0x400000
}

func peSectionFlags(name string) uint32 {
	switch name {
	case ".text":
		return pe.IMAGE_SCN_CNT_CODE | pe.IMAGE_SCN_MEM_EXECUTE | pe.IMAGE_SCN_MEM_READ
	case ".data", ".idata", ".bss", ".tls":
		return pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_WRITE
	}
	return pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ
}

// buildOddRsrc lays out OddResourceTree: the root at 0, the name
// directory of type 10 at 0x20, the language directory of its name 5 at
// 0x40, six data entries at 0x70, the name "FR" at 0xd0, the data at 0xd8.
func buildOddRsrc(rva uint32) []byte {
	const (
		dirA, dirB = 0x20, 0x40
		ents       = 0x70
		name       = 0xd0
		blob       = 0xd8
		sub        = 0x80000000
	)
	le := binary.LittleEndian
	data := make([]byte, blob+64)
	entry := func(dir, i int, id, to uint32) {
		le.PutUint32(data[dir+16+8*i:], id)
		le.PutUint32(data[dir+16+8*i+4:], to)
	}
	leaf := func(i int) uint32 { return uint32(ents + 16*i) } //nolint:gosec // small
	le.PutUint16(data[14:], 2)
	entry(0, 0, 6, leaf(0)) // a leaf at the type level
	entry(0, 1, 10, sub|dirA)
	le.PutUint16(data[dirA+14:], 2)
	entry(dirA, 0, 5, sub|dirB)
	entry(dirA, 1, 9, leaf(1)) // a leaf at the name level
	le.PutUint16(data[dirB+12:], 1)
	le.PutUint16(data[dirB+14:], 4)
	entry(dirB, 0, sub|name, leaf(2))    // a language that is a name
	entry(dirB, 1, 1033, sub|leaf(5))    // marked a directory, and a data entry
	entry(dirB, 2, 0xc75c8, leaf(3))     // a language of 20 bits
	entry(dirB, 3, 0x100000, leaf(4))    // past 20 bits: not listed
	entry(dirB, 4, 0x7fffffff, sub|dirB) // past 20 bits and its own directory: not followed
	for i := range 6 {
		le.PutUint32(data[ents+16*i:], rva+blob)
		le.PutUint32(data[ents+16*i+4:], uint32(10+i)) //nolint:gosec // small
	}
	le.PutUint16(data[name:], 2)
	le.PutUint16(data[name+2:], 'F')
	le.PutUint16(data[name+4:], 'R')
	copy(data[blob:], "sbgen odd resource tree data, shared by every entry")
	return data
}
