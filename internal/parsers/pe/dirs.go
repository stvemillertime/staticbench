package pe

import (
	"cmp"
	"crypto/md5" //nolint:gosec // imphash is md5 by definition
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
)

// Work caps for hostile tables. Each is far above what a linker writes.
const (
	maxImportDLLs   = 4096
	maxThunksPerDLL = 65536
	maxExports      = 65536
	maxResources    = 16384
	// maxResourceDirs caps the directories of one walk: a tree may name
	// one directory from many entries, and each is walked as YARA-X does.
	maxResourceDirs   = 65536
	maxNameLen        = 512
	resourceTreeDepth = 3
	// A resource directory's sanity checks are YARA-X's (parse_rsrc_dir,
	// parse_rsrc_dir_entry), so sb.pe.resources.* finds what pe.resources
	// does: a directory whose Characteristics is not
	// 0 is not one, a directory has at most this many named and this
	// many ID entries, a name of maxResourceName characters or more is
	// no name, and a language ID is at most maxResourceLang. 33ab87d5…
	// points its resource directory at a table of addresses: read as a
	// directory it had Characteristics 0x6846 and 27,020 entries, and
	// made 15,554 resources named by its .rdata.
	// maxImports caps the imported functions of all DLLs together, as
	// YARA-X's MAX_PE_IMPORTS does: e6df8a08… (390 KB) has descriptors
	// of garbage whose thunks ran 4,096 DLLs deep and took 557 MB and
	// 454 ms to walk. A descriptor whose DLL name is not one (YARA-X's
	// dll_name_at_rva) is skipped with its thunks, a thunk above the
	// largest ordinal import is no import, and a function name is 1 to
	// maxFuncName printable ASCII bytes (parse_import_by_name).
	maxImports  = 16384
	maxFuncName = 1024

	maxResourceEntries = 32768
	maxResourceName    = 1000
	maxResourceLang    = 0xfffff
	// yrResourceEntries is YARA-X's MAX_PE_RESOURCE_DIR_ENTRIES (1.25.0):
	// the entries all the directories of a walk declare, after which it
	// reads no more of the tree. Its walk is breadth first and this one
	// is not, so a tree past it mirrors nothing.
	yrResourceEntries = 1 << 18
)

// imports walks the import descriptors, emitting sb.pe.imports
// ("dll!func" or "dll!ord<N>", spans on the IAT slot and the name) and
// sb.pe.imphash (pefile's algorithm). An import by ordinal has YARA-X's
// name (importOrdName), in both, and its rows are at the ordinal: the
// low word of its thunk.
// Both mirror derived paths: YARA-X has no pe.imports field (the features
// adapter builds it from import_details) and pe.imphash is a function, not
// module output; TestMirrorsMatchYARAX checks the hash with a rule.
func (p *parser) imports() {
	p.apart = false
	d := p.dirs[dirImport]
	if d.rva == 0 || d.size == 0 {
		return
	}
	f := p.f
	tsize := 4
	ordFlag := uint64(1) << 31
	if p.is64 {
		tsize, ordFlag = 8, 1<<63
	}
	var hashParts []string
	nfeat, nfunc := 0, 0
descriptors:
	for i := 0; ; i++ {
		if p.f.Tick() { // the interrupt
			break
		}
		if i == maxImportDLLs {
			f.Anomaly("import-descriptors-unterminated", -1, "more than %d", maxImportDLLs)
			break
		}
		desc, descOff, ok := p.read(d.rva+uint32(20*i), 20) //nolint:gosec // i < maxImportDLLs
		if !ok {
			f.Anomaly("import-directory-truncated", descOff, "descriptor %d", i)
			break
		}
		oft, nameRVA, ft := le.Uint32(desc), le.Uint32(desc[12:]), le.Uint32(desc[16:])
		if oft == 0 && nameRVA == 0 && ft == 0 && le.Uint32(desc[4:]) == 0 && le.Uint32(desc[8:]) == 0 {
			break
		}
		lib, nameOff, ok := p.cstring(nameRVA)
		switch {
		case !ok:
			f.Anomaly("import-name-unmapped", descOff+12, "RVA %#x", nameRVA)
			continue
		case !dllName(lib):
			f.Anomaly("import-name-invalid", nameOff, "%q", lib)
			continue
		}
		if !f.AddLibrary(lib) {
			break
		}
		listed := false // YARA-X lists a DLL once it has a function
		list := oft
		if list == 0 {
			list = ft
		}
		for j := 0; ; j++ {
			if p.f.Tick() { // the interrupt
				break
			}
			if j == maxThunksPerDLL {
				f.Anomaly("import-thunks-unterminated", descOff, "%s: more than %d", lib, maxThunksPerDLL)
				break
			}
			step := uint32(j * tsize) //nolint:gosec // j < maxThunksPerDLL
			tb, toff, ok := p.read(list+step, tsize)
			if !ok {
				f.Anomaly("import-thunk-unmapped", descOff, "%s: thunk %d at RVA %#x", lib, j, list+step)
				break
			}
			var v uint64
			if p.is64 {
				v = le.Uint64(tb)
			} else {
				v = uint64(le.Uint32(tb))
			}
			if v == 0 {
				break
			}
			if v&ordFlag != 0 && v&^ordFlag > 0xffff || v&ordFlag == 0 && v > 0xffffffff {
				continue // above the largest ordinal import: not an import (YARA-X's max_thunk)
			}
			if nfunc >= maxImports {
				f.Anomaly("import-count-huge", descOff, "more than %d functions", maxImports)
				break descriptors
			}
			iatRVA := ft + step
			iatOff, ok := p.rva(iatRVA)
			symOff := iatOff
			if !ok || !obj.Fits(p.size, uint64(iatOff), uint64(tsize)) { //nolint:gosec // iatOff >= 0
				// The IAT slot is unmapped or runs past EOF (FuzzParsePE): the
				// entry is the thunk, and the slot is not in the file
				// (FuzzAddr: Offset is always Addr's offset or -1).
				iatOff = toff
				if !ok {
					symOff = -1
				}
			}
			sym := obj.Symbol{Kind: obj.SymImport, Library: lib, Addr: p.base + uint64(iatRVA), Offset: symOff,
				Entry: obj.Range{Offset: iatOff, Length: int64(tsize)}}
			var name, hashName string
			var nameLoc obj.Loc
			byOrd := v&ordFlag != 0
			if byOrd {
				name = importOrdName(lib, uint16(v)) //nolint:gosec // the low word
				hashName, nameLoc = strings.ToLower(name), obj.L(toff, 2, "ordinal")
			} else {
				hn := uint32(v) //nolint:gosec // under 2^32: checked above
				s, off, ok := p.importByName(hn)
				if !ok {
					f.Anomaly("import-hint-name-unmapped", toff, "%s: RVA %#x", lib, hn)
					continue
				}
				name, hashName, nameLoc = s, strings.ToLower(s), obj.L(off, int64(len(s)), "name")
			}
			sym.Name = name
			nfunc++
			if !listed {
				listed = true
				f.Add("sb.pe.import_details.library_name", lib, p.mirror("pe.import_details.library_name"), obj.L(nameOff, int64(len(lib)), "name"))
			}
			if !f.AddSymbol(sym) {
				break
			}
			hashParts = append(hashParts, imphashLib(lib)+"."+hashName)
			if nfeat < obj.MaxFeatures {
				nfeat++
				f.Add("sb.pe.imports", lib+"!"+name, p.mirror("pe.imports"), obj.L(iatOff, int64(tsize), "iat"), nameLoc)
				// YARA-X's own rows for it: the name at the name, or the
				// name it gives an ordinal and the ordinal, at the ordinal.
				f.Add("sb.pe.import_details.functions.name", name, p.mirror("pe.import_details.functions.name"), nameLoc)
				if byOrd {
					f.Add("sb.pe.import_details.functions.ordinal", strconv.FormatUint(v&0xffff, 10), p.mirror("pe.import_details.functions.ordinal"), nameLoc)
				}
			} else if nfeat == obj.MaxFeatures {
				nfeat++
				f.Capped = append(f.Capped, "sb.pe.imports")
			}
		}
	}
	if len(hashParts) > 0 {
		sum := md5.Sum([]byte(strings.Join(hashParts, ","))) //nolint:gosec // definition
		off, _ := p.rva(d.rva)                               // mapped: directories() cleared it otherwise
		f.Add("sb.pe.imphash", hex.EncodeToString(sum[:]), "pe.imphash", obj.L(off, min(int64(d.size), p.size-off), "import directory"))
	}
}

// importOrdName is the name YARA-X gives the import of lib by ordinal
// (parser.rs ord_to_name, 1.25.0): the function's own for the ordinals
// it knows of ws2_32.dll, wsock32.dll and oleaut32.dll, else "ord<N>".
func importOrdName(lib string, ord uint16) string {
	var names map[uint16]string
	switch {
	case strings.EqualFold(lib, "ws2_32.dll"), strings.EqualFold(lib, "wsock32.dll"):
		names = wsock32Ords
	case strings.EqualFold(lib, "oleaut32.dll"):
		names = oleaut32Ords
	}
	if s, ok := names[ord]; ok {
		return s
	}
	return ordName(uint32(ord))
}

// dllName is YARA-X's test of an import's DLL name: UTF-8 with no
// control character, space or any of "*<>?|.
func dllName(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f || strings.ContainsRune(` "*<>?|`, c) {
			return false
		}
	}
	return true
}

// imphashLib lowercases a DLL name and drops a .dll, .ocx or .sys suffix.
func imphashLib(lib string) string {
	lib = strings.ToLower(lib)
	if i := strings.LastIndexByte(lib, '.'); i >= 0 {
		switch lib[i+1:] {
		case "dll", "ocx", "sys":
			return lib[:i]
		}
	}
	return lib
}

// exports reads the export directory: sb.pe.dll_name, then each named
// export (sb.pe.export_details.name) and forwarder.
func (p *parser) exports() {
	p.apart = false
	d := p.dirs[dirExport]
	if d.rva == 0 || d.size == 0 {
		return
	}
	f := p.f
	dir, dirOff, ok := p.read(d.rva, 40)
	if !ok {
		f.Anomaly("export-directory-truncated", dirOff, "")
		return
	}
	if d.size < 40 {
		// YARA-X reads the directory inside its Size and so reads none
		// here (c59ac795…, Size 8): the exports are the parser's rows.
		p.apart = true
	}
	f.Add("sb.pe.export_timestamp", strconv.FormatUint(uint64(le.Uint32(dir[4:])), 10), p.mirror("pe.export_timestamp"), obj.L(dirOff+4, 4, "TimeDateStamp"))
	// A name YARA-X refuses (a space, a control character: its
	// dll_name_at_rva) or an empty one (no evidence of its module) is
	// still the file's: the parser's row, which mirrors nothing.
	if name, off, ok := p.cstring(le.Uint32(dir[12:])); ok {
		mirror := p.mirror("pe.dll_name")
		if name == "" || !dllName(name) {
			mirror = ""
		}
		f.Add("sb.pe.dll_name", name, mirror, obj.L(off, int64(len(name)), "Name"))
	}
	base := le.Uint32(dir[16:])
	nfuncs, nnames := le.Uint32(dir[20:]), le.Uint32(dir[24:])
	aof, aon, aoo := le.Uint32(dir[28:]), le.Uint32(dir[32:]), le.Uint32(dir[36:])
	if d.size >= 40 { // YARA-X reads the directory inside its size
		p.exportOrdinals(dirOff, base, nfuncs, aof)
	}
	if nfuncs > maxExports || nnames > maxExports {
		f.Anomaly("export-count-huge", dirOff+20, "%d functions, %d names", nfuncs, nnames)
		return
	}
	eat, _, ok := p.read(aof, int(4*nfuncs))
	if !ok && nfuncs > 0 {
		f.Anomaly("export-table-unmapped", dirOff+28, "RVA %#x, %d entries", aof, nfuncs)
		return
	}
	namePtrs, _, ok1 := p.read(aon, int(4*nnames))
	ords, _, ok2 := p.read(aoo, int(2*nnames))
	if nnames > 0 && (!ok1 || !ok2) {
		f.Anomaly("export-names-unmapped", dirOff+32, "%d names", nnames)
		nnames = 0
	}
	type named struct {
		name string
		loc  obj.Loc
		k    uint32 // its place among the names
	}
	names := map[uint32]named{}
	for k := range nnames {
		if p.f.Tick() { // the interrupt
			break
		}
		idx := uint32(le.Uint16(ords[2*k:]))
		if idx >= nfuncs {
			f.Anomaly("export-ordinal-out-of-range", -1, "name %d -> index %d of %d", k, idx, nfuncs)
			continue
		}
		// As long as YARA-X's str_at_rva reads: up to maxFuncName bytes,
		// no NUL asked for. A name that is not UTF-8 is none to YARA-X
		// and stays as the parser's row.
		s, off, ok := p.bytesAt(le.Uint32(namePtrs[4*k:]), maxFuncName)
		if !ok {
			f.Anomaly("export-name-unmapped", -1, "name %d", k)
			continue
		}
		if _, dup := names[idx]; !dup {
			names[idx] = named{s, obj.L(off, int64(len(s)), "name"), k}
		}
	}
	nfeat := 0
	for i := range nfuncs {
		if p.f.Tick() { // the interrupt
			break
		}
		rva := le.Uint32(eat[4*i:])
		if rva == 0 {
			continue
		}
		nm, hasName := names[i]
		name := nm.name
		if !hasName {
			name = ordName(base + i)
		}
		sym := obj.Symbol{Kind: obj.SymExport, Name: name, Addr: p.base + uint64(rva), Offset: -1}
		var code obj.Loc
		forward := rva >= d.rva && rva-d.rva < d.size
		if !forward {
			if off, ok := p.rva(rva); ok {
				sym.Offset, code = off, obj.L(off, 1, "code")
			}
		}
		if !f.AddSymbol(sym) {
			break
		}
		if nfeat >= obj.MaxFeatures {
			if nfeat == obj.MaxFeatures {
				f.Capped = append(f.Capped, "sb.pe.export_details.name")
			}
			nfeat++
			continue
		}
		nfeat++
		if hasName {
			// YARA-X's name is UTF-8 (str_at_rva); an empty one is no
			// evidence. It lists the first yrMaxExports functions and
			// looks among the first yrMaxExports names (8943c8db…, a Qt
			// library of 20,000 exports). Any other is the parser's row.
			mirror := p.mirror("pe.export_details.name")
			if name == "" || !utf8.ValidString(name) || i >= yrMaxExports || nm.k >= yrMaxExports {
				mirror = ""
			}
			f.Add("sb.pe.export_details.name", name, mirror, code, nm.loc)
		}
		if forward {
			if fw, off, ok := p.bytesAt(rva, maxFuncName); ok {
				mirror := p.mirror("pe.export_details.forward_name")
				if i >= yrMaxExports {
					mirror = ""
				}
				f.Add("sb.pe.export_details.forward_name", fw, mirror, obj.L(off, int64(len(fw)), "forwarder"))
			}
		}
	}
}

// yrMaxExports is YARA-X's MAX_PE_EXPORTS.
const yrMaxExports = 16384

// exportOrdinals emits sb.pe.export_details.ordinal for every function
// YARA-X lists (parser.rs parse_exports, 1.25.0): one per slot of the
// address table, up to NumberOfFunctions, yrMaxExports and the end of
// the file, whatever the slot holds. An ordinal is not written anywhere:
// it is Base plus the slot's index, so its row is at the slot and at
// Base.
func (p *parser) exportOrdinals(dirOff int64, base, nfuncs, aof uint32) {
	if aof == 0 {
		return
	}
	eat, ok := p.rva(aof)
	if !ok {
		return
	}
	for i := range min(nfuncs, yrMaxExports) {
		at := eat + 4*int64(i)
		if p.f.Tick() || at+4 > p.size { // the interrupt
			return
		}
		ord := uint64(base) + uint64(i)
		if ord > math.MaxUint32 {
			continue
		}
		p.f.Add("sb.pe.export_details.ordinal", strconv.FormatUint(ord, 10), "pe.export_details.ordinal",
			obj.L(at, 4, "AddressOfFunctions"), obj.L(dirOff+16, 4, "Base"))
	}
}

// resource is one leaf of the resource tree.
type resource struct {
	typ, name    uint32 // IDs, when not named
	typStr, nStr uint64 // 1 + the name string's file offset, when named; 0 when not
	// typUnk and nameUnk say the entry's name was too long to be one
	// (YARA-X's ResourceId::Unknown): neither an ID nor a string.
	typUnk, nameUnk bool
	lang            uint32
	// A language is an ID, a name (langStr, as typStr) or neither
	// (langUnk); langAt is 0 for a resource above the language level.
	langStr   uint64
	langUnk   bool
	level     int // of the directory that holds its data entry
	off, size int64
	// typ32 is the type entry's whole Name field, which is what YARA-X
	// takes as the type's ID. idAt is the file offset of the name
	// entry's Name field when it holds an ID (0 when it is a string or
	// the tree has no name level), id32 that ID, and sizeAt the offset
	// of the data entry's Size field.
	// typAt and langAt are the offsets of the type and language
	// entries' Name fields (0 when the tree has no such level).
	typ32, id32   uint32
	idAt, sizeAt  int64
	typAt, langAt int64
	// fits says the data is in the file: off and size are a region. yr
	// says YARA-X lists the resource (parse_resources: a Size and an
	// RVA above 0, a Size under 0x3fffffff), which it does wherever
	// the data is. A resource that does not fit is kept only for the
	// rows that have a place without the data (id, length, the version
	// block when its start is in the file: off is then -1 or that start).
	fits, yr bool
	// yoff is where YARA-X reads the data (yrva), -1 when it has no
	// offset in the file. It is off except in a file whose sections
	// YARA-X maps otherwise (yarax.go).
	yoff int64
}

// labelPart is a resource's type or name as a part of its region's
// label: at most a third of evidence.MaxRegionLabel characters.
func labelPart(s string) string {
	v, _ := obj.Clip(s, evidence.MaxRegionLabel/3)
	return v
}

// resources reads the resource tree where the section table says it is,
// and where YARA-X reads it (yarax.go). They are one place in nearly every
// file, and the rows then mirror pe.resources.*, pe.version_info and the
// root directory's fields. Where they are two, the file's tree is the
// parser's own rows (no mirror: YARA-X does not hold them) and its
// regions, and the tree YARA-X reads at the other place, if there is one,
// is the mirrors, each at the bytes YARA-X took it from.
func (p *parser) resources() {
	d := p.dirs[dirResource]
	if d.rva == 0 || d.size == 0 {
		return
	}
	root, ok := p.rva(d.rva)
	if !ok {
		return
	}
	yroot, yok := p.yrva(d.rva)
	own, whole := p.resourceTree(root, p.rva, true)
	if yok && yroot == root {
		p.resourceRows(root, own, whole, true)
		p.versionInfo(own, whole)
		return
	}
	p.resourceRows(root, own, false, true)
	p.versionInfo(own, false)
	if yok && yroot < p.size {
		theirs, whole := p.resourceTree(yroot, p.yrva, false)
		if !whole {
			return
		}
		theirs = slices.DeleteFunc(theirs, func(r resource) bool { return !r.yr })
		p.resourceRows(yroot, theirs, true, false)
		p.versionInfo(theirs, true)
	}
}

// resourceTree walks the three-level resource tree (type, name, language)
// at root. Offsets inside the tree are relative to root; a resource's
// data is at the offset rva gives its RVA. Anomalies are recorded when
// report is set: the walk of the place only YARA-X reads records none.
// whole says YARA-X reads the whole tree too: its directories declare no
// more than yrResourceEntries entries.
func (p *parser) resourceTree(root int64, rva func(uint32) (int64, bool), report bool) (out []resource, whole bool) {
	declared := 0
	f := anomalies{p.f, report}
	// What YARA-X's walk does (parse_resources) and a strict reader would
	// not: a directory is read again from every entry that names it, three
	// levels deep at most; it has the entries the file has room for; an
	// entry is a resource whenever what it points at reads as a data entry
	// (a Size and an RVA above 0), at any level and whether or not it is
	// marked a directory; and an ID is the whole 32-bit Name field.
	var path [resourceTreeDepth]uint32 // the directories above this one
	dirs, full := 0, false
	var walk func(level int, rel uint32, cur resource)
	walk = func(level int, rel uint32, cur resource) {
		if slices.Contains(path[:level], rel) {
			f.Anomaly("resource-directory-loop", root+int64(rel), "")
		}
		path[level] = rel
		if dirs++; dirs > maxResourceDirs {
			if dirs == maxResourceDirs+1 {
				f.Anomaly("resource-count-huge", root+int64(rel), "more than %d directories", maxResourceDirs)
			}
			return
		}
		hdr, ok := obj.Bytes(p.data, obj.U64(root)+uint64(rel), 16)
		if !ok {
			f.Anomaly("resource-directory-past-eof", root+int64(rel), "level %d", level)
			return
		}
		named, ids := int(le.Uint16(hdr[12:])), int(le.Uint16(hdr[14:]))
		if c := le.Uint32(hdr); c != 0 {
			f.Anomaly("resource-directory-not-a-directory", root+int64(rel), "level %d: Characteristics %#x, not 0", level, c)
			return
		}
		if named > maxResourceEntries || ids > maxResourceEntries {
			f.Anomaly("resource-directory-not-a-directory", root+int64(rel), "level %d: %d named and %d ID entries", level, named, ids)
			return
		}
		n := named + ids
		declared += n
		first := root + int64(rel) + 16
		if room := int((p.size - first) / 8); n > room {
			f.Anomaly("resource-directory-past-eof", root+int64(rel), "level %d, %d entries", level, n)
			n = room
		}
		ents := p.data[first : first+int64(8*n)]
		for e := range n {
			if p.f.Tick() { // the interrupt
				return
			}
			if len(out) >= maxResources {
				if !full {
					f.Anomaly("resource-count-huge", root+int64(rel), "more than %d", maxResources)
				}
				full = true
				return
			}
			nameField, offField := le.Uint32(ents[8*e:]), le.Uint32(ents[8*e+4:])
			target := offField & 0x7fffffff
			if target == 0 || root+int64(target) >= p.size {
				continue // YARA-X: an entry at the root or past the end is a sign of corruption
			}
			at := first + int64(8*e)
			next := cur
			id, str, unk := nameField, uint64(0), false
			if nameField&0x80000000 != 0 {
				// Only the bounds are checked here; the name is decoded
				// when its resource is emitted (most hostile trees name
				// thousands of entries whose data is past EOF).
				id = 0
				switch nat, units, ok := p.resourceString(root, nameField&0x7fffffff); {
				case !ok:
					f.Anomaly("resource-name-past-eof", root+int64(rel), "")
					unk = true
				case units >= maxResourceName:
					f.Anomaly("resource-name-too-long", int64(nat), "%d characters", units) //nolint:gosec // in the file
					unk = true
				default:
					str = nat + 1
				}
			}
			switch level {
			case 0:
				next.typ, next.typStr, next.typUnk = id, str, unk
				next.typ32, next.typAt = nameField, at
			case 1:
				next.name, next.nStr, next.nameUnk = id, str, unk
				if nameField&0x80000000 == 0 {
					next.id32, next.idAt = nameField, at
				}
			default:
				if str == 0 && !unk && id > maxResourceLang {
					continue // YARA-X: a language ID is at most 0xfffff
				}
				next.lang, next.langStr, next.langUnk, next.langAt = id, str, unk, at
			}
			sub := offField&0x80000000 != 0
			if sub {
				if level+1 < resourceTreeDepth {
					walk(level+1, target, next)
				} else {
					f.Anomaly("resource-tree-too-deep", root+int64(rel), "")
				}
			}
			ent, ok := obj.Bytes(p.data, obj.U64(root)+uint64(target), 16)
			if !ok {
				if !sub {
					f.Anomaly("resource-entry-past-eof", root+int64(rel), "")
				}
				continue
			}
			dataRVA, size := le.Uint32(ent), le.Uint32(ent[4:])
			next.yr = size > 0 && dataRVA > 0 && size < 0x3fffffff
			if sub && !next.yr {
				continue // a directory, and nothing YARA-X takes for a resource too
			}
			off, ok := rva(dataRVA)
			next.fits = ok && obj.Fits(p.size, uint64(off), uint64(size)) //nolint:gosec // off >= 0
			if !next.fits {
				f.Anomaly("resource-data-past-eof", root+int64(target), "RVA %#x+%#x", dataRVA, size)
				if !next.yr {
					continue
				}
				if !ok || off >= p.size {
					off = -1
				}
			}
			next.off, next.size, next.sizeAt, next.level = off, int64(size), root+int64(target)+4, level
			if next.yoff, ok = p.yrva(dataRVA); !ok || next.yoff >= p.size {
				next.yoff = -1
			}
			out = append(out, next)
		}
	}
	walk(0, 0, resource{})
	// YARA-X's walk is breadth first: a resource of an upper level comes
	// before those under it, which says which version block is read last.
	slices.SortStableFunc(out, func(a, b resource) int { return cmp.Compare(a.level, b.level) })
	return out, declared <= yrResourceEntries
}

// anomalies records a walk's anomalies, or none of them.
type anomalies struct {
	f  *obj.File
	on bool
}

func (a anomalies) Anomaly(code string, off int64, format string, args ...any) {
	if a.on {
		a.f.Anomaly(code, off, format, args...)
	}
}

// resourceRows emits the rows of the tree at root: mirrors of YARA-X's
// when mirror is set, the parser's own otherwise. regions says the tree
// is the file's, whose resources are regions.
func (p *parser) resourceRows(root int64, out []resource, mirror, regions bool) {
	yr := true // set per resource: a mirror is of a resource YARA-X lists
	m := func(path string) string {
		if !mirror || !yr {
			return ""
		}
		return path
	}
	f := p.f
	names := map[uint64]string{} // decoded once per offset: entries share names
	decode := func(at1 uint64) string {
		if s, ok := names[at1]; ok {
			return s
		}
		at := at1 - 1
		n := uint64(le.Uint16(p.data[at:])) // bounds checked by resourceString
		s := obj.UTF16(p.data[at+2 : at+2+2*n])
		names[at1] = s
		return s
	}
	parts := map[uint64]string{} // labelPart of a decoded name, once per offset
	part := func(at1 uint64, s string) string {
		if at1 == 0 {
			return s // a number
		}
		v, ok := parts[at1]
		if !ok {
			v = labelPart(s)
			parts[at1] = v
		}
		return v
	}
	// YARA-X reports the root directory's stamp and version when it lists
	// a resource (get_resource_dir).
	if slices.ContainsFunc(out, func(r resource) bool { return r.yr }) {
		p.fieldMirror("resource_timestamp", root+4, 4, "TimeDateStamp", mirror)
		p.fieldMirror("resource_version.major", root+8, 2, "MajorVersion", mirror)
		p.fieldMirror("resource_version.minor", root+10, 2, "MinorVersion", mirror)
	}
	for _, r := range out {
		yr = r.yr
		// The ID and the length are fields of the tree, not the data:
		// their rows jump to the name entry and the data entry.
		if r.yr {
			if r.idAt > 0 {
				f.Add("sb.pe.resources.id", strconv.FormatUint(uint64(r.id32), 10), m("pe.resources.id"), obj.L(r.idAt, 4, "Name"))
			}
			f.Add("sb.pe.resources.length", strconv.FormatInt(r.size, 10), m("pe.resources.length"), obj.L(r.sizeAt, 4, "Size"))
		}
		// A resource's rows are at its data. One whose data is not in
		// the file (a cut file) has them where the tree holds them: an
		// ID at its entry's Name field, a name at its string.
		typLoc := obj.L(r.off, r.size, "resource")
		nameLoc, langLoc := typLoc, typLoc
		if !r.fits {
			typLoc, nameLoc, langLoc = obj.Loc{}, obj.Loc{}, obj.Loc{}
			if r.langStr != 0 {
				langLoc = p.resourceNameLoc(r.langStr)
			}
			if r.typStr != 0 {
				typLoc = p.resourceNameLoc(r.typStr)
			} else if r.typAt > 0 {
				typLoc = obj.L(r.typAt, 4, "Name")
			}
			if r.nStr != 0 {
				nameLoc = p.resourceNameLoc(r.nStr)
			}
			if r.langAt > 0 && r.langStr == 0 {
				langLoc = obj.L(r.langAt, 4, "Name")
			}
		}
		// A name too long or past EOF is neither an ID nor a string
		// (YARA-X's ResourceId::Unknown): no value, "?" in the label.
		var typ string
		switch {
		case r.typUnk:
			typ = "?"
		case r.typStr == 0:
			typ = enumName(resourceTypeNames, int64(r.typ))
			f.Add("sb.pe.resources.type", typ, m("pe.resources.type"), typLoc)
			typ = strings.TrimPrefix(typ, "RESOURCE_TYPE_")
		default:
			// An empty name is no value, as YARA-X's empty bytes are none.
			if typ = decode(r.typStr); typ != "" {
				f.Add("sb.pe.resources.type_string", typ, m("pe.resources.type_string"), typLoc)
			}
		}
		var name string
		switch {
		case r.nameUnk:
			name = "?"
		case r.nStr == 0:
			name = strconv.FormatUint(uint64(r.name), 10)
		default:
			if name = decode(r.nStr); name != "" {
				f.Add("sb.pe.resources.name_string", name, m("pe.resources.name_string"), nameLoc)
			}
		}
		// A language is the language level's: a resource above it has
		// none, and one named there has a language_string.
		switch {
		case r.langAt == 0 || r.langUnk:
		case r.langStr != 0:
			if l := decode(r.langStr); l != "" {
				f.Add("sb.pe.resources.language_string", l, m("pe.resources.language_string"), langLoc)
			}
		default:
			f.Add("sb.pe.resources.language", strconv.FormatUint(uint64(r.lang), 10), m("pe.resources.language"), langLoc)
		}
		if !r.fits || !regions {
			continue
		}
		// The label's parts are cut first, so a tree of 15,000 entries
		// with 16,000-character names never joins them (33ab87d5…).
		f.AddRegion("resource", part(r.typStr, typ)+"/"+part(r.nStr, name)+"/"+strconv.FormatUint(uint64(r.lang), 10), r.off, r.size)
	}
}

// resourceNameLoc is the place of the name whose length word is at
// at1-1 (bounds checked by resourceString): its UTF-16 text.
func (p *parser) resourceNameLoc(at1 uint64) obj.Loc {
	at := int64(at1 - 1) //nolint:gosec // in the file
	return obj.L(at+2, 2*int64(le.Uint16(p.data[at:])), "name")
}

// resourceString checks an IMAGE_RESOURCE_DIR_STRING_U (length-prefixed
// UTF-16LE) at rel inside the resource tree and returns its file offset.
// It does not decode: see resources.
func (p *parser) resourceString(root int64, rel uint32) (at uint64, units int, ok bool) {
	at = uint64(root) + uint64(rel) //nolint:gosec // root >= 0
	n, ok := obj.Bytes(p.data, at, 2)
	if !ok {
		return 0, 0, false
	}
	units = int(le.Uint16(n))
	if _, ok := obj.Bytes(p.data, at+2, 2*uint64(units)); !ok { //nolint:gosec // units >= 0
		return 0, 0, false
	}
	return at, units, true
}
