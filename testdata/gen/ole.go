package gen

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf16"
)

// OLEStream is one stream of a generated compound file; Path names its
// storages with "/" ("Macros/VBA/dir").
type OLEStream struct {
	Path string
	Data []byte
}

// OLE writes a version 3 compound file ([MS-CFB], 512-byte sectors) with
// the given root class ID and streams. Streams under 4096 bytes go to
// the mini stream, the rest to sectors of their own; each storage's
// children are a sorted, right-linked tree. It is written here because
// nothing in the standard library writes the format.
func OLE(rootCLSID [16]byte, streams ...OLEStream) []byte {
	const ss, mini, cutoff = 512, 64, 4096
	const free, eoc, fatSect, none = 0xffffffff, 0xfffffffe, 0xfffffffd, 0xffffffff
	le := binary.LittleEndian

	type ent struct {
		name               string
		typ                byte
		left, right, child uint32
		start              uint32
		size               uint32
		kids               []int
		data               []byte
	}
	ents := []*ent{{name: "Root Entry", typ: 5, left: none, right: none, child: none}}
	find := func(parent int, name string, typ byte) int {
		for _, k := range ents[parent].kids {
			if ents[k].name == name {
				return k
			}
		}
		ents = append(ents, &ent{name: name, typ: typ, left: none, right: none, child: none})
		ents[parent].kids = append(ents[parent].kids, len(ents)-1)
		return len(ents) - 1
	}
	for _, s := range streams {
		parts := strings.Split(s.Path, "/")
		at := 0
		for _, p := range parts[:len(parts)-1] {
			at = find(at, p, 1)
		}
		k := find(at, parts[len(parts)-1], 2)
		ents[k].data = s.Data
	}
	for _, e := range ents {
		ks := e.kids
		sort.Slice(ks, func(i, j int) bool {
			a, b := utf16.Encode([]rune(ents[ks[i]].name)), utf16.Encode([]rune(ents[ks[j]].name))
			if len(a) != len(b) {
				return len(a) < len(b)
			}
			return strings.ToUpper(ents[ks[i]].name) < strings.ToUpper(ents[ks[j]].name)
		})
		for i, k := range ks {
			if i == 0 {
				e.child = uint32(k) //nolint:gosec // small
			} else {
				ents[ks[i-1]].right = uint32(k) //nolint:gosec // small
			}
		}
	}

	// The mini stream and its table.
	var miniData []byte
	var miniFAT []uint32
	for _, e := range ents {
		if e.typ != 2 || len(e.data) == 0 || len(e.data) >= cutoff {
			continue
		}
		e.start, e.size = uint32(len(miniData)/mini), uint32(len(e.data)) //nolint:gosec // small
		n := (len(e.data) + mini - 1) / mini
		for k := range n {
			next := uint32(len(miniFAT) + 1) //nolint:gosec // small
			if k == n-1 {
				next = eoc
			}
			miniFAT = append(miniFAT, next)
		}
		miniData = append(miniData, e.data...)
		miniData = append(miniData, make([]byte, n*mini-len(e.data))...)
	}
	secs := func(n int) int { return (n + ss - 1) / ss }
	nDir, nMiniFAT, nMini := secs(len(ents)*128), secs(len(miniFAT)*4), secs(len(miniData))
	nBig := 0
	for _, e := range ents {
		if e.typ == 2 && len(e.data) >= cutoff {
			nBig += secs(len(e.data))
		}
	}
	nFAT := 1
	for nFAT*(ss/4) < nFAT+nDir+nMiniFAT+nMini+nBig {
		nFAT++
	}
	if nFAT > 109 {
		panic("gen: OLE fixture needs a DIFAT")
	}
	var fat []uint32
	var body bytes.Buffer
	chain := func(b []byte) uint32 {
		if len(b) == 0 {
			return eoc
		}
		start, n := uint32(len(fat)), secs(len(b)) //nolint:gosec // small
		for k := range n {
			next := uint32(len(fat) + 1) //nolint:gosec // small
			if k == n-1 {
				next = eoc
			}
			fat = append(fat, next)
		}
		body.Write(b)
		body.Write(make([]byte, n*ss-len(b)))
		return start
	}
	for range nFAT {
		fat = append(fat, fatSect)
	}
	body.Write(make([]byte, nFAT*ss)) // filled in below
	dirStart := uint32(len(fat))      //nolint:gosec // small
	dirAt := body.Len()
	chain(make([]byte, nDir*ss))
	mf := make([]byte, len(miniFAT)*4)
	for i, v := range miniFAT {
		le.PutUint32(mf[4*i:], v)
	}
	for i := len(mf); i%ss != 0; i += 4 {
		mf = le.AppendUint32(mf, free)
	}
	miniFATStart := chain(mf)
	ents[0].start, ents[0].size = chain(miniData), uint32(len(miniData)) //nolint:gosec // small
	for _, e := range ents {
		if e.typ == 2 && len(e.data) >= cutoff {
			e.start, e.size = chain(e.data), uint32(len(e.data)) //nolint:gosec // small
		}
	}
	out := body.Bytes()
	for i := range nFAT * (ss / 4) {
		v := uint32(free)
		if i < len(fat) {
			v = fat[i]
		}
		le.PutUint32(out[4*i:], v)
	}
	for i, e := range ents {
		d := out[dirAt+128*i:]
		u := utf16.Encode([]rune(e.name))
		for k, c := range u {
			le.PutUint16(d[2*k:], c)
		}
		le.PutUint16(d[0x40:], uint16(2*len(u)+2)) //nolint:gosec // small
		d[0x42], d[0x43] = e.typ, 1                // black
		le.PutUint32(d[0x44:], e.left)
		le.PutUint32(d[0x48:], e.right)
		le.PutUint32(d[0x4c:], e.child)
		if i == 0 {
			copy(d[0x50:], rootCLSID[:])
		}
		start := e.start
		if e.typ == 1 || e.typ == 2 && e.size == 0 {
			start = 0
			if e.typ == 2 {
				start = eoc
			}
		}
		le.PutUint32(d[0x74:], start)
		le.PutUint32(d[0x78:], e.size)
	}
	for i := len(ents); i < nDir*ss/128; i++ { // unused entries name no siblings
		d := out[dirAt+128*i:]
		le.PutUint32(d[0x44:], none)
		le.PutUint32(d[0x48:], none)
		le.PutUint32(d[0x4c:], none)
	}

	hdr := make([]byte, ss)
	copy(hdr, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	le.PutUint16(hdr[0x18:], 0x3e)
	le.PutUint16(hdr[0x1a:], 3)
	le.PutUint16(hdr[0x1c:], 0xfffe)
	le.PutUint16(hdr[0x1e:], 9)
	le.PutUint16(hdr[0x20:], 6)
	le.PutUint32(hdr[0x2c:], uint32(nFAT)) //nolint:gosec // small
	le.PutUint32(hdr[0x30:], dirStart)
	le.PutUint32(hdr[0x38:], cutoff)
	le.PutUint32(hdr[0x3c:], miniFATStart)
	le.PutUint32(hdr[0x40:], uint32(nMiniFAT)) //nolint:gosec // small
	le.PutUint32(hdr[0x44:], eoc)
	for k := range 109 {
		v := uint32(free)
		if k < nFAT {
			v = uint32(k) //nolint:gosec // small
		}
		le.PutUint32(hdr[0x4c+4*k:], v)
	}
	return append(hdr, out...)
}

// OVBA wraps data as an MS-OVBA compressed container made of literal
// tokens only (valid, not small): the signature byte, then chunks of at
// most 3640 bytes. data is under 4096 bytes in the fixtures, so it is
// one chunk, as the format wants of every chunk but the last.
func OVBA(data []byte) []byte {
	out := []byte{1}
	for len(data) > 0 {
		n := min(len(data), 3640)
		var c []byte
		for i := 0; i < n; i += 8 {
			c = append(c, 0)
			c = append(c, data[i:min(i+8, n)]...)
		}
		out = binary.LittleEndian.AppendUint16(out, 0xb000|uint16(len(c)+2-3)) //nolint:gosec // under 4096
		out = append(out, c...)
		data = data[n:]
	}
	return out
}

// VBAModule is one module of VBADir: its name (also its stream's name)
// and where its compressed source starts in that stream. MBCS is the
// name in the project's code page when it is not the name's own bytes;
// NoUnicode leaves out the UTF-16 records, as old writers do.
type VBAModule struct {
	Name      string
	Offset    uint32
	MBCS      []byte
	NoUnicode bool
}

// VBADir is a VBA project's dir stream ([MS-OVBA] 2.3.4.2), compressed:
// the project records a reader has to step over, then the modules.
func VBADir(project string, modules ...VBAModule) []byte {
	return VBADirCP(project, 1252, modules...)
}

// VBADirCP is VBADir in code page cp.
func VBADirCP(project string, cp uint16, modules ...VBAModule) []byte {
	le := binary.LittleEndian
	var b []byte
	rec := func(id uint16, data []byte) {
		b = le.AppendUint16(b, id)
		b = le.AppendUint32(b, uint32(len(data))) //nolint:gosec // small
		b = append(b, data...)
	}
	u32 := func(v uint32) []byte { return le.AppendUint32(nil, v) }
	rec(0x0001, u32(1))                   // PROJECTSYSKIND
	rec(0x0002, u32(0x409))               // PROJECTLCID
	rec(0x0003, le.AppendUint16(nil, cp)) // PROJECTCODEPAGE
	rec(0x0004, []byte(project))
	// PROJECTVERSION: its size field is 4 and six bytes follow.
	b = le.AppendUint16(b, 0x0009)
	b = le.AppendUint32(b, 4)
	b = append(b, 1, 0, 0, 0, 2, 0)
	rec(0x000f, []byte{byte(len(modules)), 0}) // PROJECTMODULES
	rec(0x0013, []byte{0xff, 0xff})            // PROJECTCOOKIE
	for _, m := range modules {
		mbcs := m.MBCS
		if mbcs == nil {
			mbcs = []byte(m.Name)
		}
		rec(0x0019, mbcs)
		if !m.NoUnicode {
			rec(0x0047, utf16le(m.Name))
		}
		rec(0x001a, mbcs)
		if !m.NoUnicode {
			rec(0x0032, utf16le(m.Name))
		}
		rec(0x0031, u32(m.Offset))
		rec(0x0021, nil)
		rec(0x002b, nil)
	}
	rec(0x0010, nil)
	return OVBA(b)
}

func utf16le(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

// OLEProp is one property of SummaryInfo: an ID and a string (VT_LPSTR)
// or, with Time set, a FILETIME.
type OLEProp struct {
	ID   uint32
	Text string
	Time uint64
}

// SummaryInfo is a \x05SummaryInformation property set stream
// ([MS-OLEPS]) holding props.
func SummaryInfo(props ...OLEProp) []byte {
	le := binary.LittleEndian
	hdr := make([]byte, 48)
	le.PutUint16(hdr, 0xfffe)
	le.PutUint32(hdr[4:], 0x00020006)
	le.PutUint32(hdr[24:], 1)
	copy(hdr[28:], []byte{0xe0, 0x85, 0x9f, 0xf2, 0xf9, 0x4f, 0x68, 0x10, 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9})
	le.PutUint32(hdr[44:], 48)
	var vals []byte
	ids := make([]byte, 8*len(props))
	base := 8 + len(ids)
	for i, p := range props {
		le.PutUint32(ids[8*i:], p.ID)
		le.PutUint32(ids[8*i+4:], uint32(base+len(vals))) //nolint:gosec // small
		if p.Time != 0 {
			vals = le.AppendUint32(vals, 0x40)
			vals = le.AppendUint64(vals, p.Time)
			continue
		}
		vals = le.AppendUint32(vals, 0x1e)
		s := append([]byte(p.Text), 0)
		for len(s)%4 != 0 {
			s = append(s, 0)
		}
		vals = le.AppendUint32(vals, uint32(len(p.Text)+1)) //nolint:gosec // small
		vals = append(vals, s...)
	}
	set := le.AppendUint32(nil, uint32(base+len(vals))) //nolint:gosec // small
	set = le.AppendUint32(set, uint32(len(props)))      //nolint:gosec // small
	set = append(set, ids...)
	set = append(set, vals...)
	return append(hdr, set...)
}

// MSIName packs a stream name the way Windows Installer does: two
// characters of its 64-character alphabet in each code unit, and a
// leading U+4840 for a table.
func MSIName(name string, table bool) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
	var out []rune
	if table {
		out = append(out, 0x4840)
	}
	for i := 0; i < len(name); i++ {
		a := strings.IndexByte(alphabet, name[i])
		if a < 0 {
			panic("gen: MSIName: not in the alphabet: " + name)
		}
		if i+1 < len(name) {
			if b := strings.IndexByte(alphabet, name[i+1]); b >= 0 {
				out = append(out, rune(0x3800+a+b<<6))
				i++
				continue
			}
		}
		out = append(out, rune(0x4800+a))
	}
	return string(out)
}

// Ole10Native is an Ole10Native stream packaging payload under label,
// with the source and temporary paths an embedding leaves behind.
func Ole10Native(label, path, temp string, payload []byte) []byte {
	le := binary.LittleEndian
	b := []byte{2, 0}
	b = append(append(b, label...), 0)
	b = append(append(b, path...), 0)
	b = append(b, 0, 0, 3, 0)
	b = le.AppendUint32(b, uint32(len(temp)+1)) //nolint:gosec // small
	b = append(append(b, temp...), 0)
	b = le.AppendUint32(b, uint32(len(payload))) //nolint:gosec // small
	b = append(b, payload...)
	return append(le.AppendUint32(nil, uint32(len(b))), b...) //nolint:gosec // small
}

// MSICLSID is the class ID of a Windows Installer package.
var MSICLSID = [16]byte{0x84, 0x10, 0x0c, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}

// VBASource is the macro in OLEMacros' module.
const VBASource = "Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n    MsgBox \"sbgen macro marker\"\r\nEnd Sub\r\n"

// OLEMacros is a Word-shaped compound file: a WordDocument stream in
// sectors of its own, the summary property set, a VBA project with one
// module whose compressed source sits behind 32 bytes, and a packaged
// file. Everything in it is generated and inert.
func OLEMacros() []byte {
	module := append(Random(32, 21), OVBA([]byte(VBASource))...)
	return OLE([16]byte{0x06, 0x09, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46},
		OLEStream{"WordDocument", Random(5000, 20)},
		OLEStream{"\x05SummaryInformation", SummaryInfo(OLEProp{ID: 2, Text: "sbgen title"}, OLEProp{ID: 4, Text: "sbgen author"},
			OLEProp{ID: 8, Text: "sbgen editor"}, OLEProp{ID: 12, Time: 133_000_000_000_000_000}, OLEProp{ID: 18, Text: "Microsoft Office Word"})},
		OLEStream{"Macros/VBA/dir", VBADir("SbProject", VBAModule{Name: "ThisDocument", Offset: 32})},
		OLEStream{"Macros/VBA/ThisDocument", module},
		OLEStream{"Macros/VBA/_VBA_PROJECT", []byte{0xcc, 0x61, 0xff, 0xff, 0, 0, 0}},
		OLEStream{"ObjectPool/_1/\x01Ole10Native", Ole10Native("invoice.js", `C:\Users\sb\invoice.js`, `C:\Users\sb\AppData\Local\Temp\invoice.js`, []byte("WScript.Echo('sbgen package marker');\r\n"))},
	)
}

// OLEMSI is an installer-shaped compound file: the MSI class ID, two
// tables and a binary stream under their packed names.
func OLEMSI() []byte {
	return OLE(MSICLSID,
		OLEStream{MSIName("_StringPool", true), Random(64, 22)},
		OLEStream{MSIName("CustomAction", true), Random(32, 23)},
		OLEStream{MSIName("Binary.payload", false), Random(4500, 24)},
		OLEStream{"\x05SummaryInformation", SummaryInfo(OLEProp{ID: 2, Text: "Installation Database"}, OLEProp{ID: 4, Text: "sbgen vendor"})},
	)
}

// The modules of OLEMacrosRU: a Russian Excel names ThisWorkbook and a
// sheet in code page 1251.
const (
	VBAModuleRU      = "ЭтаКнига"
	VBASheetRU       = "Лист1"
	VBASourceBig     = "Attribute VB_Name = \"Module1\"\r\nSub Auto_Open()\r\n    MsgBox \"sbgen big module marker\"\r\nEnd Sub\r\n"
	VBABigModuleSkip = 5000
)

// OLEMacrosRU is an Excel-shaped compound file whose VBA project is in
// code page 1251: ЭтаКнига with its UTF-16 names, Лист1 with its
// code-page name only, and Module1, a stream of its own sectors (its
// source behind VBABigModuleSkip bytes) that OLEFragment can split up.
func OLEMacrosRU() []byte {
	cp1251 := map[rune]byte{'Э': 0xdd, 'т': 0xf2, 'а': 0xe0, 'К': 0xca, 'н': 0xed, 'и': 0xe8, 'г': 0xe3, 'Л': 0xcb, 'с': 0xf1,
		'П': 0xcf, 'р': 0xf0, 'о': 0xee, 'е': 0xe5, 'к': 0xea, 'В': 0xc2, 'Б': 0xc1, 'А': 0xc0}
	enc := func(s string) []byte {
		var out []byte
		for _, r := range s {
			if b, ok := cp1251[r]; ok {
				out = append(out, b)
			} else {
				out = append(out, byte(r)) //nolint:gosec // ASCII
			}
		}
		return out
	}
	return OLE([16]byte{0x20, 0x08, 0x02, 0x00, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46},
		OLEStream{"Workbook", Random(600, 40)},
		OLEStream{"_VBA_PROJECT_CUR/VBA/dir", VBADirCP(string(enc("ПроектВБА")), 1251,
			VBAModule{Name: VBAModuleRU, MBCS: enc(VBAModuleRU)},
			VBAModule{Name: VBASheetRU, MBCS: enc(VBASheetRU), NoUnicode: true},
			VBAModule{Name: "Module1", Offset: VBABigModuleSkip})},
		OLEStream{"_VBA_PROJECT_CUR/VBA/" + VBAModuleRU, OVBA([]byte("Attribute VB_Name = \"ThisWorkbook\"\r\n"))},
		OLEStream{"_VBA_PROJECT_CUR/VBA/" + VBASheetRU, OVBA([]byte("Attribute VB_Name = \"Sheet1\"\r\n"))},
		OLEStream{"_VBA_PROJECT_CUR/VBA/Module1", append(Random(VBABigModuleSkip, 41), OVBA([]byte(VBASourceBig))...)},
	)
}

// OLEFragment splits the stream of a version 3 file from OLE whose
// first sector is first, three sectors long or more: its second and
// third sectors trade places in the file and in the FAT, so the chain
// runs first, first+2, first+1, first+3… and the bytes read the same.
func OLEFragment(data []byte, first uint32) []byte {
	const ss = 512
	le := binary.LittleEndian
	out := bytes.Clone(data)
	fat := func(n uint32) int { return ss + 4*int(n) } // OLE writes the FAT first
	a, b := first+1, first+2
	tail := le.Uint32(out[fat(b):])
	le.PutUint32(out[fat(first):], b)
	le.PutUint32(out[fat(b):], a)
	le.PutUint32(out[fat(a):], tail)
	sa, sb := out[(int(a)+1)*ss:(int(a)+2)*ss], out[(int(b)+1)*ss:(int(b)+2)*ss]
	tmp := bytes.Clone(sa)
	copy(sa, sb)
	copy(sb, tmp)
	return out
}
