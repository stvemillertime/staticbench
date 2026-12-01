// Package dotnet is the native reader of a .NET assembly's CLR header and
// metadata (ECMA-335 II.24, II.22): the metadata root and its streams,
// every table's row count and layout, and the rows staticbench shows
// (types, methods and their IL bodies, P/Invoke imports, assembly and
// module references, manifest resources, user strings). Parse adds what
// it finds to a PE's obj.File: a ".NET" branch of Parts, sb.dotnet.*
// features that mirror YARA-X's dotnet module where they state the same
// fact, and the methods as obj.Managed.
//
// Everything is bounded by the file: a count, an index or an offset that
// points outside its table, heap or the file is a problem (an anomaly of
// the File), never a panic and never a read past the end.
package dotnet

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"

	"staticbench/internal/parsers/obj"
)

var le = binary.LittleEndian

// Table numbers (ECMA-335 II.22).
const (
	TModule                 = 0x00
	TTypeRef                = 0x01
	TTypeDef                = 0x02
	TFieldPtr               = 0x03
	TField                  = 0x04
	TMethodPtr              = 0x05
	TMethodDef              = 0x06
	TParamPtr               = 0x07
	TParam                  = 0x08
	TInterfaceImpl          = 0x09
	TMemberRef              = 0x0a
	TConstant               = 0x0b
	TCustomAttribute        = 0x0c
	TFieldMarshal           = 0x0d
	TDeclSecurity           = 0x0e
	TClassLayout            = 0x0f
	TFieldLayout            = 0x10
	TStandAloneSig          = 0x11
	TEventMap               = 0x12
	TEventPtr               = 0x13
	TEvent                  = 0x14
	TPropertyMap            = 0x15
	TPropertyPtr            = 0x16
	TProperty               = 0x17
	TMethodSemantics        = 0x18
	TMethodImpl             = 0x19
	TModuleRef              = 0x1a
	TTypeSpec               = 0x1b
	TImplMap                = 0x1c
	TFieldRVA               = 0x1d
	TEncLog                 = 0x1e
	TEncMap                 = 0x1f
	TAssembly               = 0x20
	TAssemblyProcessor      = 0x21
	TAssemblyOS             = 0x22
	TAssemblyRef            = 0x23
	TAssemblyRefProcessor   = 0x24
	TAssemblyRefOS          = 0x25
	TFile                   = 0x26
	TExportedType           = 0x27
	TManifestResource       = 0x28
	TNestedClass            = 0x29
	TGenericParam           = 0x2a
	TMethodSpec             = 0x2b
	TGenericParamConstraint = 0x2c
	numTables               = 0x2d
)

// TableNames are the tables' names, for the row counts.
var TableNames = [numTables]string{
	"Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr", "Param",
	"InterfaceImpl", "MemberRef", "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity", "ClassLayout",
	"FieldLayout", "StandAloneSig", "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property",
	"MethodSemantics", "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA", "EncLog", "EncMap",
	"Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef", "AssemblyRefProcessor", "AssemblyRefOS",
	"File", "ExportedType", "ManifestResource", "NestedClass", "GenericParam", "MethodSpec", "GenericParamConstraint",
}

// Coded index kinds (II.24.2.6): the tables each can point at, by tag.
// -1 is a tag no table uses.
var (
	cTypeDefOrRef        = []int{TTypeDef, TTypeRef, TTypeSpec}
	cHasConstant         = []int{TField, TParam, TProperty}
	cHasCustomAttribute  = []int{TMethodDef, TField, TTypeRef, TTypeDef, TParam, TInterfaceImpl, TMemberRef, TModule, TDeclSecurity, TProperty, TEvent, TStandAloneSig, TModuleRef, TTypeSpec, TAssembly, TAssemblyRef, TFile, TExportedType, TManifestResource, TGenericParam, TGenericParamConstraint, TMethodSpec}
	cHasFieldMarshal     = []int{TField, TParam}
	cHasDeclSecurity     = []int{TTypeDef, TMethodDef, TAssembly}
	cMemberRefParent     = []int{TTypeDef, TTypeRef, TModuleRef, TMethodDef, TTypeSpec}
	cHasSemantics        = []int{TEvent, TProperty}
	cMethodDefOrRef      = []int{TMethodDef, TMemberRef}
	cMemberForwarded     = []int{TField, TMethodDef}
	cImplementation      = []int{TFile, TAssemblyRef, TExportedType}
	cCustomAttributeType = []int{-1, -1, TMethodDef, TMemberRef, -1}
	cResolutionScope     = []int{TModule, TModuleRef, TAssemblyRef, TTypeRef}
	cTypeOrMethodDef     = []int{TTypeDef, TMethodDef}
)

// A column is one field of a table row.
type column struct {
	fixed int   // 1, 2 or 4: a constant-width field
	heap  byte  // 's', 'g' or 'b': an index into #Strings, #GUID or #Blob
	table int   // a simple index into this table (when coded is nil and fixed and heap are 0)
	coded []int // a coded index over these tables
}

func u16() column           { return column{fixed: 2} }
func u32() column           { return column{fixed: 4} }
func str() column           { return column{heap: 's'} }
func guid() column          { return column{heap: 'g'} }
func blob() column          { return column{heap: 'b'} }
func idx(t int) column      { return column{table: t} }
func coded(ts []int) column { return column{coded: ts} }

// schema is every table's columns (II.22), in table order.
var schema = [numTables][]column{
	TModule:                 {u16(), str(), guid(), guid(), guid()},
	TTypeRef:                {coded(cResolutionScope), str(), str()},
	TTypeDef:                {u32(), str(), str(), coded(cTypeDefOrRef), idx(TField), idx(TMethodDef)},
	TFieldPtr:               {idx(TField)},
	TField:                  {u16(), str(), blob()},
	TMethodPtr:              {idx(TMethodDef)},
	TMethodDef:              {u32(), u16(), u16(), str(), blob(), idx(TParam)},
	TParamPtr:               {idx(TParam)},
	TParam:                  {u16(), u16(), str()},
	TInterfaceImpl:          {idx(TTypeDef), coded(cTypeDefOrRef)},
	TMemberRef:              {coded(cMemberRefParent), str(), blob()},
	TConstant:               {u16(), coded(cHasConstant), blob()},
	TCustomAttribute:        {coded(cHasCustomAttribute), coded(cCustomAttributeType), blob()},
	TFieldMarshal:           {coded(cHasFieldMarshal), blob()},
	TDeclSecurity:           {u16(), coded(cHasDeclSecurity), blob()},
	TClassLayout:            {u16(), u32(), idx(TTypeDef)},
	TFieldLayout:            {u32(), idx(TField)},
	TStandAloneSig:          {blob()},
	TEventMap:               {idx(TTypeDef), idx(TEvent)},
	TEventPtr:               {idx(TEvent)},
	TEvent:                  {u16(), str(), coded(cTypeDefOrRef)},
	TPropertyMap:            {idx(TTypeDef), idx(TProperty)},
	TPropertyPtr:            {idx(TProperty)},
	TProperty:               {u16(), str(), blob()},
	TMethodSemantics:        {u16(), idx(TMethodDef), coded(cHasSemantics)},
	TMethodImpl:             {idx(TTypeDef), coded(cMethodDefOrRef), coded(cMethodDefOrRef)},
	TModuleRef:              {str()},
	TTypeSpec:               {blob()},
	TImplMap:                {u16(), coded(cMemberForwarded), str(), idx(TModuleRef)},
	TFieldRVA:               {u32(), idx(TField)},
	TEncLog:                 {u32(), u32()},
	TEncMap:                 {u32()},
	TAssembly:               {u32(), u16(), u16(), u16(), u16(), u32(), blob(), str(), str()},
	TAssemblyProcessor:      {u32()},
	TAssemblyOS:             {u32(), u32(), u32()},
	TAssemblyRef:            {u16(), u16(), u16(), u16(), u32(), blob(), str(), str(), blob()},
	TAssemblyRefProcessor:   {u32(), idx(TAssemblyRef)},
	TAssemblyRefOS:          {u32(), u32(), u32(), idx(TAssemblyRef)},
	TFile:                   {u32(), str(), blob()},
	TExportedType:           {u32(), u32(), str(), str(), coded(cImplementation)},
	TManifestResource:       {u32(), u32(), str(), coded(cImplementation)},
	TNestedClass:            {idx(TTypeDef), idx(TTypeDef)},
	TGenericParam:           {u16(), u16(), coded(cTypeOrMethodDef), str()},
	TMethodSpec:             {coded(cMethodDefOrRef), blob()},
	TGenericParamConstraint: {idx(TGenericParam), coded(cTypeDefOrRef)},
}

// CLR header flags (II.25.3.3.1).
const (
	FlagILOnly           = 0x00001
	Flag32BitRequired    = 0x00002
	FlagILLibrary        = 0x00004
	FlagStrongNameSigned = 0x00008
	FlagNativeEntryPoint = 0x00010
	FlagTrackDebugData   = 0x10000
	Flag32BitPreferred   = 0x20000
)

// FlagNames names the CLR header flags, low bit first.
var FlagNames = []struct {
	Bit  uint32
	Name string
}{
	{FlagILOnly, "ILONLY"}, {Flag32BitRequired, "32BITREQUIRED"}, {FlagILLibrary, "IL_LIBRARY"},
	{FlagStrongNameSigned, "STRONGNAMESIGNED"}, {FlagNativeEntryPoint, "NATIVE_ENTRYPOINT"},
	{FlagTrackDebugData, "TRACKDEBUGDATA"}, {Flag32BitPreferred, "32BITPREFERRED"},
}

// Heap is a metadata stream's bytes and where they start in the file.
type Heap struct {
	Off int64
	B   []byte
}

// Stream is one stream header of the metadata root.
type Stream struct {
	Name   string
	Off    int64     // the stream's bytes in the file
	Size   int64     // as the header says (the bytes may run past the metadata)
	Header obj.Range // the stream header in the root
}

// Problem is something wrong with the metadata, as an anomaly code.
type Problem struct {
	Code   string
	Detail string
	Off    int64
}

// Metadata is a .NET assembly's CLR header and metadata, laid out.
type Metadata struct {
	CLR             obj.Range // the CLR header (cor20)
	RuntimeMajor    uint16
	RuntimeMinor    uint16
	Flags           uint32
	EntryToken      uint32    // a MethodDef or File token, or an RVA when FlagNativeEntryPoint
	Root            obj.Range // the metadata, as the CLR header says
	Resources       obj.Range // the CLR resources directory (Length 0: none)
	StrongName      obj.Range // the strong name signature (Length 0: none)
	Version         string    // the metadata root's version string
	VersionOff      int64
	Streams         []Stream
	Tables, Strings Heap
	US, GUID, Blob  Heap
	// TablesName is "#~", or "#-" for the uncompressed (edit and
	// continue) layout, which may carry the *Ptr tables.
	TablesName string
	// Declared are the row counts as the tables stream states them;
	// Rows are those laid out, cut where the stream ends.
	Declared, Rows [64]uint32
	// Valid is the tables stream's mask of present tables.
	Valid    uint64
	Problems []Problem

	// yr is the stream of each name YARA-X reads: the last one (a nil B
	// when its bytes are not in the file). The parser reads the first,
	// as the runtime does. dup is set when a name is there twice.
	yr struct {
		tables, strings, us, guid, blob Heap
		dup                             bool
	}
	// extraData is the tables header's 0x40 bit: four more bytes after
	// the row counts.
	extraData bool
	// clrCb is the CLR header's size field. yrNone is set on a YARA-X
	// reading (YARAX) of a file its module does not take for .NET.
	clrCb  uint32
	yrNone bool

	strW, guidW, blobW int
	rowSize            [numTables]int
	colAt              [numTables][]int
	colW               [numTables][]int
	tableAt            [numTables]int // offset of the table in Tables.B
}

func (m *Metadata) problem(code string, off int64, format string, args ...any) {
	if len(m.Problems) < 64 {
		m.Problems = append(m.Problems, Problem{Code: code, Detail: fmt.Sprintf(format, args...), Off: off})
	}
}

// Resolver maps an RVA to a file offset (obj.File's address space).
type Resolver func(rva uint64) (int64, bool)

// Read lays out the metadata of the CLR header at clrRVA (data directory
// 14) in data. ok is false when there is no readable CLR header or
// metadata root; a Metadata with Problems is still returned for what was
// read.
func Read(data []byte, rva Resolver, clrRVA, clrSize uint32) (m *Metadata, ok bool) {
	m = &Metadata{}
	at, ok := rva(uint64(clrRVA))
	if !ok {
		m.problem("dotnet-clr-header-unmapped", -1, "RVA %#x", clrRVA)
		return m, false
	}
	cli, ok := obj.Bytes(data, obj.U64(at), 72)
	if !ok {
		m.problem("dotnet-clr-header-past-eof", at, "%#x", at)
		return m, false
	}
	m.CLR = obj.Range{Offset: at, Length: 72}
	m.clrCb = le.Uint32(cli)
	if n := le.Uint32(cli); n < 72 || clrSize < 72 {
		m.problem("dotnet-clr-header-size", at, "cb %d, directory %d", n, clrSize)
	}
	m.RuntimeMajor, m.RuntimeMinor = le.Uint16(cli[4:]), le.Uint16(cli[6:])
	m.Flags, m.EntryToken = le.Uint32(cli[16:]), le.Uint32(cli[20:])
	dir := func(o int) (obj.Range, bool) {
		r, n := le.Uint32(cli[o:]), le.Uint32(cli[o+4:])
		if r == 0 || n == 0 {
			return obj.Range{}, true
		}
		off, ok := rva(uint64(r))
		if !ok || !obj.Fits(int64(len(data)), obj.U64(off), uint64(n)) {
			return obj.Range{Offset: off, Length: 0}, false
		}
		return obj.Range{Offset: off, Length: int64(n)}, true
	}
	var rok bool
	if m.Resources, rok = dir(24); !rok {
		m.problem("dotnet-resources-past-eof", at+24, "RVA %#x+%#x", le.Uint32(cli[24:]), le.Uint32(cli[28:]))
	}
	if m.StrongName, rok = dir(32); !rok {
		m.problem("dotnet-strong-name-past-eof", at+32, "RVA %#x+%#x", le.Uint32(cli[32:]), le.Uint32(cli[36:]))
	}
	root, rok := dir(8)
	if !rok && root.Offset >= 0 && root.Offset < int64(len(data)) && le.Uint32(cli[8:]) != 0 {
		// The metadata starts in the file and runs past its end (a cut
		// file): what is there is read, as YARA-X reads it.
		root.Length, rok = int64(len(data))-root.Offset, true
		m.problem("dotnet-metadata-past-eof", at+8, "RVA %#x+%#x, %#x bytes in the file", le.Uint32(cli[8:]), le.Uint32(cli[12:]), root.Length)
	}
	if !rok || root.Length == 0 {
		m.problem("dotnet-metadata-unmapped", at+8, "RVA %#x+%#x", le.Uint32(cli[8:]), le.Uint32(cli[12:]))
		return m, false
	}
	m.Root = root
	md := data[root.Offset:root.End()]
	if len(md) < 20 || le.Uint32(md) != 0x424a5342 { // "BSJB"
		m.problem("dotnet-bad-metadata-signature", root.Offset, "")
		return m, false
	}
	vlen := uint64(le.Uint32(md[12:]))
	if 16+vlen+4 > uint64(len(md)) || vlen > 255 {
		m.problem("dotnet-metadata-version-length", root.Offset+12, "%d", vlen)
		return m, false
	}
	m.Version = obj.FixedString(md[16 : 16+vlen])
	m.VersionOff = root.Offset + 16
	p := 16 + int(vlen)
	nstreams := int(le.Uint16(md[p+2:]))
	p += 4
	if nstreams > maxStreams {
		m.problem("dotnet-too-many-streams", root.Offset+int64(p)-2, "%d", nstreams)
		nstreams = maxStreams
	}
	seen := map[string]bool{}
	for range nstreams {
		if p+8 > len(md) {
			m.problem("dotnet-stream-headers-truncated", root.Offset+int64(p), "")
			break
		}
		so, sn := uint64(le.Uint32(md[p:])), uint64(le.Uint32(md[p+4:]))
		name, nok := obj.CString(md, uint64(p+8), 32) //nolint:gosec // p >= 0
		hdr := obj.Range{Offset: root.Offset + int64(p), Length: int64(8 + (len(name)+4)&^3)}
		if !nok {
			m.problem("dotnet-stream-name", root.Offset+int64(p)+8, "no NUL in 32 bytes")
			break
		}
		p += 8 + (len(name)+4)&^3
		s := Stream{Name: name, Off: root.Offset + obj.I64(so), Size: obj.I64(sn), Header: hdr}
		m.Streams = append(m.Streams, s)
		if seen[name] && !m.yr.dup {
			m.yr.dup = true
			m.problem("dotnet-duplicate-stream", hdr.Offset, "%s is there twice: the first is read here, YARA-X reads the last", termName(name))
		}
		seen[name] = true
		b, bok := obj.Bytes(md, so, sn)
		if !bok {
			// Past the metadata: read what the file holds, as YARA-X does
			// (its streams are relative to the file, not the root).
			if fb, fok := obj.Bytes(data, obj.U64(s.Off), sn); fok {
				b = fb
				m.problem("dotnet-stream-past-metadata", hdr.Offset, "%s %#x+%#x, metadata %#x", termName(name), so, sn, len(md))
			} else {
				m.problem("dotnet-stream-past-eof", hdr.Offset, "%s %#x+%#x", termName(name), so, sn)
				b = nil
			}
		}
		h := Heap{Off: s.Off, B: b}
		var first, last *Heap
		switch name {
		case "#~", "#-":
			last = &m.yr.tables
			if b != nil && m.TablesName == "" {
				m.Tables, m.TablesName = h, name
			}
		case "#Strings":
			first, last = &m.Strings, &m.yr.strings
		case "#US":
			first, last = &m.US, &m.yr.us
		case "#GUID":
			first, last = &m.GUID, &m.yr.guid
		case "#Blob":
			first, last = &m.Blob, &m.yr.blob
		}
		if last != nil {
			*last = h
		}
		if first != nil && b != nil && first.B == nil {
			*first = h
		}
	}
	m.layout()
	return m, true
}

// termName is a stream name for a message (it is the file's own text).
func termName(s string) string {
	if utf8.ValidString(s) {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%x", s)
}

// layout reads the tables header and works out every table's place.
func (m *Metadata) layout() {
	t := m.Tables.B
	if m.TablesName == "" {
		m.problem("dotnet-no-tables-stream", m.Root.Offset, "")
		return
	}
	if len(t) < 24 {
		m.problem("dotnet-tables-truncated", m.Tables.Off, "%d bytes", len(t))
		return
	}
	heaps := t[6]
	m.strW, m.guidW, m.blobW = 2, 2, 2
	if heaps&1 != 0 {
		m.strW = 4
	}
	if heaps&2 != 0 {
		m.guidW = 4
	}
	if heaps&4 != 0 {
		m.blobW = 4
	}
	m.Valid = le.Uint64(t[8:])
	p := 24
	for i := range 64 {
		if m.Valid>>i&1 == 0 {
			continue
		}
		if p+4 > len(t) {
			m.problem("dotnet-row-counts-truncated", m.Tables.Off+int64(p), "")
			return
		}
		m.Declared[i] = le.Uint32(t[p:])
		p += 4
	}
	if m.Valid>>numTables != 0 {
		m.problem("dotnet-unknown-tables", m.Tables.Off+8, "valid mask %#x", m.Valid)
	}
	if heaps&0x40 != 0 { // an extra four bytes after the row counts
		m.extraData = true
		m.problem("dotnet-tables-extra-data", m.Tables.Off+6, "four bytes after the row counts (heap sizes %#x): the runtime skips them, YARA-X does not", heaps)
		p += 4
	}
	m.Rows = m.Declared
	for i := range numTables {
		m.colAt[i] = make([]int, len(schema[i]))
		m.colW[i] = make([]int, len(schema[i]))
		w := 0
		for c, col := range schema[i] {
			m.colAt[i][c] = w
			n := m.width(col)
			m.colW[i][c] = n
			w += n
		}
		m.rowSize[i] = w
	}
	for i := range numTables {
		m.tableAt[i] = p
		n := int64(m.Rows[i]) * int64(m.rowSize[i])
		if n > int64(len(t)-p) {
			fit := uint32(max(0, len(t)-p) / m.rowSize[i]) //nolint:gosec // under the stream's size
			m.problem("dotnet-table-past-stream", m.Tables.Off+int64(p), "%s: %d rows, %d fit", TableNames[i], m.Rows[i], fit)
			m.Rows[i] = fit
			for j := i + 1; j < 64; j++ {
				m.Rows[j] = 0
			}
			return
		}
		p += int(n)
	}
}

func (m *Metadata) width(c column) int {
	switch {
	case c.fixed != 0:
		return c.fixed
	case c.heap == 's':
		return m.strW
	case c.heap == 'g':
		return m.guidW
	case c.heap == 'b':
		return m.blobW
	case c.coded != nil:
		bits := 0
		for 1<<bits < len(c.coded) {
			bits++
		}
		for _, t := range c.coded {
			if t >= 0 && m.Declared[t] >= 1<<(16-bits) {
				return 4
			}
		}
		return 2
	}
	if m.Declared[c.table] >= 1<<16 {
		return 4
	}
	return 2
}

// Row is row i (1-based) of table t and its file offset, or nil.
func (m *Metadata) Row(t int, i uint32) ([]byte, int64) {
	if t < 0 || t >= numTables || i == 0 || i > m.Rows[t] {
		return nil, -1
	}
	o := int64(m.tableAt[t]) + int64(i-1)*int64(m.rowSize[t])
	b, ok := obj.Bytes(m.Tables.B, obj.U64(o), obj.U64(int64(m.rowSize[t])))
	if !ok {
		return nil, -1
	}
	return b, m.Tables.Off + o
}

// RowSize is a row's size in table t.
func (m *Metadata) RowSize(t int) int { return m.rowSize[t] }

// Col is column c of row i of table t (0 for a missing row).
func (m *Metadata) Col(t int, i uint32, c int) uint32 {
	r, _ := m.Row(t, i)
	if r == nil || c >= len(m.colAt[t]) {
		return 0
	}
	return m.col(t, r, c)
}

func (m *Metadata) col(t int, r []byte, c int) uint32 {
	o, w := m.colAt[t][c], m.colW[t][c]
	switch w {
	case 1:
		return uint32(r[o])
	case 2:
		return uint32(le.Uint16(r[o:]))
	}
	return le.Uint32(r[o:])
}

// Coded splits a coded index of the kind in column c of table t into its
// table (-1: a tag no table uses) and row.
func (m *Metadata) Coded(t, c int, v uint32) (table int, row uint32) {
	ts := schema[t][c].coded
	bits := 0
	for 1<<bits < len(ts) {
		bits++
	}
	tag := int(v & (1<<bits - 1))
	if tag >= len(ts) {
		return -1, 0
	}
	return ts[tag], v >> bits
}

// Name is a string from #Strings and where its bytes are.
type Name struct {
	S   string
	Off int64 // file offset; -1 when the index is outside the heap
	Len int64
	// OK is set when the string is NUL-terminated inside the heap and
	// valid UTF-8, as YARA-X needs to read it.
	OK bool
}

// maxStreams bounds the stream headers read, as YARA-X does (a file with
// 163 is known).
const maxStreams = 256

// MaxName bounds one #Strings entry.
const MaxName = 1024

// Str is the #Strings entry at index i.
func (m *Metadata) Str(i uint32) Name {
	if uint64(i) >= uint64(len(m.Strings.B)) {
		return Name{Off: -1}
	}
	s, ok := obj.CString(m.Strings.B, uint64(i), MaxName)
	return Name{S: s, Off: m.Strings.Off + int64(i), Len: int64(len(s)), OK: ok && utf8.ValidString(s)}
}

// StrCol is the #Strings entry a column holds.
func (m *Metadata) StrCol(t int, i uint32, c int) Name { return m.Str(m.Col(t, i, c)) }

// BlobAt is the #Blob entry at index i: its bytes and their file offset.
func (m *Metadata) BlobAt(i uint32) ([]byte, int64, bool) {
	n, hdr, ok := CompressedUint(m.Blob.B, uint64(i))
	if !ok {
		return nil, -1, false
	}
	b, ok := obj.Bytes(m.Blob.B, uint64(i)+hdr, uint64(n))
	if !ok {
		return nil, -1, false
	}
	return b, m.Blob.Off + int64(i) + obj.I64(hdr), true
}

// GUIDAt is the #GUID entry at index i (1-based) and its offset.
func (m *Metadata) GUIDAt(i uint32) ([]byte, int64, bool) {
	if i == 0 {
		return nil, -1, false
	}
	o := uint64(i-1) * 16
	b, ok := obj.Bytes(m.GUID.B, o, 16)
	if !ok {
		return nil, -1, false
	}
	return b, m.GUID.Off + obj.I64(o), true
}

// CompressedUint reads an ECMA-335 compressed unsigned integer (II.23.2)
// at off: its value and its size in bytes. A lead byte of 111xxxxx is not
// one.
func CompressedUint(b []byte, off uint64) (v uint32, n uint64, ok bool) {
	h, ok := obj.Bytes(b, off, 1)
	if !ok {
		return 0, 0, false
	}
	switch c := h[0]; {
	case c&0x80 == 0:
		return uint32(c), 1, true
	case c&0xc0 == 0x80:
		x, ok := obj.Bytes(b, off, 2)
		if !ok {
			return 0, 0, false
		}
		return uint32(x[0]&0x3f)<<8 | uint32(x[1]), 2, true
	case c&0xe0 == 0xc0:
		x, ok := obj.Bytes(b, off, 4)
		if !ok {
			return 0, 0, false
		}
		return uint32(x[0]&0x1f)<<24 | uint32(x[1])<<16 | uint32(x[2])<<8 | uint32(x[3]), 4, true
	}
	return 0, 0, false
}

// GUID formats sixteen bytes as .NET prints a Guid: the first three
// fields little-endian, lower case.
func GUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
