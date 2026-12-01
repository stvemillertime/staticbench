package dotnet

import (
	"strings"

	"staticbench/internal/parsers/obj"
)

// Caps on what one assembly gives. The tables are bounded by the file
// already; these bound the work and the rows of a hostile one.
const (
	// MaxTypes and MaxMethods bound the TypeDef and MethodDef rows read.
	MaxTypes   = 1 << 18
	MaxMethods = 1 << 20
	// MaxUserStrings bounds the #US entries read.
	MaxUserStrings = 1 << 18
	// maxNesting bounds a nested type's chain of enclosing types, as
	// YARA-X does (MAX_RECURSION).
	maxNesting = 16
)

// Assembly is what a .NET assembly's metadata says, in the terms
// staticbench shows: every row located by file offset.
type Assembly struct {
	MD *Metadata

	Module    Name // the Module row's name
	MVID      obj.Range
	Name      Name // the Assembly row (Name.Off < 0 when there is none)
	Culture   Name
	Version   [4]uint16
	HasAsm    bool
	PublicKey obj.Range // the Assembly row's key blob (Length 0: none)
	AsmRow    obj.Range

	Types       []Type
	Methods     []Method // every MethodDef row, Methods[i] is row i+1
	ImplMaps    []ImplMap
	FieldData   []FieldData
	ModuleRefs  []Ref
	Refs        []AssemblyRef
	Resources   []Resource
	UserStrings []UserString
	// USCount is the #US entries read (UserStrings holds those with
	// text); USCapped is set when MaxUserStrings stopped the walk.
	USCount  int
	USCapped bool
	// Entry is the entry point's MethodDef row (0: none, or not a
	// MethodDef token).
	Entry uint32
}

// Type is one TypeDef row.
type Type struct {
	Row       uint32
	Flags     uint32
	Namespace Name
	Name      Name
	At        obj.Range // the row
	Enclosing uint32    // a nested type's enclosing TypeDef row (0: none)
	Methods   []uint32  // its MethodDef rows, in its method list's order
	FullName  string    // as YARA-X's dotnet.classes.fullname reads it ("" when it has none)
}

// Method is one MethodDef row and its body.
type Method struct {
	Row       uint32
	Name      Name
	RVA       uint32
	Flags     uint16
	ImplFlags uint16
	At        obj.Range // the row
	Owner     uint32    // its TypeDef row (0: none found)
	// Header is the method header in the file and Code its IL (Length
	// 0: no body, or its RVA is not in the file). Fat is a fat header.
	Header obj.Range
	Code   obj.Range
	Fat    bool
	// Problem says why a body that should be there is not ("" when it
	// is, or when the method has none).
	Problem string
}

// ImplMap is one P/Invoke import: a method forwarded to a DLL's entry.
type ImplMap struct {
	Method uint32 // MethodDef row (0: a field, or out of range)
	Entry  Name   // the entry point name in the DLL
	DLL    Name   // the ModuleRef's name
	Flags  uint16
	At     obj.Range
}

// FieldData is one FieldRVA row: a field whose initial value is in the
// file (a static array's initializer, often a packed payload's bytes).
type FieldData struct {
	Field Name // the field's name
	RVA   uint32
	Data  obj.Range // its bytes in the file; Length is the value type's size when the metadata gives it, else 0
	Size  int64     // that size (0: not known)
	At    obj.Range // the FieldRVA row
}

// Ref is a row that is a name (ModuleRef).
type Ref struct {
	Name Name
	At   obj.Range
}

// AssemblyRef is one AssemblyRef row.
type AssemblyRef struct {
	Name    Name
	Culture Name
	Version [4]uint16
	Token   []byte    // PublicKeyOrToken (nil: none)
	TokenAt obj.Range // its bytes in #Blob
	At      obj.Range
}

// Resource is one ManifestResource row.
type Resource struct {
	Name   Name
	Offset uint32 // into the CLR resources directory
	Flags  uint32
	// Data is the resource's bytes in the file, after their length word
	// (Length 0: not in this file, or out of bounds); Size is the length
	// word.
	Data     obj.Range
	Size     uint32
	External bool // implemented by another file or assembly
	At       obj.Range
}

// UserString is one #US entry with text.
type UserString struct {
	Text string    // decoded UTF-16LE
	At   obj.Range // its UTF-16 bytes in the file (without length or flag)
	Raw  []byte    // the UTF-16 bytes, as YARA-X's dotnet.user_strings has them
}

// Model reads the rows of md.
func Model(data []byte, rva Resolver, md *Metadata) *Assembly {
	a := &Assembly{MD: md}
	if r, _ := md.Row(TModule, 1); r != nil {
		a.Module = md.Str(md.col(TModule, r, 1))
		if g, off, ok := md.GUIDAt(md.col(TModule, r, 2)); ok {
			a.MVID = obj.Range{Offset: off, Length: int64(len(g))}
		}
	}
	if r, off := md.Row(TAssembly, 1); r != nil {
		a.HasAsm = true
		a.AsmRow = obj.Range{Offset: off, Length: int64(len(r))}
		for i := range 4 {
			a.Version[i] = uint16(md.col(TAssembly, r, 1+i)) //nolint:gosec // a u16 column
		}
		if b, boff, ok := md.BlobAt(md.col(TAssembly, r, 6)); ok && len(b) > 0 {
			a.PublicKey = obj.Range{Offset: boff, Length: int64(len(b))}
		}
		a.Name = md.Str(md.col(TAssembly, r, 7))
		a.Culture = md.Str(md.col(TAssembly, r, 8))
	}
	a.methods(data, rva)
	a.types()
	a.implMaps()
	a.fieldData(data, rva)
	for i := uint32(1); i <= md.Rows[TModuleRef]; i++ {
		r, off := md.Row(TModuleRef, i)
		a.ModuleRefs = append(a.ModuleRefs, Ref{Name: md.Str(md.col(TModuleRef, r, 0)), At: obj.Range{Offset: off, Length: int64(len(r))}})
	}
	for i := uint32(1); i <= md.Rows[TAssemblyRef]; i++ {
		r, off := md.Row(TAssemblyRef, i)
		ar := AssemblyRef{At: obj.Range{Offset: off, Length: int64(len(r))}, Name: md.Str(md.col(TAssemblyRef, r, 6)), Culture: md.Str(md.col(TAssemblyRef, r, 7))}
		for k := range 4 {
			ar.Version[k] = uint16(md.col(TAssemblyRef, r, k)) //nolint:gosec // a u16 column
		}
		if b, boff, ok := md.BlobAt(md.col(TAssemblyRef, r, 5)); ok && len(b) > 0 {
			ar.Token, ar.TokenAt = b, obj.Range{Offset: boff, Length: int64(len(b))}
		}
		a.Refs = append(a.Refs, ar)
	}
	a.resources(data)
	a.userStrings()
	if md.Flags&FlagNativeEntryPoint == 0 && md.EntryToken>>24 == TMethodDef {
		if row := md.EntryToken & 0xffffff; row >= 1 && int(row) <= len(a.Methods) {
			a.Entry = row
		}
	}
	return a
}

// methods reads every MethodDef row and finds its body.
func (a *Assembly) methods(data []byte, rva Resolver) {
	md := a.MD
	n := min(md.Rows[TMethodDef], MaxMethods)
	a.Methods = make([]Method, 0, n)
	for i := uint32(1); i <= n; i++ {
		r, off := md.Row(TMethodDef, i)
		m := Method{Row: i, At: obj.Range{Offset: off, Length: int64(len(r))},
			RVA: md.col(TMethodDef, r, 0), ImplFlags: uint16(md.col(TMethodDef, r, 1)), Flags: uint16(md.col(TMethodDef, r, 2)), //nolint:gosec // u16 columns
			Name: md.Str(md.col(TMethodDef, r, 3))}
		if m.RVA != 0 && m.ImplFlags&3 == 0 { // CodeTypeMask: IL (native and runtime bodies are not IL)
			m.body(data, rva)
		}
		a.Methods = append(a.Methods, m)
	}
}

// body reads a method's header (II.25.4): tiny (one byte, up to 63 bytes
// of IL) or fat (twelve bytes, a code size).
func (m *Method) body(data []byte, rva Resolver) {
	off, ok := rva(uint64(m.RVA))
	if !ok {
		m.Problem = "RVA not in the file"
		return
	}
	h, ok := obj.Bytes(data, obj.U64(off), 1)
	if !ok {
		m.Problem = "past the end of the file"
		return
	}
	var hdr, size int64
	switch h[0] & 3 {
	case 2: // tiny
		hdr, size = 1, int64(h[0]>>2)
	case 3: // fat
		f, ok := obj.Bytes(data, obj.U64(off), 12)
		if !ok {
			m.Problem = "fat header past the end of the file"
			return
		}
		hdr, size = int64(le.Uint16(f)>>12)*4, int64(le.Uint32(f[4:]))
		if hdr < 12 {
			m.Problem = "fat header shorter than 12 bytes"
			return
		}
		m.Fat = true
	default:
		m.Problem = "not a method header"
		return
	}
	if !obj.Fits(int64(len(data)), obj.U64(off+hdr), obj.U64(size)) {
		m.Problem = "IL past the end of the file"
		m.Header = obj.Range{Offset: off, Length: hdr}
		return
	}
	m.Header = obj.Range{Offset: off, Length: hdr}
	m.Code = obj.Range{Offset: off + hdr, Length: size}
}

// listed resolves a 1-based index into a list column through a *Ptr table
// (uncompressed metadata) when that table has rows.
func (a *Assembly) listed(ptr int, i uint32) uint32 {
	if a.MD.Rows[ptr] == 0 {
		return i
	}
	return a.MD.Col(ptr, i, 0)
}

// types reads the TypeDef rows, their method lists (through MethodPtr
// when the tables have one) and their nesting.
func (a *Assembly) types() {
	md := a.MD
	n := min(md.Rows[TTypeDef], MaxTypes)
	listLen := md.Rows[TMethodDef]
	if md.Rows[TMethodPtr] > 0 {
		listLen = md.Rows[TMethodPtr]
	}
	starts := make([]uint32, n+1)
	for i := uint32(1); i <= n; i++ {
		starts[i-1] = md.Col(TTypeDef, i, 5)
	}
	starts[n] = listLen + 1
	enclosing := map[uint32]uint32{}
	for i := uint32(1); i <= md.Rows[TNestedClass]; i++ {
		nested, enc := md.Col(TNestedClass, i, 0), md.Col(TNestedClass, i, 1)
		if _, seen := enclosing[nested]; !seen && nested != enc {
			enclosing[nested] = enc
		}
	}
	owner := make([]uint32, len(a.Methods)+1)
	// Method lists out of order could make every type walk the whole
	// list: the walk has a budget, which a sane assembly never reaches.
	budget := 2*int64(listLen) + 1<<16
	a.Types = make([]Type, 0, n)
	for i := uint32(1); i <= n; i++ {
		r, off := md.Row(TTypeDef, i)
		t := Type{Row: i, At: obj.Range{Offset: off, Length: int64(len(r))}, Flags: md.col(TTypeDef, r, 0),
			Name: md.Str(md.col(TTypeDef, r, 1)), Namespace: md.Str(md.col(TTypeDef, r, 2))}
		if t.nested() {
			t.Enclosing = enclosing[i]
		}
		// The run goes to the next type's start, or the end of the list
		// (II.22.37); a start out of order gives an empty run.
		from, to := starts[i-1], starts[i]
		if to > listLen+1 {
			to = listLen + 1
		}
		if from >= 1 && from < to {
			if budget -= int64(to - from); budget < 0 {
				md.problem("dotnet-method-lists-overlap", t.At.Offset, "TypeDef %d", i)
				from = to
			}
		}
		for j := from; j >= 1 && j < to; j++ {
			row := a.listed(TMethodPtr, j)
			if row >= 1 && int(row) <= len(a.Methods) {
				t.Methods = append(t.Methods, row)
				if owner[row] == 0 {
					owner[row] = i
				}
			}
		}
		a.Types = append(a.Types, t)
	}
	for i := range a.Methods {
		a.Methods[i].Owner = owner[i+1]
	}
	for i := range a.Types {
		a.Types[i].FullName = a.fullName(uint32(i + 1)) //nolint:gosec // under MaxTypes
	}
}

func (t *Type) nested() bool { return t.Flags&7 >= 2 }

// plain is a type name without its generic arity ("List`1" is "List"),
// as YARA-X's plain_name reads it.
func plain(s string) string {
	if i := strings.LastIndexByte(s, '`'); i >= 0 {
		return s[:i]
	}
	return s
}

// fullName is YARA-X's type_full_name: the enclosing types' names and
// namespaces, outermost first, joined by dots; "" when a name is missing
// or the chain is too long.
func (a *Assembly) fullName(row uint32) string {
	var parts []string
	for row != 0 {
		if int(row) > len(a.Types) || len(parts) >= maxNesting {
			return ""
		}
		t := &a.Types[row-1]
		if !t.Name.OK || t.Name.S == "" {
			return ""
		}
		parts = append(parts, plain(t.Name.S))
		if t.Namespace.OK && t.Namespace.S != "" {
			parts = append(parts, t.Namespace.S)
		}
		next := uint32(0)
		if t.nested() {
			next = t.Enclosing
		}
		row = next
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, ".")
}

// SplitFullName is YARA-X's split of a class's full name into its
// dotnet.classes.namespace and dotnet.classes.name.
func SplitFullName(full string) (namespace, name string) {
	if i := strings.LastIndexByte(full, '.'); i >= 0 {
		return full[:i], full[i+1:]
	}
	return "", full
}

func (a *Assembly) implMaps() {
	md := a.MD
	for i := uint32(1); i <= md.Rows[TImplMap]; i++ {
		r, off := md.Row(TImplMap, i)
		im := ImplMap{At: obj.Range{Offset: off, Length: int64(len(r))}, Flags: uint16(md.col(TImplMap, r, 0)), //nolint:gosec // a u16 column
			Entry: md.Str(md.col(TImplMap, r, 2))}
		if t, row := md.Coded(TImplMap, 1, md.col(TImplMap, r, 1)); t == TMethodDef && row >= 1 && int(row) <= len(a.Methods) {
			im.Method = row
		}
		im.DLL = md.StrCol(TModuleRef, md.col(TImplMap, r, 3), 0)
		if md.col(TImplMap, r, 3) == 0 || md.col(TImplMap, r, 3) > md.Rows[TModuleRef] {
			im.DLL = Name{Off: -1}
		}
		a.ImplMaps = append(a.ImplMaps, im)
	}
}

// fieldData reads the FieldRVA rows and sizes each value from its
// field's signature: a primitive's size, or a value type's ClassLayout
// size.
func (a *Assembly) fieldData(data []byte, rva Resolver) {
	md := a.MD
	layout := map[uint32]int64{}
	for i := uint32(1); i <= md.Rows[TClassLayout]; i++ {
		layout[md.Col(TClassLayout, i, 2)] = int64(md.Col(TClassLayout, i, 1))
	}
	for i := uint32(1); i <= md.Rows[TFieldRVA]; i++ {
		r, off := md.Row(TFieldRVA, i)
		fd := FieldData{At: obj.Range{Offset: off, Length: int64(len(r))}, RVA: md.col(TFieldRVA, r, 0)}
		field := md.col(TFieldRVA, r, 1)
		fd.Field = md.StrCol(TField, field, 1)
		if sig, _, ok := md.BlobAt(md.Col(TField, field, 2)); ok {
			fd.Size = fieldSize(sig, layout)
		}
		if o, ok := rva(uint64(fd.RVA)); ok {
			n := fd.Size
			if !obj.Fits(int64(len(data)), obj.U64(o), obj.U64(n)) {
				n = 0
			}
			fd.Data = obj.Range{Offset: o, Length: n}
		} else {
			fd.Data = obj.Range{Offset: -1}
		}
		a.FieldData = append(a.FieldData, fd)
	}
}

// fieldSize is the size of a field's value from its signature (II.23.2.4):
// FIELD, then the type.
func fieldSize(sig []byte, layout map[uint32]int64) int64 {
	if len(sig) < 2 || sig[0] != 0x06 {
		return 0
	}
	switch t := sig[1]; t {
	case 0x02, 0x04, 0x05: // bool, i1, u1
		return 1
	case 0x03, 0x06, 0x07: // char, i2, u2
		return 2
	case 0x08, 0x09, 0x0c: // i4, u4, r4
		return 4
	case 0x0a, 0x0b, 0x0d: // i8, u8, r8
		return 8
	case 0x11: // valuetype TypeDefOrRefEncoded
		v, _, ok := CompressedUint(sig, 2)
		if !ok || v&3 != 0 { // a TypeDef of this module
			return 0
		}
		return layout[v>>2]
	}
	return 0
}

// resources reads the ManifestResource rows; one in this file has its
// data in the CLR resources directory, after a length word (II.24.2.4).
func (a *Assembly) resources(data []byte) {
	md := a.MD
	for i := uint32(1); i <= md.Rows[TManifestResource]; i++ {
		r, off := md.Row(TManifestResource, i)
		res := Resource{At: obj.Range{Offset: off, Length: int64(len(r))}, Offset: md.col(TManifestResource, r, 0),
			Flags: md.col(TManifestResource, r, 1), Name: md.Str(md.col(TManifestResource, r, 2))}
		if impl := md.col(TManifestResource, r, 3); impl != 0 {
			res.External = true
		} else if md.Resources.Length > 0 {
			dir := md.Resources
			if n, ok := obj.Bytes(data, obj.U64(dir.Offset)+uint64(res.Offset), 4); ok && uint64(res.Offset)+4 <= obj.U64(dir.Length) {
				res.Size = le.Uint32(n)
				at := dir.Offset + int64(res.Offset) + 4
				if obj.Fits(int64(len(data)), obj.U64(at), uint64(res.Size)) {
					res.Data = obj.Range{Offset: at, Length: int64(res.Size)}
				}
			}
		}
		a.Resources = append(a.Resources, res)
	}
}

// userStrings walks the #US heap from its start, entry after entry, as
// YARA-X does: a compressed length, then that many bytes, the last of
// which is the flag byte. Entries without text are skipped.
func (a *Assembly) userStrings() {
	a.UserStrings, a.USCount, a.USCapped = walkUS(a.MD.US)
}

func walkUS(h Heap) (out []UserString, count int, capped bool) {
	p := uint64(0)
	for p < uint64(len(h.B)) {
		n, hdr, ok := CompressedUint(h.B, p)
		if !ok {
			break
		}
		b, ok := obj.Bytes(h.B, p+hdr, uint64(n))
		if !ok {
			break
		}
		if count == MaxUserStrings {
			capped = true
			break
		}
		count++
		if len(b) >= 3 {
			raw := b[:len(b)-1]
			out = append(out, UserString{Text: obj.UTF16(raw), Raw: raw,
				At: obj.Range{Offset: h.Off + obj.I64(p+hdr), Length: int64(len(raw))}})
		}
		p += hdr + uint64(n)
	}
	return out, count, capped
}

// UserStrings reads only the #US heap of the PE f's metadata (data
// directory 14: clrRVA, clrSize): what the strings slot emits.
func UserStrings(f *obj.File, data []byte, clrRVA, clrSize uint32) []UserString {
	md, ok := Read(data, func(v uint64) (int64, bool) { return f.Space().RVAToOffset(v) }, clrRVA, clrSize)
	if !ok {
		return nil
	}
	us, _, _ := walkUS(md.US)
	return us
}

// MethodName is "Type::Method" for row (the type's full name, or its
// plain name when it has none).
func (a *Assembly) MethodName(row uint32) string {
	if row == 0 || int(row) > len(a.Methods) {
		return ""
	}
	m := &a.Methods[row-1]
	if m.Owner == 0 {
		return m.Name.S
	}
	return a.TypeName(m.Owner) + "::" + m.Name.S
}

// TypeName is a type's name as the Structures view writes it: its
// namespace and name (with the generic arity), nested types after their
// enclosing one's with a "/".
func (a *Assembly) TypeName(row uint32) string {
	var parts []string
	for row != 0 && int(row) <= len(a.Types) && len(parts) < maxNesting {
		t := &a.Types[row-1]
		n := t.Name.S
		if t.Namespace.S != "" {
			n = t.Namespace.S + "." + n
		}
		parts = append(parts, n)
		if !t.nested() {
			break
		}
		row = t.Enclosing
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}
