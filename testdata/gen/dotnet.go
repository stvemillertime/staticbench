package gen

import (
	"bytes"
	"encoding/binary"
	"slices"
	"unicode/utf16"
)

// AssemblySpec describes a generated .NET assembly with code: types and
// methods with IL bodies, P/Invoke imports, assembly references,
// embedded resources and user strings. Every table index is two bytes,
// as in a small assembly.
type AssemblySpec struct {
	Module   string // the Module row's name; "" is "sbgen.exe"
	Assembly string // the Assembly row's name; "" is "sbgen"
	Version  [4]uint16
	Culture  string
	// PublicKey is the Assembly row's key blob; with it the CLR header
	// says StrongNameSigned.
	PublicKey []byte
	Types     []TypeSpec
	Refs      []AssemblyRefSpec
	Resources []ResourceSpec
	// UserStrings are the #US heap's entries, in order (none: no #US).
	UserStrings []string
	// Entry is the entry point method, "Type.Method" ("" for none).
	Entry string
	// InitData is the initial value of a static int64 field "seed" of
	// the first type, stored in the file (a FieldRVA row); nil: none.
	InitData []byte
	// Uncompressed names the tables stream "#-" and writes a MethodPtr
	// table: the MethodDef rows are stored in reverse and MethodPtr maps
	// each type's method list onto them, as an edit-and-continue build
	// (or an obfuscator) lays them out.
	Uncompressed bool
	// ExtraData sets the tables header's extra-data flag (heap sizes
	// 0x40) and writes its four bytes after the row counts, and
	// FakeStreams adds a second #GUID, #Strings and #Blob and a #Schema
	// after the real streams: the two halves of a protector's "invalid
	// metadata", which the runtime reads through and YARA-X does not.
	ExtraData   bool
	FakeStreams bool
	// Fields adds that many Field rows ("f", an int32) to the first
	// type: more than 15,000 is past YARA-X's rows per table.
	Fields int
	// ListReset gives a type with no methods the method list 1, not the
	// next type's, as some linkers and dumpers write it: the lists are
	// then out of order.
	ListReset bool
}

// TypeSpec is one TypeDef. Nested names the enclosing type (by Name) of
// a nested type.
type TypeSpec struct {
	Namespace, Name string
	Nested          string
	Methods         []MethodSpec
}

// MethodSpec is one MethodDef. IL nil is a method with no body (RVA 0):
// a P/Invoke when DLL is set. Fat writes a fat header even for a short
// body.
type MethodSpec struct {
	Name     string
	IL       []byte
	Fat      bool
	DLL      string // a DllImport: the ModuleRef
	EntryFor string // its entry point in the DLL; "" is Name
	// Sig is the method's signature blob; nil is one with no parameters
	// that returns void.
	Sig []byte
}

// AssemblyRefSpec is one AssemblyRef.
type AssemblyRefSpec struct {
	Name    string
	Version [4]uint16
	Token   []byte
}

// ResourceSpec is one embedded ManifestResource.
type ResourceSpec struct {
	Name string
	Data []byte
}

// AssemblyInfo says where Assembly put things (file offsets).
type AssemblyInfo struct {
	CLR       int64            // the CLR header
	Metadata  int64            // the metadata root
	Bodies    map[string]int64 // "Type.Method" -> its method header
	Resources map[string]int64 // name -> its data (after the length word)
	// UserStrings are the offsets of each entry's UTF-16 text in #US.
	UserStrings []int64
	Streams     map[string]int64
	InitData    int64 // the field's initial value; 0 without one
}

// Assembly builds a PE32 exe whose .text holds an inert stub (the entry
// point), the CLR header, the IL bodies, the resources and the metadata.
func Assembly(spec AssemblySpec, opts ...Option) ([]byte, AssemblyInfo) {
	le := binary.LittleEndian
	w16 := func(b *bytes.Buffer, v int) { _ = binary.Write(b, le, uint16(v)) } //nolint:gosec // small
	w32 := func(b *bytes.Buffer, v int) { _ = binary.Write(b, le, uint32(v)) } //nolint:gosec // small
	if spec.Module == "" {
		spec.Module = "sbgen.exe"
	}
	if spec.Assembly == "" {
		spec.Assembly = "sbgen"
	}

	var strs, blob []byte
	var strIdx map[string]int
	str := func(s string) int {
		if i, ok := strIdx[s]; ok {
			return i
		}
		at := len(strs)
		strs = append(append(strs, s...), 0)
		strIdx[s] = at
		return at
	}
	bigBlobs := map[string]int{}
	blobOf := func(b []byte) int {
		if len(b) == 0 {
			return 0
		}
		at := len(blob)
		if len(b) < 0x80 {
			blob = append(append(blob, byte(len(b))), b...)
			return at
		}
		// A long blob has a two-byte length and is stored once, so a
		// fixture can give many methods one long signature.
		if i, ok := bigBlobs[string(b)]; ok {
			return i
		}
		blob = append(append(blob, 0x80|byte(len(b)>>8), byte(len(b))), b...) //nolint:gosec // under 0x4000
		bigBlobs[string(b)] = at
		return at
	}

	// Methods in logical order (the types' method lists), and the
	// physical MethodDef row of each.
	type mref struct{ t, m int }
	var logical []mref
	for ti, t := range spec.Types {
		for mi := range t.Methods {
			logical = append(logical, mref{ti, mi})
		}
	}
	nm := len(logical)
	phys := make([]int, nm)
	for i := range phys {
		phys[i] = i
		if spec.Uncompressed {
			phys[i] = nm - 1 - i
		}
	}
	method := func(i int) MethodSpec { return spec.Types[logical[i].t].Methods[logical[i].m] }
	var dlls []string
	for i := range nm {
		if d := method(i).DLL; d != "" && !slices.Contains(dlls, d) {
			dlls = append(dlls, d)
		}
	}

	// The IL bodies follow the stub and the CLR header; the resources
	// follow them, then the metadata.
	const stub, cliSize = 16, 72
	var code bytes.Buffer
	bodyAt := make([]int, nm) // offset in code, -1 for none
	for i := range nm {
		m := method(i)
		bodyAt[i] = -1
		if m.IL == nil {
			continue
		}
		for code.Len()%4 != 0 {
			code.WriteByte(0)
		}
		bodyAt[i] = code.Len()
		if !m.Fat && len(m.IL) < 64 {
			code.WriteByte(byte(len(m.IL))<<2 | 2)
		} else {
			w16(&code, 0x3013) // fat, 3 dwords, InitLocals
			w16(&code, 8)      // MaxStack
			w32(&code, len(m.IL))
			w32(&code, 0) // LocalVarSigTok
		}
		code.Write(m.IL)
	}
	for code.Len()%8 != 0 {
		code.WriteByte(0)
	}
	initAt := -1
	if len(spec.InitData) > 0 {
		initAt = code.Len()
		code.Write(spec.InitData)
		for code.Len()%8 != 0 {
			code.WriteByte(0)
		}
	}
	var res bytes.Buffer
	resAt := make([]int, len(spec.Resources))
	for i, r := range spec.Resources {
		resAt[i] = res.Len()
		w32(&res, len(r.Data))
		res.Write(r.Data)
		for res.Len()%8 != 0 {
			res.WriteByte(0)
		}
	}

	tables := func(sectRVA int) []byte {
		codeRVA := sectRVA + stub + cliSize
		sigStatic := blobOf([]byte{0x00, 0x00, 0x01}) // DEFAULT, no parameters, void
		sigInst := blobOf([]byte{0x20, 0x00, 0x01})   // HASTHIS
		counts := map[int]int{0: 1, 1: 1, 2: 1 + len(spec.Types), 6: nm, 32: 1, 26: len(dlls), 35: len(spec.Refs), 40: len(spec.Resources)}
		nf := 0
		if initAt >= 0 {
			nf = 1
			counts[4], counts[0x1d] = 1, 1 // Field, FieldRVA
		}
		counts[4] += spec.Fields
		if spec.Uncompressed {
			counts[5] = nm
		}
		for i := range nm {
			if method(i).DLL != "" {
				counts[28]++
			}
		}
		for _, ty := range spec.Types {
			if ty.Nested != "" {
				counts[41]++
			}
		}
		var t bytes.Buffer
		heaps := byte(0)
		if spec.ExtraData {
			heaps = 0x40
		}
		t.Write([]byte{0, 0, 0, 0, 2, 0, heaps, 1})
		var valid uint64
		for i := range 64 {
			if counts[i] > 0 {
				valid |= 1 << i
			}
		}
		_ = binary.Write(&t, le, valid)
		_ = binary.Write(&t, le, uint64(0))
		for i := range 64 {
			if counts[i] > 0 {
				w32(&t, counts[i])
			}
		}
		if spec.ExtraData {
			w32(&t, 0x5b5bd0d0)
		}
		// Module: Generation, Name, Mvid, EncId, EncBaseId.
		w16(&t, 0)
		w16(&t, str(spec.Module))
		w16(&t, 1)
		w16(&t, 0)
		w16(&t, 0)
		// TypeRef: System.Object, scoped to mscorlib (AssemblyRef 1, tag
		// 2) or to the module when there is no reference.
		scope := 1 << 2
		if len(spec.Refs) > 0 {
			scope |= 2
		}
		w16(&t, scope)
		w16(&t, str("Object"))
		w16(&t, str("System"))
		// TypeDef: <Module>, then the types. MethodList is 1-based into
		// MethodPtr (uncompressed) or MethodDef.
		w32(&t, 0)
		w16(&t, str("<Module>"))
		w16(&t, 0)
		w16(&t, 0)
		w16(&t, 1)
		w16(&t, 1)
		list := 1
		for ti, ty := range spec.Types {
			flags := 0x00100001 // public, BeforeFieldInit
			if ty.Nested != "" {
				flags = 0x00100002 // nested public
			}
			w32(&t, flags)
			w16(&t, str(ty.Name))
			w16(&t, str(ty.Namespace))
			w16(&t, 1<<2|1) // extends TypeRef 1
			if ti == 0 {
				w16(&t, 1)
			} else {
				w16(&t, 1+nf+spec.Fields) // FieldList: the first type owns the fields
			}
			if spec.ListReset && len(ty.Methods) == 0 {
				w16(&t, 1)
			} else {
				w16(&t, list)
			}
			list += len(ty.Methods)
		}
		if nf > 0 { // Field: Flags (static, public, HasFieldRVA), Name, Signature (int64)
			w16(&t, 0x0116)
			w16(&t, str("seed"))
			w16(&t, blobOf([]byte{0x06, 0x0a}))
		}
		for range spec.Fields { // Field: Flags (public), Name, Signature (int32)
			w16(&t, 0x0006)
			w16(&t, str("f"))
			w16(&t, blobOf([]byte{0x06, 0x08}))
		}
		if spec.Uncompressed {
			for i := range nm {
				w16(&t, phys[i]+1)
			}
		}
		byPhys := make([]int, nm)
		for i := range nm {
			byPhys[phys[i]] = i
		}
		for _, li := range byPhys {
			m := method(li)
			rva := 0
			if bodyAt[li] >= 0 {
				rva = codeRVA + bodyAt[li]
			}
			flags, sig, impl := 0x0006, sigInst, 0 // public
			switch {
			case m.DLL != "":
				flags, sig, impl = 0x2016, sigStatic, 0x80 // public static PinvokeImpl, PreserveSig
			case m.Name == "Main":
				flags, sig = 0x0016, sigStatic
			}
			if m.Sig != nil {
				sig = blobOf(m.Sig)
			}
			w32(&t, rva)
			w16(&t, impl)
			w16(&t, flags)
			w16(&t, str(m.Name))
			w16(&t, sig)
			w16(&t, 1) // ParamList
		}
		for _, d := range dlls { // ModuleRef
			w16(&t, str(d))
		}
		// ImplMap, sorted by MemberForwarded (the physical row), then
		// FieldRVA.
		for _, row := range byPhys {
			m := method(row)
			if m.DLL == "" {
				continue
			}
			e := m.EntryFor
			if e == "" {
				e = m.Name
			}
			w16(&t, 0x0106)             // CharSetAuto, CallConvWinapi
			w16(&t, (phys[row]+1)<<1|1) // MemberForwarded: MethodDef
			w16(&t, str(e))
			w16(&t, slices.Index(dlls, m.DLL)+1)
		}
		if nf > 0 {
			w32(&t, codeRVA+initAt)
			w16(&t, 1)
		}
		// Assembly: HashAlgId, version, Flags, PublicKey, Name, Culture.
		w32(&t, 0x8004)
		for _, v := range spec.Version {
			w16(&t, int(v))
		}
		w32(&t, min(len(spec.PublicKey), 1)) // PublicKey
		w16(&t, blobOf(spec.PublicKey))
		w16(&t, str(spec.Assembly))
		w16(&t, str(spec.Culture))
		for _, r := range spec.Refs { // AssemblyRef
			for _, v := range r.Version {
				w16(&t, int(v))
			}
			w32(&t, 0)
			w16(&t, blobOf(r.Token))
			w16(&t, str(r.Name))
			w16(&t, 0)
			w16(&t, 0)
		}
		for i, r := range spec.Resources { // ManifestResource
			w32(&t, resAt[i])
			w32(&t, 1) // public
			w16(&t, str(r.Name))
			w16(&t, 0) // in this file
		}
		for ti, ty := range spec.Types { // NestedClass; <Module> is TypeDef 1
			if ty.Nested == "" {
				continue
			}
			enc := slices.IndexFunc(spec.Types, func(o TypeSpec) bool { return o.Name == ty.Nested })
			w16(&t, ti+2)
			w16(&t, enc+2)
		}
		for t.Len()%4 != 0 {
			t.WriteByte(0)
		}
		return t.Bytes()
	}

	var us []byte
	var usOffs []int
	if len(spec.UserStrings) > 0 {
		us = []byte{0}
		for _, s := range spec.UserStrings {
			var w []byte
			flag := byte(0)
			for _, u := range utf16.Encode([]rune(s)) {
				w = append(w, byte(u), byte(u>>8))
				if u > 0xff || u >= 1 && u <= 8 || u >= 0xe && u <= 0x1f || u == 0x27 || u == 0x2d || u == 0x7f {
					flag = 1
				}
			}
			n := len(w) + 1
			if n < 0x80 {
				us = append(us, byte(n))
			} else {
				us = append(us, byte(0x80|n>>8), byte(n))
			}
			usOffs = append(usOffs, len(us))
			us = append(append(us, w...), flag)
		}
		for len(us)%4 != 0 {
			us = append(us, 0)
		}
	}

	tname := "#~"
	if spec.Uncompressed {
		tname = "#-"
	}
	root := func(tb []byte) ([]byte, map[string]int) {
		for len(strs)%4 != 0 {
			strs = append(strs, 0)
		}
		for len(blob)%4 != 0 {
			blob = append(blob, 0)
		}
		mvid := make([]byte, 16)
		mvid[0], mvid[15] = 0x5b, 0xd0
		type stream struct {
			name string
			data []byte
		}
		streams := []stream{{tname, tb}, {"#Strings", strs}}
		if us != nil {
			streams = append(streams, stream{"#US", us})
		}
		streams = append(streams, stream{"#GUID", mvid}, stream{"#Blob", blob})
		if spec.FakeStreams {
			fake := bytes.Repeat([]byte{0x11}, 16)
			streams = append(streams, stream{"#GUID", fake}, stream{"#Strings", make([]byte, 4)}, stream{"#Blob", make([]byte, 4)}, stream{"#Schema", make([]byte, 4)})
		}
		version := "v4.0.30319\x00\x00"
		hdrLen := 16 + len(version) + 4
		for _, s := range streams {
			hdrLen += 8 + (len(s.name)+4)&^3
		}
		var md bytes.Buffer
		w32(&md, 0x424a5342)
		w16(&md, 1)
		w16(&md, 1)
		w32(&md, 0)
		w32(&md, len(version))
		md.WriteString(version)
		w16(&md, 0)
		w16(&md, len(streams))
		off := hdrLen
		offs := map[string]int{}
		for _, s := range streams {
			w32(&md, off)
			w32(&md, len(s.data))
			md.WriteString(s.name)
			md.Write(make([]byte, (len(s.name)+4)&^3-len(s.name)))
			if _, dup := offs[s.name]; !dup {
				offs[s.name] = off
			}
			off += len(s.data)
		}
		for _, s := range streams {
			md.Write(s.data)
		}
		return md.Bytes(), offs
	}

	entryTok := 0
	for i := range nm {
		l := logical[i]
		if spec.Types[l.t].Name+"."+method(i).Name == spec.Entry {
			entryTok = 0x06000000 | (phys[i] + 1)
		}
	}
	var offs map[string]int
	body := func(rva int) []byte {
		strs, strIdx, blob = []byte{0}, map[string]int{"": 0}, []byte{0}
		clear(bigBlobs)
		md, o := root(tables(rva))
		offs = o
		cli := make([]byte, cliSize)
		le.PutUint32(cli, cliSize)
		le.PutUint16(cli[4:], 2)
		le.PutUint16(cli[6:], 5)
		le.PutUint32(cli[8:], uint32(rva+stub+cliSize+code.Len()+res.Len())) //nolint:gosec // small
		le.PutUint32(cli[12:], uint32(len(md)))                              //nolint:gosec // small
		flags := uint32(1)                                                   // ILONLY
		if len(spec.PublicKey) > 0 {
			flags |= 8 // StrongNameSigned
		}
		le.PutUint32(cli[16:], flags)
		le.PutUint32(cli[20:], uint32(entryTok)) //nolint:gosec // small
		if res.Len() > 0 {
			le.PutUint32(cli[24:], uint32(rva+stub+cliSize+code.Len())) //nolint:gosec // small
			le.PutUint32(cli[28:], uint32(res.Len()))                   //nolint:gosec // small
		}
		out := bytes.Repeat([]byte{0xcc}, stub)
		out = append(out, cli...)
		out = append(out, code.Bytes()...)
		out = append(out, res.Bytes()...)
		return append(out, md...)
	}
	var lay Layout
	build := func(rva int) []byte {
		return PE(append([]Option{PE32, Section(".text", body(rva)), Imports("mscoree.dll", "_CorExeMain"), Record(&lay)}, opts...)...)
	}
	build(0)
	sec, _ := lay.Section(".text")
	out := build(int(sec.Addr)) //nolint:gosec // small
	sec, _ = lay.Section(".text")
	at := peDirAt(out, 14)
	le.PutUint32(out[at:], uint32(sec.Addr)+stub) //nolint:gosec // small
	le.PutUint32(out[at+4:], cliSize)

	codeAt := sec.Offset + stub + cliSize
	info := AssemblyInfo{CLR: sec.Offset + stub, Bodies: map[string]int64{}, Resources: map[string]int64{}, Streams: map[string]int64{}}
	for i := range nm {
		if bodyAt[i] >= 0 {
			info.Bodies[spec.Types[logical[i].t].Name+"."+method(i).Name] = codeAt + int64(bodyAt[i])
		}
	}
	for i, r := range spec.Resources {
		info.Resources[r.Name] = codeAt + int64(code.Len()+resAt[i]) + 4
	}
	if initAt >= 0 {
		info.InitData = codeAt + int64(initAt)
	}
	info.Metadata = codeAt + int64(code.Len()+res.Len())
	for n, o := range offs {
		info.Streams[n] = info.Metadata + int64(o)
	}
	for _, o := range usOffs {
		info.UserStrings = append(info.UserStrings, info.Streams["#US"]+int64(o))
	}
	return out, info
}

// DotNetAssembly is the fixture assembly of the .NET tests and of the
// Wellformed list: a Program with an entry point, a tiny and a fat body,
// a nested type, two P/Invoke imports, two assembly references, an
// embedded resource, and user strings that are short, not ASCII, hold a
// right-to-left override, or are empty.
func DotNetAssembly() AssemblySpec {
	return AssemblySpec{
		Module: "sbgen.exe", Assembly: "sbgen", Version: [4]uint16{1, 2, 3, 4},
		Types: []TypeSpec{
			{Namespace: "Sb.Gen", Name: "Program", Methods: []MethodSpec{
				{Name: "Main", IL: []byte{0x72, 0x01, 0x00, 0x00, 0x70, 0x26, 0x2a}}, // ldstr, pop, ret
				{Name: "Run", IL: append(bytes.Repeat([]byte{0x00}, 12), 0x2a), Fat: true},
				{Name: "MessageBoxW", DLL: "user32.dll"},
				{Name: "Alloc", DLL: "kernel32", EntryFor: "VirtualAlloc"},
			}},
			{Name: "Inner", Nested: "Program", Methods: []MethodSpec{{Name: ".ctor", IL: []byte{0x2a}}}},
		},
		Refs: []AssemblyRefSpec{
			{Name: "mscorlib", Version: [4]uint16{4, 0, 0, 0}, Token: []byte{0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89}},
			{Name: "System", Version: [4]uint16{4, 0, 0, 0}},
		},
		Resources:   []ResourceSpec{{Name: "Sb.Gen.payload.bin", Data: []byte("sbgen embedded resource")}},
		InitData:    []byte{0x5b, 0x5b, 0x5b, 0x5b, 0xd0, 0xd0, 0xd0, 0xd0},
		UserStrings: []string{"oeh", "Lpcg", "http://gate.example/x.php", "Привет", "evil\u202etxt.exe", ""},
		Entry:       "Program.Main",
	}
}

// DotNetProtected is DotNetAssembly with a protector's "invalid metadata":
// the extra-data flag and fake streams after the real ones. The runtime
// reads the assembly as it is; YARA-X 1.25.0 reads no table of it.
func DotNetProtected() AssemblySpec {
	s := DotNetAssembly()
	s.ExtraData, s.FakeStreams = true, true
	return s
}

// DotNetManyRows is DotNetAssembly with 15,002 Field rows, two past the
// rows YARA-X reads of a table. 1.25.0 skips the two and reads the later
// tables where they are (1.23.0 read each of them two rows too early).
func DotNetManyRows() AssemblySpec {
	s := DotNetAssembly()
	s.Fields = 15001
	return s
}

// DotNetListReset is DotNetAssembly with a type that has no methods
// between two that have, and ListReset: the second type's methods end at
// a list that starts before them. YARA-X 1.25.0 looks past that type for
// the end (1.23.0 gave the second type no methods, and the empty one
// every method before the third).
func DotNetListReset() AssemblySpec {
	s := DotNetAssembly()
	s.ListReset = true
	s.Types = append(s.Types,
		TypeSpec{Namespace: "Sb.Gen", Name: "Before", Methods: []MethodSpec{{Name: "B1", IL: []byte{0x2a}}, {Name: "B2", IL: []byte{0x2a}}}},
		TypeSpec{Namespace: "Sb.Gen", Name: "Empty"},
		TypeSpec{Namespace: "Sb.Gen", Name: "After", Methods: []MethodSpec{{Name: "A1", IL: []byte{0x2a}}}},
		TypeSpec{Namespace: "Sb.Gen", Name: "EmptyLast"},
	)
	return s
}

// DotNetTypeText is DotNetAssembly with methods at YARA-X 1.25.0's limits
// on a signature: a type whose text is 16 KiB to the byte (its
// MAX_TYPE_NAME_LEN) and one a byte longer, as a generic instance and as
// an array with bounds, and 999 and 1,000 parameters (MAX_PARAMS). It
// lists the first of each pair.
func DotNetTypeText() AssemblySpec {
	s := DotNetAssembly()
	rowL := byte(len(s.Types)+2) << 2 // TypeDefOrRef: a TypeDef, after <Module> and the types
	rowM := rowL + 1<<2
	// inst is row<row, ...>, n arguments: (n+1) names, n-1 commas, "<>".
	inst := func(row byte, n int) []byte {
		b := []byte{0x15, 0x12, row, byte(n)} //nolint:gosec // small
		for range n {
			b = append(b, 0x12, row)
		}
		return b
	}
	sig := func(parts ...[]byte) []byte { return slices.Concat(append([][]byte{{0x00, 0x00}}, parts...)...) }
	// Sb.Gen.L… is 1,023 bytes: sixteen of them, fourteen commas and "<>"
	// are 16,384. Sb.Gen.M… is 962: seventeen with "<>" and the commas
	// are 16,371, and "[1...3,-5...]" is the other 13.
	l, m := inst(rowL, 15), inst(rowM, 16)
	ints := func(n int) []byte {
		return append([]byte{0x00, 0x80 | byte(n>>8), byte(n), 0x01}, bytes.Repeat([]byte{0x08}, n)...) //nolint:gosec // under 0x4000
	}
	ret := []byte{0x2a}
	s.Types = append(s.Types,
		TypeSpec{Namespace: "Sb.Gen", Name: string(bytes.Repeat([]byte("L"), 1016))},
		TypeSpec{Namespace: "Sb.Gen", Name: string(bytes.Repeat([]byte("M"), 955))},
		TypeSpec{Namespace: "Sb.Gen", Name: "Limits", Methods: []MethodSpec{
			{Name: "Fits", IL: ret, Sig: sig(l)},
			{Name: "Over", IL: ret, Sig: sig([]byte{0x1d}, l)}, // and "[]"
			// rank 2; one size, 3; two lower bounds, 1 and -5 (or -50)
			{Name: "ArrayFits", IL: ret, Sig: sig([]byte{0x14}, m, []byte{2, 1, 3, 2, 0x02, 0x77})},
			{Name: "ArrayOver", IL: ret, Sig: sig([]byte{0x14}, m, []byte{2, 1, 3, 2, 0x02, 0x1d})},
			{Name: "Params999", IL: ret, Sig: ints(999)},
			{Name: "Params1000", IL: ret, Sig: ints(1000)},
		}},
	)
	return s
}

// DotNetSigBudget is DotNetAssembly with 600 methods of 999 parameters
// and one more after them. YARA-X 1.25.0 gives the signatures of a file
// 32 MiB (MAX_METHOD_SIG_BYTES), each parameter taking 64 bytes and its
// text: about 500 of these, and then it lists no method at all.
func DotNetSigBudget() AssemblySpec {
	s := DotNetAssembly()
	sig := append([]byte{0x00, 0x83, 0xe7, 0x01}, bytes.Repeat([]byte{0x08}, 999)...)
	t := TypeSpec{Namespace: "Sb.Gen", Name: "Many"}
	for i := range 600 {
		t.Methods = append(t.Methods, MethodSpec{Name: "m" + string(rune('a'+i/26/26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26)), IL: []byte{0x2a}, Sig: sig})
	}
	t.Methods = append(t.Methods, MethodSpec{Name: "Last", IL: []byte{0x2a}})
	s.Types = append(s.Types, t)
	return s
}

// DotNetOddSignatures is DotNetAssembly with methods whose signatures
// YARA-X 1.25.0 does not read to the end, so it does not list them: a
// generic parameter no GenericParam row names, an element type that is
// none, a class that is no row of TypeRef, and fewer types than the
// parameter count.
func DotNetOddSignatures() AssemblySpec {
	s := DotNetAssembly()
	s.Types = append(s.Types, TypeSpec{Namespace: "Sb.Gen", Name: "Odd", Methods: []MethodSpec{
		{Name: "Plain", IL: []byte{0x2a}, Sig: []byte{0x00, 0x01, 0x08, 0x0e}},     // int Plain(string)
		{Name: "NoSuchVar", IL: []byte{0x2a}, Sig: []byte{0x00, 0x00, 0x13, 0x00}}, // !0 NoSuchVar()
		{Name: "NoSuchType", IL: []byte{0x2a}, Sig: []byte{0x00, 0x00, 0x17}},
		{Name: "NoSuchRef", IL: []byte{0x2a}, Sig: []byte{0x00, 0x00, 0x12, 0x7d}}, // class TypeRef 31
		{Name: "Short", IL: []byte{0x2a}, Sig: []byte{0x00, 0x02, 0x01, 0x08}},     // two parameters, one type
	}})
	return s
}
