package dotnet_test

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/parsers/dotnet"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
	"staticbench/testdata/gen"
)

// model parses a generated assembly the way pe.Parse does and returns its
// rows.
func model(t testing.TB, data []byte) (*obj.File, *dotnet.Assembly) {
	t.Helper()
	f, _ := pe.Parse(data)
	if f == nil {
		t.Fatal("no PE")
	}
	rva, size, ok := pe.Directory(data, 14)
	if !ok {
		t.Fatal("no CLR directory")
	}
	res := func(v uint64) (int64, bool) { return f.Space().RVAToOffset(v) }
	md, ok := dotnet.Read(data, res, rva, size)
	if !ok {
		t.Fatalf("metadata: %+v", md.Problems)
	}
	return f, dotnet.Model(data, res, md)
}

func TestAssembly(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	f, a := model(t, data)
	if len(f.Anomalies) != 0 {
		t.Errorf("anomalies %+v", f.Anomalies)
	}
	md := a.MD
	if md.Version != "v4.0.30319" || md.Runtime() != "2.5" || md.CLR.Offset != info.CLR || md.Root.Offset != info.Metadata || md.TablesName != "#~" {
		t.Errorf("header: %+v", md)
	}
	for _, s := range md.Streams {
		if s.Off != info.Streams[s.Name] {
			t.Errorf("stream %s at %#x, want %#x", s.Name, s.Off, info.Streams[s.Name])
		}
	}
	if a.Module.S != "sbgen.exe" || a.Name.S != "sbgen" || a.Version != [4]uint16{1, 2, 3, 4} || !a.HasAsm {
		t.Errorf("assembly %+v", a)
	}
	var types []string
	for _, ty := range a.Types {
		types = append(types, a.TypeName(ty.Row)+"="+ty.FullName)
	}
	if want := []string{"<Module>=<Module>", "Sb.Gen.Program=Sb.Gen.Program", "Sb.Gen.Program/Inner=Sb.Gen.Program.Inner"}; !slices.Equal(types, want) {
		t.Errorf("types %q, want %q", types, want)
	}
	byName := map[string]dotnet.Method{}
	for _, m := range a.Methods {
		byName[a.MethodName(m.Row)] = m
	}
	main := byName["Sb.Gen.Program::Main"]
	if main.Fat || main.Header.Offset != info.Bodies["Program.Main"] || main.Header.Length != 1 || main.Code.Length != 7 || data[main.Code.Offset] != 0x72 {
		t.Errorf("Main %+v", main)
	}
	run := byName["Sb.Gen.Program::Run"]
	if !run.Fat || run.Header.Length != 12 || run.Code.Length != 13 || data[run.Code.End()-1] != 0x2a {
		t.Errorf("Run %+v", run)
	}
	if m := byName["Sb.Gen.Program::MessageBoxW"]; m.Header.Length != 0 || m.Problem != "" {
		t.Errorf("a P/Invoke has a body: %+v", m)
	}
	if ctor := byName["Sb.Gen.Program/Inner::.ctor"]; ctor.Code.Length != 1 {
		t.Errorf(".ctor %+v", ctor)
	}
	if a.MethodName(a.Entry) != "Sb.Gen.Program::Main" {
		t.Errorf("entry %d", a.Entry)
	}
	var imps []string
	for _, im := range a.ImplMaps {
		imps = append(imps, im.DLL.S+"!"+im.Entry.S+"="+a.MethodName(im.Method))
	}
	if want := []string{"user32.dll!MessageBoxW=Sb.Gen.Program::MessageBoxW", "kernel32!VirtualAlloc=Sb.Gen.Program::Alloc"}; !slices.Equal(imps, want) {
		t.Errorf("ImplMap %q", imps)
	}
	if len(a.Refs) != 2 || a.Refs[0].Name.S != "mscorlib" || len(a.Refs[0].Token) != 8 || a.Refs[1].Token != nil {
		t.Errorf("refs %+v", a.Refs)
	}
	r := a.Resources[0]
	if r.Name.S != "Sb.Gen.payload.bin" || r.Data.Offset != info.Resources[r.Name.S] || string(data[r.Data.Offset:r.Data.End()]) != "sbgen embedded resource" {
		t.Errorf("resource %+v", r)
	}
	if len(a.FieldData) != 1 || a.FieldData[0].Field.S != "seed" || a.FieldData[0].Data != (obj.Range{Offset: info.InitData, Length: 8}) {
		t.Errorf("field data %+v, want %#x+8", a.FieldData, info.InitData)
	}
	var us []string
	for i, s := range a.UserStrings {
		us = append(us, s.Text)
		if s.At.Offset != info.UserStrings[i] || s.At.Length != int64(2*len([]rune(s.Text))) {
			t.Errorf("user string %q at %#x+%d, want %#x", s.Text, s.At.Offset, s.At.Length, info.UserStrings[i])
		}
	}
	// The empty entry is not one; the rest are, however short.
	if want := []string{"oeh", "Lpcg", "http://gate.example/x.php", "Привет", "evil\u202etxt.exe"}; !slices.Equal(us, want) {
		t.Errorf("user strings %q", us)
	}
	if f.Managed == nil || len(f.Managed.Methods) != 5 || !f.Managed.Methods[0].Entry {
		t.Errorf("managed %+v", f.Managed)
	}
	if m, ok := f.Managed.ILAt(main.Code.Offset + 3); !ok || m.Name != "Sb.Gen.Program::Main" {
		t.Errorf("ILAt %+v %v", m, ok)
	}
	if _, ok := f.Managed.ILAt(info.Metadata); ok {
		t.Error("the metadata is not IL")
	}
}

// Uncompressed tables with a MethodPtr table: each type's method list
// goes through it, and the layout is an anomaly.
func TestUncompressed(t *testing.T) {
	spec := gen.DotNetAssembly()
	spec.Uncompressed = true
	data, info := gen.Assembly(spec)
	f, a := model(t, data)
	if a.MD.TablesName != "#-" || a.MD.Rows[dotnet.TMethodPtr] != 5 {
		t.Fatalf("tables %s, MethodPtr %d", a.MD.TablesName, a.MD.Rows[dotnet.TMethodPtr])
	}
	var names []string
	for _, row := range a.Types[1].Methods {
		names = append(names, a.Methods[row-1].Name.S)
	}
	if want := []string{"Main", "Run", "MessageBoxW", "Alloc"}; !slices.Equal(names, want) {
		t.Errorf("Program's methods %q, want %q", names, want)
	}
	if got := a.MethodName(a.Entry); got != "Sb.Gen.Program::Main" {
		t.Errorf("entry %q", got)
	}
	for _, m := range a.Methods {
		if a.MethodName(m.Row) == "Sb.Gen.Program::Main" && m.Header.Offset != info.Bodies["Program.Main"] {
			t.Errorf("Main's body at %#x", m.Header.Offset)
		}
	}
	ff, _ := pe.Parse(data)
	if !slices.ContainsFunc(ff.Anomalies, func(x obj.Anomaly) bool { return x.Code == "dotnet-ptr-tables" }) {
		t.Errorf("no ptr-tables anomaly: %+v", ff.Anomalies)
	}
	_ = f
}

// TestTypelibAndMVID: the reader the similarity hashes use finds the MVID
// and the GuidAttribute of the older generator's modules too.
func TestTypelibAndMVID(t *testing.T) {
	for _, wide := range []bool{false, true} {
		data, info := gen.DotNet(gen.DotNetSpec{MVID: [16]byte{1, 2, 3}, Typelib: "6f1b9e1c-2a3b-4c5d-8e9f-0a1b2c3d4e5f", WideHeaps: wide, Padding: 3})
		f, a := model(t, data)
		_ = f
		g, off, ok := a.MD.GUIDAt(a.MD.Col(dotnet.TModule, 1, 2))
		if !ok || off != info.MVIDOffset || dotnet.GUID(g) != "00030201-0000-0000-0000-000000000000" {
			t.Errorf("wide %v: MVID %x at %#x", wide, g, off)
		}
		s, off, ok := a.MD.Typelib()
		if !ok || s != "6f1b9e1c-2a3b-4c5d-8e9f-0a1b2c3d4e5f" || off != info.TypelibOffset {
			t.Errorf("wide %v: typelib %q at %#x", wide, s, off)
		}
	}
}

// TestTruncated: every prefix of the assembly parses without a panic,
// and a cut through the metadata is an anomaly, never a read past it.
func TestTruncated(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	for n := int(info.CLR); n < len(data); n += 7 {
		f, _ := pe.Parse(data[:n])
		if f == nil {
			continue
		}
		for _, p := range f.Parts {
			checkParts(t, p, int64(n))
		}
	}
}

func checkParts(t *testing.T, p obj.Part, size int64) {
	t.Helper()
	if p.Length > 0 && (p.Offset < 0 || p.End() > size) {
		t.Fatalf("%q at %#x+%d outside %d bytes", p.Label, p.Offset, p.Length, size)
	}
	for _, c := range p.Children {
		checkParts(t, c, size)
	}
}

// TestHostileCounts: tables that claim more rows than the stream holds,
// stream sizes past the file and method lists out of order are
// anomalies, with the rows that are whole kept.
func TestHostileCounts(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	// The TypeDef row count (the third present table's) set huge.
	tb := info.Streams["#~"]
	at := tb + 24 + 2*4
	bad := slices.Clone(data)
	binary.LittleEndian.PutUint32(bad[at:], 0x00ffffff)
	f, _ := pe.Parse(bad)
	if f == nil || !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return strings.HasPrefix(a.Code, "dotnet-table-past-stream") }) {
		t.Errorf("huge TypeDef count: %+v", f)
	}
	// Every method list pointing at the start.
	bad = slices.Clone(data)
	_, a := model(t, bad)
	for _, ty := range a.Types {
		binary.LittleEndian.PutUint16(bad[ty.At.Offset+12:], 1)
	}
	if _, a = model(t, bad); len(a.Types[2].Methods) != 5 || len(a.Types[1].Methods) != 0 {
		t.Errorf("overlapping lists: %d, %d", len(a.Types[1].Methods), len(a.Types[2].Methods))
	}
}

// metaFile is a buffer holding a CLR header at 0 and md after it, with
// file offsets as RVAs: what FuzzMetadata mutates.
func metaFile(md []byte) ([]byte, dotnet.Resolver) {
	b := make([]byte, 72, 72+len(md))
	binary.LittleEndian.PutUint32(b, 72)
	binary.LittleEndian.PutUint32(b[8:], 72)
	binary.LittleEndian.PutUint32(b[12:], uint32(len(md))) //nolint:gosec // a test's
	binary.LittleEndian.PutUint32(b[20:], 0x06000001)
	return append(b, md...), func(v uint64) (int64, bool) { return int64(v), v < uint64(72+len(md)) } //nolint:gosec // small
}

// FuzzMetadata mutates the metadata itself (root, streams, tables and
// heaps): Read and Model never panic and every located row is inside the
// buffer.
func FuzzMetadata(f *testing.F) {
	for _, spec := range []gen.AssemblySpec{gen.DotNetAssembly(), func() gen.AssemblySpec { s := gen.DotNetAssembly(); s.Uncompressed = true; return s }()} {
		data, info := gen.Assembly(spec)
		f.Add(data[info.Metadata:])
	}
	dn, _ := gen.DotNet(gen.DotNetSpec{Typelib: "6f1b9e1c-2a3b-4c5d-8e9f-0a1b2c3d4e5f", WideHeaps: true, UserStrings: []string{"Form1", "x"}})
	if i := strings.Index(string(dn), "BSJB"); i >= 0 {
		f.Add(dn[i:])
	}
	f.Fuzz(func(t *testing.T, md []byte) {
		data, res := metaFile(md)
		m, ok := dotnet.Read(data, res, 0, 72)
		if !ok {
			return
		}
		a := dotnet.Model(data, res, m)
		size := int64(len(data))
		in := func(what string, r obj.Range) {
			if r.Length > 0 && (r.Offset < 0 || r.End() > size) {
				t.Fatalf("%s at %#x+%d outside %d", what, r.Offset, r.Length, size)
			}
		}
		for _, x := range a.Methods {
			in("method", x.At)
			in("header", x.Header)
			in("IL", x.Code)
			_ = a.MethodName(x.Row)
		}
		for _, x := range a.Types {
			in("type", x.At)
			_ = a.TypeName(x.Row)
		}
		for _, x := range a.Resources {
			in("resource", x.Data)
		}
		for _, x := range a.UserStrings {
			in("user string", x.At)
		}
		_, _, _ = m.Typelib()
	})
}

// FuzzParse mutates whole assemblies through the PE parser, which runs
// the .NET one: no panic, every part inside the file.
func FuzzParse(f *testing.F) {
	data, _ := gen.Assembly(gen.DotNetAssembly())
	f.Add(data)
	spec := gen.DotNetAssembly()
	spec.Uncompressed = true
	data, _ = gen.Assembly(spec)
	f.Add(data)
	// The signatures and method lists YARA-X's reading has rules for.
	for _, spec := range []gen.AssemblySpec{gen.DotNetOddSignatures(), gen.DotNetListReset(), gen.DotNetTypeText()} {
		data, _ = gen.Assembly(spec)
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pf, _ := pe.Parse(data)
		if pf == nil {
			return
		}
		for _, p := range pf.Parts {
			checkParts(t, p, int64(len(data)))
		}
	})
}

// feats is the features of path as value -> mirror.
func feats(f *obj.File, path string) map[string]string {
	out := map[string]string{}
	for _, ft := range f.Features {
		if ft.Path == path {
			out[ft.Value] = ft.Mirror
		}
	}
	return out
}

func anomalies(f *obj.File) []string {
	var out []string
	for _, a := range f.Anomalies {
		out = append(out, a.Code)
	}
	return out
}

// TestYARAXReading: a value mirrors a dotnet.* path only when YARA-X
// 1.25.0's reading of the metadata holds it. TestMirrorsMatchYARAX checks
// the same fixtures against YARA-X itself; this is what the reading says,
// with no YARA-X at hand.
func TestYARAXReading(t *testing.T) {
	// The fixture as it is: one reading.
	data, _ := gen.Assembly(gen.DotNetAssembly())
	f, a := model(t, data)
	if v, why := a.MD.YARAX(); v != a.MD || why != "" {
		t.Errorf("plain assembly: a second reading (%s)", why)
	}
	for path, want := range map[string]string{"sb.dotnet.classes.fullname": "Sb.Gen.Program.Inner", "sb.dotnet.classes.methods.name": "Main",
		"sb.dotnet.assembly.name": "sbgen", "sb.dotnet.modulerefs": "user32.dll", "sb.dotnet.resources.name": "Sb.Gen.payload.bin"} {
		if m, ok := feats(f, path)[want]; !ok || m == "" {
			t.Errorf("plain assembly: %s=%s mirror %q (there %v)", path, want, m, ok)
		}
	}

	// A protector's extra data and fake streams: YARA-X reads no table
	// and the last #GUID. The names are the parser's alone.
	data, _ = gen.Assembly(gen.DotNetProtected())
	f, a = model(t, data)
	v, why := a.MD.YARAX()
	if v == a.MD || !strings.Contains(why, "extra data") || !strings.Contains(why, "last of two streams") {
		t.Errorf("protected: reading %q", why)
	}
	for _, code := range []string{"dotnet-tables-extra-data", "dotnet-duplicate-stream"} {
		if !slices.Contains(anomalies(f), code) {
			t.Errorf("protected: no %s in %v", code, anomalies(f))
		}
	}
	if a.Name.S != "sbgen" || len(a.Types) != 3 {
		t.Errorf("protected: the parser reads %q, %d types", a.Name.S, len(a.Types))
	}
	for path, val := range map[string]string{"sb.dotnet.classes.fullname": "Sb.Gen.Program", "sb.dotnet.classes.methods.name": "Main",
		"sb.dotnet.assembly.name": "sbgen", "sb.dotnet.module_name": "sbgen.exe", "sb.dotnet.assembly.version.major": "1"} {
		if m, ok := feats(f, path)[val]; !ok || m != "" {
			t.Errorf("protected: %s=%s mirror %q (there %v), want the parser's row: YARA-X does not read it", path, val, m, ok)
		}
	}
	guids := feats(f, "sb.dotnet.guids")
	if guids["11111111-1111-1111-1111-111111111111"] != "dotnet.guids" || len(guids) != 2 {
		t.Errorf("protected: guids %v, want the fake one mirrored and the MVID not", guids)
	}
	if m, ok := feats(f, "sb.dotnet.streams.name")["#Schema"]; !ok || m == "" {
		t.Errorf("protected: #Schema mirror %q", m)
	}

	// 15,002 Field rows: YARA-X reads 15,000 of them, skips the two, and
	// reads every later table where the file has it (1.23.0 read them two
	// rows early, and so none of their names).
	data, _ = gen.Assembly(gen.DotNetManyRows())
	f, a = model(t, data)
	if len(f.Anomalies) != 0 {
		t.Errorf("many rows: anomalies %v", anomalies(f))
	}
	v, why = a.MD.YARAX()
	if v == a.MD || !strings.Contains(why, "15000 of Field's 15002 rows") {
		t.Errorf("many rows: reading %q", why)
	}
	if v.Rows[dotnet.TField] != 15000 || a.MD.Rows[dotnet.TField] != 15002 {
		t.Errorf("many rows: Field rows %d, the file's %d", v.Rows[dotnet.TField], a.MD.Rows[dotnet.TField])
	}
	if m := feats(f, "sb.dotnet.classes.fullname")["Sb.Gen.Program"]; m != "dotnet.classes.fullname" {
		t.Errorf("many rows: Sb.Gen.Program mirror %q", m)
	}
	if m := feats(f, "sb.dotnet.classes.methods.name")["Run"]; m != "dotnet.classes.methods.name" {
		t.Errorf("many rows: method Run mirror %q", m)
	}
	if m := feats(f, "sb.dotnet.assembly.name")["sbgen"]; m != "dotnet.assembly.name" {
		t.Errorf("many rows: assembly name mirror %q", m)
	}
	var tables obj.Part
	for _, p := range f.Parts[len(f.Parts)-1].Children {
		if strings.HasPrefix(p.Label, "tables") {
			tables = p
		}
	}
	if !strings.Contains(tables.Detail, "YARA-X reads them otherwise") {
		t.Errorf("many rows: the tables row says %q", tables.Detail)
	}

	// Signatures YARA-X does not read to the end: it does not list the
	// method.
	data, _ = gen.Assembly(gen.DotNetOddSignatures())
	f, a = model(t, data)
	if v, _ := a.MD.YARAX(); v != a.MD {
		t.Error("odd signatures: a second layout")
	}
	methods := feats(f, "sb.dotnet.classes.methods.name")
	for name, mirrored := range map[string]bool{"Plain": true, "Main": true, "NoSuchVar": false, "NoSuchType": false, "NoSuchRef": false, "Short": false} {
		if m, ok := methods[name]; !ok || (m != "") != mirrored {
			t.Errorf("odd signatures: %s mirror %q (there %v), want mirrored %v", name, m, ok, mirrored)
		}
	}
}

// TestCLRDirectoryPastCount: a NumberOfRvaAndSizes lowered under the CLR
// directory hides nothing, and a file cut inside its metadata is read as
// far as it goes.
func TestCLRDirectoryPastCount(t *testing.T) {
	for _, v := range gen.Protected() {
		f, _ := pe.Parse(v.Data)
		if f == nil {
			t.Fatalf("%s: no PE", v.Name)
		}
		if err := f.Validate(int64(len(v.Data))); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
		switch v.Name {
		case "pe32-dotnet-rva-count":
			if !slices.Contains(anomalies(f), "clr-directory-past-rva-count") || feats(f, "sb.dotnet.assembly.name")["sbgen"] == "" || f.Managed == nil {
				t.Errorf("%s: anomalies %v, assembly %v", v.Name, anomalies(f), feats(f, "sb.dotnet.assembly.name"))
			}
			if _, _, ok := pe.Directory(v.Data, 14); !ok {
				t.Errorf("%s: Directory(14) not found", v.Name)
			}
			if _, _, ok := pe.Directory(v.Data, 13); ok {
				t.Errorf("%s: Directory(13) past the count", v.Name)
			}
		case "pe32-dotnet-cut":
			if !slices.Contains(anomalies(f), "dotnet-metadata-past-eof") || feats(f, "sb.dotnet.streams.name")["#Strings"] == "" {
				t.Errorf("%s: anomalies %v, streams %v", v.Name, anomalies(f), feats(f, "sb.dotnet.streams.name"))
			}
			// The parser reads the names; YARA-X has no #Blob, so no
			// signature and no method.
			if m, ok := feats(f, "sb.dotnet.classes.methods.name")["Main"]; !ok || m != "" {
				t.Errorf("%s: Main mirror %q (there %v)", v.Name, m, ok)
			}
		}
	}
}
