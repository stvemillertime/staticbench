package dotnet

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/parsers/obj"
)

// maxRows caps the rows of one list in the Structures tree (types, a
// type's methods, user strings, ...); the rest is one "N more" row.
const maxRows = 500

// Parse reads the .NET metadata of the PE f at its CLR header (data
// directory 14: clrRVA, clrSize) and adds it to f: the ".NET" branch of
// Parts, the sb.dotnet.* features, the methods as f.Managed, and an
// anomaly per problem found. f's address space must be sealed. It does
// nothing when there is no readable metadata root, apart from the
// anomaly saying why.
func Parse(f *obj.File, data []byte, clrRVA, clrSize uint32) {
	rva := func(v uint64) (int64, bool) { return f.Space().RVAToOffset(v) }
	md, ok := Read(data, rva, clrRVA, clrSize)
	defer func() {
		for _, p := range md.Problems {
			f.Anomaly(p.Code, p.Off, "%s", p.Detail)
		}
	}()
	if !ok {
		return
	}
	a := Model(data, rva, md)
	b := &builder{f: f, a: a, md: md, size: int64(len(data)), n: map[string]int{}}
	b.yv, b.yrWhy = md.YARAX()
	b.y = YARAXFacts(b.yv)
	b.yaraxValues()
	b.build()
}

type builder struct {
	f    *obj.File
	a    *Assembly
	md   *Metadata
	size int64          // the parsed buffer's
	n    map[string]int // features per path

	// YARA-X's reading of the metadata (yarax.go): the layout (md itself
	// when it is the file's), why it is another, what it reports, and
	// those values by mirror path. said is the values the file's own
	// rows have given so far.
	yv    *Metadata
	yrWhy string
	y     *YRFacts
	yr    map[string]map[string]bool
	said  map[string]map[string]bool
}

// mirror records a feature of the file's own rows. It mirrors YARA-X's
// path only when YARA-X's reading has the value too: a value YARA-X does
// not read stays the parser's (its sb.dotnet.* key).
func (b *builder) mirror(path, value, mirror string, spans ...obj.Loc) {
	if !b.yr[mirror][value] {
		b.add(path, value, "", spans...)
		return
	}
	if !b.add(path, value, mirror, spans...) {
		return // over the path's cap: yrOnly gives it, from its own
	}
	if b.said[mirror] == nil {
		b.said[mirror] = map[string]bool{}
	}
	b.said[mirror][value] = true
}

// yrOnly records a value only YARA-X's reading has (a name out of a table
// it has misplaced), where it read it.
func (b *builder) yrOnly(path, value, mirror string, spans ...obj.Loc) {
	if value == "" || b.said[mirror][value] {
		return
	}
	// With a count of its own: a table the file's rows filled to
	// obj.MaxFeatures still gets YARA-X's.
	if b.n[path+" yara-x"] >= obj.MaxFeatures {
		return
	}
	b.n[path+" yara-x"]++
	b.f.Add(path, value, mirror, spans...)
}

// yrValues lists what YARA-X reports at each mirrored path, calling emit
// for each value with where YARA-X read it.
func (b *builder) yrValues(emit func(path, value, mirror string, spans ...obj.Loc)) {
	y, v := b.y, b.yv
	if v.yrNone {
		return
	}
	if v.Version != "" {
		emit("sb.dotnet.version", v.Version, "dotnet.version", obj.L(v.VersionOff, int64(len(v.Version)), "version"))
	}
	for _, s := range v.Streams {
		if utf8.ValidString(s.Name) {
			emit("sb.dotnet.streams.name", s.Name, "dotnet.streams.name", at(s.Header, "stream header"))
		}
	}
	put := func(name string, n Name, label string) {
		if n.OK && n.S != "" {
			emit("sb.dotnet."+name, n.S, "dotnet."+name, nameAt(n, label))
		}
	}
	put("module_name", y.Module, "Module name")
	if y.HasAsm {
		put("assembly.name", y.AsmName, "Assembly name")
		put("assembly.culture", y.Culture, "Assembly culture")
		vat := obj.L(y.AsmRow.Offset+4, 8, "Assembly version")
		for i, k := range []string{"major", "minor", "build_number", "revision_number"} {
			emit("sb.dotnet.assembly.version."+k, strconv.Itoa(int(y.Version[i])), "dotnet.assembly.version."+k, vat)
		}
	}
	for _, r := range y.Refs {
		put("assembly_refs.name", r.Name, "AssemblyRef name")
		if len(r.Token) > 0 {
			emit("sb.dotnet.assembly_refs.public_key_or_token", hex.EncodeToString(r.Token), "dotnet.assembly_refs.public_key_or_token", at(r.TokenAt, "public key or token"))
		}
	}
	for _, n := range y.ModuleRefs {
		put("modulerefs", n, "ModuleRef name")
	}
	for _, n := range y.Resources {
		put("resources.name", n, "ManifestResource name")
	}
	for _, g := range y.GUIDs {
		emit("sb.dotnet.guids", GUID(v.GUID.B[g.Offset-v.GUID.Off:][:16]), "dotnet.guids", at(g, "#GUID"))
	}
	if v.US.Off != b.md.US.Off || len(v.US.B) != len(b.md.US.B) {
		us, _, _ := walkUS(v.US)
		for _, s := range us {
			emit("sb.dotnet.user_strings", s.Text, "dotnet.user_strings", at(s.At, "#US"))
		}
	} else {
		for _, s := range b.a.UserStrings {
			emit("sb.dotnet.user_strings", s.Text, "dotnet.user_strings", at(s.At, "#US"))
		}
	}
	for i := range y.Classes {
		c := &y.Classes[i]
		if c.FullName != "" {
			ns, name := SplitFullName(c.FullName)
			loc := nameAt(c.Name, "TypeDef name")
			emit("sb.dotnet.classes.fullname", c.FullName, "dotnet.classes.fullname", loc)
			emit("sb.dotnet.classes.name", name, "dotnet.classes.name", loc)
			if ns != "" {
				emit("sb.dotnet.classes.namespace", ns, "dotnet.classes.namespace", nameAt(c.Namespace, "TypeDef namespace"))
			}
		}
		for _, m := range c.Methods {
			put("classes.methods.name", m.Name, "MethodDef name")
		}
	}
}

// yaraxValues fills yr, the values YARA-X reports by mirror path.
func (b *builder) yaraxValues() {
	b.yr, b.said = map[string]map[string]bool{}, map[string]map[string]bool{}
	b.yrValues(func(_, value, mirror string, _ ...obj.Loc) {
		if b.yr[mirror] == nil {
			b.yr[mirror] = map[string]bool{}
		}
		b.yr[mirror][value] = true
	})
}

// add records a feature, at most obj.MaxFeatures per path.
func (b *builder) add(path, value, mirror string, spans ...obj.Loc) bool {
	if b.n[path] >= obj.MaxFeatures {
		return false
	}
	b.n[path]++
	b.f.Add(path, value, mirror, spans...)
	return true
}

func at(r obj.Range, label string) obj.Loc { return obj.L(r.Offset, r.Length, label) }

func nameAt(n Name, label string) obj.Loc {
	if n.Off < 0 {
		return obj.Loc{}
	}
	return obj.L(n.Off, n.Len, label)
}

func hexOff(o int64) string { return fmt.Sprintf("%#x", o) }

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

// plural is "1 method", "2 methods".
func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// more is the row standing for the n rows a list did not show.
func more(n int) obj.Part { return obj.Part{Label: fmt.Sprintf("%d more", n), Detail: "not listed"} }

// Runtime is the CLR header's runtime version, "2.5".
func (md *Metadata) Runtime() string { return fmt.Sprintf("%d.%d", md.RuntimeMajor, md.RuntimeMinor) }

// FlagList is the CLR header's flags by name, and any bits without one in
// hex.
func (md *Metadata) FlagList() []string {
	var out []string
	rest := md.Flags
	for _, fl := range FlagNames {
		if md.Flags&fl.Bit != 0 {
			out = append(out, fl.Name)
			rest &^= fl.Bit
		}
	}
	if rest != 0 {
		out = append(out, fmt.Sprintf("%#x", rest))
	}
	return out
}

func (b *builder) build() {
	a, md, f := b.a, b.md, b.f
	root := obj.Part{Label: ".NET", Detail: md.Version, Open: true, Range: md.Root}
	if md.Version != "" {
		b.mirror("sb.dotnet.version", md.Version, "dotnet.version", obj.L(md.VersionOff, int64(len(md.Version)), "version"))
	}

	// The CLR header.
	clr := obj.Part{Label: "CLR header", Cells: []string{hexOff(md.CLR.Offset), size(md.CLR.Length)}, Range: md.CLR, Open: true}
	b.add("sb.dotnet.runtime", md.Runtime(), "", obj.L(md.CLR.Offset+4, 4, "runtime version"))
	clr.Children = append(clr.Children, obj.Part{Label: "runtime", Cells: []string{md.Runtime()}, Range: obj.Range{Offset: md.CLR.Offset + 4, Length: 4},
		Path: "sb.dotnet.runtime", Value: md.Runtime()})
	flags := md.FlagList()
	for _, fl := range flags {
		b.add("sb.dotnet.flags", fl, "", obj.L(md.CLR.Offset+16, 4, "flags"))
	}
	fp := obj.Part{Label: "flags", Cells: []string{strings.Join(flags, " | ")}, Range: obj.Range{Offset: md.CLR.Offset + 16, Length: 4}}
	if len(flags) == 1 {
		fp.Path, fp.Value = "sb.dotnet.flags", flags[0]
	}
	clr.Children = append(clr.Children, fp)
	clr.Children = append(clr.Children, b.entry())
	for _, d := range []struct {
		label string
		r     obj.Range
	}{{"metadata", md.Root}, {"resources", md.Resources}, {"strong name signature", md.StrongName}} {
		if d.r.Length > 0 {
			clr.Children = append(clr.Children, obj.Part{Label: d.label, Cells: []string{hexOff(d.r.Offset), size(d.r.Length)}, Range: d.r})
		}
	}
	root.Children = append(root.Children, clr)

	// The metadata root and its streams.
	mr := obj.Part{Label: "metadata root", Cells: []string{md.Version}, Range: obj.Range{Offset: md.Root.Offset, Length: 16 + int64(len(md.Version))},
		Path: "sb.dotnet.version", Value: md.Version}
	if md.Version == "" {
		mr.Path = ""
	}
	root.Children = append(root.Children, mr)
	st := obj.Part{Label: fmt.Sprintf("streams (%d)", len(md.Streams)), Right: []bool{true, true}, Open: true}
	for _, s := range md.Streams {
		p := obj.Part{Label: s.Name, Cells: []string{hexOff(s.Off), size(s.Size)}, Range: obj.Range{Offset: s.Off, Length: s.Size}}
		if !obj.Fits(b.size, obj.U64(s.Off), obj.U64(s.Size)) {
			p.Range, p.Anomaly = obj.Range{}, true // no bytes to go to; its offset cell says where it claims to be
		}
		if utf8.ValidString(s.Name) {
			b.mirror("sb.dotnet.streams.name", s.Name, "dotnet.streams.name", at(s.Header, "stream header"))
			p.Path, p.Value = "sb.dotnet.streams.name", s.Name
		}
		st.Children = append(st.Children, p)
	}
	root.Children = append(root.Children, st)
	root.Children = append(root.Children, b.tables())

	// The module and the assembly.
	if a.Module.OK && a.Module.S != "" {
		b.mirror("sb.dotnet.module_name", a.Module.S, "dotnet.module_name", nameAt(a.Module, "Module name"))
	}
	root.Children = append(root.Children, b.assembly())
	for i := range min(len(md.GUID.B)/16, 16) {
		g := md.GUID.B[16*i : 16*i+16]
		b.mirror("sb.dotnet.guids", GUID(g), "dotnet.guids", obj.L(md.GUID.Off+int64(16*i), 16, "#GUID"))
	}
	if p, ok := b.refs(); ok {
		root.Children = append(root.Children, p)
	}
	if p, ok := b.pinvoke(); ok {
		root.Children = append(root.Children, p)
	}
	if p, ok := b.moduleRefs(); ok {
		root.Children = append(root.Children, p)
	}
	root.Children = append(root.Children, b.types())
	if p, ok := b.resources(); ok {
		root.Children = append(root.Children, p)
	}
	if p, ok := b.fieldData(); ok {
		root.Children = append(root.Children, p)
	}
	root.Children = append(root.Children, b.userStrings())
	// Last, what only YARA-X's reading has.
	b.yrValues(b.yrOnly)
	f.Parts = append(f.Parts, root)
	f.Managed = b.managed()
}

// entry is the entry point row: the method the CLR header's token names.
func (b *builder) entry() obj.Part {
	md, a := b.md, b.a
	tok := md.EntryToken
	p := obj.Part{Label: "entry point", Range: obj.Range{Offset: md.CLR.Offset + 20, Length: 4}}
	switch {
	case tok == 0:
		p.Cells = []string{"none"}
	case md.Flags&FlagNativeEntryPoint != 0:
		p.Cells, p.Detail = []string{fmt.Sprintf("RVA %#x", tok)}, "native code"
	case a.Entry != 0:
		m := &a.Methods[a.Entry-1]
		name := a.MethodName(a.Entry)
		p.Cells, p.Detail = []string{name}, fmt.Sprintf("token %#08x", tok)
		if m.Code.Length > 0 {
			p.Range = m.Code
		}
		b.add("sb.dotnet.entry_point", name, "", obj.L(md.CLR.Offset+20, 4, "EntryPointToken"), at(m.Code, "IL"))
		p.Path, p.Value = "sb.dotnet.entry_point", name
	case tok>>24 == TFile:
		p.Cells, p.Detail = []string{fmt.Sprintf("File %d", tok&0xffffff)}, "in another module"
	default:
		p.Cells, p.Anomaly = []string{fmt.Sprintf("token %#08x", tok)}, true
		b.f.Anomaly("dotnet-bad-entry-token", md.CLR.Offset+20, "%#08x", tok)
	}
	return p
}

// tables is the row counts of the tables present.
func (b *builder) tables() obj.Part {
	md := b.md
	n := 0
	p := obj.Part{Label: "tables", Right: []bool{true, true}, Range: obj.Range{Offset: md.Tables.Off, Length: int64(len(md.Tables.B))}}
	if md.TablesName == "#-" {
		p.Detail = "uncompressed (#-)"
	}
	if b.yrWhy != "" {
		// Why some rows below are the parser's (sb.dotnet.*) and not
		// YARA-X's (dotnet.*).
		if p.Detail != "" {
			p.Detail += " · "
		}
		p.Detail += "YARA-X reads them otherwise: " + b.yrWhy
	}
	for i := range numTables {
		if md.Valid>>i&1 == 0 {
			continue
		}
		n++
		c := obj.Part{Label: TableNames[i], Cells: []string{strconv.FormatUint(uint64(md.Declared[i]), 10), size(int64(md.rowSize[i]) * int64(md.Rows[i]))}}
		if md.Rows[i] > 0 {
			c.Range = obj.Range{Offset: md.Tables.Off + int64(md.tableAt[i]), Length: int64(md.rowSize[i]) * int64(md.Rows[i])}
		}
		if md.Rows[i] < md.Declared[i] {
			c.Anomaly, c.Detail = true, fmt.Sprintf("%d in the stream", md.Rows[i])
		}
		switch i {
		case TFieldPtr, TMethodPtr, TParamPtr, TEventPtr, TPropertyPtr:
			if md.Declared[i] > 0 {
				c.Detail = "an edit-and-continue indirection"
				c.Anomaly = true
			}
		}
		p.Children = append(p.Children, c)
	}
	p.Label = fmt.Sprintf("tables (%d)", n)
	for _, c := range p.Children {
		p.Anomaly = p.Anomaly || c.Anomaly
	}
	if md.Rows[TMethodPtr] > 0 || md.Rows[TFieldPtr] > 0 || md.Rows[TParamPtr] > 0 {
		b.f.Anomaly("dotnet-ptr-tables", md.Tables.Off, "%s with *Ptr tables: an edit-and-continue layout, or an obfuscator's", md.TablesName)
	} else if md.TablesName == "#-" {
		b.f.Anomaly("dotnet-uncompressed-tables", md.Tables.Off, "#- tables stream")
	}
	return p
}

// version is "1.2.3.4".
func version(v [4]uint16) string { return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3]) }

// assembly is the Assembly row: its name, version, culture and key.
func (b *builder) assembly() obj.Part {
	a := b.a
	p := obj.Part{Label: "assembly", Range: a.AsmRow, Open: true}
	if !a.HasAsm {
		p.Detail = "none: a module, not an assembly"
		if a.Module.S != "" {
			p.Children = append(p.Children, obj.Part{Label: "module", Cells: []string{a.Module.S}, Range: rangeOf(a.Module), Path: b.ifOK(a.Module, "sb.dotnet.module_name"), Value: a.Module.S})
		}
		return p
	}
	p.Cells = []string{a.Name.S, version(a.Version)}
	if a.Name.OK && a.Name.S != "" {
		b.mirror("sb.dotnet.assembly.name", a.Name.S, "dotnet.assembly.name", nameAt(a.Name, "Assembly name"))
	}
	vat := obj.L(a.AsmRow.Offset+4, 8, "Assembly version")
	for i, k := range []string{"major", "minor", "build_number", "revision_number"} {
		b.mirror("sb.dotnet.assembly.version."+k, strconv.Itoa(int(a.Version[i])), "dotnet.assembly.version."+k, vat)
	}
	p.Children = append(p.Children,
		obj.Part{Label: "name", Cells: []string{a.Name.S}, Range: rangeOf(a.Name), Path: b.ifOK(a.Name, "sb.dotnet.assembly.name"), Value: a.Name.S},
		obj.Part{Label: "version", Cells: []string{version(a.Version)}, Range: vat.Range})
	if a.Module.S != "" {
		p.Children = append(p.Children, obj.Part{Label: "module", Cells: []string{a.Module.S}, Range: rangeOf(a.Module), Path: b.ifOK(a.Module, "sb.dotnet.module_name"), Value: a.Module.S})
	}
	if a.Culture.S != "" {
		if a.Culture.OK {
			b.mirror("sb.dotnet.assembly.culture", a.Culture.S, "dotnet.assembly.culture", nameAt(a.Culture, "Assembly culture"))
		}
		p.Children = append(p.Children, obj.Part{Label: "culture", Cells: []string{a.Culture.S}, Range: rangeOf(a.Culture), Path: b.ifOK(a.Culture, "sb.dotnet.assembly.culture"), Value: a.Culture.S})
	}
	if a.PublicKey.Length > 0 {
		key, _, _ := b.md.BlobAt(b.md.Col(TAssembly, 1, 6))
		b.add("sb.dotnet.assembly.public_key", hex.EncodeToString(key), "", at(a.PublicKey, "public key"))
		p.Children = append(p.Children, obj.Part{Label: "public key", Cells: []string{size(a.PublicKey.Length)}, Detail: clipHex(key),
			Range: a.PublicKey, Path: "sb.dotnet.assembly.public_key", Value: hex.EncodeToString(key)})
	}
	if a.MVID.Length > 0 {
		g, _, _ := b.md.GUIDAt(b.md.Col(TModule, 1, 2))
		p.Children = append(p.Children, obj.Part{Label: "MVID", Cells: []string{GUID(g)}, Range: a.MVID, Detail: "module version ID: one build"})
	}
	return p
}

func clipHex(b []byte) string {
	if len(b) > 16 {
		return hex.EncodeToString(b[:16]) + "…"
	}
	return hex.EncodeToString(b)
}

func rangeOf(n Name) obj.Range {
	if n.Off < 0 {
		return obj.Range{}
	}
	return obj.Range{Offset: n.Off, Length: n.Len}
}

// ifOK is path when n is a value the features hold.
func (b *builder) ifOK(n Name, path string) string {
	if n.OK && n.S != "" {
		return path
	}
	return ""
}

func (b *builder) refs() (obj.Part, bool) {
	a := b.a
	if len(a.Refs) == 0 {
		return obj.Part{}, false
	}
	p := obj.Part{Label: fmt.Sprintf("assembly refs (%d)", len(a.Refs)), Open: len(a.Refs) <= 8}
	for i, r := range a.Refs {
		if r.Name.OK && r.Name.S != "" {
			b.mirror("sb.dotnet.assembly_refs.name", r.Name.S, "dotnet.assembly_refs.name", nameAt(r.Name, "AssemblyRef name"))
		}
		tok := ""
		if len(r.Token) > 0 {
			tok = hex.EncodeToString(r.Token)
			b.mirror("sb.dotnet.assembly_refs.public_key_or_token", tok, "dotnet.assembly_refs.public_key_or_token", at(r.TokenAt, "public key or token"))
		}
		if i >= maxRows {
			continue
		}
		c := obj.Part{Label: r.Name.S, Cells: []string{version(r.Version)}, Range: r.At, Path: b.ifOK(r.Name, "sb.dotnet.assembly_refs.name"), Value: r.Name.S}
		if tok != "" {
			c.Detail = "token " + clipHex(r.Token)
		}
		p.Children = append(p.Children, c)
	}
	if len(a.Refs) > maxRows {
		p.Children = append(p.Children, more(len(a.Refs)-maxRows))
	}
	return p, true
}

// pinvoke is the ImplMap table by DLL: each method a P/Invoke forwards
// to a DLL's entry point.
func (b *builder) pinvoke() (obj.Part, bool) {
	a := b.a
	if len(a.ImplMaps) == 0 {
		return obj.Part{}, false
	}
	byDLL := map[string]*obj.Part{}
	var order []string
	for i, im := range a.ImplMaps {
		dll := im.DLL.S
		if im.DLL.Off < 0 {
			dll = "(no module)"
		}
		value := strings.ToLower(dll) + "!" + im.Entry.S
		b.add("sb.dotnet.pinvoke", value, "", nameAt(im.Entry, "ImplMap import name"), at(im.At, "ImplMap"))
		g := byDLL[dll]
		if g == nil {
			g = &obj.Part{Label: dll, Range: rangeOf(im.DLL)}
			byDLL[dll] = g
			order = append(order, dll)
		}
		if i >= maxRows {
			continue
		}
		c := obj.Part{Label: im.Entry.S, Range: im.At, Path: "sb.dotnet.pinvoke", Value: value}
		if im.Method != 0 {
			c.Detail = a.MethodName(im.Method)
		}
		g.Children = append(g.Children, c)
	}
	p := obj.Part{Label: fmt.Sprintf("P/Invoke imports (%d dlls, %d fns)", len(order), len(a.ImplMaps)), Open: true}
	for _, d := range order {
		g := byDLL[d]
		g.Detail = fmt.Sprintf("%d fns", len(g.Children))
		g.Open = len(order) <= 4
		p.Children = append(p.Children, *g)
	}
	if len(a.ImplMaps) > maxRows {
		p.Children = append(p.Children, more(len(a.ImplMaps)-maxRows))
	}
	return p, true
}

func (b *builder) moduleRefs() (obj.Part, bool) {
	a := b.a
	if len(a.ModuleRefs) == 0 {
		return obj.Part{}, false
	}
	p := obj.Part{Label: fmt.Sprintf("module refs (%d)", len(a.ModuleRefs))}
	for i, r := range a.ModuleRefs {
		if r.Name.OK && r.Name.S != "" {
			b.mirror("sb.dotnet.modulerefs", r.Name.S, "dotnet.modulerefs", nameAt(r.Name, "ModuleRef name"))
		}
		if i < maxRows {
			p.Children = append(p.Children, obj.Part{Label: r.Name.S, Range: r.At, Path: b.ifOK(r.Name, "sb.dotnet.modulerefs"), Value: r.Name.S})
		}
	}
	if len(a.ModuleRefs) > maxRows {
		p.Children = append(p.Children, more(len(a.ModuleRefs)-maxRows))
	}
	return p, true
}

// types is every TypeDef but <Module>, with its methods: each method's
// row is its IL (Enter shows it in Hex), with its header's kind and the
// code's size.
func (b *builder) types() obj.Part {
	a := b.a
	var shown, total int
	p := obj.Part{Label: "types", Open: true}
	for i := range a.Types {
		t := &a.Types[i]
		if t.Name.S == "<Module>" && t.Row == 1 && len(t.Methods) == 0 {
			continue
		}
		total++
		class := t.Name.OK && t.Name.S != "<Module>" // a YARA-X class
		if class && t.FullName != "" {
			ns, name := SplitFullName(t.FullName)
			loc := nameAt(t.Name, "TypeDef name")
			b.mirror("sb.dotnet.classes.fullname", t.FullName, "dotnet.classes.fullname", loc)
			b.mirror("sb.dotnet.classes.name", name, "dotnet.classes.name", loc)
			if ns != "" {
				b.mirror("sb.dotnet.classes.namespace", ns, "dotnet.classes.namespace", nameAt(t.Namespace, "TypeDef namespace"))
			}
		}
		for _, row := range t.Methods {
			m := &a.Methods[row-1]
			if class && m.Name.OK && m.Name.S != "" {
				b.mirror("sb.dotnet.classes.methods.name", m.Name.S, "dotnet.classes.methods.name", nameAt(m.Name, "MethodDef name"), at(m.Code, "IL"))
			}
		}
		if shown >= maxRows {
			continue
		}
		shown++
		tp := obj.Part{Label: a.TypeName(t.Row), Detail: plural(len(t.Methods), "method"), Range: t.At, Right: []bool{false, true, true}}
		if class && t.FullName != "" {
			tp.Path, tp.Value = "sb.dotnet.classes.fullname", t.FullName
		}
		for k, row := range t.Methods {
			if k == maxRows {
				tp.Children = append(tp.Children, more(len(t.Methods)-maxRows))
				break
			}
			tp.Children = append(tp.Children, b.method(row, class))
		}
		p.Children = append(p.Children, tp)
	}
	if total > shown {
		p.Children = append(p.Children, more(total-shown))
	}
	p.Label = fmt.Sprintf("types (%d)", total)
	p.Open = total <= 16
	return p
}

// method is one method's row.
func (b *builder) method(row uint32, class bool) obj.Part {
	a := b.a
	m := &a.Methods[row-1]
	c := obj.Part{Label: m.Name.S, Range: m.At}
	if class && m.Name.OK && m.Name.S != "" {
		c.Path, c.Value = "sb.dotnet.classes.methods.name", m.Name.S
	}
	switch {
	case m.Code.Length > 0 || m.Header.Length > 0 && m.Problem == "":
		kind := "tiny"
		if m.Fat {
			kind = "fat"
		}
		c.Cells = []string{kind, size(m.Code.Length), hexOff(m.Code.Offset)}
		c.Range = m.Code
		c.Detail = fmt.Sprintf("IL; header %#x", m.Header.Offset)
		if m.Code.Length == 0 {
			c.Range = m.Header
		}
	case m.Problem != "":
		c.Cells, c.Detail, c.Anomaly = []string{"bad"}, fmt.Sprintf("RVA %#x: %s", m.RVA, m.Problem), true
		if m.Header.Length > 0 {
			c.Range = m.Header
		}
		b.f.Anomaly("dotnet-bad-method-body", m.At.Offset, "%s: %s", a.MethodName(row), m.Problem)
	case m.Flags&0x2000 != 0:
		c.Cells, c.Detail = []string{"pinvoke"}, "no body: a DllImport"
	case m.Flags&0x0400 != 0:
		c.Cells, c.Detail = []string{"abstract"}, "no body"
	case m.RVA != 0:
		c.Cells, c.Detail = []string{"native"}, fmt.Sprintf("RVA %#x: not IL", m.RVA)
	default:
		c.Cells, c.Detail = []string{"none"}, "no body"
	}
	if row == a.Entry {
		c.Detail = "entry point · " + c.Detail
	}
	return c
}

func (b *builder) resources() (obj.Part, bool) {
	a := b.a
	if len(a.Resources) == 0 {
		return obj.Part{}, false
	}
	p := obj.Part{Label: fmt.Sprintf("resources (%d)", len(a.Resources)), Right: []bool{true, true}, Open: len(a.Resources) <= 16}
	for i, r := range a.Resources {
		if r.Name.OK && r.Name.S != "" {
			b.mirror("sb.dotnet.resources.name", r.Name.S, "dotnet.resources.name", nameAt(r.Name, "ManifestResource name"), at(r.Data, "resource"))
		}
		if i >= maxRows {
			continue
		}
		c := obj.Part{Label: r.Name.S, Cells: []string{hexOff(int64(r.Offset)), size(int64(r.Size))}, Range: r.At,
			Path: b.ifOK(r.Name, "sb.dotnet.resources.name"), Value: r.Name.S}
		switch {
		case r.External:
			c.Cells, c.Detail = []string{"", ""}, "in another file or assembly"
		case r.Data.Length > 0:
			c.Range, c.Recipe = r.Data, obj.Recipe(r.Data.Offset, r.Data.Length, "")
			c.Detail = "at " + hexOff(r.Data.Offset)
		case r.Size > 0 || b.md.Resources.Length == 0:
			c.Anomaly, c.Detail = true, "past the resources directory"
		}
		p.Children = append(p.Children, c)
	}
	if len(a.Resources) > maxRows {
		p.Children = append(p.Children, more(len(a.Resources)-maxRows))
	}
	return p, true
}

// fieldData is the FieldRVA table: the fields whose initial values are
// in the file, where they are (YARA-X's dotnet.field_offsets, a layout
// path the features drop) and, when the metadata gives it, their size.
func (b *builder) fieldData() (obj.Part, bool) {
	a := b.a
	if len(a.FieldData) == 0 {
		return obj.Part{}, false
	}
	p := obj.Part{Label: fmt.Sprintf("field data (%d)", len(a.FieldData)), Right: []bool{true, true}, Open: len(a.FieldData) <= 8}
	for i, fd := range a.FieldData {
		if i == maxRows {
			p.Children = append(p.Children, more(len(a.FieldData)-maxRows))
			break
		}
		c := obj.Part{Label: fd.Field.S, Range: fd.At}
		switch {
		case fd.Data.Offset < 0:
			c.Cells, c.Detail, c.Anomaly = []string{fmt.Sprintf("RVA %#x", fd.RVA), ""}, "not in the file", true
		case fd.Data.Length > 0:
			c.Cells, c.Range = []string{hexOff(fd.Data.Offset), size(fd.Data.Length)}, fd.Data
			c.Recipe = obj.Recipe(fd.Data.Offset, fd.Data.Length, "")
		default:
			c.Cells, c.Range, c.Detail = []string{hexOff(fd.Data.Offset), ""}, obj.Range{Offset: fd.Data.Offset, Length: 1}, "size not stated"
		}
		p.Children = append(p.Children, c)
	}
	return p, true
}

// userStrings is the #US heap: its place, and its strings (the ldstr
// literals).
func (b *builder) userStrings() obj.Part {
	a, md := b.a, b.md
	p := obj.Part{Label: fmt.Sprintf("user strings (%d)", len(a.UserStrings)), Right: []bool{true}}
	if md.US.B == nil {
		p.Detail = "no #US heap"
		return p
	}
	p.Cells = []string{hexOff(md.US.Off), size(int64(len(md.US.B)))}
	p.Range = obj.Range{Offset: md.US.Off, Length: int64(len(md.US.B))}
	if a.USCapped {
		p.Detail = fmt.Sprintf("the first %d entries", MaxUserStrings)
	}
	for i, s := range a.UserStrings {
		b.mirror("sb.dotnet.user_strings", s.Text, "dotnet.user_strings", at(s.At, "#US"))
		if i == maxRows {
			p.Children = append(p.Children, more(len(a.UserStrings)-maxRows))
			continue
		}
		if i > maxRows {
			continue
		}
		v, _ := obj.Clip(s.Text, 200)
		p.Children = append(p.Children, obj.Part{Label: v, Cells: []string{size(s.At.Length)}, Range: s.At, Path: "sb.dotnet.user_strings", Value: s.Text})
	}
	return p
}

// managed is the methods for the code views.
func (b *builder) managed() *obj.Managed {
	a := b.a
	mg := &obj.Managed{Runtime: b.md.Version, Methods: make([]obj.ILMethod, 0, len(a.Methods))}
	pinv := map[uint32]string{}
	for _, im := range a.ImplMaps {
		if im.Method != 0 {
			pinv[im.Method] = im.DLL.S + "!" + im.Entry.S
		}
	}
	for i := range a.Methods {
		m := &a.Methods[i]
		mg.Methods = append(mg.Methods, obj.ILMethod{Name: a.MethodName(m.Row), Token: TMethodDef<<24 | m.Row,
			Header: m.Header, Code: m.Code, Fat: m.Fat, PInvoke: pinv[m.Row], Entry: m.Row == a.Entry})
	}
	return mg
}
