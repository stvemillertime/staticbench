package pe

import (
	"encoding/binary"
	"slices"
	"strconv"
	"testing"

	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// TestFeaturePlaces: the rows YARA-X reports without a place
// are at the bytes that hold them: a version
// string at its value and key, the PDB path at its text, a resource's ID
// and length at their fields of the tree, and the resource directory's
// stamp and version at its header.
func TestFeaturePlaces(t *testing.T) {
	const pdb = `C:\sbgen\build\sbgen.pdb`
	var lay gen.Layout
	data := gen.PE(gen.PE64, gen.Resource(3, 7, 1033, gen.Random(64, 4)),
		gen.VersionInfo("CompanyName", "sbgen", "Comments", "", "InternalName", "first", "InternalName", "sbgen.exe"),
		gen.PDB(pdb), gen.Record(&lay))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	feats := func(path string) []obj.Feature {
		var out []obj.Feature
		for _, ft := range f.Features {
			if ft.Path == path {
				out = append(out, ft)
			}
		}
		return out
	}
	wide := obj.UTF16

	var pairs []string
	for _, ft := range feats("sb.pe.version_info") {
		pairs = append(pairs, ft.Value)
		key := wide(spanBytes(t, data, ft.Spans, "key"))
		val := ""
		if slices.ContainsFunc(ft.Spans, func(l obj.Loc) bool { return l.Label == "value" }) {
			val = wide(spanBytes(t, data, ft.Spans, "value"))
		}
		if key+"="+val != ft.Value {
			t.Errorf("%q is at key %q, value %q", ft.Value, key, val)
		}
	}
	// A key written twice has its last value, as YARA-X's map does.
	if want := []string{"CompanyName=sbgen", "Comments=", "InternalName=sbgen.exe"}; !slices.Equal(pairs, want) {
		t.Errorf("version info %q, want %q", pairs, want)
	}

	if got := feats("sb.pe.pdb_path"); len(got) != 1 || got[0].Value != pdb || string(spanBytes(t, data, got[0].Spans, "PdbFileName")) != pdb {
		t.Errorf("pdb path %+v", got)
	}

	rsrc, _ := lay.Section(".rsrc")
	for _, c := range []struct {
		path  string
		want  []string
		label string
	}{
		{"sb.pe.resources.id", []string{"7", "1"}, "Name"},
		{"sb.pe.resources.length", []string{"64", strconv.Itoa(versionLen(t, f))}, "Size"},
		{"sb.pe.resource_timestamp", []string{"0"}, "TimeDateStamp"},
		{"sb.pe.resource_version.major", []string{"0"}, "MajorVersion"},
		{"sb.pe.resource_version.minor", []string{"0"}, "MinorVersion"},
	} {
		got := feats(c.path)
		var vals []string
		for _, ft := range got {
			vals = append(vals, ft.Value)
			b := spanBytes(t, data, ft.Spans, c.label)
			var v uint64
			if len(b) == 2 {
				v = uint64(binary.LittleEndian.Uint16(b))
			} else {
				v = uint64(binary.LittleEndian.Uint32(b))
			}
			if strconv.FormatUint(v, 10) != ft.Value {
				t.Errorf("%s=%s is at bytes that read %d", c.path, ft.Value, v)
			}
			if o := ft.Spans[0].Offset; o < rsrc.Offset || o >= rsrc.Offset+rsrc.Size {
				t.Errorf("%s=%s at %#x, outside .rsrc", c.path, ft.Value, o)
			}
		}
		if !slices.Equal(vals, c.want) {
			t.Errorf("%s: %q, want %q", c.path, vals, c.want)
		}
	}
}

// versionLen is the size of the file's RT_VERSION resource.
func versionLen(t *testing.T, f *obj.File) int {
	t.Helper()
	for _, r := range f.Regions {
		if r.Kind == "resource" && r.Name == "VERSION/1/1033" {
			return int(r.Length)
		}
	}
	t.Fatal("no version resource")
	return 0
}

// TestVersionInfoAsYARAX: the quirks of YARA-X's reading that decide
// what pe.version_info holds. A VarFileInfo may come first; a string
// whose value length is 0 is empty whatever follows its key; a block cut
// short gives nothing, and none of it panics.
func TestVersionInfoAsYARAX(t *testing.T) {
	var lay gen.Layout
	data := gen.PE(gen.PE32, gen.VersionInfo("ProductName", "sbgen", "FileVersion", "1.0"), gen.Record(&lay))
	values := func(d []byte) []string {
		f, _ := Parse(d)
		var out []string
		for _, ft := range f.Features {
			if ft.Path == "sb.pe.version_info" {
				out = append(out, ft.Value)
			}
		}
		return out
	}
	if got := values(data); !slices.Equal(got, []string{"ProductName=sbgen", "FileVersion=1.0"}) {
		t.Fatalf("%q", got)
	}
	f, _ := Parse(data)
	var ver obj.Region
	for _, r := range f.Regions {
		if r.Kind == "resource" {
			ver = r
		}
	}
	at := func(s string) int64 { // the node whose key is s
		w := make([]byte, 0, 2*len(s))
		for _, c := range s {
			w = append(w, byte(c), 0)
		}
		i := slices.Index(toStrings(data[ver.Offset:ver.End()], len(w)), string(w))
		if i < 0 {
			t.Fatalf("no %q", s)
		}
		return ver.Offset + int64(i) - 6
	}
	// Value length 0: the value is not read.
	d := slices.Clone(data)
	binary.LittleEndian.PutUint16(d[at("ProductName")+2:], 0)
	if got := values(d); !slices.Equal(got, []string{"ProductName=", "FileVersion=1.0"}) {
		t.Errorf("value length 0: %q", got)
	}
	// A StringFileInfo longer than its parent does not fit: no strings.
	d = slices.Clone(data)
	binary.LittleEndian.PutUint16(d[at("StringFileInfo"):], 0xfff0)
	if got := values(d); len(got) != 0 {
		t.Errorf("StringFileInfo past its parent: %q", got)
	}
	// A root key that is not VS_VERSION_INFO is no version block.
	d = slices.Clone(data)
	d[at("VS_VERSION_INFO")+6] = 'X'
	if got := values(d); len(got) != 0 {
		t.Errorf("wrong root key: %q", got)
	}
	// Every truncation parses or is refused, in bounds.
	for n := ver.Offset; n < ver.End(); n += 3 {
		if f, _ := Parse(data[:n]); f != nil {
			if err := f.Validate(n); err != nil {
				t.Fatalf("cut at %#x: %v", n, err)
			}
		}
	}
}

// toStrings is every window of n bytes of b, for slices.Index.
func toStrings(b []byte, n int) []string {
	out := make([]string, 0, len(b))
	for i := 0; i+n <= len(b); i++ {
		out = append(out, string(b[i:i+n]))
	}
	return out
}

// TestCutResourcePlaces: a resource whose data is past the end of a cut
// file is still one YARA-X lists, and its rows are where the tree holds
// them: no region, and no row at bytes the file does not have.
func TestCutResourcePlaces(t *testing.T) {
	var lay gen.Layout
	full := gen.PE(gen.PE64, gen.Resource(10, 300, 1036, gen.Random(4096, 9)), gen.Record(&lay))
	rsrc, _ := lay.Section(".rsrc")
	data := full[:rsrc.Offset+0x80] // the tree, not the data
	f, _ := Parse(data)
	if f == nil {
		t.Fatal("no partial parse")
	}
	if err := f.Validate(int64(len(data))); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"sb.pe.resources.type": "RESOURCE_TYPE_RCDATA", "sb.pe.resources.id": "300",
		"sb.pe.resources.language": "1036", "sb.pe.resources.length": "4096",
	}
	for _, ft := range f.Features {
		v, ok := want[ft.Path]
		if !ok {
			continue
		}
		delete(want, ft.Path)
		if ft.Value != v || len(ft.Spans) != 1 || ft.Spans[0].Length != 4 {
			t.Errorf("%s=%s at %v", ft.Path, ft.Value, ft.Spans)
			continue
		}
		got := binary.LittleEndian.Uint32(data[ft.Spans[0].Offset:])
		if num, err := strconv.Atoi(v); err == nil && int(got) != num || err != nil && got != 10 {
			t.Errorf("%s=%s is at bytes that read %d", ft.Path, v, got)
		}
	}
	if len(want) != 0 {
		t.Errorf("no rows for %v", want)
	}
	for _, r := range f.Regions {
		if r.Kind == "resource" {
			t.Errorf("a region for data the file does not hold: %+v", r)
		}
	}
}

// TestImportExportPlaces: the rows of an import by ordinal, of a delayed
// import and of an export's ordinal are at the
// bytes that hold them: an ordinal at the low word of its thunk, with
// the name YARA-X gives it; a delayed DLL and function at their text;
// an export's ordinal at its slot of the address table and at Base.
func TestImportExportPlaces(t *testing.T) {
	for _, va := range []bool{false, true} {
		opts := []gen.Option{gen.PE32, gen.Imports("WS2_32.dll", "#4", "send", "#9999"), gen.Imports("oleaut32.DLL", "#2"),
			gen.DelayImports("wsock32.dll", "#3", "recv"), gen.DelayImports("shell32.dll", "ShellExecuteW"),
			gen.Exports("o.dll", "SbOne"), gen.ExportOrdinals(7, 2)}
		if va {
			opts = append(opts, gen.DelayImportsVA)
		}
		var lay gen.Layout
		data := gen.PE(append(opts, gen.Record(&lay))...)
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		rows := map[string][]string{}
		for _, ft := range f.Features {
			rows[ft.Path] = append(rows[ft.Path], ft.Value)
			var at string
			if i := slices.IndexFunc(ft.Spans, func(l obj.Loc) bool { return l.Label == "ordinal" }); i >= 0 {
				at = strconv.Itoa(int(binary.LittleEndian.Uint16(spanBytes(t, data, ft.Spans, "ordinal"))))
			}
			switch ft.Path {
			case "sb.pe.import_details.functions.ordinal", "sb.pe.delayed_import_details.functions.ordinal":
				if at != ft.Value {
					t.Errorf("va %v: %s=%s is at bytes that read %q", va, ft.Path, ft.Value, at)
				}
			case "sb.pe.delayed_import_details.library_name", "sb.pe.delayed_import_details.functions.name":
				if at == "" && string(spanBytes(t, data, ft.Spans, "name")) != ft.Value {
					t.Errorf("va %v: %s=%s is not at its text", va, ft.Path, ft.Value)
				}
			case "sb.pe.export_details.ordinal":
				base := binary.LittleEndian.Uint32(spanBytes(t, data, ft.Spans, "Base"))
				edata, _ := lay.Section(".edata")
				slot := (ft.Spans[0].Offset - edata.Offset - 40) / 4
				if ft.Spans[0].Label != "AddressOfFunctions" || strconv.FormatInt(int64(base)+slot, 10) != ft.Value {
					t.Errorf("va %v: ordinal %s at %+v (Base %d, slot %d)", va, ft.Value, ft.Spans, base, slot)
				}
			}
		}
		for path, want := range map[string][]string{
			"sb.pe.imports":                                  {"WS2_32.dll!connect", "WS2_32.dll!send", "WS2_32.dll!ord9999", "oleaut32.DLL!SysAllocString"},
			"sb.pe.import_details.functions.name":            {"connect", "send", "ord9999", "SysAllocString"},
			"sb.pe.import_details.functions.ordinal":         {"4", "9999", "2"},
			"sb.pe.delayed_import_details.library_name":      {"wsock32.dll", "shell32.dll"},
			"sb.pe.delayed_import_details.functions.name":    {"closesocket", "recv", "ShellExecuteW"},
			"sb.pe.delayed_import_details.functions.ordinal": {"3"},
			"sb.pe.export_details.ordinal":                   {"7", "8", "9"},
		} {
			if !slices.Equal(rows[path], want) {
				t.Errorf("va %v: %s: %q, want %q", va, path, rows[path], want)
			}
		}
		// The symbol has the name the rows have, so a call to it reads
		// as its pe.imports row does.
		if i := slices.IndexFunc(f.Symbols, func(s obj.Symbol) bool { return s.Kind == obj.SymImport && s.Name == "connect" }); i < 0 {
			t.Errorf("va %v: no import symbol named connect", va)
		}
	}
}

// TestDelayedImportsHostile: every cut of a delay-load table parses or
// is refused, in bounds, and a descriptor table with no end stops.
func TestDelayedImportsHostile(t *testing.T) {
	var lay gen.Layout
	data := gen.PE(gen.PE64, gen.DelayImports("a.dll", "f", "#5"), gen.DelayImports("b.dll", "g"), gen.Record(&lay))
	sec, _ := lay.Section(".didat")
	for n := sec.Offset; n < sec.Offset+sec.Size; n++ {
		if f, _ := Parse(data[:n]); f != nil {
			if err := f.Validate(n); err != nil {
				t.Fatalf("cut at %#x: %v", n, err)
			}
		}
	}
	// Every byte of the table set: descriptors and thunks of garbage.
	d := slices.Clone(data)
	for i := sec.Offset; i < sec.Offset+sec.Size; i++ {
		d[i] = 0xff
	}
	if f, _ := Parse(d); f != nil {
		if err := f.Validate(int64(len(d))); err != nil {
			t.Fatal(err)
		}
	}
}
