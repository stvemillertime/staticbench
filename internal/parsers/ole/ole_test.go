package ole

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func find(ps []obj.Part, label string) *obj.Part {
	for i := range ps {
		if ps[i].Label == label {
			return &ps[i]
		}
		if p := find(ps[i].Children, label); p != nil {
			return p
		}
	}
	return nil
}

func TestMacros(t *testing.T) {
	data := gen.OLEMacros()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "ole-macros", f, data)
	for path, want := range map[string][]string{
		"sb.ole.version":            {"3"},
		"sb.ole.kind":               {"word"},
		"sb.ole.root_clsid":         {"00020906-0000-0000-C000-000000000046"},
		"sb.ole.has_macros":         {"true"},
		"sb.ole.vba.project_name":   {"SbProject"},
		"sb.ole.vba.modules.name":   {"ThisDocument"},
		"sb.ole.summary.title":      {"sbgen title"},
		"sb.ole.summary.author":     {"sbgen author"},
		"sb.ole.summary.created":    {"2022-06-18 04:26:40 UTC"},
		"sb.ole.native.label":       {"invoice.js"},
		"sb.ole.native.source_path": {`C:\Users\sb\invoice.js`},
		"sb.ole.storages.name":      {"Macros", "Macros/VBA", "ObjectPool", "ObjectPool/_1"},
	} {
		got := parsetest.Feature(f, path)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	streams := parsetest.Feature(f, "sb.ole.streams.name")
	for _, want := range []string{"WordDocument", `\x05SummaryInformation`, "Macros/VBA/dir", "Macros/VBA/ThisDocument", `ObjectPool/_1/\x01Ole10Native`} {
		if !slices.Contains(streams, want) {
			t.Errorf("no stream %q in %q", want, streams)
		}
	}
	// A value is where the file says it: the author's bytes, the stream's
	// data, the label in the package.
	at := func(path, value, label string) []byte {
		for _, s := range parsetest.Spans(f, path, value) {
			if s.Label == label {
				return data[s.Offset:s.End()]
			}
		}
		t.Fatalf("%s=%s has no %q span", path, value, label)
		return nil
	}
	if got := at("sb.ole.summary.author", "sbgen author", "author"); !bytes.HasPrefix(got, []byte("sbgen author")) {
		t.Errorf("author span holds %q", got)
	}
	if got := at("sb.ole.native.label", "invoice.js", "Ole10Native"); string(got) != "invoice.js" {
		t.Errorf("label span holds %q", got)
	}
	if got := at("sb.ole.streams.name", "WordDocument", "data"); !bytes.Equal(got, gen.Random(5000, 20)) {
		t.Errorf("the WordDocument stream's span is %d bytes and not its data", len(got))
	}

	// The tree: the storages, the module with a recipe that opens its
	// source, the package with a recipe that opens the file in it.
	if len(f.Parts) < 2 || f.Parts[1].Label != "Root Entry" {
		t.Fatalf("parts: %+v", f.Parts)
	}
	mod := find(f.Parts, "ThisDocument")
	if mod == nil || mod.Recipe == "" || !strings.Contains(mod.Detail, "VBA module ThisDocument") {
		t.Fatalf("module part: %+v", mod)
	}
	open := func(recipe string) []byte {
		b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), recipe)
		if err != nil {
			t.Fatalf("%s: %v", recipe, err)
		}
		return b.Data
	}
	if got := open(mod.Recipe); string(got) != gen.VBASource {
		t.Errorf("%s gives %q", mod.Recipe, got)
	}
	pkg := find(f.Parts, `\x01Ole10Native`)
	if pkg == nil || pkg.Recipe == "" {
		t.Fatalf("package part: %+v", pkg)
	}
	if got := open(pkg.Recipe); !bytes.Contains(got, []byte("sbgen package marker")) || bytes.Contains(got, []byte("invoice")) {
		t.Errorf("%s gives %q", pkg.Recipe, got)
	}
	if f.Title != "OLE compound file v3 · word" {
		t.Errorf("title %q", f.Title)
	}
}

func TestMSI(t *testing.T) {
	data := gen.OLEMSI()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "ole-msi", f, data)
	tables := parsetest.Feature(f, "sb.ole.msi.tables")
	slices.Sort(tables)
	if !slices.Equal(tables, []string{"CustomAction", "_StringPool"}) {
		t.Errorf("tables %q", tables)
	}
	if got := parsetest.Feature(f, "sb.ole.msi.streams"); !slices.Equal(got, []string{"Binary.payload"}) {
		t.Errorf("streams %q", got)
	}
	if got := parsetest.Feature(f, "sb.ole.kind"); !slices.Equal(got, []string{"msi"}) {
		t.Errorf("kind %q", got)
	}
}

// Trailing bytes are an overlay; a fragmented stream says so and keeps
// its first run as its span.
func TestOverlayAndFragments(t *testing.T) {
	data := append(gen.OLEMacros(), "trailing bytes after the last sector"...)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsetest.Feature(f, "sb.ole.overlay.size"); !slices.Equal(got, []string{"36"}) {
		t.Errorf("overlay size %q", got)
	}
	// Swap two FAT entries of the WordDocument chain so its second and
	// third sectors trade places: three runs instead of one.
	data = gen.OLEMacros()
	le := binary.LittleEndian
	w := find(mustParse(t, data).Parts, "WordDocument")
	first := uint32(w.Offset/512 - 1) //nolint:gosec // small
	fat := int64(512)                 // the FAT is sector 0
	le.PutUint32(data[fat+4*int64(first):], first+2)
	le.PutUint32(data[fat+4*int64(first+2):], first+1)
	le.PutUint32(data[fat+4*int64(first+1):], first+3)
	f = mustParse(t, data)
	parsetest.Check(t, "fragmented", f, data)
	w = find(f.Parts, "WordDocument")
	if w == nil || w.Length != 512 || !strings.Contains(w.Detail, "fragments") {
		t.Errorf("fragmented stream: %+v", w)
	}
}

func mustParse(t *testing.T, data []byte) *obj.File {
	t.Helper()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestMalformed(t *testing.T) {
	n := 0
	for _, v := range gen.MalformedDocuments() {
		if v.Format != "ole" {
			continue
		}
		n++
		f, err := Parse(v.Data)
		if !errors.Is(err, obj.ErrMalformed) {
			t.Errorf("%s: accepted (err %v)", v.Name, err)
		}
		if f != nil {
			parsetest.Check(t, v.Name, f, v.Data)
		}
	}
	if n == 0 {
		t.Fatal("no malformed ole fixtures")
	}
}

func TestMSIName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		table bool
	}{{"_StringPool", true}, {"CustomAction", true}, {"Binary.payload", false}, {"a", false}} {
		got, table, ok := msiName(gen.MSIName(tc.name, tc.table))
		if !ok || got != tc.name || table != tc.table {
			t.Errorf("%s: %q %v %v", tc.name, got, table, ok)
		}
	}
	if _, _, ok := msiName("WordDocument"); ok {
		t.Error("a plain name read as an MSI name")
	}
}

func FuzzParseOLE(f *testing.F) {
	parsetest.SeedDocuments(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

// A project in code page 1251: a module's name is its UTF-16 record, or
// its code-page record read through PROJECTCODEPAGE when that is all
// there is; either way it finds its stream, and X opens the source.
func TestVBACodePage(t *testing.T) {
	data := gen.OLEMacrosRU()
	f := mustParse(t, data)
	parsetest.Check(t, "ole-ru", f, data)
	got := parsetest.Feature(f, "sb.ole.vba.modules.name")
	slices.Sort(got)
	if want := []string{"Module1", gen.VBASheetRU, gen.VBAModuleRU}; !slices.Equal(got, want) {
		t.Errorf("modules %q, want %q", got, want)
	}
	if got := parsetest.Feature(f, "sb.ole.vba.project_name"); !slices.Equal(got, []string{"ПроектВБА"}) {
		t.Errorf("project %q", got)
	}
	for name, src := range map[string]string{gen.VBAModuleRU: "ThisWorkbook", gen.VBASheetRU: "Sheet1", "Module1": "sbgen big module marker"} {
		mod := find(f.Parts, name)
		if mod == nil || mod.Recipe == "" || !strings.Contains(mod.Detail, "VBA module "+name) {
			t.Fatalf("module %s: %+v", name, mod)
		}
		if got := open(t, data, mod.Recipe); !strings.Contains(string(got), src) {
			t.Errorf("%s: %s gives %q", name, mod.Recipe, got)
		}
		// The module's spans are its stream's, not the dir stream's.
		if spans := parsetest.Spans(f, "sb.ole.vba.modules.name", name); len(spans) < 2 || spans[1].Offset != mod.Offset {
			t.Errorf("%s: spans %+v, the stream is at %#x", name, spans, mod.Offset)
		}
	}
}

func open(t *testing.T, data []byte, recipe string) []byte {
	t.Helper()
	b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), recipe)
	if err != nil {
		t.Fatalf("%s: %v", recipe, err)
	}
	return b.Data
}

// A module stream in pieces still opens: the recipe reads the whole
// stream through the FAT (olestream), then the source in it. So does any
// other stream in pieces.
func TestFragmentedModule(t *testing.T) {
	plain := gen.OLEMacrosRU()
	mod := find(mustParse(t, plain).Parts, "Module1")
	if mod == nil || strings.Contains(mod.Recipe, "olestream") {
		t.Fatalf("unfragmented module: %+v", mod)
	}
	data := gen.OLEFragment(plain, uint32(mod.Offset/512-1)) //nolint:gosec // small
	f := mustParse(t, data)
	parsetest.Check(t, "ole-ru-fragmented", f, data)
	mod = find(f.Parts, "Module1")
	if mod == nil || !strings.Contains(mod.Recipe, "| olestream(entry=") || !strings.Contains(mod.Detail, "fragments") ||
		!strings.Contains(mod.Detail, "X opens it") {
		t.Fatalf("fragmented module: %+v", mod)
	}
	if got := open(t, data, mod.Recipe); string(got) != gen.VBASourceBig {
		t.Errorf("%s gives %q", mod.Recipe, got)
	}

	// WordDocument in OLEMacros, in pieces, has no interpreter: its row
	// opens the whole stream.
	data = gen.OLEMacros()
	w := find(mustParse(t, data).Parts, "WordDocument")
	data = gen.OLEFragment(data, uint32(w.Offset/512-1)) //nolint:gosec // small
	w = find(mustParse(t, data).Parts, "WordDocument")
	if w == nil || !strings.Contains(w.Detail, "X opens it whole") {
		t.Fatalf("fragmented stream: %+v", w)
	}
	if got := open(t, data, w.Recipe); !bytes.Equal(got, gen.Random(5000, 20)) {
		t.Errorf("%s gives %d bytes, not the stream", w.Recipe, len(got))
	}
}

// FuzzStreams: on any compound file, every recipe a row has opens, and
// olestream reads each stream as the parser located it.
func FuzzStreams(f *testing.F) {
	f.Add(gen.OLEMacros())
	f.Add(gen.OLEMacrosRU())
	f.Add(gen.OLEFragment(gen.OLEMacrosRU(), 3))
	f.Fuzz(func(t *testing.T, data []byte) {
		fl, err := Parse(data)
		if fl == nil {
			if err == nil {
				t.Fatal("no file and no error")
			}
			return
		}
		var walk func([]obj.Part)
		walk = func(ps []obj.Part) {
			for _, p := range ps {
				walk(p.Children)
				if p.Recipe == "" {
					continue
				}
				if _, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), p.Recipe); err != nil &&
					!strings.Contains(p.Recipe, "lznt1") { // a module's source may not decompress
					t.Fatalf("%q: %s: %v", p.Label, p.Recipe, err)
				}
			}
		}
		walk(fl.Parts)
	})
}
