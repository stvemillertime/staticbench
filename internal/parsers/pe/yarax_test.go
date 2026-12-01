package pe

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// rows returns path's values that have, or have not, a mirror.
func rows(f *obj.File, path string, mirrored bool) []string {
	var out []string
	for _, ft := range f.Features {
		if ft.Path == path && (ft.Mirror != "") == mirrored {
			out = append(out, ft.Value)
		}
	}
	slices.Sort(out)
	return out
}

// TestYARAXRVA: yrva is YARA-X 1.25.0's rva_to_offset, rule by rule.
func TestYARAXRVA(t *testing.T) {
	type want struct {
		rva uint32
		off int64
		ok  bool
	}
	for _, c := range []struct {
		name                 string
		fileAlign, sectAlign uint32
		secs                 []ysec
		want                 []want
	}{
		{"no sections", 0x200, 0x1000, nil, []want{{0x10, -1, false}}},
		{"aligned", 0x200, 0x1000, []ysec{{va: 0x1000, vsize: 0x300, rawPtr: 0x400, rawSize: 0x200}}, []want{
			{0x80, 0x80, true},    // under every section: its own offset
			{0x1010, 0x410, true}, // in the section
			{0x1200, -1, false},   // in its virtual size, past its raw data
			{0x1300, -1, false},   // past the section
		}},
		{"pointer rounded to the file alignment", 0x200, 0, []ysec{{va: 0x188, vsize: 0x374, rawPtr: 0x188, rawSize: 0x400}}, []want{
			{0x188, 0, true}, {0x198, 0x10, true},
		}},
		{"file alignment over 512 is 512", 0x1000, 0, []ysec{{va: 0x2000, vsize: 0x100, rawPtr: 0x1300, rawSize: 0x200}}, []want{
			{0x2004, 0x1204, true},
		}},
		{"small file alignment kept", 0x10, 0x10, []ysec{{va: 0x1a0, vsize: 0x100, rawPtr: 0x1a8, rawSize: 0x100}}, []want{
			{0x1a0, 0x1a0, true},
		}},
		{"rounded to 512 under a page alignment", 1, 0x1000, []ysec{{va: 0x1000, vsize: 0x100, rawPtr: 0x380, rawSize: 0x400}}, []want{
			{0x1000, 0x200, true},
		}},
		{"raw size past the virtual size is in", 0x200, 0x1000, []ysec{{va: 0x1000, vsize: 0x10, rawPtr: 0x400, rawSize: 0x200}}, []want{
			{0x1100, 0x500, true},
		}},
		{"of two sections the higher", 0x200, 0x1000, []ysec{
			{va: 0x2000, vsize: 0x1000, rawPtr: 0x800, rawSize: 0x200},
			{va: 0x1000, vsize: 0x2000, rawPtr: 0x400, rawSize: 0x2000},
		}, []want{{0x2010, 0x810, true}, {0x1010, 0x410, true}}},
	} {
		p := &parser{ysecs: c.secs, fileAlign: c.fileAlign, sectAlign: c.sectAlign}
		for _, w := range c.want {
			if off, ok := p.yrva(w.rva); ok != w.ok || (ok && off != w.off) {
				t.Errorf("%s: yrva(%#x) = %#x, %v; want %#x, %v", c.name, w.rva, off, ok, w.off, w.ok)
			}
		}
	}
}

// TestResourcesYARAXDoesNotRead: the resources of a file whose .rsrc
// YARA-X maps to the DOS header are the parser's own rows, with their
// places and regions and no mirror (8ba1fd93…'s shape).
func TestResourcesYARAXDoesNotRead(t *testing.T) {
	data := gen.ResourceOnlyPE()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, ft := range f.Features {
		if ft.Mirror == "pe.version_info" || strings.HasPrefix(ft.Mirror, "pe.resource") {
			t.Errorf("%s=%q mirrors %s, which YARA-X does not hold", ft.Path, ft.Value, ft.Mirror)
		}
	}
	if got, want := rows(f, "sb.pe.version_info", false), []string{"CompanyName=sbgen", "FileVersion=5.6.7.8"}; !slices.Equal(got, want) {
		t.Errorf("own version_info = %q, want %q", got, want)
	}
	if got, want := rows(f, "sb.pe.resources.type", false), []string{"RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_VERSION"}; !slices.Equal(got, want) {
		t.Errorf("own resources.type = %q, want %q", got, want)
	}
	if got := rows(f, "sb.pe.resource_timestamp", false); len(got) != 1 {
		t.Errorf("own resource_timestamp = %q, want one row", got)
	}
	n := 0
	for _, r := range f.Regions {
		if r.Kind == "resource" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d resource regions, want 2", n)
	}
}

// TestResourcesTwoReadings: where YARA-X reads another tree than the
// section header names, that tree is the mirrors, at its own bytes, and
// the file's is the parser's rows.
func TestResourcesTwoReadings(t *testing.T) {
	data := gen.TwoResourceTreesPE()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][2][]string{
		"sb.pe.version_info":       {{"Comments=rounded"}, {"CompanyName=sbgen", "FileVersion=1.2.3.4"}},
		"sb.pe.resources.id":       {{"7"}, {"1", "300"}},
		"sb.pe.resources.language": {{"1036"}, {"1033", "1033"}},
		"sb.pe.resources.type":     {{"RESOURCE_TYPE_VERSION"}, {"RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_VERSION"}},
	} {
		if got := rows(f, path, true); !slices.Equal(got, want[0]) {
			t.Errorf("%s mirrored = %q, want %q", path, got, want[0])
		}
		if got := rows(f, path, false); !slices.Equal(got, want[1]) {
			t.Errorf("%s own = %q, want %q", path, got, want[1])
		}
	}
	for _, ft := range f.Features {
		if ft.Path != "sb.pe.version_info" {
			continue
		}
		// The mirrored pair is in the tree at 0x200, the file's at 0x380.
		if at := ft.Spans[0].Offset; (ft.Mirror != "") != (at < 0x380) {
			t.Errorf("%s=%q (mirror %q) is at %#x", ft.Path, ft.Value, ft.Mirror, at)
		}
		if got := string(spanBytes(t, data, ft.Spans, "value")); got == "" {
			t.Errorf("%s=%q has no value bytes", ft.Path, ft.Value)
		}
	}
	for _, r := range f.Regions {
		if r.Kind == "resource" && r.Offset < 0x380 {
			t.Errorf("region %q at %#x is of the tree only YARA-X reads", r.Name, r.Offset)
		}
	}
}

// TestResourcesOddTree: the walk lists what YARA-X's does of a tree that
// is not three tidy levels.
func TestResourcesOddTree(t *testing.T) {
	f, _ := Parse(gen.PE(gen.PE64, gen.OddResourceTree()))
	if f == nil {
		t.Fatal("no partial parse")
	}
	for path, want := range map[string][]string{
		"sb.pe.resources.length":          {"10", "11", "12", "13", "15"}, // 14 is the language past 20 bits
		"sb.pe.resources.language":        {"1033", "816584"},
		"sb.pe.resources.language_string": {"FR"},
		"sb.pe.resources.id":              {"5", "5", "5", "9"},
		"sb.pe.resources.type":            {"RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_RCDATA", "RESOURCE_TYPE_STRING"},
	} {
		if got := rows(f, path, true); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "resource-tree-too-deep" }) {
		t.Error("no resource-tree-too-deep anomaly")
	}
}

// TestOverlayYARAX: a section header that states an end past the file
// leaves YARA-X no overlay, and the file's own is the parser's row.
func TestOverlayYARAX(t *testing.T) {
	data := gen.PE(gen.PE32, gen.Section(".data", gen.Random(64, 1)), gen.Overlay(32))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows(f, "sb.pe.overlay.size", true); !slices.Equal(got, []string{"32"}) {
		t.Fatalf("overlay.size mirrored = %q, want 32", got)
	}
	// The last section's SizeOfRawData, grown past the file.
	last := int(le.Uint32(data[0x3c:])) + 24 + 224 + 40
	le.PutUint32(data[last+16:], 0x7fff0000)
	f, _ = Parse(data)
	if f == nil {
		t.Fatal("no partial parse")
	}
	if got := rows(f, "sb.pe.overlay.size", true); len(got) != 0 {
		t.Errorf("overlay.size mirrored = %q, want none", got)
	}
}
