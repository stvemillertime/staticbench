package pe

import (
	"bytes"
	"crypto/md5" //nolint:gosec // test recomputes imphash
	"encoding/binary"
	"encoding/hex"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestWellformed(t *testing.T) { parsetest.Wellformed(t, Parse, "pe") }

func TestMalformedRejected(t *testing.T) { parsetest.Malformed(t, Parse, "pe") }

func FuzzParsePE(f *testing.F) {
	parsetest.Seed(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

// spanBytes returns the bytes under a feature's span with the given label.
func spanBytes(t *testing.T, data []byte, spans []obj.Loc, label string) []byte {
	t.Helper()
	for _, s := range spans {
		if s.Label == label {
			return data[s.Offset:s.End()]
		}
	}
	t.Fatalf("no %q span in %v", label, spans)
	return nil
}

func TestLayoutAndMapping(t *testing.T) {
	for _, bits := range []gen.Class{gen.PE32, gen.PE64} {
		var lay gen.Layout
		strs := gen.Strings([]string{"layout probe"}, nil)
		data := gen.PE(bits, gen.Section(".rdata", strs.Data), gen.Overlay(100), gen.Record(&lay))
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if f.Bits != int(bits) || f.EntryOffset != lay.EntryOffset {
			t.Errorf("PE%d: bits %d, entry %d want %d", bits, f.Bits, f.EntryOffset, lay.EntryOffset)
		}
		for _, want := range lay.Sections {
			s, ok := f.Section(want.Name)
			if !ok || s.Offset != want.Offset || s.Addr != f.ImageBase+want.Addr {
				t.Errorf("PE%d %s: got %+v want %+v", bits, want.Name, s, want)
				continue
			}
			if off, ok := f.Space().RVAToOffset(want.Addr + 5); !ok || off != want.Offset+5 {
				t.Errorf("PE%d %s: RVA+5 -> %d %v", bits, want.Name, off, ok)
			}
			if va, ok := f.Space().OffsetToVA(want.Offset + 5); !ok || va != f.ImageBase+want.Addr+5 {
				t.Errorf("PE%d %s: offset+5 -> %#x %v", bits, want.Name, va, ok)
			}
		}
		if off, ok := f.Space().RVAToOffset(0x10); !ok || off != 0x10 {
			t.Errorf("header RVA 0x10 -> %d %v", off, ok)
		}
		if _, ok := f.Space().RVAToOffset(0x7fff0000); ok {
			t.Error("unmapped RVA mapped")
		}
		if got := parsetest.Feature(f, "sb.pe.overlay.offset"); !slices.Equal(got, []string{itoa(lay.OverlayOffset)}) {
			t.Errorf("overlay offset %v want %d", got, lay.OverlayOffset)
		}
		if got := parsetest.Feature(f, "sb.pe.overlay.size"); !slices.Equal(got, []string{"100"}) {
			t.Errorf("overlay size %v", got)
		}
		rdata, _ := lay.Section(".rdata")
		sum := md5.Sum(data[rdata.Offset : rdata.Offset+0x200]) //nolint:gosec // test
		if !slices.Contains(parsetest.Feature(f, "sb.pe.sections.md5"), hex.EncodeToString(sum[:])) {
			t.Error("missing .rdata md5")
		}
	}
}

func TestImportsAndImphash(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Imports("KERNEL32.dll", "VirtualAlloc", "ExitProcess"), gen.Imports("ws2_32.dll", "connect"))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"KERNEL32.dll!VirtualAlloc", "KERNEL32.dll!ExitProcess", "ws2_32.dll!connect"}
	if got := parsetest.Feature(f, "sb.pe.imports"); !slices.Equal(got, want) {
		t.Fatalf("imports %v", got)
	}
	for _, w := range want {
		sp := parsetest.Spans(f, "sb.pe.imports", w)
		_, fn, _ := strings.Cut(w, "!")
		if got := spanBytes(t, data, sp, "name"); string(got) != fn {
			t.Errorf("%s: name span holds %q", w, got)
		}
		// The IAT slot holds the hint/name RVA before binding.
		iat := spanBytes(t, data, sp, "iat")
		if off, ok := f.Space().RVAToOffset(uint64(uint32(binary.LittleEndian.Uint64(iat))) + 2); !ok || !bytes.HasPrefix(data[off:], []byte(fn)) {
			t.Errorf("%s: IAT slot does not point at its name", w)
		}
	}
	if !slices.Equal(f.Libraries, []string{"KERNEL32.dll", "ws2_32.dll"}) {
		t.Errorf("libraries %v", f.Libraries)
	}
	sum := md5.Sum([]byte("kernel32.virtualalloc,kernel32.exitprocess,ws2_32.connect")) //nolint:gosec // definition
	if got := parsetest.Feature(f, "sb.pe.imphash"); !slices.Equal(got, []string{hex.EncodeToString(sum[:])}) {
		t.Errorf("imphash %v", got)
	}
	var imports int
	for _, s := range f.Symbols {
		if s.Kind == obj.SymImport {
			imports++
			if s.Offset < 0 || s.Addr == 0 || s.Library == "" {
				t.Errorf("import symbol %+v", s)
			}
		}
	}
	if imports != 3 {
		t.Errorf("%d import symbols", imports)
	}
}

func TestImphashLib(t *testing.T) {
	for in, want := range map[string]string{"KERNEL32.DLL": "kernel32", "a.ocx": "a", "x.sys": "x", "msvcrt": "msvcrt", "foo.exe": "foo.exe"} {
		if got := imphashLib(in); got != want {
			t.Errorf("%s -> %s want %s", in, got, want)
		}
	}
}

func TestExports(t *testing.T) {
	var lay gen.Layout
	data := gen.PE(gen.PE32, gen.DLL, gen.Exports("sbgen.dll", "Zeta", "Alpha"), gen.Record(&lay))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsetest.Feature(f, "sb.pe.dll_name"); !slices.Equal(got, []string{"sbgen.dll"}) {
		t.Errorf("dll_name %v", got)
	}
	if got := parsetest.Feature(f, "sb.pe.export_details.name"); !slices.Equal(got, []string{"Alpha", "Zeta"}) {
		t.Fatalf("exports %v", got)
	}
	text, _ := lay.Section(".text")
	for i, name := range []string{"Alpha", "Zeta"} {
		sp := parsetest.Spans(f, "sb.pe.export_details.name", name)
		if got := spanBytes(t, data, sp, "name"); string(got) != name {
			t.Errorf("%s name span %q", name, got)
		}
		code := sp[0]
		if code.Label != "code" || code.Offset != text.Offset+int64(16*i) {
			t.Errorf("%s code span %+v, .text at %d", name, code, text.Offset)
		}
	}
}

func TestResources(t *testing.T) {
	icon, ver := gen.Random(300, 4), []byte("VS_VERSION_INFO probe")
	data := gen.PE(gen.PE64, gen.Resource(16, 1, 1033, ver), gen.Resource(3, 2, 1049, icon), gen.Resource(3, 1, 1033, icon[:10]))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsetest.Feature(f, "sb.pe.resources.type"); !slices.Equal(got, []string{"RESOURCE_TYPE_ICON", "RESOURCE_TYPE_ICON", "RESOURCE_TYPE_VERSION"}) {
		t.Errorf("types %v", got)
	}
	if got := parsetest.Feature(f, "sb.pe.resources.language"); !slices.Equal(got, []string{"1033", "1049", "1033"}) {
		t.Errorf("languages %v", got)
	}
	want := map[string][]byte{"ICON/1/1033": icon[:10], "ICON/2/1049": icon, "VERSION/1/1033": ver}
	n := 0
	for _, r := range f.Regions {
		if r.Kind != "resource" {
			continue
		}
		n++
		if !bytes.Equal(data[r.Offset:r.End()], want[r.Name]) {
			t.Errorf("resource %s holds the wrong bytes", r.Name)
		}
	}
	if n != 3 {
		t.Errorf("%d resource regions", n)
	}
}

func TestResourceNames(t *testing.T) {
	icon := gen.Random(64, 4)
	data := gen.PE(gen.PE64, gen.ResourceNames(300), gen.Resource(3, 2, 1049, icon), gen.Resource(3, 1, 1033, icon), gen.Resource(16, 1, 1033, icon))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var name strings.Builder
	for i := range 300 {
		name.WriteByte(byte('A' + i%26))
	}
	got := parsetest.Feature(f, "sb.pe.resources.name_string")
	if len(got) != 3 || got[0] != name.String() || got[1] != got[0] || got[2] != got[0] {
		t.Errorf("name_string %d values, first %.40q", len(got), got)
	}
	regions := 0
	for _, r := range f.Regions {
		if r.Kind == "resource" && strings.HasPrefix(r.Name, "ICON/ABCDEFGHIJ") {
			regions++
		}
	}
	if regions != 2 {
		t.Errorf("%d ICON regions named by the string", regions)
	}
}

// TestHostileResourceNamesCheap: a hostile tree
// named 1,527 entries with 64 Ki-unit strings at 216 offsets, none of them
// emitted, and decoding each name as it was walked cost about 290 MB per
// parse. Names are now decoded only for emitted resources, once per
// offset.
func TestHostileResourceNamesCheap(t *testing.T) {
	data := gen.PE(gen.PE32, gen.HostileResources(1500, 200, 0x2000))
	var f *obj.File
	alloc := allocBytes(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	if got := parsetest.Feature(f, "sb.pe.resources.name_string"); len(got) != 0 {
		t.Errorf("%d name strings from resources that were all dropped", len(got))
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "resource-data-past-eof" }) {
		t.Error("no resource-data-past-eof anomaly")
	}
	// Before the fix: about 1,500 × (16 + 32 + 24) KB ≈ 100 MB.
	if alloc > 4<<20 {
		t.Errorf("parse allocated %d bytes, want under 4 MiB", alloc)
	}
}

// TestHostileResourceLabelsShort: a
// 353 KB file (33ab87d5…) whose resource tree emits 15,554 resources
// typed by 16,000-character strings took 700 MB of heap, one label per
// region joining the long type to its name. A region's label keeps at
// most evidence.MaxRegionLabel characters, and its parts are cut before
// they are joined.
func TestHostileResourceLabelsShort(t *testing.T) {
	data := gen.PE(gen.PE32, gen.HostileResourcesLive(2000, 200, 900)) // under maxResourceName: still names
	var f *obj.File
	alloc := allocBytes(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	n := 0
	for _, r := range f.Regions {
		if r.Kind != "resource" {
			continue
		}
		n++
		if c := utf8.RuneCountInString(r.Name); c > evidence.MaxRegionLabel+1 {
			t.Fatalf("a resource region named by %d characters", c)
		}
	}
	if n != 2000 {
		t.Fatalf("%d resource regions, want 2000", n)
	}
	ev, err := f.RegionEvidence(evidence.BufferID{1}, data)
	if err != nil {
		t.Fatal(err)
	}
	ev = slices.DeleteFunc(ev, func(e evidence.Evidence) bool { return !strings.HasPrefix(e.Key, "region:resource:") })
	if len(ev) != 1 || len(ev[0].Spans) != 2000 {
		t.Fatalf("%d resource region evidence, want one of 2000 spans", len(ev))
	}
	if c := utf8.RuneCountInString(ev[0].Value); c > evidence.MaxRegionLabel+1 {
		t.Errorf("the region's value is %d characters", c)
	}
	// The 200 names are decoded once each (200 × 900 units ≈ 0.5 MB as
	// UTF-8). Before the fix the labels alone were 2,000 × 2.7 KB more.
	// 4.2 MiB with each resource's length row.
	if alloc > 5<<20 {
		t.Errorf("parse allocated %d bytes, want under 5 MiB", alloc)
	}
}

// TestResourceNotADirectory is 33ab87d5…'s shape: its
// resource directory is a table of addresses whose first word, read as
// the directory's Characteristics, is not 0. YARA-X finds no resources
// in it, and neither does the parser.
func TestResourceNotADirectory(t *testing.T) {
	data := gen.PE(gen.PE32, gen.HostileResourcesNotADirectory(2000, 200, 900))
	f, _ := Parse(data)
	if f == nil {
		t.Fatal("no partial parse")
	}
	for _, r := range f.Regions {
		if r.Kind == "resource" {
			t.Fatalf("a resource region %q from a directory that is not one", r.Name)
		}
	}
	if got := parsetest.Feature(f, "sb.pe.resources.language"); len(got) != 0 {
		t.Errorf("%d resources", len(got))
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "resource-directory-not-a-directory" }) {
		t.Error("no resource-directory-not-a-directory anomaly")
	}
}

// TestResourceNamesTooLong: a name of 1,000 characters or more is no name
// (YARA-X's ResourceId::Unknown): the resource is kept, with no type
// string and "?" in its label, and the long names are never decoded.
func TestResourceNamesTooLong(t *testing.T) {
	data := gen.PE(gen.PE32, gen.HostileResourcesLive(2000, 200, 0x2000))
	var f *obj.File
	alloc := allocBytes(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	if got := parsetest.Feature(f, "sb.pe.resources.type_string"); len(got) != 0 {
		t.Errorf("%d type strings from names of 8,192 characters", len(got))
	}
	// A leaf at the type level has no language, as in YARA-X.
	if got := parsetest.Feature(f, "sb.pe.resources.language"); len(got) != 0 {
		t.Errorf("%d languages of resources above the language level", len(got))
	}
	if got := parsetest.Feature(f, "sb.pe.resources.length"); len(got) != 2000 {
		t.Errorf("%d resources, want 2000", len(got))
	}
	for _, r := range f.Regions {
		if r.Kind == "resource" && !strings.HasPrefix(r.Name, "?/") {
			t.Fatalf("resource region %q, want ?/…", r.Name)
		}
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "resource-name-too-long" }) {
		t.Error("no resource-name-too-long anomaly")
	}
	// 2.5 MiB with each resource's length row;
	// decoding the names was 100 MB.
	if alloc > 3<<20 {
		t.Errorf("parse allocated %d bytes, want under 3 MiB", alloc)
	}
}

// TestHostileImports is e6df8a08…'s shape: import
// descriptors that share one long array of thunks. The imported
// functions of all DLLs stop at maxImports (YARA-X's MAX_PE_IMPORTS),
// and a descriptor whose DLL name is not one is skipped with its thunks.
func TestHostileImports(t *testing.T) {
	data := gen.PE(gen.PE32, gen.HostileImports(4000, 1000, "a.dll"))
	var f *obj.File
	alloc := allocBytes(func() { f, _ = Parse(data) })
	if f == nil {
		t.Fatal("no partial parse")
	}
	if n := len(f.Symbols); n != maxImports {
		t.Errorf("%d import symbols, want %d", n, maxImports)
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "import-count-huge" }) {
		t.Error("no import-count-huge anomaly")
	}
	// Before: 4,000,000 symbols and imphash parts, about 1 GB (-race adds
	// a little: 16.8 MB).
	if alloc > 32<<20 {
		t.Errorf("parse allocated %d bytes, want under 32 MiB", alloc)
	}

	f, _ = Parse(gen.PE(gen.PE32, gen.HostileImports(4000, 1000, "\x90")))
	if f == nil {
		t.Fatal("no partial parse")
	}
	if len(f.Symbols) != 0 || len(f.Libraries) != 0 {
		t.Errorf("%d symbols and %d libraries from a DLL name that is not one", len(f.Symbols), len(f.Libraries))
	}
	if !slices.ContainsFunc(f.Anomalies, func(a obj.Anomaly) bool { return a.Code == "import-name-invalid" }) {
		t.Error("no import-name-invalid anomaly")
	}
	for _, name := range []string{"KERNEL32.dll", "api-ms-win-core-synch-l1-2-0.dll", "msvcr100.dll", "C:\\x\\a.dll"} {
		if !dllName(name) {
			t.Errorf("%q is not a DLL name", name)
		}
	}
	for _, name := range []string{"\x90", "a b.dll", "a?.dll", "k\x00", "Boolean\x01", "\xff\xfe"} {
		if dllName(name) {
			t.Errorf("%q is a DLL name", name)
		}
	}
}

func allocBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestRich(t *testing.T) {
	tools := []gen.RichTool{{ID: 0x104, Build: 30729, Count: 12}, {ID: 0xff, Build: 33145, Count: 1}}
	data := gen.PE(gen.PE64, gen.Rich(tools...))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsetest.Feature(f, "sb.pe.rich.tool"); !slices.Equal(got, []string{"260:30729", "255:33145"}) {
		t.Errorf("tools %v", got)
	}
	if sp := parsetest.Spans(f, "sb.pe.rich.tool", "260:30729"); len(sp) != 1 || sp[0].Label != "count 12" || sp[0].Offset != 0x80+16 {
		t.Errorf("tool span %v", sp)
	}
	key := gen.RichKey(data[:0x80], tools)
	if got := parsetest.Feature(f, "sb.pe.rich_signature.key"); !slices.Equal(got, []string{itoa(int64(key))}) {
		t.Errorf("key %v want %d", got, key)
	}
	if got := parsetest.Feature(f, "sb.pe.rich.checksum_valid"); !slices.Equal(got, []string{"true"}) {
		t.Errorf("checksum_valid %v", got)
	}
	// Editing a count after linking breaks the checksum but not the parse.
	ed := bytes.Clone(data)
	ed[0x80+16+4] ^= 0x01
	f, err = Parse(ed)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsetest.Feature(f, "sb.pe.rich.checksum_valid"); !slices.Equal(got, []string{"false"}) {
		t.Errorf("edited: checksum_valid %v", got)
	}
}

func TestHeaderValues(t *testing.T) {
	f, err := Parse(gen.PE(gen.PE32, gen.DLL))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"sb.pe.machine":      "MACHINE_I386",
		"sb.pe.subsystem":    "SUBSYSTEM_WINDOWS_CUI",
		"sb.pe.opthdr_magic": "IMAGE_NT_OPTIONAL_HDR32_MAGIC",
		"sb.pe.image_base":   "268435456",
		"sb.pe.timestamp":    "0",
	} {
		if got := parsetest.Feature(f, path); !slices.Equal(got, []string{want}) {
			t.Errorf("%s = %v want %s", path, got, want)
		}
	}
	if enumName(machineNames, 0x1234) != "4660" {
		t.Error("unknown enum value is not decimal")
	}
}

func TestEvidenceNormalized(t *testing.T) {
	f, err := Parse(gen.PE(gen.Imports("KERNEL32.dll", "VirtualAlloc")))
	if err != nil {
		t.Fatal(err)
	}
	ev, skipped := f.Evidence(evidence.BufferID{})
	if skipped != 0 {
		t.Errorf("%d skipped", skipped)
	}
	keys := map[string]evidence.Evidence{}
	for _, e := range ev {
		keys[e.Key] = e
	}
	imp, ok := keys["feature:sb.pe.imports=kernel32.dll!VirtualAlloc"]
	if !ok || imp.Value != "KERNEL32.dll!VirtualAlloc" || imp.Source != "sb.pe" || imp.Meta["mirror"] != "pe.imports" {
		t.Errorf("import evidence %+v", imp)
	}
	if _, ok := keys["feature:sb.pe.timestamp=1970-01"]; !ok {
		t.Error("timestamp not bucketed to the month")
	}
}

func TestAnomalyFeatures(t *testing.T) {
	for _, v := range gen.Malformed() {
		if v.Name != "pe/overlapping-sections" {
			continue
		}
		f, err := Parse(v.Data)
		if err == nil || f == nil {
			t.Fatal("not rejected with a partial file")
		}
		if got := parsetest.Feature(f, "sb.pe.anomaly"); !slices.Equal(got, []string{"overlapping-sections"}) {
			t.Errorf("anomalies %v", got)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestSectionNameWithNUL: YARA-X's section name is the eight bytes without
// their trailing NULs; the parser's stops at the first. Where they are not
// the same text, YARA-X's is the mirror and the parser's its own row, and
// a section with no name mirrors nothing.
func TestSectionNameWithNUL(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".d\x00x", gen.Random(64, 5)), gen.Section("\x00hid", gen.Random(64, 6)), gen.Section(".plain", gen.Random(64, 7)))
	f, _ := Parse(data)
	if f == nil {
		t.Fatal("no PE")
	}
	for _, path := range []string{"sb.pe.sections.name", "sb.pe.sections.full_name"} {
		got := map[string]string{}
		for _, ft := range f.Features {
			if ft.Path == path {
				got[ft.Value] = ft.Mirror
			}
		}
		mirror := strings.TrimPrefix(path, "sb.")
		want := map[string]string{".d\x00x": mirror, ".d": "", "\x00hid": mirror, "": "", ".plain": mirror}
		for v, m := range want {
			if g, ok := got[v]; !ok || g != m {
				t.Errorf("%s=%q: mirror %q (there %v), want %q", path, v, g, ok, m)
			}
		}
	}
}
