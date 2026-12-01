package zip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/derive/archive"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func check(t *testing.T, f *obj.File, want map[string][]string) {
	t.Helper()
	for path, w := range want {
		got := parsetest.Feature(f, path)
		slices.Sort(got)
		if !slices.Equal(got, w) {
			t.Errorf("%s = %q, want %q", path, got, w)
		}
	}
}

func mustParse(t *testing.T, name string, data []byte) *obj.File {
	t.Helper()
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	parsetest.Check(t, name, f, data)
	parsetest.Recipes(t, name, f.Parts, func(r string) error { _, err := derive.Parse(r); return err })
	return f
}

func TestZip(t *testing.T) {
	var data []byte
	for _, v := range gen.Documents() {
		if v.Name == "zip" {
			data = v.Data
		}
	}
	f := mustParse(t, "zip", data)
	check(t, f, map[string][]string{
		"sb.zip.entries.name":      {"a.txt", "dir/", "dir/b.bin"},
		"sb.zip.number_of_entries": {"3"},
		"sb.zip.methods":           {"deflate", "stored"},
		"sb.zip.kind":              nil,
		"sb.zip.encryption":        nil,
	})
	// A stored member's data span is the member, and its row's recipe
	// extracts it.
	want := gen.Random(300, 33)
	var data2 []byte
	for _, s := range parsetest.Spans(f, "sb.zip.entries.name", "dir/b.bin") {
		if s.Label == "data" {
			data2 = data[s.Offset:s.End()]
		}
	}
	if !bytes.Equal(data2, want) {
		t.Errorf("the data span of dir/b.bin is %d bytes and not the member", len(data2))
	}
	rows := f.Parts[0].Children
	if len(rows) != 3 || rows[0].Recipe == "" || rows[1].Recipe != "" {
		t.Fatalf("rows: %+v", rows)
	}
	b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), rows[0].Recipe)
	if err != nil || string(b.Data) != "sbgen zip member a\n" {
		t.Errorf("%s: %v", rows[0].Recipe, err)
	}
	// Bytes before and after the archive.
	f = mustParse(t, "sfx", slices.Concat([]byte("stub bytes"), data, []byte("tail")))
	check(t, f, map[string][]string{"sb.zip.prefix_size": {"10"}, "sb.zip.overlay.size": {"4"}})
}

func TestEncrypted(t *testing.T) {
	f := mustParse(t, "infected", gen.InfectedZip(gen.PE(gen.PE32)))
	check(t, f, map[string][]string{"sb.zip.encryption": {"zipcrypto"}, "sb.zip.entries.name": {"note.txt", "payload.bin"}})
	for _, r := range f.Parts[0].Children {
		if r.Recipe != "" {
			t.Errorf("an encrypted member has a recipe: %+v", r)
		}
	}
	if len(parsetest.Feature(f, "sb.zip.entries.crc32")) != 2 {
		t.Error("the members' CRCs are in the directory and should be features")
	}
}

func TestJAR(t *testing.T) {
	f := mustParse(t, "jar", gen.JAR())
	sum := sha256.Sum256(gen.Certificate("sbgen jar signer"))
	check(t, f, map[string][]string{
		"sb.zip.kind":                          {"jar"},
		"sb.jar.manifest.main_class":           {gen.JARMainClass},
		"sb.jar.manifest.created_by":           {"17.0.1 (sbgen)"},
		"sb.jar.manifest.implementation_title": {"sbgen fixture jar"},
		"sb.jar.classes":                       {"2"},
		"sb.jar.signer.subject":                {"sbgen jar signer"},
		"sb.jar.signer.sha256":                 {hex.EncodeToString(sum[:])},
	})
	if f.Title != "ZIP archive · jar" {
		t.Errorf("title %q", f.Title)
	}
}

func TestAPK(t *testing.T) {
	f := mustParse(t, "apk", gen.APK())
	check(t, f, map[string][]string{
		"sb.zip.kind":           {"apk"},
		"sb.apk.package":        {gen.APKPackage},
		"sb.apk.version_name":   {"1.4.2"},
		"sb.apk.min_sdk":        {"21"},
		"sb.apk.target_sdk":     {"33"},
		"sb.apk.permissions":    {"android.permission.INTERNET", gen.APKPermission},
		"sb.apk.application":    {"com.sbgen.fixture.App"},
		"sb.apk.activities":     {"com.sbgen.fixture.MainActivity"},
		"sb.apk.services":       {"com.sbgen.fixture.SyncService"},
		"sb.apk.dex_files":      {"1"},
		"sb.apk.native_libs":    {"1"},
		"sb.apk.signer.subject": {"sbgen apk signer"},
	})
}

// The manifest reader goes by resource ID when the attribute names are
// blanked, and reads a UTF-8 pool.
func TestManifestByResourceID(t *testing.T) {
	ax := gen.AXML(gen.APKPackage, "2.0", 23, 34, []string{gen.APKPermission}, "a.App", nil, nil)
	// The pool's first four strings are name, versionName, minSdkVersion
	// and targetSdkVersion: overwrite their characters.
	for _, name := range []string{"versionName", "minSdkVersion", "targetSdkVersion"} {
		var u []byte
		for _, c := range name {
			u = append(u, byte(c), 0)
		}
		i := bytes.Index(ax, u)
		if i < 0 {
			t.Fatalf("%s not in the pool", name)
		}
		for k := range u {
			if k%2 == 0 {
				ax[i+k] = 'x'
			}
		}
	}
	m, ok := Manifest(ax)
	if !ok || m.Package != gen.APKPackage || m.VersionName != "2.0" || m.MinSDK != "23" || m.TargetSDK != "34" || !slices.Equal(m.Permissions, []string{gen.APKPermission}) {
		t.Errorf("%+v %v", m, ok)
	}
	if _, ok := Manifest([]byte("<?xml version='1.0'?><manifest/>")); ok {
		t.Error("text XML read as binary XML")
	}
}

func TestDOCX(t *testing.T) {
	f := mustParse(t, "docx", gen.DOCX())
	check(t, f, map[string][]string{
		"sb.zip.kind":                   {"docx"},
		"sb.zip.ooxml.external_targets": {gen.DOCXTemplate},
		"sb.zip.ooxml.has_macros":       {"true"},
	})
}

func TestMalformed(t *testing.T) {
	n := 0
	for _, v := range gen.MalformedDocuments() {
		if v.Format != "zip" {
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
		t.Fatal("no malformed zip fixtures")
	}
}

func FuzzParseZip(f *testing.F) {
	parsetest.SeedDocuments(f)
	stripped, _ := gen.CRStrippedZip()
	f.Add(stripped)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

func FuzzManifest(f *testing.F) {
	f.Add(gen.AXML(gen.APKPackage, "1.0", 21, 33, []string{gen.APKPermission}, "a.App", []string{"a.Main"}, []string{"a.Svc"}))
	f.Add([]byte{3, 0, 8, 0, 8, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		orig := bytes.Clone(data)
		Manifest(data)
		if !bytes.Equal(orig, data) {
			t.Fatal("Manifest modified its input")
		}
	})
}

// TestCRStripped is the part recipes' ZIP half: an
// archive that a text-mode transfer stripped of its CRs is read by its
// central directory, with every member listed and the local headers
// found where they now are; the members with no CR LF in their data
// extract and pass their CRC-32, the others fail it with the reason,
// and the archive says what happened to it. An empty member offers
// nothing to open.
func TestCRStripped(t *testing.T) {
	data, lost := gen.CRStrippedZip()
	if lost != 3 || bytes.Contains(data, []byte("\r\n")) {
		t.Fatalf("the fixture lost %d CRs, want 3 (the PNG signature's and two line ends)", lost)
	}
	z, err := archive.Open(data)
	if err != nil || !z.CRStripped || z.NoEnd || z.Drift != 3 || len(z.Entries) != 4 {
		t.Fatalf("open: %v %+v", err, z)
	}
	for i, e := range z.Entries {
		if e.Header < 0 || !bytes.HasPrefix(data[e.Header:], []byte("PK\x03\x04")) || string(data[e.Header+30:e.Header+30+int64(len(e.Name))]) != e.Name {
			t.Errorf("entry %d (%s): header at %d is not its local header", i, e.Name, e.Header)
		}
	}
	f, perr := Parse(data)
	if f == nil || !errors.Is(perr, obj.ErrMalformed) {
		t.Fatalf("parse: %v", perr)
	}
	parsetest.Check(t, "zip-cr-stripped", f, data)
	check(t, f, map[string][]string{
		"sb.zip.entries.name":      {"classes.txt", "res/icon.png", "res/intact.txt", "res/lines.txt"},
		"sb.zip.number_of_entries": {"4"},
	})
	codes := map[string]string{}
	for _, a := range f.Anomalies {
		codes[a.Code] = a.Detail
	}
	if d := codes["cr-stripped"]; !strings.Contains(d, "3 bytes before") || codes["no-central-directory"] != "" {
		t.Errorf("anomalies %v", codes)
	}
	list := f.Parts[0]
	if !strings.Contains(list.Detail, "text-mode transfer (3 CR bytes lost)") || len(list.Children) != 4 {
		t.Fatalf("entries row %q with %d children", list.Detail, len(list.Children))
	}
	parent := evidence.NewBuffer(evidence.BufferID{1}, data, nil)
	for i, want := range []string{"sbgen: a member with no line ends in it", "", "", strings.Repeat("sbgen: deflated and after the damage. ", 8)} {
		r := list.Children[i]
		if r.Recipe == "" {
			t.Fatalf("%s has no recipe", r.Label)
		}
		b, err := derive.Run(context.Background(), parent, r.Recipe)
		switch {
		case want != "" && (err != nil || string(b.Data) != want):
			t.Errorf("%s: %v", r.Recipe, err)
		case want == "" && (err == nil || !strings.Contains(err.Error(), "checksum mismatch") || !strings.Contains(err.Error(), "text-mode transfer")):
			t.Errorf("%s (a member that lost a CR): %v", r.Label, err)
		}
	}
	// The same archive whole is read as before, and is not flagged.
	whole := gen.Zip("", gen.ZipMember{Name: "a.txt", Data: []byte("line one\r\nline two\r\n"), Store: true})
	if z, err := archive.Open(whole); err != nil || z.CRStripped || z.NoEnd {
		t.Errorf("a whole archive: %v %+v", err, z)
	}
	// An archive with a CR LF left in it did not go through that
	// transfer: a directory that is merely misplaced is not relocated.
	odd := bytes.Clone(data)
	odd = append(odd, "\r\n"...)
	if z, err := archive.Open(odd); err == nil && z.CRStripped {
		t.Error("an archive that holds a CR LF is read as CR-stripped")
	}
}

func TestEmptyMember(t *testing.T) {
	data := gen.Zip("", gen.ZipMember{Name: "empty.xml", Data: nil}, gen.ZipMember{Name: "full.txt", Data: []byte("sbgen")})
	f := mustParse(t, "zip-empty", data)
	rows := f.Parts[0].Children
	if len(rows) != 2 || rows[0].Recipe != "" || !strings.HasSuffix(rows[0].Detail, "· empty") || rows[1].Recipe == "" {
		t.Fatalf("rows: %+v", rows)
	}
}

// TestNames: a name without the UTF-8 flag is code page
// 437; an Info-ZIP Unicode Path field gives the name when its CRC-32 is
// the header name's, and is ignored when it is not; a name's control
// characters are kept, so "a.exe\x00" is not "a.exe"; and a long name
// is cut, marked, and its length kept.
func TestNames(t *testing.T) {
	unicodePath := func(raw, name string) []byte {
		f := append([]byte{1}, binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(raw)))...)
		f = append(f, name...)
		return append(binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, 0x7075), uint16(len(f))), f...) //nolint:gosec // small
	}
	bad := unicodePath("other", "wrong.txt")
	long := strings.Repeat("d/", 300) + "x"
	data := gen.Zip("",
		gen.ZipMember{Name: "r\x82sum\x82.doc", Data: []byte("a")},                                               // CP437 é
		gen.ZipMember{Name: "\x8e\x99.txt", Data: []byte("b"), Extra: unicodePath("\x8e\x99.txt", "Привет.txt")}, // the field's
		gen.ZipMember{Name: "\x84.txt", Data: []byte("c"), Extra: bad},                                           // a stale field
		gen.ZipMember{Name: "caf\xc3\xa9.txt", Data: []byte("d"), Flags: 0x800},                                  // UTF-8
		gen.ZipMember{Name: "a.exe\x00", Data: []byte("e")},                                                      // a NUL
		gen.ZipMember{Name: "a.exe", Data: []byte("f")},                                                          //
		gen.ZipMember{Name: "invoice\u202efdp.exe", Data: []byte("g"), Flags: 0x800},                             // a bidi override
		gen.ZipMember{Name: long, Data: []byte("h")},                                                             // over 512
	)
	f := mustParse(t, "zip-names", data)
	want := []string{"résumé.doc", "Привет.txt", "ä.txt", "café.txt", "a.exe\x00", "a.exe", "invoice\u202efdp.exe", long[:512] + obj.Cut}
	if got := parsetest.Feature(f, "sb.zip.entries.name"); !slices.Equal(got, want) {
		t.Fatalf("names %q\nwant %q", got, want)
	}
	for i, r := range f.Parts[0].Children {
		if r.Label != want[i] || r.Value != want[i] {
			t.Errorf("row %d: label %q value %q, want %q", i, r.Label, r.Value, want[i])
		}
	}
	ev, _ := f.Evidence(evidence.BufferID{1})
	for _, e := range ev {
		if e.Value == want[7] && e.Meta["length"] != "601" {
			t.Errorf("the long name's length is %q", e.Meta["length"])
		}
	}
	z, err := archive.Open(data)
	if err != nil || z.Entries[1].Name != "\x8e\x99.txt" {
		t.Fatalf("the raw name is kept for the headers: %v", err)
	}
}
