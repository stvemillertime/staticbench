package gen

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"
)

// The document fixtures: a PDF, an RTF, a JAR, an APK,
// an OOXML document and a shellcode-shaped raw buffer, all written here
// and all inert (the compound files are in ole.go). Each marker below is
// planted once, so a test can find the bytes a feature points at.
const (
	PDFURI        = "http://sbgen.example/payload"
	PDFProducer   = "sbgen pdf producer 1.0"
	PDFScript     = "app.alert('sbgen pdf script marker');"
	PDFHidden     = "http://sbgen.example/in-object-stream"
	RTFTemplate   = "http://sbgen.example/template.dotm"
	RTFAuthor     = "sbgen rtf author"
	JARMainClass  = "sb.gen.Main"
	APKPackage    = "com.sbgen.fixture"
	APKPermission = "android.permission.RECEIVE_SMS"
	DOCXTemplate  = "http://sbgen.example/remote.dotm"
)

// PDFScriptBody is the JavaScript stream of PDF: PDFScript three times,
// so that it deflates and the text is not readable in the file.
var PDFScriptBody = strings.Repeat(PDFScript+"\n", 3)

func deflated(b []byte) []byte {
	var out bytes.Buffer
	// The default level stores an input this small as it is.
	w, err := zlib.NewWriterLevel(&out, zlib.BestCompression)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(b); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// PDF is a small PDF 1.7: a catalog with an open action, a JavaScript
// action whose script is a FlateDecode stream, a URI action, a file
// specification, an object stream that hides one more URI, an info
// dictionary, and a classic cross-reference table and trailer with a
// file ID. One name is spelled with a #XX escape.
func PDF() []byte {
	var b bytes.Buffer
	var offs []int
	objN := func(body string) {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(offs), body)
	}
	stream := func(dict string, data []byte) string {
		return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
	}
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	objN("<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R /Names << /EmbeddedFiles 7 0 R >> >>")
	objN("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	objN("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [6 0 R] >>")
	objN("<< /Type /Action /S /J#61vaScript /JS 5 0 R >>")
	objN(stream("/Filter /FlateDecode", deflated([]byte(PDFScriptBody))))
	objN("<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] /A << /S /URI /URI (" + PDFURI + ") >> >>")
	objN("<< /Type /Filespec /F (invoice\\(1\\).exe) /EF << /F 8 0 R >> >>")
	objN(stream("/Type /EmbeddedFile /Filter [/ASCIIHexDecode /FlateDecode]", []byte(hex.EncodeToString(deflated([]byte("sbgen embedded file marker"))))))
	// Two objects, the second a filler that repeats, so the stream
	// really deflates and the URI is not readable in the file.
	inner := "<< /S /URI /URI (" + PDFHidden + ") >>"
	filler := "(" + strings.Repeat("sbgen object stream filler ", 8) + ")"
	objN(stream("/Type /ObjStm /N 2 /First 10 /Filter /FlateDecode", deflated([]byte(fmt.Sprintf("20 0 21 %d %s %s", len(inner)+1, inner, filler)))))
	objN("<< /Producer (" + PDFProducer + ") /Title <FEFF0073006200670065006E> >>")
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 10 0 R /ID [<5b5b0a0b0c0d0e0f5b5b0a0b0c0d0e0f> <00112233445566778899aabbccddeeff>] >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, xref)
	return b.Bytes()
}

// RTFPayload is what RTF's embedded package holds.
const RTFPayload = "WScript.Echo('sbgen rtf package marker');\r\n"

// RTF is an RTF document with an info group, a remote template, a DDE
// field and one embedded OLE 1.0 Package object whose \objdata is plain
// hex, wrapped every 64 digits.
func RTF() []byte {
	h := hex.EncodeToString(rtfPackage())
	var wrapped strings.Builder
	for i := 0; i < len(h); i += 64 {
		wrapped.WriteString(h[i:min(i+64, len(h))])
		wrapped.WriteString("\r\n")
	}
	return rtfWith(wrapped.String())
}

// RTFObfuscated is RTF with its object's hex hidden from a plain hex
// decoder the ways exploit documents do it: every few digits an
// ignorable group with digits of its own, a control word, an empty
// group, a \'hh symbol, \bin bytes or a stray letter.
func RTFObfuscated() []byte {
	h := hex.EncodeToString(rtfPackage())
	tricks := []string{`{\*\sbjunk 4142ff}`, `\par `, `{}`, ` \'ab`, `\bin3 9z9`, `z`, "\t\r\n"}
	var b strings.Builder
	for i, k := 0, 0; i < len(h); i, k = i+7, k+1 {
		b.WriteString(h[i:min(i+7, len(h))])
		b.WriteString(tricks[k%len(tricks)])
	}
	return rtfWith(b.String())
}

// rtfPackage is the OLE 1.0 Package object of RTF and RTFObfuscated.
func rtfPackage() []byte {
	le := binary.LittleEndian
	lp := func(s string) []byte { return append(le.AppendUint32(nil, uint32(len(s)+1)), append([]byte(s), 0)...) } //nolint:gosec // small
	native := Ole10Native("invoice.js", `C:\Users\sb\invoice.js`, `C:\Users\sb\AppData\Local\Temp\invoice.js`, []byte(RTFPayload))[4:]
	ole1 := le.AppendUint32(nil, 0x501)
	ole1 = le.AppendUint32(ole1, 2)
	ole1 = append(ole1, lp("Package")...)
	ole1 = append(ole1, 0, 0, 0, 0, 0, 0, 0, 0)       // no topic, no item
	ole1 = le.AppendUint32(ole1, uint32(len(native))) //nolint:gosec // small
	return append(ole1, native...)
}

func rtfWith(objdata string) []byte {
	return []byte(`{\rtf1\ansi\deff0{\fonttbl{\f0 Arial;}}` + "\r\n" +
		`{\info{\author ` + RTFAuthor + `}{\operator sbgen operator}}` + "\r\n" +
		`{\*\template ` + RTFTemplate + `}` + "\r\n" +
		`{\*\generator sbgen rtf writer 1.0;}` + "\r\n" +
		`\pard sbgen rtf body text\par` + "\r\n" +
		`{\field{\*\fldinst DDEAUTO sbgen "marker"}{\fldrslt }}` + "\r\n" +
		`{\object\objemb\objw100\objh100{\*\objclass Package}{\*\objdata ` + objdata + `}}` + "\r\n" +
		`}`)
}

// JAR is a Java archive: a manifest with a main class (one header
// continued on a second line), two class members and a signature block
// that holds signer's certificate.
func JAR() []byte {
	manifest := "Manifest-Version: 1.0\r\nCreated-By: 17.0.1 (sbgen)\r\nMain-Class: " + JARMainClass + "\r\nImplementation-Title: sbgen fix\r\n ture jar\r\n\r\nName: sb/gen/Main.class\r\nSHA-256-Digest: AAAA\r\n"
	block := append(append([]byte{0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48}, Certificate("sbgen jar signer")...), 0, 0)
	return Zip("",
		ZipMember{Name: "META-INF/MANIFEST.MF", Data: []byte(manifest)},
		ZipMember{Name: "META-INF/SBGEN.RSA", Data: block},
		ZipMember{Name: "sb/gen/Main.class", Data: append([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61}, Random(200, 31)...)},
		ZipMember{Name: "sb/gen/Util.class", Data: append([]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61}, Random(120, 32)...), Store: true},
	)
}

// APK is an Android package: a binary manifest (AXML), a dex file, a
// native library and a v1 signature block.
func APK() []byte {
	manifest := AXML(APKPackage, "1.4.2", 21, 33, []string{APKPermission, "android.permission.INTERNET"},
		"com.sbgen.fixture.App", []string{"com.sbgen.fixture.MainActivity"}, []string{"com.sbgen.fixture.SyncService"})
	block := append([]byte{0x30, 0x80, 0x06, 0x09}, Certificate("sbgen apk signer")...)
	return Zip("",
		ZipMember{Name: "AndroidManifest.xml", Data: manifest},
		ZipMember{Name: "classes.dex", Data: DEX("Lcom/sbgen/fixture/App;")},
		ZipMember{Name: "lib/arm64-v8a/libsbgen.so", Data: ELF(ELF64, AArch64, DLL), Store: true},
		ZipMember{Name: "META-INF/CERT.RSA", Data: block},
		ZipMember{Name: "META-INF/MANIFEST.MF", Data: []byte("Manifest-Version: 1.0\r\n\r\n")},
	)
}

// AXML writes Android binary XML for a manifest: a UTF-16 string pool,
// a resource map for the attributes the framework reads by ID, and the
// elements manifest, uses-sdk, uses-permission, application, activity
// and service.
func AXML(pkg, version string, minSDK, targetSDK uint32, perms []string, app string, activities, services []string) []byte {
	le := binary.LittleEndian
	// The first four strings are the attributes with resource IDs, in
	// the resource map's order.
	strs := []string{"name", "versionName", "minSdkVersion", "targetSdkVersion"}
	resIDs := []uint32{0x01010003, 0x0101021c, 0x0101020c, 0x01010270}
	idx := func(s string) uint32 {
		for i, v := range strs {
			if v == s {
				return uint32(i) //nolint:gosec // small
			}
		}
		strs = append(strs, s)
		return uint32(len(strs) - 1) //nolint:gosec // small
	}
	type attr struct {
		name  uint32
		str   bool
		value uint32
	}
	var body []byte
	elem := func(tag string, attrs ...attr) {
		e := make([]byte, 36+20*len(attrs))
		le.PutUint16(e, 0x0102)
		le.PutUint16(e[2:], 16)
		le.PutUint32(e[4:], uint32(len(e))) //nolint:gosec // small
		le.PutUint32(e[8:], 1)
		le.PutUint32(e[12:], 0xffffffff)
		le.PutUint32(e[16:], 0xffffffff)
		le.PutUint32(e[20:], idx(tag))
		le.PutUint16(e[24:], 20)
		le.PutUint16(e[26:], 20)
		le.PutUint16(e[28:], uint16(len(attrs))) //nolint:gosec // small
		for i, a := range attrs {
			o := e[36+20*i:]
			le.PutUint32(o, 0xffffffff)
			le.PutUint32(o[4:], a.name)
			le.PutUint16(o[12:], 8)
			if a.str {
				le.PutUint32(o[8:], a.value)
				o[15] = 0x03
			} else {
				le.PutUint32(o[8:], 0xffffffff)
				o[15] = 0x10
			}
			le.PutUint32(o[16:], a.value)
		}
		body = append(body, e...)
	}
	s := func(name, value string) attr { return attr{idx(name), true, idx(value)} }
	n := func(name string, value uint32) attr { return attr{idx(name), false, value} }
	elem("manifest", s("package", pkg), s("versionName", version))
	elem("uses-sdk", n("minSdkVersion", minSDK), n("targetSdkVersion", targetSDK))
	for _, p := range perms {
		elem("uses-permission", s("name", p))
	}
	elem("application", s("name", app))
	for _, a := range activities {
		elem("activity", s("name", a))
	}
	for _, sv := range services {
		elem("service", s("name", sv))
	}

	var data []byte
	offs := make([]byte, 4*len(strs))
	for i, v := range strs {
		le.PutUint32(offs[4*i:], uint32(len(data))) //nolint:gosec // small
		u := utf16.Encode([]rune(v))
		data = le.AppendUint16(data, uint16(len(u))) //nolint:gosec // small
		for _, c := range u {
			data = le.AppendUint16(data, c)
		}
		data = append(data, 0, 0)
	}
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	pool := make([]byte, 28)
	le.PutUint16(pool, 0x0001)
	le.PutUint16(pool[2:], 28)
	le.PutUint32(pool[4:], uint32(28+len(offs)+len(data))) //nolint:gosec // small
	le.PutUint32(pool[8:], uint32(len(strs)))              //nolint:gosec // small
	le.PutUint32(pool[20:], uint32(28+len(offs)))          //nolint:gosec // small
	pool = append(append(pool, offs...), data...)
	res := make([]byte, 8+4*len(resIDs))
	le.PutUint16(res, 0x0180)
	le.PutUint16(res[2:], 8)
	le.PutUint32(res[4:], uint32(len(res))) //nolint:gosec // small
	for i, id := range resIDs {
		le.PutUint32(res[8+4*i:], id)
	}
	out := make([]byte, 8)
	le.PutUint16(out, 0x0003)
	le.PutUint16(out[2:], 8)
	out = append(append(append(out, pool...), res...), body...)
	le.PutUint32(out[4:], uint32(len(out))) //nolint:gosec // small
	return out
}

// DOCX is an OOXML word-processing package whose settings relationship
// names a remote template, with a VBA project part.
func DOCX() []byte {
	rels := `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="` + DOCXTemplate + `" TargetMode="External"/>` +
		`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`
	return Zip("",
		ZipMember{Name: "[Content_Types].xml", Data: []byte(`<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)},
		ZipMember{Name: "word/document.xml", Data: []byte(`<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`)},
		ZipMember{Name: "word/_rels/settings.xml.rels", Data: []byte(rels)},
		ZipMember{Name: "word/vbaProject.bin", Data: OLEMacros(), Store: true},
	)
}

// ShellcodeInfo says where Shellcode put things.
type ShellcodeInfo struct {
	Data []byte
	// GetPC is the call/pop pair; Hashes the offsets of the four pushed
	// API hashes; Table the offset of three more with no code before
	// them; PE the embedded image behind high-entropy bytes.
	GetPC  int64
	Hashes []int64
	Table  int64
	PE     int64
}

// Shellcode is a raw buffer shaped like position-independent x86 code:
// a call/pop GetPC, "push hash" for four API names under the
// module-qualified ROR-13 scheme, a table of three plain ROR-13 hashes,
// a run of random bytes and an embedded PE. The bytes are a fixture for
// pattern matching: they are never run, and they do nothing if they
// were (the "calls" lead nowhere).
func Shellcode() ShellcodeInfo {
	le := binary.LittleEndian
	var b []byte
	b = append(b, 0xfc) // cld
	in := ShellcodeInfo{GetPC: int64(len(b))}
	b = append(b, 0xe8, 0, 0, 0, 0, 0x5d) // call $+5; pop ebp
	for _, h := range []uint32{0x0726774c, 0x006b8029, 0xe553a458, 0x56a2b5f0} {
		b = append(b, 0x68) // push imm32
		in.Hashes = append(in.Hashes, int64(len(b)))
		b = le.AppendUint32(b, h)
		b = append(b, 0xff, 0xd5) // call ebp
	}
	b = append(b, 0xc3)
	b = append(b, make([]byte, 61)...)
	in.Table = int64(len(b))
	for _, h := range []uint32{0xec0e4e8e, 0x7c0dfcaa, 0x73e2d87e} {
		b = le.AppendUint32(b, h)
	}
	b = append(b, make([]byte, 256-len(b)%256)...)
	b = append(b, Random(2048, 41)...)
	b = append(b, []byte(strings.Repeat("sbgen shellcode text block. ", 40))...)
	b = append(b, make([]byte, 512-len(b)%512)...)
	in.PE = int64(len(b))
	b = append(b, PE(PE32, Section(".text", CodeX64(512, 7)))...)
	in.Data = b
	return in
}

// Documents is the wellformed set of the document and container
// parsers: Format is what format.Sniff names each.
func Documents() []Variant {
	return []Variant{
		{"ole-macros", "ole", OLEMacros()},
		{"ole-msi", "ole", OLEMSI()},
		{"pdf", "pdf", PDF()},
		{"rtf", "rtf", RTF()},
		{"zip", "zip", Zip("", ZipMember{Name: "a.txt", Data: []byte("sbgen zip member a\n")}, ZipMember{Name: "dir/", Store: true}, ZipMember{Name: "dir/b.bin", Data: Random(300, 33), Store: true})},
		{"zip-encrypted", "zip", InfectedZip(PE(PE32))},
		{"jar", "zip", JAR()},
		{"apk", "zip", APK()},
		{"docx", "zip", DOCX()},
		{"lnk", "lnk", LNKFull()},
		{"shellcode", "unknown", Shellcode().Data},
		{"text", "unknown", []byte(strings.Repeat("sbgen plain text, nothing to find in it.\n", 30))},
	}
}

// MalformedDocuments are the document fixtures with one defect planted
// in each: truncations at every structure's edge, and the offsets and
// counts a hostile file lies about. A parser must reject or survive
// each one; Format is what the bytes started as.
func MalformedDocuments() []Variant {
	var out []Variant
	add := func(format, name string, b []byte) {
		out = append(out, Variant{Name: format + "/" + name, Format: format, Data: b})
	}
	le := binary.LittleEndian

	ole := OLEMacros()
	for _, n := range []int{512, 600, 1024, 1536, len(ole) / 2, len(ole) - 1} {
		add("ole", fmt.Sprintf("trunc-%#x", n), clone(ole[:n]))
	}
	add("ole", "dir-start-past-eof", patch32(ole, 0x30, 0x00ffffff))
	add("ole", "fat-sector-past-eof", patch32(ole, 0x4c, 0x00fffff0))
	add("ole", "minifat-start-past-eof", patch32(ole, 0x3c, 0x00ffff00))
	add("ole", "fat-loop", patch32(ole, 512+4*2, 2)) // sector 2 follows itself
	dir := int(le.Uint32(ole[0x30:])+1) * 512
	add("ole", "root-child-out-of-range", patch32(ole, dir+0x4c, 0x7fffffff))
	add("ole", "sibling-cycle", patch32(ole, dir+128+0x48, 1))
	add("ole", "name-length-ffff", patch16(ole, dir+128+0x40, 0xffff))
	add("ole", "stream-size-huge", patch32(ole, dir+128+0x78, 0x7ffffff0))
	add("ole", "stream-start-past-eof", patch32(ole, dir+128+0x74, 0x00fffff0))

	pdf := PDF()
	for _, n := range []int{20, 60, len(pdf) / 3, len(pdf) / 2, len(pdf) - 8} {
		add("pdf", fmt.Sprintf("trunc-%#x", n), clone(pdf[:n]))
	}
	add("pdf", "length-wrong", bytes.Replace(pdf, []byte("/Length "), []byte("/Length 9"), 1))
	add("pdf", "no-endstream", bytes.ReplaceAll(pdf, []byte("endstream"), []byte("endstrexm")))
	add("pdf", "no-endobj", bytes.ReplaceAll(pdf, []byte("endobj"), []byte("endxbj")))
	add("pdf", "open-string", bytes.Replace(pdf, []byte("("+PDFURI+")"), []byte("("+PDFURI), 1))
	add("pdf", "open-dict", bytes.Replace(pdf, []byte(">>\nendobj"), []byte("\nendobj"), 1))

	rtf := RTF()
	for _, n := range []int{5, 40, len(rtf) / 2, len(rtf) - 1} {
		add("rtf", fmt.Sprintf("trunc-%#x", n), clone(rtf[:n]))
	}
	add("rtf", "extra-close", append(clone(rtf), "}}}"...))
	add("rtf", "bin-past-eof", bytes.Replace(rtf, []byte(`\pard`), []byte(`\bin99999999 `), 1))
	add("rtf", "deep", append(append([]byte(`{\rtf1`), bytes.Repeat([]byte("{"), 3000)...), bytes.Repeat([]byte("}"), 3001)...))
	add("rtf", "header-rt", append([]byte(`{\rt`), rtf[6:]...))

	lnk := LNKFull()
	for _, n := range []int{40, 0x4c, 0x60, len(lnk) / 2, len(lnk) - 3} {
		add("lnk", fmt.Sprintf("trunc-%#x", n), clone(lnk[:n]))
	}
	li := 0x4c + 2 + int(le.Uint16(lnk[0x4c:]))
	add("lnk", "id-list-past-eof", patch16(lnk, 0x4c, 0xffff))
	add("lnk", "link-info-past-eof", patch32(lnk, li, 0x7ffffff0))
	add("lnk", "link-info-offset-out-of-range", patch32(lnk, li+12, 0x7ffffff0))
	str := li + int(le.Uint32(lnk[li:]))
	add("lnk", "string-past-eof", patch16(lnk, str, 0xfff0))
	drop, _ := LNKDropper()
	blk := 0x4c
	for range 3 { // name, arguments, icon location
		blk += 2 + 2*int(le.Uint16(drop[blk:]))
	}
	add("lnk", "extra-block-past-eof", patch32(drop, blk, 0x7ffffff0))
	add("lnk", "extra-block-size", patch32(drop, blk, 5))
	add("lnk", "no-terminal-block", LNKFrom(LNKSpec{Unicode: true, Name: "x", NoTerminal: true}))

	jar := JAR()
	for _, n := range []int{10, 31, len(jar) / 2, len(jar) - 22, len(jar) - 1} {
		add("zip", fmt.Sprintf("trunc-%#x", n), clone(jar[:n]))
	}
	eocd := bytes.LastIndex(jar, []byte("PK\x05\x06"))
	add("zip", "directory-past-eof", patch32(jar, eocd+16, 0x7ffffff0))
	cd := int(le.Uint32(jar[eocd+16:]))
	add("zip", "local-header-past-eof", patch32(jar, cd+42, 0x7ffffff0))
	add("zip", "packed-size-huge", patch32(jar, cd+20, 0x7ffffff0))
	// A manifest whose string pool chunk claims 2 GiB, stored so the
	// defect is in the archive's own bytes.
	add("zip", "axml-chunk-size-huge", Zip("", ZipMember{Name: "AndroidManifest.xml",
		Data: patch32(AXML(APKPackage, "1", 1, 1, nil, "a", nil, nil), 12, 0x7fffffff), Store: true}))
	return out
}
