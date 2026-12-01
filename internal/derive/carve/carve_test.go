package carve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"hash/crc32"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func parse(t testing.TB, data []byte) *obj.File {
	t.Helper()
	f, err := parsers.Parse(data)
	if f == nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

func find(r *Result, off int64) *Object {
	for i := range r.Objects {
		if r.Objects[i].Offset == off {
			return &r.Objects[i]
		}
	}
	return nil
}

func buffer(data []byte) *evidence.Buffer {
	return evidence.NewBuffer(sha256.Sum256(data), data, nil)
}

// TestCarved: every object planted in gen.Carved is found with its exact
// span, the archive lists its members, and each recipe makes the bytes.
func TestCarved(t *testing.T) {
	in := gen.Carved()
	r := Scan(context.Background(), in.Outer, parse(t, in.Outer))
	if r.Capped {
		t.Error("capped")
	}
	for _, want := range []struct {
		kind     string
		off, n   int64
		name     string
		detail   string
		file     bool
		complete bool
	}{
		{ELF, in.ELFOff, in.ELFLen, "ELF64 x86_64", "", true, true},
		{ZIP, in.ZipOff, in.ZipLen, "ZIP archive", "2 members, encrypted", true, true},
		{PDF, in.PDFOff, in.PDFLen, "PDF document", "", true, true},
		{X509, in.CertOff, in.CertLen, "X.509 certificate", "staticbench carve fixture (self-signed), to 2035-01-01 00:00:00 UTC", false, false},
		{PE, in.PEOff, in.PELen, "PE32 x86", "", true, true},
	} {
		o := find(r, want.off)
		if o == nil {
			t.Errorf("%s at %#x: not found in %+v", want.kind, want.off, r.Objects)
			continue
		}
		if o.Kind != want.kind || o.Length != want.n || o.Name() != want.name || o.Detail != want.detail || o.File() != want.file || o.Cut {
			t.Errorf("%s at %#x: %+v (name %q), want %d bytes, %q, %q", want.kind, want.off, o, o.Name(), want.n, want.name, want.detail)
		}
		b, err := derive.Run(context.Background(), buffer(in.Outer), o.Recipe())
		if err != nil || !bytes.Equal(b.Data, in.Outer[want.off:want.off+want.n]) || derive.Complete(b.Format) != want.complete {
			t.Errorf("%s: recipe %q: %v", want.kind, o.Recipe(), err)
		}
		if at, _ := r.At(want.off + want.n/2); at != o {
			t.Errorf("%s: At(middle) = %+v", want.kind, at)
		}
	}
	// The overlay is a row of its own: 512 zero bytes, then the PE.
	ov := find(r, in.PEOff-512)
	if ov == nil || ov.Kind != Overlay || ov.Name() != "overlay: data" || ov.File() || ov.End() != int64(len(in.Outer)) {
		t.Errorf("overlay: %+v", ov)
	}
	if len(r.Objects) != 6 {
		for _, o := range r.Objects {
			t.Logf("%#x+%#x %s %s", o.Offset, o.Length, o.Name(), o.Detail)
		}
		t.Errorf("%d objects, want 6", len(r.Objects))
	}
	if !slices.IsSortedFunc(r.Objects, func(a, b Object) int { return int(a.Offset - b.Offset) }) {
		t.Error("objects are not in offset order")
	}

	// The archive: its members open through the unzip step with the
	// password, and not without it.
	z := find(r, in.ZipOff)
	if z == nil || z.Zip == nil || !z.Archive() || len(z.Zip.Entries) != 2 {
		t.Fatalf("archive: %+v", z)
	}
	parent := buffer(in.Outer)
	if _, err := derive.Run(context.Background(), parent, z.MemberRecipe(0, nil)); err == nil {
		t.Error("the encrypted member opened with no password")
	}
	recipe := z.MemberRecipe(0, []byte(gen.CarvePassword))
	if want := fmt.Sprintf(`slice(%#x,%#x) | unzip(entry=0,password="infected")`, in.ZipOff, in.ZipLen); recipe != want {
		t.Errorf("member recipe %q, want %q", recipe, want)
	}
	if rr, err := derive.Parse(recipe); err != nil || rr.String() != recipe {
		t.Errorf("the member recipe is not canonical: %v", err)
	}
	b, err := derive.Run(context.Background(), parent, recipe)
	if err != nil || !bytes.Equal(b.Data, in.Inner) || b.Format.Format != format.PE || b.Parent.Offset != in.ZipOff {
		t.Fatalf("member 0: %v", err)
	}
	if b, err := derive.Run(context.Background(), parent, z.MemberRecipe(1, []byte(gen.CarvePassword))); err != nil || string(b.Data) != gen.CarveNote {
		t.Errorf("member 1: %v", err)
	}
	// The inner PE carves nothing of its own, and an object found inside
	// a file is left to that file's carve.
	if rr := Scan(context.Background(), in.Inner, parse(t, in.Inner)); len(rr.Objects) != 0 {
		t.Errorf("the inner PE carves %+v", rr.Objects)
	}
}

// TestDetectPE: the done-when's embedded PE, in gen.DetectPE's overlay.
func TestDetectPE(t *testing.T) {
	img, in := gen.DetectPE()
	r := Scan(context.Background(), img, parse(t, img))
	o := find(r, in.PayloadOff)
	if o == nil || o.Kind != PE || o.End() != int64(len(img)) || o.Name() != "PE32 x86" {
		t.Fatalf("the overlay's PE: %+v in %+v", o, r.Objects)
	}
	if ov := find(r, in.PayloadOff-512); ov == nil || ov.Kind != Overlay {
		t.Errorf("overlay: %+v", ov)
	}
	// The same file with no parse still carves the PE.
	if o := find(Scan(context.Background(), img, nil), in.PayloadOff); o == nil || o.Kind != PE {
		t.Error("no PE without a parse")
	}
}

// TestSelfArchive: a ZIP opened as a file is listed for its members,
// and a stored member is not reported again as an embedded file.
func TestSelfArchive(t *testing.T) {
	inner := gen.PE(gen.PE64, gen.Seed(3))
	z := gen.Zip("", gen.ZipMember{Name: "a.exe", Data: inner, Store: true}, gen.ZipMember{Name: "b.txt", Data: []byte("text")})
	r := Scan(context.Background(), z, nil)
	if len(r.Objects) != 1 || !r.Objects[0].Self || r.Objects[0].Kind != ZIP || r.Objects[0].Length != int64(len(z)) || r.Objects[0].Detail != "2 members" {
		t.Fatalf("%+v", r.Objects)
	}
	b, err := derive.Run(context.Background(), buffer(z), r.Objects[0].MemberRecipe(0, nil))
	if err != nil || !bytes.Equal(b.Data, inner) {
		t.Errorf("member 0: %v", err)
	}
	// A resource that a carved file fills is one row, named for both.
	host := gen.PE(gen.PE64, gen.Resource(10, 101, 1033, z), gen.Resource(10, 102, 1033, gen.Random(4096, 7)), gen.Resource(3, 1, 1033, gen.Random(4096, 8)))
	r = Scan(context.Background(), host, parse(t, host))
	var names []string
	for _, o := range r.Objects {
		names = append(names, o.Name())
	}
	want := []string{"resource RCDATA/101/1033: ZIP archive", "resource RCDATA/102/1033: data"}
	if !slices.Equal(names, want) {
		t.Errorf("resources: %q, want %q", names, want)
	}
}

// TestHeaders: each header check on hand-made bytes, and near misses.
func TestHeaders(t *testing.T) {
	cab := make([]byte, 0x80)
	copy(cab, "MSCF")
	le.PutUint32(cab[8:], 0x60)
	le.PutUint32(cab[16:], 0x2c)
	cab[24], cab[25] = 3, 1
	if n, ok := cabLen(cab); !ok || n != 0x60 {
		t.Errorf("cab: %d %v", n, ok)
	}
	cab[25] = 2
	if _, ok := cabLen(cab); ok {
		t.Error("cab with version 2.3 accepted")
	}

	sz := make([]byte, 0x80)
	copy(sz, "7z\xbc\xaf\x27\x1c\x00\x04")
	le.PutUint64(sz[12:], 0x20)
	le.PutUint64(sz[20:], 0x10)
	le.PutUint32(sz[8:], crc32sum(sz[12:32]))
	if n, ok := sevenZipLen(sz); !ok || n != 32+0x30 {
		t.Errorf("7z: %d %v", n, ok)
	}
	sz[13] ^= 1
	if _, ok := sevenZipLen(sz); ok {
		t.Error("7z with a bad header CRC accepted")
	}

	// RAR 4: marker, main header (13 bytes), a file block with 5 data
	// bytes, the end block.
	rar := []byte("Rar!\x1a\x07\x00")
	rar = append(rar, 0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0)
	rar = append(rar, 0, 0, 0x74, 0, 0x80, 11, 0, 5, 0, 0, 0, 1, 2, 3, 4, 5)
	rar = append(rar, 0, 0, 0x7b, 0, 0, 7, 0)
	whole := int64(len(rar))
	rar = append(rar, "trailing bytes"...)
	if n, v, ok := rarLen(rar); !ok || n != whole || v != "4" {
		t.Errorf("rar4: %d %q %v, want %d", n, v, ok, whole)
	}
	if n, v, ok := rarLen([]byte("Rar!\x1a\x07\x01\x00 and the rest")); !ok || v != "5" || n != 21 {
		t.Errorf("rar5: %d %q %v", n, v, ok)
	}

	pdf := []byte("%PDF-1.7\nbody\n%%EOF\nincrement\n%%EOF\r\njunk %PDF-1.4 another")
	if n, ok := format.PDFLen(pdf); !ok || string(pdf[:n]) != "%PDF-1.7\nbody\n%%EOF\nincrement\n%%EOF\r\n" {
		t.Errorf("pdf: %q %v", pdf[:n], ok)
	}
	if _, ok := format.PDFLen([]byte("%PDF-x.y is not a header")); ok {
		t.Error("pdf with no version accepted")
	}

	// OLE: a 512-byte header and four sectors, the FAT in sector 0
	// marking sectors 0 to 2 used.
	ole := make([]byte, 512*5)
	copy(ole, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	le.PutUint16(ole[0x1c:], 0xfffe)
	le.PutUint16(ole[0x1e:], 9)
	le.PutUint32(ole[0x2c:], 1)
	for k := range 109 {
		le.PutUint32(ole[0x4c+4*k:], 0xffffffff)
	}
	le.PutUint32(ole[0x4c:], 0)
	for e := range 128 {
		le.PutUint32(ole[512+4*e:], 0xffffffff)
	}
	le.PutUint32(ole[512:], 0xfffffffd)   // the FAT sector itself
	le.PutUint32(ole[512+4:], 0xfffffffe) // a one-sector chain
	le.PutUint32(ole[512+8:], 0xfffffffe)
	if n, ok := format.OLELen(ole); !ok || n != 512*4 {
		t.Errorf("ole: %d %v, want %d", n, ok, 512*4)
	}
	ole[0x1e] = 10
	if _, ok := format.OLELen(ole); ok {
		t.Error("ole with a 1024-byte sector accepted")
	}

	// Mach-O and a universal binary, generated; a Java class is not one.
	m := gen.MachO()
	if n, ok := machoLen(m); !ok || n != int64(len(m)) {
		t.Errorf("macho: %d of %d, %v", n, len(m), ok)
	}
	fat := gen.Fat(gen.MachO(), gen.MachO(gen.Seed(2)))
	if n, ok := fatLen(fat); !ok || n != int64(len(fat)) {
		t.Errorf("fat: %d of %d, %v", n, len(fat), ok)
	}
	if _, ok := fatLen([]byte("\xca\xfe\xba\xbe\x00\x00\x00\x34 a class file, version 52, and more bytes after it")); ok {
		t.Error("a Java class accepted as a universal binary")
	}
	e := gen.ELF()
	if n, ok := elfLen(e); !ok || n != int64(len(e)) {
		t.Errorf("elf: %d of %d, %v", n, len(e), ok)
	}

	// Embedded in filler, each is found with its span.
	host := bytes.Repeat([]byte{0x11}, 0x100)
	type span struct {
		kind   string
		off, n int64
	}
	var want []span
	for _, part := range []struct {
		kind string
		b    []byte
	}{{CAB, func() []byte { cab[25] = 1; return cab[:0x60] }()}, {SevenZip, func() []byte { sz[13] ^= 1; return sz[:32+0x30] }()},
		{RAR, rar[:whole]}, {OLE, func() []byte { ole[0x1e] = 9; return ole[:512*4] }()}, {MachO, m}, {MachO, fat}, {ELF, e}} {
		want = append(want, span{part.kind, int64(len(host)), int64(len(part.b))})
		host = append(host, part.b...)
		host = append(host, bytes.Repeat([]byte{0x11}, 0x55)...)
	}
	pem := "-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----"
	host = append(host, pem...)
	r := Scan(context.Background(), host, nil)
	for _, w := range want {
		if o := find(r, w.off); o == nil || o.Kind != w.kind || o.Length != w.n {
			t.Errorf("%s at %#x+%#x: %+v", w.kind, w.off, w.n, o)
		}
	}
	if len(r.Objects) != len(want) {
		for _, o := range r.Objects {
			t.Logf("%#x+%#x %s %s", o.Offset, o.Length, o.Name(), o.Detail)
		}
		t.Errorf("%d objects, want %d (the broken PEM block is not one)", len(r.Objects), len(want))
	}
}

// TestCaps: a buffer of nothing but headers stops at MaxObjects, and
// certificates at their own cap.
func TestCaps(t *testing.T) {
	pe := gen.PE(gen.PE32, gen.Seed(1))
	host := []byte{0}
	for range MaxObjects + 10 {
		host = append(host, pe...)
	}
	r := Scan(context.Background(), host, nil)
	if len(r.Objects) != MaxObjects || !r.Capped {
		t.Errorf("%d objects, capped %v", len(r.Objects), r.Capped)
	}
	cert := gen.Certificate("cap test")
	host = []byte{0}
	for range maxCerts + 5 {
		host = append(host, cert...)
	}
	r = Scan(context.Background(), host, nil)
	if len(r.Objects) != maxCerts || !r.Capped || !strings.Contains(r.Objects[0].Detail, "cap test") {
		t.Errorf("%d certificates, capped %v", len(r.Objects), r.Capped)
	}
}

func FuzzScan(f *testing.F) {
	in := gen.Carved()
	f.Add(in.Outer)
	f.Add(gen.InfectedZip([]byte("payload")))
	f.Add(gen.Fat(gen.MachO(), gen.MachO(gen.Seed(2))))
	f.Add(gen.ELF())
	f.Add([]byte("Rar!\x1a\x07\x00\x00\x00\x73\x00\x00\x0d\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("%PDF-1.7\n%%EOF\n\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1MSCF7z\xbc\xaf\x27\x1c"))
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		file, _ := parsers.Parse(data)
		r := Scan(context.Background(), data, file)
		if !bytes.Equal(data, before) {
			t.Fatal("the input was changed")
		}
		if len(r.Objects) > MaxObjects {
			t.Fatalf("%d objects", len(r.Objects))
		}
		for _, o := range r.Objects {
			if o.Offset < 0 || o.Length <= 0 || o.End() > int64(len(data)) {
				t.Fatalf("%s %#x+%#x is not inside %#x bytes", o.Kind, o.Offset, o.Length, len(data))
			}
			if _, err := derive.Parse(o.Recipe()); err != nil {
				t.Fatalf("recipe %q: %v", o.Recipe(), err)
			}
			if o.Zip != nil {
				if _, err := derive.Parse(o.MemberRecipe(0, []byte("p\"\\\x00w"))); err != nil {
					t.Fatalf("member recipe: %v", err)
				}
			}
			_ = o.Name()
		}
	})
}

func crc32sum(b []byte) uint32 { return crc32.ChecksumIEEE(b) }
