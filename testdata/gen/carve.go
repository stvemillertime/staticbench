package gen

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

// CarvePassword protects Carved's archive and InfectedZip.
const CarvePassword = "infected"

// CarveNote is the text member of Carved's archive.
const CarveNote = "carve fixture note: this archive is generated\n"

// CarveInfo says where Carved put things.
type CarveInfo struct {
	Outer []byte
	// The objects embedded in the outer PE's .embed section: an ELF, a
	// ZIP archive protected with CarvePassword, a PDF and a DER X.509
	// certificate, each a file offset and a length.
	ELFOff, ELFLen   int64
	ZipOff, ZipLen   int64
	PDFOff, PDFLen   int64
	CertOff, CertLen int64
	// PEOff is the PE32 in the overlay, behind 512 zero bytes.
	PEOff, PELen int64
	// Inner is the archive's first member, a PE with StageMarker; its
	// second is CarveNote.
	Inner []byte
}

// Carved is an outer PE for the carver: an ELF, a
// password-protected ZIP holding an inner PE and a note, a PDF and an
// X.509 certificate in one section, and a PE32 in the overlay. Everything
// is generated and inert; nothing in the fixture or its tests runs any
// of it.
func Carved() CarveInfo {
	inner := PE(PE64, DLL, DOSStub, Seed(9), Section(".rdata", Strings([]string{StageMarker, "second inner string"}, nil).Data))
	elf := ELF(Seed(5))
	zip := InfectedZip(inner)
	pdf := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
	cert := Certificate("staticbench carve fixture")
	pad := func(n int) []byte { return bytes.Repeat([]byte{0xcc}, n) }
	embed := bytes.Join([][]byte{pad(0x40), elf, pad(0x33), zip, pad(0x21), pdf, pad(0x17), cert, pad(0x40)}, nil)
	outer := PE(PE64, Seed(13), Section(".text", CodeX64(1024, 4)), Section(".embed", embed))
	over := PE(PE32, Section(".text", CodeX64(2048, 3)))
	outer = append(outer, make([]byte, 512)...)
	in := CarveInfo{Inner: inner, PEOff: int64(len(outer)), PELen: int64(len(over))}
	outer = append(outer, over...)
	in.Outer = outer
	find := func(b []byte) (int64, int64) {
		i := bytes.Index(outer, b)
		if i < 0 || bytes.Contains(outer[i+1:], b) {
			panic("gen: Carved fixture is not laid out as expected")
		}
		return int64(i), int64(len(b))
	}
	in.ELFOff, in.ELFLen = find(elf)
	in.ZipOff, in.ZipLen = find(zip)
	in.PDFOff, in.PDFLen = find(pdf)
	in.CertOff, in.CertLen = find(cert)
	if bytes.Contains(outer, []byte(StageMarker)) {
		panic("gen: Carved's inner PE is readable in the outer file")
	}
	return in
}

// InfectedZip is a ZIP archive protected with CarvePassword that holds
// payload as "payload.bin" and CarveNote as "note.txt" (stored).
func InfectedZip(payload []byte) []byte {
	return Zip(CarvePassword, ZipMember{Name: "payload.bin", Data: payload}, ZipMember{Name: "note.txt", Data: []byte(CarveNote), Store: true})
}

// Certificate is a self-signed DER X.509 certificate for cn. The
// Ed25519 key comes from a fixed seed and Ed25519 signatures are
// deterministic, so the bytes are the same every time.
func Certificate(cn string) []byte {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x5b),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"staticbench testdata"}},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return der
}
