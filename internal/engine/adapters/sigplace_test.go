package adapters

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // a thumbprint is a SHA-1
	"encoding/hex"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/pe"
	"staticbench/testdata/gen"
)

// TestSignaturePlaces: what YARA-X reports of a PE's signatures has a
// place in the file. A thumbprint is at its certificate, a serial number
// and a digest at their bytes, and a value that is no run of the table's
// bytes (a subject, a date, a count, is_signed) at the table. With no
// certificate table the rows stay file-level.
func TestSignaturePlaces(t *testing.T) {
	a, b := gen.Certificate("alpha.example"), gen.Certificate("beta.example")
	thumb := func(der []byte) string { s := sha1.Sum(der); return hex.EncodeToString(s[:]) } //nolint:gosec // as above
	tree := yarax.Tree{
		"is_pe": true, "is_signed": true, "number_of_signatures": int64(1),
		"signatures": []any{yarax.Tree{
			"thumbprint": thumb(a), "serial": "5b", "subject": "/O=staticbench testdata/CN=alpha.example",
			"digest": hex.EncodeToString(gen.SignerDigest), "not_before": int64(1735689600), "verified": false,
			"certificates": []any{
				yarax.Tree{"thumbprint": thumb(a), "serial": "5b"},
				yarax.Tree{"thumbprint": thumb(b), "serial": "5b"},
				yarax.Tree{"thumbprint": "00112233445566778899aabbccddeeff00112233", "serial": "7f:ee"},
			},
		}},
	}
	outs := []yarax.Output{{Module: "pe", Tree: tree}}

	data := gen.CertTable(gen.PE(gen.PE64), a, b)
	file, err := pe.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	var tableOff, tableLen int64
	for _, r := range file.Regions {
		if r.Kind == "cert" {
			tableOff, tableLen = r.Offset, r.Length
		}
	}
	if tableLen == 0 {
		t.Fatal("no certificate table in the parse")
	}
	buf := memBuf(data)
	res, err := BuildFeatures(buf, outs, file)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(res.Features)
	at := func(key string) []evidence.Span {
		t.Helper()
		e, ok := got[key]
		if !ok {
			t.Fatalf("no %s", key)
		}
		for _, s := range e.Spans {
			if s.BufferID != buf.ID || s.Offset < tableOff || s.Offset+s.Length > tableOff+tableLen {
				t.Errorf("%s: a span outside the certificate table: %+v", key, s)
			}
		}
		return e.Spans
	}
	under := func(s evidence.Span) []byte { return data[s.Offset : s.Offset+s.Length] }
	whole := func(key string) {
		t.Helper()
		if s := at(key); len(s) != 1 || s[0].Offset != tableOff || s[0].Length != tableLen || s[0].Label != "certificate table" {
			t.Errorf("%s is not at the table: %+v", key, s)
		}
	}

	// Thumbprints: each at its own certificate, on both paths.
	for path, ders := range map[string][][]byte{"pe.signatures.thumbprint": {a}, "pe.signatures.certificates.thumbprint": {a, b}} {
		for _, der := range ders {
			if s := at("feature:" + path + "=" + thumb(der)); len(s) != 1 || !bytes.Equal(under(s[0]), der) {
				t.Errorf("%s of %s is not at its certificate: %+v", path, thumb(der), s)
			}
		}
	}
	// A thumbprint and a serial of no certificate in the table: the table.
	whole("feature:pe.signatures.certificates.thumbprint=00112233445566778899aabbccddeeff00112233")
	whole("feature:pe.signatures.certificates.serial=7f:ee")
	// The serial both certificates have: at each one's serial number.
	for _, key := range []string{"feature:pe.signatures.serial=5b", "feature:pe.signatures.certificates.serial=5b"} {
		s := at(key)
		if len(s) != 2 {
			t.Fatalf("%s: %d places, want one in each certificate: %+v", key, len(s), s)
		}
		for _, sp := range s {
			if !bytes.Equal(under(sp), []byte{0x5b}) || sp.Label != "serial number" {
				t.Errorf("%s: %+v holds % x", key, sp, under(sp))
			}
		}
	}
	// The digest: where its bytes are written.
	if s := at("feature:pe.signatures.digest=" + hex.EncodeToString(gen.SignerDigest)); len(s) != 1 || !bytes.Equal(under(s[0]), gen.SignerDigest) {
		t.Errorf("the digest is not at its bytes: %+v", s)
	}
	// Values that are no run of the table's bytes.
	whole("feature:pe.signatures.subject=/O=staticbench testdata/CN=alpha.example")
	whole("feature:pe.signatures.not_before=2025-01")
	whole("feature:pe.signatures.verified=false")
	whole("feature:pe.is_signed=true")
	whole("feature:pe.number_of_signatures=1")

	// No certificate table: nowhere to show.
	plain := gen.PE(gen.PE64)
	pf, err := pe.Parse(plain)
	if err != nil {
		t.Fatal(err)
	}
	res, err = BuildFeatures(memBuf(plain), []yarax.Output{{Module: "pe", Tree: yarax.Tree{"is_pe": true, "is_signed": false, "number_of_signatures": int64(0)}}}, pf)
	if err != nil {
		t.Fatal(err)
	}
	if e := byKey(res.Features)["feature:pe.is_signed=false"]; len(e.Spans) != 0 {
		t.Errorf("is_signed with no certificate table has a place: %+v", e.Spans)
	}
}
