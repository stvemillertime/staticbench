package pe

import (
	"bytes"
	"crypto/x509"
	"testing"

	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

// certTable is a generated PE with a certificate table of certs, and the
// table's place in it.
func certTable(t testing.TB, certs ...[]byte) ([]byte, obj.Range) {
	t.Helper()
	data := gen.CertTable(gen.PE(gen.PE64), certs...)
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Regions {
		if r.Kind == "cert" {
			return data, r.Range
		}
	}
	t.Fatal("the parse has no certificate table")
	return nil, obj.Range{}
}

// TestCertificates: every certificate of a table is found at its bytes,
// with its serial number's; a table that is cut, or is not DER, gives
// what was read and never a place outside the file.
func TestCertificates(t *testing.T) {
	a, b := gen.Certificate("alpha.example"), gen.Certificate("beta.example")
	data, table := certTable(t, a, b)
	got := Certificates(data, table)
	if len(got) != 2 {
		t.Fatalf("%d certificates, want 2: %+v", len(got), got)
	}
	for i, want := range [][]byte{a, b} {
		c := got[i]
		if !bytes.Equal(data[c.Offset:c.Offset+c.Length], want) {
			t.Errorf("certificate %d is not at %+v", i, c.Range)
		}
		x, err := x509.ParseCertificate(want)
		if err != nil {
			t.Fatal(err)
		}
		if s := data[c.Serial.Offset : c.Serial.Offset+c.Serial.Length]; !bytes.Equal(s, x.SerialNumber.Bytes()) {
			t.Errorf("certificate %d: serial % x, want % x", i, s, x.SerialNumber.Bytes())
		}
	}
	// No table, a table past the file, and one cut inside a certificate.
	for _, r := range []obj.Range{{}, {Offset: table.Offset, Length: table.Length + 1}, {Offset: -8, Length: 64}} {
		if c := Certificates(data, r); c != nil {
			t.Errorf("%+v: %+v", r, c)
		}
	}
	cut := obj.Range{Offset: table.Offset, Length: table.Length - int64(len(b))}
	for _, c := range Certificates(data, cut) {
		if c.Offset < cut.Offset || c.Offset+c.Length > cut.Offset+cut.Length {
			t.Errorf("a certificate outside the cut table: %+v", c)
		}
	}
	// The entry's length says more than the table holds: nothing is read.
	bad := bytes.Clone(data)
	le.PutUint32(bad[table.Offset:], 1<<30)
	if c := Certificates(bad, table); c != nil {
		t.Errorf("an entry longer than its table: %+v", c)
	}
}

func FuzzCertificates(f *testing.F) {
	data, table := certTable(f, gen.Certificate("alpha.example"), gen.Certificate("beta.example"))
	f.Add(data[table.Offset : table.Offset+table.Length])
	f.Add([]byte{16, 0, 0, 0, 0, 2, 2, 0, 0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x30, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, c := range Certificates(b, obj.Range{Length: int64(len(b))}) {
			if c.Offset < 0 || c.Length <= 0 || c.Offset+c.Length > int64(len(b)) ||
				c.Serial.Offset < c.Offset || c.Serial.Length <= 0 || c.Serial.Offset+c.Serial.Length > c.Offset+c.Length {
				t.Fatalf("a certificate out of bounds: %+v in %d bytes", c, len(b))
			}
		}
	})
}
