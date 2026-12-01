package archive

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"staticbench/testdata/gen"
)

// The fixtures were written by other implementations, so the reader is
// checked against them and not against itself: plain (DEFLATE) and bz
// (bzip2) by Python's zipfile, crypto (ZipCrypto, one DEFLATE and one
// stored member, sizes in data descriptors) by Info-ZIP "zip -P
// infected", aes128 and aes256 (WinZip AE-1 over DEFLATE) by libarchive
// "bsdtar --options zip:encryption=aes256 --passphrase infected". The
// members are two lines of text.
const (
	helloText = "staticbench carve fixture: hello hello hello hello hello hello\n"
	bText     = "second member, stored\n"
)

var fixtures = map[string]string{
	"plain":  "UEsDBBQAAAAIAApSb13OmOZSJQAAAD8AAAAJAAAAaGVsbG8udHh0Ky5JLMlMTkrNS85QSE4sKktVSMusKCktSrVSyEjNycnHT3IBAFBLAwQUAAAACAAKUm9dF8m8mBgAAAAWAAAACQAAAGRpci9iLnR4dCtOTc7PS1HITc1NSi3SUSguyS9KTeECAFBLAQIUAxQAAAAIAApSb13OmOZSJQAAAD8AAAAJAAAAAAAAAAAAAACkgQAAAABoZWxsby50eHRQSwECFAMUAAAACAAKUm9dF8m8mBgAAAAWAAAACQAAAAAAAAAAAAAApIFMAAAAZGlyL2IudHh0UEsFBgAAAAACAAIAbgAAAIsAAAAAAA==",
	"bz":     "UEsDBC4AAAAMAApSb13OmOZSTgAAAD8AAAAJAAAAaGVsbG8udHh0QlpoOTFBWSZTWcKmiZUAABxZgAAQQAAAEDtln0AgACGRJjRNqeJCmTEyDIzmmUi6tCZ9eo2C+MoC32wYBRAamaXrPP4u5IpwoSGFTRMqUEsDBC4AAAAMAApSb10XybyYOwAAABYAAAAJAAAAZGlyL2IudHh0QlpoOTFBWSZTWdKBqEIAAAnRgAAQQAQeA5wAIAAxANABENlG1PQYn9VCYCKbsTZWC7kinChIaUDUIQBQSwECLgMuAAAADAAKUm9dzpjmUk4AAAA/AAAACQAAAAAAAAAAAAAApIEAAAAAaGVsbG8udHh0UEsBAi4DLgAAAAwAClJvXRfJvJg7AAAAFgAAAAkAAAAAAAAAAAAAAKSBdQAAAGRpci9iLnR4dFBLBQYAAAAAAgACAG4AAADXAAAAAAA=",
	"crypto": "UEsDBBQACQAIAApSb13OmOZSMQAAAD8AAAAJAAAAaGVsbG8udHh0jxNA67DgCKRsOAQJaK6ruPEjQCT1prohBNQNdamghlpw2w35KwypNCx7V6Ay88Xzb1BLBwjOmOZSMQAAAD8AAABQSwMECgAJAAAAClJvXRfJvJgiAAAAFgAAAAUAAABiLnR4dAsD/d5zF/uGup/yWxkDWFpPD2X0ghSfEJ7TifzJOKQVRTZQSwcIF8m8mCIAAAAWAAAAUEsBAh4DFAAJAAgAClJvXc6Y5lIxAAAAPwAAAAkAAAAAAAAAAQAAAKSBAAAAAGhlbGxvLnR4dFBLAQIeAwoACQAAAApSb10XybyYIgAAABYAAAAFAAAAAAAAAAAAAACkgWgAAABiLnR4dFBLBQYAAAAAAgACAGoAAAC9AAAAAAA=",
	"aes128": "UEsDBBQACQBjAApSb10AAAAAAAAAAD8AAAAJACsAaGVsbG8udHh0VVQNAAfEzPlqxMz5asTM+Wp1eAsAAQT1AQAABBQAAAABmQcAAQBBRQEIAEGQcw0E3Ws347HvhsRdqNqQ7xKlvjyoDKtcQ+cqw9RQCqC8UlyIvX/7ilRKWKRw0NDY1yuVAJ6/UlBLBwjOmOZSOQAAAD8AAABQSwECFAMUAAkAYwAKUm9dzpjmUjkAAAA/AAAACQArAAAAAAAAAAAApIEAAAAAaGVsbG8udHh0VVQNAAfEzPlqxMz5asTM+Wp1eAsAAQT1AQAABBQAAAABmQcAAQBBRQEIAFBLBQYAAAAAAQABAGIAAACbAAAAAAA=",
	"aes256": "UEsDBBQACQBjAApSb10AAAAAAAAAAD8AAAAJACsAaGVsbG8udHh0VVQNAAfEzPlqxMz5asTM+Wp1eAsAAQT1AQAABBQAAAABmQcAAQBBRQMIAPVYKpyGAVITthM/zTM/O0EC8uaGW25uitizjNo2o0e07Ahtpup9VpSFOu1vsy8IaI+cn0RxedbXw+7MJF5PJB8rUEsHCM6Y5lJBAAAAPwAAAFBLAwQUAAkAYwAKUm9dAAAAAAAAAAAWAAAABQArAGIudHh0VVQNAAfEzPlqxMz5asTM+Wp1eAsAAQT1AQAABBQAAAABmQcAAQBBRQMIAO/vVmSZeW/WaKaqq4+LqC50CM4G3Pc3kN5ClsfdFY+O673c2cMpyPJUyduSZFcf3B50WKxQSwcIF8m8mDQAAAAWAAAAUEsBAhQDFAAJAGMAClJvXc6Y5lJBAAAAPwAAAAkAKwAAAAAAAAAAAKSBAAAAAGhlbGxvLnR4dFVUDQAHxMz5asTM+WrEzPlqdXgLAAEE9QEAAAQUAAAAAZkHAAEAQUUDCABQSwECFAMUAAkAYwAKUm9dF8m8mDQAAAAWAAAABQArAAAAAAAAAAAApIGjAAAAYi50eHRVVA0AB8TM+WrEzPlqxMz5anV4CwABBPUBAAAEFAAAAAGZBwABAEFFAwgAUEsFBgAAAAACAAIAwAAAADUBAAAAAA==",
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(fixtures[name])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const limit = 1 << 20

func TestKnownArchives(t *testing.T) {
	for _, tc := range []struct {
		name     string
		names    []string
		want     []string
		scheme   string
		password string
	}{
		{"plain", []string{"hello.txt", "dir/b.txt"}, []string{helloText, bText}, "deflate", ""},
		{"bz", []string{"hello.txt", "dir/b.txt"}, []string{helloText, bText}, "bzip2", ""},
		{"crypto", []string{"hello.txt", "b.txt"}, []string{helloText, bText}, "deflate · zipcrypto", "infected"},
		{"aes128", []string{"hello.txt"}, []string{helloText}, "deflate · aes-128", "infected"},
		{"aes256", []string{"hello.txt", "b.txt"}, []string{helloText, bText}, "deflate · aes-256", "infected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fixture(t, tc.name)
			for _, open := range []func([]byte) (*Zip, error){Open, At} {
				z, err := open(data)
				if err != nil {
					t.Fatal(err)
				}
				if z.Start != 0 || z.End != int64(len(data)) || z.NoEnd || len(z.Entries) != len(tc.names) {
					t.Fatalf("extent %#x–%#x of %#x, %d entries, NoEnd %v", z.Start, z.End, len(data), len(z.Entries), z.NoEnd)
				}
				if z.Entries[0].Scheme() != tc.scheme || z.Encrypted() != (tc.password != "") {
					t.Errorf("scheme %q, encrypted %v", z.Entries[0].Scheme(), z.Encrypted())
				}
				for i, e := range z.Entries {
					if e.Name != tc.names[i] || e.Size != int64(len(tc.want[i])) {
						t.Errorf("entry %d: %q, %d bytes", i, e.Name, e.Size)
					}
					var pw []byte
					if tc.password != "" {
						pw = []byte(tc.password)
						if _, err := z.Extract(data, i, nil, limit); !errors.Is(err, ErrNeedPassword) {
							t.Errorf("entry %d with no password: %v", i, err)
						}
						for _, bad := range []string{"", "Infected", "infecte", "malware"} {
							if _, err := z.Extract(data, i, []byte(bad), limit); !errors.Is(err, ErrPassword) {
								t.Errorf("entry %d with %q: %v", i, bad, err)
							}
						}
					}
					got, err := z.Extract(data, i, pw, limit)
					if err != nil || string(got) != tc.want[i] {
						t.Errorf("entry %d: %q, %v", i, got, err)
					}
					if _, err := z.Extract(data, i, pw, int64(len(tc.want[i])-1)); !errors.Is(err, ErrTooLarge) {
						t.Errorf("entry %d over the limit: %v", i, err)
					}
				}
				if tc.password == "" {
					continue
				}
				pw, ok := z.FindPassword(data, [][]byte{[]byte("virus"), []byte("infected"), []byte("x")}, limit)
				if !ok || string(pw) != "infected" {
					t.Errorf("FindPassword: %q %v", pw, ok)
				}
				if _, ok := z.FindPassword(data, [][]byte{[]byte("virus"), nil}, limit); ok {
					t.Error("FindPassword accepted a wrong password")
				}
			}
		})
	}
}

// TestEmbedded: an archive inside another file reads the same whether
// its offsets count from its own start or from the host's, and At finds
// the first of two.
func TestEmbedded(t *testing.T) {
	a, b := fixture(t, "plain"), fixture(t, "crypto")
	pre := bytes.Repeat([]byte{0xcc}, 0x123)
	host := slicesConcat(pre, a, []byte("between"), b, []byte("tail"))
	z, err := At(host[len(pre):])
	if err != nil || z.Start != 0 || z.End != int64(len(a)) || len(z.Entries) != 2 {
		t.Fatalf("At the first archive: %+v, %v", z, err)
	}
	if got, err := z.Extract(host[len(pre):], 0, nil, limit); err != nil || string(got) != helloText {
		t.Errorf("first archive: %q, %v", got, err)
	}
	// Open takes the last archive, wherever it starts.
	z, err = Open(host)
	off := int64(len(pre) + len(a) + len("between"))
	if err != nil || z.Start != off || z.End != off+int64(len(b)) {
		t.Fatalf("Open: %+v, %v", z, err)
	}
	if got, err := z.Extract(host, 1, []byte("infected"), limit); err != nil || string(got) != bText {
		t.Errorf("last archive: %q, %v", got, err)
	}
	// Offsets that count from the host's start (a self-extractor): the
	// directory's offsets are rewritten to absolute ones.
	abs := slicesConcat(pre, a)
	cd := bytes.Index(abs, centralSig)
	for p := cd; p+46 <= len(abs) && bytes.Equal(abs[p:p+4], centralSig); {
		le.PutUint32(abs[p+42:], le.Uint32(abs[p+42:])+uint32(len(pre)))
		p += 46 + int(le.Uint16(abs[p+28:])) + int(le.Uint16(abs[p+30:])) + int(le.Uint16(abs[p+32:]))
	}
	e := bytes.LastIndex(abs, endSig)
	le.PutUint32(abs[e+16:], le.Uint32(abs[e+16:])+uint32(len(pre)))
	for _, data := range [][]byte{abs, abs[len(pre):]} {
		z, err := Open(data)
		if err != nil || len(z.Entries) != 2 {
			t.Fatalf("absolute offsets: %+v, %v", z, err)
		}
		if got, err := z.Extract(data, 1, nil, limit); err != nil || string(got) != bText {
			t.Errorf("absolute offsets: %q, %v", got, err)
		}
	}
	if z, err := At(abs[len(pre):]); err != nil || z.Start != 0 || z.NoEnd {
		t.Errorf("At with absolute offsets: %+v, %v", z, err)
	}
}

// TestNoDirectory: an archive cut before its central directory is read
// from its local headers.
func TestNoDirectory(t *testing.T) {
	data := fixture(t, "plain")
	cut := data[:directory(t, data)]
	z, err := Open(cut)
	if err != nil || !z.NoEnd || len(z.Entries) != 2 || z.End != int64(len(cut)) {
		t.Fatalf("%+v, %v", z, err)
	}
	for i, want := range []string{helloText, bText} {
		if got, err := z.Extract(cut, i, nil, limit); err != nil || string(got) != want {
			t.Errorf("entry %d: %q, %v", i, got, err)
		}
	}
	// Info-ZIP sets the data-descriptor flag but also writes the sizes
	// in the local headers, so its members can be followed.
	enc := fixture(t, "crypto")
	cut = enc[:directory(t, enc)]
	z, err = Open(cut)
	if err != nil || !z.NoEnd || len(z.Entries) != 2 {
		t.Fatalf("crypto from local headers: %+v, %v", z, err)
	}
	if got, err := z.Extract(cut, 1, []byte("infected"), limit); err != nil || string(got) != bText {
		t.Errorf("crypto entry 1: %q, %v", got, err)
	}
	// A streamed, encrypted member (sizes only in the descriptor) cannot
	// be followed: nothing is read.
	aes := fixture(t, "aes256")
	if z, err := Open(aes[:directory(t, aes)]); err == nil {
		t.Errorf("streamed encrypted members were read from local headers: %+v", z)
	}
	for _, junk := range [][]byte{nil, []byte("PK"), []byte("PK\x03\x04"), bytes.Repeat([]byte("PK\x05\x06"), 40)} {
		if z, err := Open(junk); err == nil {
			t.Errorf("Open(%q) = %+v", junk, z)
		}
		if z, err := At(junk); err == nil {
			t.Errorf("At(%q) = %+v", junk, z)
		}
	}
}

// TestDamaged: a flipped byte in a member is a checksum or password
// error, never a wrong answer.
func TestDamaged(t *testing.T) {
	data := bytes.Clone(fixture(t, "plain"))
	z, err := Open(data)
	if err != nil {
		t.Fatal(err)
	}
	data[z.Entries[1].Header+30+int64(len("dir/b.txt"))+3] ^= 0x10
	if out, err := z.Extract(data, 1, nil, limit); err == nil {
		t.Errorf("damaged member extracted: %q", out)
	}
	if _, err := z.Extract(data, 9, nil, limit); !errors.Is(err, ErrEntry) {
		t.Errorf("entry 9: %v", err)
	}
	aes := bytes.Clone(fixture(t, "aes256"))
	z, err = Open(aes)
	if err != nil {
		t.Fatal(err)
	}
	aes[z.Entries[0].Header+30+int64(le.Uint16(aes[z.Entries[0].Header+26:]))+int64(le.Uint16(aes[z.Entries[0].Header+28:]))+20] ^= 1
	if out, err := z.Extract(aes, 0, []byte("infected"), limit); !errors.Is(err, ErrPassword) {
		t.Errorf("damaged AES member: %q, %v", out, err)
	}
}

// directory is where data's central directory starts.
func directory(t *testing.T, data []byte) int {
	t.Helper()
	i := bytes.Index(data, centralSig)
	if i < 0 {
		t.Fatal("no central directory")
	}
	return i
}

func slicesConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func FuzzZip(f *testing.F) {
	for name := range fixtures {
		f.Add(fixture(f, name), []byte("infected"))
	}
	f.Add([]byte("PK\x03\x04"), []byte(nil))
	stripped, _ := gen.CRStrippedZip()
	f.Add(stripped, []byte(nil))
	f.Fuzz(func(t *testing.T, data, password []byte) {
		for _, open := range []func([]byte) (*Zip, error){Open, At} {
			z, err := open(data)
			if err != nil {
				continue
			}
			if z.Start < 0 || z.End > int64(len(data)) || z.Start > z.End || len(z.Entries) == 0 || len(z.Entries) > MaxEntries {
				t.Fatalf("extent %d–%d of %d, %d entries", z.Start, z.End, len(data), len(z.Entries))
			}
			for i := range min(len(z.Entries), 8) {
				out, err := z.Extract(data, i, password, 1<<16)
				if err == nil && len(out) > 1<<16 {
					t.Fatalf("entry %d: %d bytes past the limit", i, len(out))
				}
			}
			z.Accepts(data, password, 1<<16)
		}
	})
}
