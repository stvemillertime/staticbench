package adapters

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // a certificate's thumbprint is its SHA-1
	"encoding/binary"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/parsers/pe"
)

// maxSigSpans is the most places one signature value is shown at: a
// serial number is in its certificate and in every structure that names
// that certificate.
const maxSigSpans = 8

// signaturePlaces gives what YARA-X reports of a PE's signatures a place
// in the file. No parser of ours reads a
// signature, so these rows had no bytes and a click on one went nowhere,
// while the rows around them jumped.
//
// A value whose own bytes are in the certificate table is shown at them:
// a thumbprint at the certificate it is the SHA-1 of, a serial number
// and a digest where they are written, a signer's program name and URL
// at their text. Every other value (a subject or an issuer as YARA-X
// writes a name out, a date, an algorithm, a count, verified) is read
// from the table but is not a run of its bytes, and is shown at the
// table. A file with no certificate table has nowhere to show: its
// is_signed = false stays file-level.
func (b *featBuilder) signaturePlaces(file *obj.File) {
	var table obj.Range
	for _, r := range file.Regions {
		if r.Kind == "cert" {
			table = r.Range
			break
		}
	}
	if table.Length <= 0 || table.Offset < 0 || table.Offset+table.Length > int64(len(b.data)) {
		return
	}
	blob := b.data[table.Offset : table.Offset+table.Length]
	var certs []pe.Cert
	var thumbs map[string]pe.Cert
	read := false
	span := func(off, n int64, label string) evidence.Span {
		return evidence.Span{BufferID: b.id, Offset: off, Length: n, Label: label}
	}
	// find is every place needle is written in the table.
	find := func(needle []byte, label string) []evidence.Span {
		var out []evidence.Span
		if len(needle) < 4 { // too short to be told from chance
			return nil
		}
		for at := 0; len(out) < maxSigSpans; {
			i := bytes.Index(blob[at:], needle)
			if i < 0 {
				break
			}
			out = append(out, span(table.Offset+int64(at+i), int64(len(needle)), label))
			at += i + len(needle)
		}
		return out
	}
	for i := range b.out {
		e := &b.out[i]
		p := e.Meta["path"]
		if len(e.Spans) != 0 || p != "pe.is_signed" && p != "pe.number_of_signatures" && !strings.HasPrefix(p, "pe.signatures.") {
			continue
		}
		if !read {
			read = true
			certs = pe.Certificates(b.data, table)
			thumbs = make(map[string]pe.Cert, len(certs))
			for _, c := range certs {
				sum := sha1.Sum(b.data[c.Offset : c.Offset+c.Length]) //nolint:gosec // as above
				thumbs[hex.EncodeToString(sum[:])] = c
			}
		}
		var at []evidence.Span
		switch p[strings.LastIndexByte(p, '.')+1:] {
		case "thumbprint":
			if c, ok := thumbs[strings.ToLower(e.Value)]; ok {
				at = append(at, span(c.Offset, c.Length, "certificate"))
			}
		case "serial":
			want, err := hex.DecodeString(strings.ReplaceAll(e.Value, ":", ""))
			if err != nil || len(want) == 0 {
				break
			}
			want = bytes.TrimLeft(want, "\x00")
			for _, c := range certs {
				if got := b.data[c.Serial.Offset : c.Serial.Offset+c.Serial.Length]; bytes.Equal(bytes.TrimLeft(got, "\x00"), want) && len(at) < maxSigSpans {
					at = append(at, span(c.Serial.Offset, c.Serial.Length, "serial number"))
				}
			}
		case "digest", "file_digest":
			if want, err := hex.DecodeString(e.Value); err == nil {
				at = find(want, "digest")
			}
		case "program_name", "more_info":
			if at = find([]byte(e.Value), "text"); len(at) == 0 {
				// A BMPString: UTF-16, big-endian.
				var wide []byte
				for _, u := range utf16.Encode([]rune(e.Value)) {
					wide = binary.BigEndian.AppendUint16(wide, u)
				}
				at = find(wide, "text")
			}
		}
		if len(at) == 0 {
			at = []evidence.Span{span(table.Offset, table.Length, "certificate table")}
		}
		e.Spans = at
	}
}
