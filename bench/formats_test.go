package bench

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// The 2 MB documents of the document parsers' budget: one per document parser,
// each with the structure that parser spends its time on.
func formatDocs() map[string][]byte {
	// OLE: a 2 MB stream in sectors of its own (4,000 FAT entries to
	// follow), beside the macro project and the property set.
	ole := gen.OLE(gen.MSICLSID,
		gen.OLEStream{Path: "WordDocument", Data: gen.Random(2<<20, 51)},
		gen.OLEStream{Path: "Macros/VBA/dir", Data: gen.VBADir("Bench", gen.VBAModule{Name: "Module1", Offset: 0})},
		gen.OLEStream{Path: "Macros/VBA/Module1", Data: gen.OVBA([]byte(gen.VBASource))},
		gen.OLEStream{Path: "\x05SummaryInformation", Data: gen.SummaryInfo(gen.OLEProp{ID: 4, Text: "bench"})})

	// PDF: 12,000 objects, every tenth with a stream and a URI.
	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.7\n")
	blob := hex.EncodeToString(gen.Random(600, 52))
	for i := 1; pdf.Len() < 2<<20; i++ {
		if i%10 == 0 {
			fmt.Fprintf(&pdf, "%d 0 obj\n<< /Type /Annot /A << /S /URI /URI (http://bench.example/%d) >> /Filter /ASCIIHexDecode /Length %d >>\nstream\n%s\nendstream\nendobj\n", i, i, len(blob), blob)
			continue
		}
		fmt.Fprintf(&pdf, "%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n", i, i+1)
	}
	pdf.WriteString("trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n")

	// RTF: one object with 2 MB of hex, and body text around it.
	var rtf bytes.Buffer
	rtf.WriteString(`{\rtf1\ansi{\info{\author bench}}` + "\n")
	for range 2000 {
		rtf.WriteString(`\pard\plain\f0\fs20 bench body text with {\b bold} and {\i italic} runs\par` + "\n")
	}
	rtf.WriteString(`{\object\objemb{\*\objclass Package}{\*\objdata `)
	line := hex.EncodeToString(gen.Random(64, 53)) + "\n"
	for rtf.Len() < 2<<20 {
		rtf.WriteString(line)
	}
	rtf.WriteString("}}}")

	// ZIP: 2,000 stored members of 1 KB, a manifest and a signature
	// block (a JAR, so the manifest and the certificate are read).
	members := []gen.ZipMember{{Name: "META-INF/MANIFEST.MF", Data: []byte("Manifest-Version: 1.0\r\nMain-Class: bench.Main\r\n\r\n")},
		{Name: "META-INF/BENCH.RSA", Data: append([]byte{0x30, 0x80}, gen.Certificate("bench signer")...)}}
	for i := range 2000 {
		members = append(members, gen.ZipMember{Name: fmt.Sprintf("bench/pkg%02d/Class%04d.class", i%40, i), Data: gen.Random(1024, uint64(1000+i)), Store: true})
	}

	// Raw: 2 MB of random bytes around the shellcode fixture (the worst
	// case for the hash scan: every offset is a candidate constant).
	raw := append(gen.Random(1<<20, 54), gen.Shellcode().Data...)
	raw = append(raw, gen.Random(1<<20, 55)...)

	return map[string][]byte{"ole": ole, "pdf": pdf.Bytes(), "rtf": rtf.Bytes(), "zip": gen.Zip("", members...), "raw": raw}
}

// documentOnce is what the features engine does per document: parse,
// then turn the features and regions into evidence.
func documentOnce(data []byte) error {
	f, err := parsers.Document(data)
	if err != nil {
		return err
	}
	f.Evidence(evidence.BufferID{})
	_, err = f.RegionEvidence(evidence.BufferID{}, data)
	return err
}

// TestBudgetParse2MBDocuments: "Format parse (headers, sections,
// imports)" is 200 ms p95; the
// document parsers are held to the same number on 2 MB
// of each format.
func TestBudgetParse2MBDocuments(t *testing.T) {
	budgetTest(t)
	for name, data := range formatDocs() {
		if len(data) < 2<<20 {
			t.Fatalf("%s fixture is %d bytes", name, len(data))
		}
		if err := documentOnce(data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		assertBudget(t, "parse 2 MB "+name+" + evidence", p95(t, 30, func() error { return documentOnce(data) }), 200*time.Millisecond)
	}
}

func BenchmarkParse2MBDocuments(b *testing.B) {
	for name, data := range formatDocs() {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if err := documentOnce(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
