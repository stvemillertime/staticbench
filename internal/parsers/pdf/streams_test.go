package pdf

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
)

func deflated(b []byte) []byte {
	var out bytes.Buffer
	w := zlib.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}

// streamsPDF is a PDF whose objects are the given stream objects (a
// dictionary's inside and the stream's bytes), with trailer as the
// trailer dictionary's extra keys.
func streamsPDF(trailer string, streams ...[2]string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i, s := range streams {
		fmt.Fprintf(&b, "%d 0 obj\n<< %s /Length %d >>\nstream\n%s\nendstream\nendobj\n", i+1, s[0], len(s[1]), s[1])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d %s >>\nstartxref\n0\n%%%%EOF\n", len(streams)+1, trailer)
	return b.Bytes()
}

func streamRows(t *testing.T, f *obj.File) []obj.Part {
	t.Helper()
	var rows []obj.Part
	for _, p := range f.Parts {
		if !strings.HasPrefix(p.Label, "objects") {
			continue
		}
		for _, o := range p.Children {
			if len(o.Children) != 1 || o.Children[0].Label != "stream" {
				t.Fatalf("%s has no stream row: %+v", o.Label, o)
			}
			rows = append(rows, o.Children[0])
		}
	}
	return rows
}

// TestStreamRecipes is the part recipes' PDF half:
// a stream row offers a recipe only when it can work, the recipe works
// on streams as real files hold them, and the rows that cannot decode
// say why.
func TestStreamRecipes(t *testing.T) {
	const text = "sbgen: a stream's content, long enough to compress: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	z := deflated([]byte(text))
	hexed := strings.ToUpper(hex.EncodeToString([]byte(text)))
	data := streamsPDF("",
		[2]string{"/Filter /FlateDecode", string(z)},                                                                        // 1: whole
		[2]string{"/Filter /FlateDecode", string(z[:len(z)-1])},                                                             // 2: a checksum byte short
		[2]string{"/Filter /FlateDecode", string(z[:len(z)-4]) + "\x00\x00\x00\x00"},                                        // 3: a wrong checksum
		[2]string{"/Filter [/FlateDecode /ASCIIHexDecode]", string(deflated([]byte(hexed[:60] + "\n" + hexed[60:] + ">")))}, // 4: hex with its end marker
		[2]string{"/Filter /FlateDecode", "iPh4Code\x90\x90\x90\x90\x90\x90\x90\x90"},                                       // 5: not zlib
		[2]string{"/Filter /FlateDecode", string(deflated(nil))},                                                            // 6: empty
		[2]string{"/Filter /FlateDecode", "H"},                                                                              // 7: one byte
		[2]string{"/Filter /ASCIIHexDecode", hexed + ">"},                                                                   // 8: hex alone
	)
	// The stream that is not zlib data is an anomaly, so the parse is
	// reported as malformed and kept.
	f, err := Parse(data)
	if f == nil || !errors.Is(err, obj.ErrMalformed) {
		t.Fatalf("parse: %v", err)
	}
	parsetest.Check(t, "pdf-streams", f, data)
	rows := streamRows(t, f)
	if len(rows) != 8 {
		t.Fatalf("%d stream rows, want 8", len(rows))
	}
	parent := evidence.NewBuffer(evidence.BufferID{1}, data, nil)
	for i, tail := range map[int]string{0: "zlib_lax", 1: "zlib_lax", 2: "zlib_lax", 3: "zlib_lax | hex", 7: "hex"} {
		r := rows[i]
		if !strings.HasSuffix(r.Recipe, " | "+tail) || !strings.Contains(r.Detail, "X decodes it") {
			t.Errorf("stream %d: recipe %q, detail %q; want …| %s", i+1, r.Recipe, r.Detail, tail)
			continue
		}
		b, err := derive.Run(context.Background(), parent, r.Recipe)
		if err != nil {
			t.Errorf("stream %d: %s: %v", i+1, r.Recipe, err)
		} else if string(b.Data) != text {
			t.Errorf("stream %d: %s gives %q", i+1, r.Recipe, b.Data)
		}
	}
	for i, why := range map[int]string{4: "not zlib data", 5: "empty", 6: "too short to be zlib data"} {
		r := rows[i]
		if r.Recipe != "" || !strings.Contains(r.Detail, "("+why+")") || strings.Contains(r.Detail, "X decodes it") {
			t.Errorf("stream %d: recipe %q, detail %q; want no recipe and %q", i+1, r.Recipe, r.Detail, why)
		}
		if r.Anomaly != (i == 4) {
			t.Errorf("stream %d: anomaly %v", i+1, r.Anomaly)
		}
	}
	n := 0
	for _, a := range f.Anomalies {
		if a.Code == "filter-mismatch" {
			n++
			if a.Offset != rows[4].Offset {
				t.Errorf("filter-mismatch at %#x, want the stream at %#x", a.Offset, rows[4].Offset)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d filter-mismatch anomalies, want 1", n)
	}

	// An encrypted file: its streams are ciphertext, and no row offers
	// to inflate them. The cross-reference stream is not encrypted.
	for name, enc := range map[string][]byte{
		"trailer": streamsPDF("/Encrypt 9 0 R", [2]string{"/Filter /FlateDecode", string(z)}, [2]string{"/Filter /FlateDecode", "\x3c\xe0\xb7\xdc\x11\x22\x33\x44"}),
		"xref stream": streamsPDF("", [2]string{"/Filter /FlateDecode", string(z)},
			[2]string{"/Type /XRef /Encrypt 9 0 R /W [1 2 1] /Filter /FlateDecode", string(deflated(make([]byte, 16)))}),
	} {
		f, err := Parse(enc)
		if err != nil {
			t.Fatal(err)
		}
		parsetest.Check(t, "pdf-encrypted", f, enc)
		rows := streamRows(t, f)
		if rows[0].Recipe != "" || !strings.Contains(rows[0].Detail, "(encrypted: /Encrypt, not decoded)") {
			t.Errorf("%s: recipe %q, detail %q", name, rows[0].Recipe, rows[0].Detail)
		}
		if name == "xref stream" && !strings.HasSuffix(rows[1].Recipe, "| zlib_lax") {
			t.Errorf("the cross-reference stream has recipe %q", rows[1].Recipe)
		}
		for _, a := range f.Anomalies {
			if a.Code == "filter-mismatch" {
				t.Errorf("%s: ciphertext reported as %s", name, a.Code)
			}
		}
	}
	// A sprayed document: the anomaly list holds the first few.
	var many [][2]string
	for range 40 {
		many = append(many, [2]string{"/Filter /FlateDecode", "\x90\x90\x90\x90\x90\x90\x90\x90"})
	}
	f, _ = Parse(streamsPDF("", many...))
	n = 0
	for _, a := range f.Anomalies {
		if a.Code == "filter-mismatch" {
			n++
		}
	}
	if n != maxNotZlib {
		t.Errorf("%d filter-mismatch anomalies for 40 streams, want %d", n, maxNotZlib)
	}
}
