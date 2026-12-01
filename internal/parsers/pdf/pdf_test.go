package pdf

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestPDF(t *testing.T) {
	data := gen.PDF()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "pdf", f, data)
	for path, want := range map[string][]string{
		"sb.pdf.version":          {"1.7"},
		"sb.pdf.objects":          {"10"},
		"sb.pdf.streams":          {"3"},
		"sb.pdf.revisions":        {"1"},
		"sb.pdf.uris":             {gen.PDFHidden, gen.PDFURI},
		"sb.pdf.file_names":       {"invoice(1).exe"},
		"sb.pdf.info.producer":    {gen.PDFProducer},
		"sb.pdf.info.title":       {"sbgen"},
		"sb.pdf.id":               {"5b5b0a0b0c0d0e0f5b5b0a0b0c0d0e0f"},
		"sb.pdf.obfuscated_names": {"JavaScript"},
		"sb.pdf.filters":          {"ASCIIHexDecode", "FlateDecode"},
		"sb.pdf.keywords":         {"EmbeddedFile", "EmbeddedFiles", "Filespec", "JS", "JavaScript", "ObjStm", "OpenAction", "URI"},
	} {
		got := parsetest.Feature(f, path)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	// Jump-capable: the URI's span is the string in the file, the one
	// inside the object stream is the stream, the name is the escaped
	// spelling.
	span := func(path, value string) []byte {
		sp := parsetest.Spans(f, path, value)
		if len(sp) == 0 {
			t.Fatalf("%s=%s has no span", path, value)
		}
		return data[sp[0].Offset:sp[0].End()]
	}
	if got := span("sb.pdf.uris", gen.PDFURI); string(got) != "("+gen.PDFURI+")" {
		t.Errorf("URI span holds %q", got)
	}
	if got := span("sb.pdf.obfuscated_names", "JavaScript"); string(got) != "/J#61vaScript" {
		t.Errorf("name span holds %q", got)
	}
	// The tree: ten objects; the script's stream decodes with its recipe,
	// and so does the hex-then-flate embedded file.
	var objs *obj.Part
	for i := range f.Parts {
		if strings.HasPrefix(f.Parts[i].Label, "objects") {
			objs = &f.Parts[i]
		}
	}
	if objs == nil || len(objs.Children) != 10 || objs.Children[4].Label != "obj 5 0" {
		t.Fatalf("objects: %+v", objs)
	}
	for i, o := range objs.Children {
		whole := data[o.Offset:o.End()]
		if !bytes.HasPrefix(whole, []byte(o.Label[4:]+" obj")) || !bytes.HasSuffix(whole, []byte("endobj")) {
			t.Errorf("object %d spans %q", i+1, whole)
		}
	}
	open := func(p obj.Part) string {
		if len(p.Children) != 1 || p.Children[0].Recipe == "" {
			t.Fatalf("%s has no stream recipe: %+v", p.Label, p)
		}
		b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), p.Children[0].Recipe)
		if err != nil {
			t.Fatalf("%s: %v", p.Children[0].Recipe, err)
		}
		return string(b.Data)
	}
	if got := open(objs.Children[4]); got != gen.PDFScriptBody || bytes.Contains(data, []byte(gen.PDFScript)) {
		t.Errorf("script stream decodes to %q", got)
	}
	if got := open(objs.Children[7]); got != "sbgen embedded file marker" {
		t.Errorf("embedded file decodes to %q", got)
	}
	if d := objs.Children[0].Detail; !strings.Contains(d, "Catalog") || !strings.Contains(d, "/OpenAction") {
		t.Errorf("catalog detail %q", d)
	}
	if bytes.Contains(data, []byte(gen.PDFHidden)) {
		t.Error("the fixture's object stream is stored: its URI is readable in the file")
	}
	if sp := parsetest.Spans(f, "sb.pdf.uris", gen.PDFHidden); len(sp) != 1 || sp[0].Range != objs.Children[8].Children[0].Range {
		t.Errorf("the URI inside the object stream is located at %+v, not at the stream", sp)
	}
	// The object stream's objects are rows of their own, under it,
	// located at the stream; each opens decoded.
	stm := objs.Children[8]
	if d := stm.Detail; !strings.Contains(d, "holds 2 objects") || strings.Contains(d, "/URI") {
		t.Errorf("object stream detail %q", d)
	}
	if len(stm.Children) != 3 || stm.Children[1].Label != "obj 20 0" || stm.Children[2].Label != "obj 21 0" {
		t.Fatalf("object stream rows: %+v", stm.Children)
	}
	if r := stm.Children[1]; r.Range != stm.Children[0].Range || !strings.Contains(r.Detail, "inside ObjStm 9") || !strings.Contains(r.Detail, "/URI") {
		t.Errorf("obj 20 row: %+v", r)
	}
	b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), stm.Children[1].Recipe)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(b.Data)), "<< /S /URI /URI ("+gen.PDFHidden+") >>") {
		t.Errorf("obj 20 opens to %q: %v", b.Data, err)
	}
	if sp := parsetest.Spans(f, "sb.pdf.uris", gen.PDFHidden); len(sp) != 1 || sp[0].Label != "URI inside ObjStm 9 (obj 20)" {
		t.Errorf("the URI inside the object stream is labelled %+v", sp)
	}
	// What a reference names is said on the row it names: the script,
	// the open action, the embedded file.
	for i, want := range map[int]string{3: "open action of obj 1", 4: "JavaScript of obj 4", 7: "embedded file of obj 7"} {
		if d := objs.Children[i].Detail; !strings.Contains(d, want) {
			t.Errorf("obj %d detail %q, want %q", i+1, d, want)
		}
	}
	if d := objs.Children[6].Detail; !strings.Contains(d, "invoice(1).exe") {
		t.Errorf("file specification detail %q", d)
	}
	// The script the open action runs is a feature, located at its
	// stream, and the stream row states it.
	if got := parsetest.Feature(f, "sb.pdf.js"); !slices.Equal(got, []string{gen.PDFScriptBody}) {
		t.Errorf("sb.pdf.js = %q", got)
	}
	if st := objs.Children[4].Children[0]; st.Path != "sb.pdf.js" || st.Value != gen.PDFScriptBody {
		t.Errorf("script stream row states %s=%q", st.Path, st.Value)
	}
	if sp := parsetest.Spans(f, "sb.pdf.js", gen.PDFScriptBody); len(sp) != 1 || sp[0].Range != objs.Children[4].Children[0].Range {
		t.Errorf("the script is located at %+v", sp)
	}
	if n := parsetest.Recipes(t, "pdf", f.Parts, func(r string) error { _, err := derive.Parse(r); return err }); n != 5 {
		t.Errorf("%d recipes, want 5", n)
	}
}

// A header behind junk, a second revision and bytes after the last
// %%EOF are each reported.
func TestHeaderOffsetRevisionsOverlay(t *testing.T) {
	pdf := gen.PDF()
	data := slices.Concat([]byte("junk before the header\n"), pdf, pdf[9:], []byte("MZ trailing payload"))
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "pdf-junk", f, data)
	for path, want := range map[string]string{"sb.pdf.header_offset": "23", "sb.pdf.revisions": "2", "sb.pdf.objects": "20", "sb.pdf.overlay.size": "19"} {
		if got := parsetest.Feature(f, path); !slices.Equal(got, []string{want}) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

// A hostile file's cost is linear: 250,000 object headers with one
// endobj at the very end, or none, and streams that never end.
func TestHostileIsLinear(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	for i := 0; b.Len() < 4<<20; i++ {
		b.WriteString("7 0 obj\n<< /Length 5 >>\nstream\nxx\n")
	}
	// With no endstream anywhere each stream is as long as its /Length
	// says, so every object is found; with one at the very end the first
	// stream runs to it, as a reader that repairs a wrong /Length has it.
	for i, data := range [][]byte{b.Bytes(), append(bytes.Clone(b.Bytes()), "endstream endobj"...)} {
		start := time.Now()
		f, _ := Parse(data)
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%d bytes took %v", len(data), d)
		}
		parsetest.Check(t, "hostile", f, data)
		if got := parsetest.Feature(f, "sb.pdf.objects"); len(got) != 1 || i == 0 && len(got[0]) < 6 {
			t.Errorf("objects %q", got)
		}
	}
}

func TestLiteral(t *testing.T) {
	for in, want := range map[string]string{
		`(plain)`:             "plain",
		`(a\(b\)c)`:           "a(b)c",
		`(nested (parens) x)`: "nested (parens) x",
		`(oct\101\102)`:       "octAB",
		"(line\\\ncont)":      "linecont",
		`(open`:               "open tail",
	} {
		got, end := literal([]byte(in+" tail"), 0)
		if string(got) != want || end > len(in)+5 {
			t.Errorf("%q: %q, end %d", in, got, end)
		}
	}
}

func TestMalformed(t *testing.T) {
	n := 0
	for _, v := range gen.MalformedDocuments() {
		if v.Format != "pdf" {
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
		t.Fatal("no malformed pdf fixtures")
	}
}

func FuzzParsePDF(f *testing.F) {
	parsetest.SeedDocuments(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}
