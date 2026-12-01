package tui

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/tui/views"
	"staticbench/testdata/gen"
)

// TestFormatsDoneWhen: generated OLE, PDF, RTF
// and ZIP fixtures (and a raw buffer, sb.raw) open with Structure nodes
// and jump-capable sb.* features, and format.Sniff names them. It runs
// through the App with the real engine pool: the header names the
// format, the Structure view shows the document's own tree, the
// features are Evidence in the tab's store, jump-to on one lands on its
// bytes in Hex, and X on a row whose bytes are encoded opens the decoded
// content as a derived buffer with the recipe recorded. (Each parser's
// fuzz target is in its package: FuzzParseOLE, FuzzParsePDF,
// FuzzParseRTF, FuzzParseZip with FuzzManifest, FuzzParseRaw.)
func TestFormatsDoneWhen(t *testing.T) {
	sc := gen.Shellcode()
	for _, tc := range []struct {
		name, file string
		data       []byte
		format     string
		header     string   // the format in the tab header
		rows       []string // what the Structure view shows
		key        string   // a feature to jump to
		at         []byte   // the bytes its span starts with
		// X on the row that starts with open decodes to something that
		// contains decoded, by a recipe that ends with tail.
		open, tail string
		decoded    []byte
	}{
		{name: "ole", file: "macros.doc", data: gen.OLEMacros(), format: format.OLE, header: "OLE",
			rows: []string{"OLE compound file v3 · word", "Root Entry  root storage", "Macros  storage", "VBA  storage",
				"ThisDocument", "VBA module ThisDocument", `\x05SummaryInformation`, "WordDocument  4 KB"},
			key: "feature:sb.ole.summary.author=sbgen author", at: []byte("sbgen author"),
			open: "ThisDocument", tail: "| skip(1) | lznt1", decoded: []byte(gen.VBASource)},
		{name: "pdf", file: "invoice.pdf", data: gen.PDF(), format: format.PDF, header: "PDF",
			rows: []string{"PDF 1.7", "objects (10)", "obj 1 0  Catalog · /OpenAction", "obj 4 0  open action of obj 1 · Action · /JavaScript · /JS",
				"FlateDecode (X decodes it)", "trailer"},
			key: "feature:sb.pdf.uris=" + gen.PDFURI, at: []byte("(" + gen.PDFURI + ")"),
			open: "obj 5 0", tail: "| zlib_lax", decoded: []byte(gen.PDFScript)},
		{name: "rtf", file: "order.rtf", data: gen.RTF(), format: format.RTF, header: "RTF",
			rows: []string{"RTF", `header  {\rtf1`, "embedded objects (1)", "object 1: Package", "OLE1 embedded", "package invoice.js"},
			key:  "feature:sb.rtf.template=" + gen.RTFTemplate, at: []byte(`{\*\template ` + gen.RTFTemplate),
			open: "object 1", tail: "| hex | skip(32) | take(133)", decoded: []byte(gen.RTFPayload)},
		{name: "zip", file: "tool.jar", data: gen.JAR(), format: format.Zip, header: "zip",
			rows: []string{"ZIP archive · jar", "entries (4)", "META-INF/MANIFEST.MF 149 B → 169 B deflate", "sb/gen/Util.class 128 B → 128 B stored"},
			key:  "feature:sb.zip.entries.name=sb/gen/Util.class", at: []byte("PK\x03\x04"),
			open: "META-INF/MANIFEST.MF", tail: "| unzip(entry=0)", decoded: []byte("Main-Class: " + gen.JARMainClass)},
		{name: "raw", file: "blob.bin", data: sc.Data, format: format.Unknown, header: "data",
			rows: []string{"raw data · mostly", "entropy map", "GetPC sequences (1)", "0x1 call-pop", "API hashes (7)", "ror13-module:kernel32.dll!LoadLibraryA"},
			key:  "feature:sb.raw.getpc=call-pop", at: []byte{0xe8, 0, 0, 0, 0, 0x5d}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := format.Sniff(tc.data).Format; got != tc.format {
				t.Fatalf("format.Sniff names it %q, want %q", got, tc.format)
			}
			h := newCarveHarness(t, tc.file, tc.data, 0, nil, nil)
			a := h.a
			parent := a.sampleTab
			if a.file != nil || parent.doc == nil || parent.doc.Format != tc.format {
				t.Fatalf("file %v, doc %+v", a.file != nil, parent.doc)
			}
			if !frameHas(a, " │ "+tc.header+" │ ") {
				t.Errorf("the header does not name the format %q:\n%s", tc.header, plain(a)[0])
			}
			// The Structure view: the document's own tree.
			p := a.panels[PanelCenter]
			p.Active = slices.Index(p.Views, views.View(a.structView))
			a.focus = PanelCenter
			if tc.open != "" && !a.structView.SelectLabel(tc.open) {
				t.Fatalf("no Structure row starts with %q", tc.open)
			}
			frame := ansi.Strip(a.Render())
			for _, want := range tc.rows {
				if !rowsHave(frame, want) {
					t.Errorf("the Structure view does not show %q:\n%s", want, frame)
				}
			}
			if strings.Contains(frame, "no native parser") {
				t.Error("the Structure view says there is no native parser")
			}
			// The feature is Evidence with a span, and jump-to lands on it.
			e, ok := parent.ev.Key(tc.key)
			if !ok || len(e.Spans) == 0 {
				t.Fatalf("%s: in the store %v, spans %d", tc.key, ok, len(e.Spans))
			}
			drain(a, a.Run("jump.to", Args{Key: tc.key}))
			off := int64(a.hexView.Cursor())
			if off != e.Spans[0].Offset || !bytes.HasPrefix(tc.data[off:], tc.at) {
				t.Errorf("jump-to on %s lands at %#x (span %+v), on %q", tc.key, off, e.Spans[0], tc.data[off:min(int(off)+16, len(tc.data))])
			}
			if tc.open == "" {
				// A raw buffer has no object-file parse, so A still reads
				// it as code.
				if ok, why := a.Can("dis.arch", Args{}); !ok {
					t.Errorf("A is refused on a raw buffer: %s", why)
				}
				return
			}
			// X on the encoded row opens it decoded.
			p.Active = slices.Index(p.Views, views.View(a.structView))
			a.focus = PanelCenter
			a.structView.SelectLabel(tc.open)
			if tc.name == "pdf" { // the stream is the object's child row
				pressRun(a, "j")
			}
			pressRun(a, "X")
			h.settle()
			if a.Tabs() != 2 || !a.isDerived() {
				t.Fatalf("X on %q: %d tabs, status %q", tc.open, a.Tabs(), a.Status())
			}
			d := a.sampleTab
			if !strings.HasSuffix(d.buf.Lineage.Recipe, tc.tail) || !bytes.Contains(d.buf.Data, tc.decoded) || d.buf.Parent.BufferID != parent.buf.ID {
				t.Errorf("recipe %q (want …%q) gives %q", d.buf.Lineage.Recipe, tc.tail, d.buf.Data[:min(len(d.buf.Data), 80)])
			}
			if bytes.Contains(tc.data, tc.decoded) {
				t.Error("the decoded content is readable in the file: the row needed no recipe")
			}
		})
	}
}

// TestLNKOpens: a shortcut opens with its own tree in
// Structures (no "no native parser"), the padded command line readable
// on its row, jump-to on the arguments lands on their bytes, and the
// carver lists the overlay as a region with the PE in it found.
func TestLNKOpens(t *testing.T) {
	data, peAt := gen.LNKDropper()
	h := newCarveHarness(t, "invoice.pdf.lnk", data, 0, nil, nil)
	a := h.a
	parent := a.sampleTab
	if a.file != nil || parent.doc == nil || parent.doc.Format != format.LNK {
		t.Fatalf("file %v, doc %+v", a.file != nil, parent.doc)
	}
	p := a.panels[PanelCenter]
	p.Active = slices.Index(p.Views, views.View(a.structView))
	a.focus = PanelCenter
	if !frameHas(a, " │ LNK │ ") {
		t.Errorf("the header does not name the format:\n%s", plain(a)[0])
	}
	frame := ansi.Strip(a.Render())
	for _, want := range []string{"Windows shortcut (LNK)", "strings (3)", "300 leading padding characters (0x1c ×300) · /c powershell", "overlay", "decoy-icon"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the Structure view does not show %q:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "no native parser") {
		t.Error("the Structure view says there is no native parser")
	}
	k, _ := evidence.FeatureKey("lnk.cmd_line_args", strings.Repeat("\x1c", 300)+gen.LNKArgsPayload)
	e, ok := parent.ev.Key(k.String())
	if !ok || len(e.Spans) == 0 {
		t.Fatalf("%s: in the store %v", k, ok)
	}
	drain(a, a.Run("jump.to", Args{Key: k.String()}))
	if off := int64(a.hexView.Cursor()); off != e.Spans[0].Offset || data[off] != 0x1c {
		t.Errorf("jump-to lands at %#x, span %+v", off, e.Spans[0])
	}
	var region, pe bool
	for _, o := range parent.cv.res.Objects {
		region = region || o.Region == "overlay"
		pe = pe || o.Offset == int64(peAt) && o.Format.Format == format.PE
	}
	if !region || !pe {
		t.Errorf("carved: overlay %v, PE at %#x %v", region, peAt, pe)
	}
}
