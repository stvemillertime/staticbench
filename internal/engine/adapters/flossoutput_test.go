package adapters

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

// runFLOSS4 runs the adapter over the strings PE with doc as FLOSS 4's
// answer and returns the FLOSS phase's evidence by key, the gaps and the
// adapter.
func runFLOSS4(t *testing.T, doc func(planted []gen.Planted, fn uint64) gen.FLOSS4) (map[string]evidence.Evidence, []*evidence.Gap, *FLOSS, *evidence.Buffer, []gen.Planted) {
	t.Helper()
	data, planted, text, base := stringsPE(t)
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	flosstest.Canned(t, string(gen.FLOSS4JSON(doc(planted, base+text.Addr))))
	t.Setenv("FAKEFLOSS_DIALECT", "v4")
	fl, _ := fakeFLOSS(t, FLOSSOptions{})
	buf := memBuf(data)
	var ev []evidence.Evidence
	var gaps []*evidence.Gap
	err := fl.Run(context.Background(), buf, engine.Hints{Format: buf.Format, Path: path}, func(b engine.Batch) error {
		for _, e := range b.Evidence {
			if e.Source == "floss" {
				ev = append(ev, e)
			}
		}
		if b.Gap != nil {
			gaps = append(gaps, b.Gap)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return byKey(ev), gaps, fl, buf, planted
}

func TestFLOSS4StaticStrings(t *testing.T) {
	got, gaps, fl, buf, planted := runFLOSS4(t, func(p []gen.Planted, fn uint64) gen.FLOSS4 {
		return gen.FLOSS4{Function: fn, PC: fn + 4, Decoder: fn, DecodedAt: fn + 0x10, Deob: true,
			Stack: []string{"stack-delta"}, Decoded: []string{"decoded-gamma"},
			Static: []gen.FLOSS4Static{
				{String: p[0].Value, Offset: p[0].Offset, Tags: []string{"#WinAPI", "#common", "<b>\x1b[31m"}, Section: ".rdata", Structure: "import table"},
				{String: p[6].Value, Offset: p[6].Offset, Encoding: "UTF-16LE", Tags: []string{"#capa"}, Section: ".rdata"},
				// A piece strx does not emit on its own: FLOSS only.
				{String: p[3].Value[4:], Offset: p[3].Offset + 4, Tags: []string{"#code"}, Section: ".rdata"},
				// Not what the file holds there: dropped.
				{String: "not-in-file", Offset: p[0].Offset},
				// Past the end: dropped.
				{String: "far-away", Offset: 1 << 40},
			}}
	})
	for _, g := range gaps {
		t.Errorf("gap %v", g)
	}
	want := func(enc, text string) evidence.Evidence {
		t.Helper()
		e, ok := got[evidence.StringValueKey(enc, text).String()]
		if !ok {
			t.Fatalf("FLOSS evidence %s %q missing", enc, text)
		}
		return e
	}

	// A string strx has: one static child with FLOSS's words, no Meta.
	a := want(evidence.EncASCII, planted[0].Value)
	if a.Meta != nil || len(a.Children) != 1 || len(a.Spans) != 0 {
		t.Fatalf("strx string: %+v", a)
	}
	c := a.Children[0]
	if c.Value != StringStatic || c.Source != "floss" || c.Meta[MetaTags] != "#winapi #common #b31m" ||
		c.Meta[MetaSection] != ".rdata" || c.Meta[MetaStructure] != "import table" ||
		len(c.Spans) != 1 || c.Spans[0].Offset != planted[0].Offset || c.Spans[0].Length != planted[0].Len {
		t.Errorf("static child: %+v", c)
	}
	if w := want(evidence.EncUTF16LE, planted[6].Value); len(w.Children) != 1 || w.Children[0].Meta[MetaTags] != "#capa" || w.Children[0].Spans[0].Length != planted[6].Len {
		t.Errorf("wide static child: %+v", w)
	}

	// A string only FLOSS found: its own Evidence, spanning its bytes.
	only := want(evidence.EncASCII, planted[3].Value[4:])
	if only.Meta["type"] != StringStatic || only.Meta[MetaSource] != "floss" || only.Meta["encoding"] != evidence.EncASCII ||
		len(only.Spans) != 1 || only.Spans[0].Offset != planted[3].Offset+4 || len(only.Children) != 1 || only.Children[0].Meta[MetaTags] != "#code" {
		t.Errorf("FLOSS-only: %+v", only)
	}
	for _, s := range []string{"not-in-file", "far-away"} {
		if _, ok := got[evidence.StringValueKey(evidence.EncASCII, s).String()]; ok {
			t.Errorf("%q was taken", s)
		}
	}
	// The stack and decoded strings are still children.
	if s := want(evidence.EncASCII, "stack-delta"); s.Meta["type"] != StringStack || s.Children[0].Value != StringStack {
		t.Errorf("stack: %+v", s)
	}
	if d := want(evidence.EncASCII, "decoded-gamma"); d.Children[0].Value != StringDecoded {
		t.Errorf("decoded: %+v", d)
	}

	// The run's facts, kept for the Inspector.
	f, ok := fl.Facts(buf.ID)
	if !ok || f.Version != "4.0.0a2" || f.Dialect != FLOSSDialectV4 || f.Static != 5 || f.Stack != 1 || f.Decoded != 1 ||
		!f.Layout || f.Runtime.Total != 1.5 || len(f.Decoders) != 1 || f.Decoders[0].Score != 0.9 || f.Decoders[0].Xrefs != 2 || f.Decoders[0].Offset < 0 {
		t.Errorf("facts: %+v", f)
	}
	if _, ok := fl.Facts(evidence.BufferID{1}); ok {
		t.Error("facts for a buffer FLOSS never saw")
	}
}

func TestFLOSSTags(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"#common", "#winapi"}, "#common #winapi"},
		{[]string{"WinAPI", "#Code-Junk", "##x"}, "#winapi #code-junk #x"},
		{[]string{"#a b", "\x1b[0m", "#", "", "#é"}, "#ab #0m"},
		{[]string{"#common", "#COMMON"}, "#common"},
		{[]string{"#" + strings.Repeat("z", 100)}, "#" + strings.Repeat("z", 31)},
		{[]string{"#1", "#2", "#3", "#4", "#5", "#6", "#7", "#8", "#9"}, "#1 #2 #3 #4 #5 #6 #7 #8"},
	} {
		if got := FLOSSTags(c.in); got != c.want {
			t.Errorf("FLOSSTags(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A static string that carries no section or structure takes them from
// the layout tree; a section is a child of the root or of a Mach-O
// fat-arch wrapper.
func TestFLOSSLayoutFill(t *testing.T) {
	root := &FLOSSLayout{Name: "macho", Children: []*FLOSSLayout{
		{Name: "macho: x86_64", Children: []*FLOSSLayout{
			{Name: "__TEXT", Children: []*FLOSSLayout{
				{Name: "__cstring", Strings: []FLOSSLayoutString{{String: "deep", Offset: 10, Structure: "string table"}}},
			}},
		}},
		{Name: ".rdata", Strings: []FLOSSLayoutString{{String: "top", Offset: 20}}},
		nil,
	}}
	idx := layoutIndex(root)
	if p := idx["10\x00deep"]; p != (layoutPlace{"__TEXT", "string table"}) {
		t.Errorf("deep: %+v", p)
	}
	if p := idx["20\x00top"]; p != (layoutPlace{".rdata", ""}) {
		t.Errorf("top: %+v", p)
	}
	if layoutIndex(nil) != nil {
		t.Error("nil layout")
	}
}

// FLOSS 3.2's document (no tags, sections or layout) still parses, and
// FLOSS 4's xrefs_to may be a float.
func TestParseFLOSSVersions(t *testing.T) {
	d3, err := ParseFLOSS([]byte(flossCase{deob: true}.json()))
	if err != nil || d3.Layout != nil || len(d3.Strings.Static) != 1 || d3.Strings.Static[0].Tags != nil || d3.Metadata.Version != "3.2.0" {
		t.Fatalf("3.2: %v %+v", err, d3)
	}
	d4, err := ParseFLOSS(gen.FLOSS4JSON(gen.FLOSS4{Static: []gen.FLOSS4Static{{String: "abcd", Tags: []string{"#common"}, Section: "header"}}}))
	if err != nil || d4.Layout == nil || d4.Strings.Static[0].Section != "header" || !slices.Equal(d4.Strings.Static[0].Tags, []string{"#common"}) {
		t.Fatalf("4: %v %+v", err, d4)
	}
	if _, err := ParseFLOSS([]byte(`{"analysis":{"functions":{"decoding_function_scores":{"4096":{"score":0.5,"xrefs_to":3.0}}}}}`)); err != nil {
		t.Error(err)
	}
}

func FuzzParseFLOSS(f *testing.F) {
	f.Add([]byte(flossCase{deob: true}.json()))
	f.Add(gen.FLOSS4JSON(gen.FLOSS4{Deob: true, Stack: []string{"abcde"}, Decoded: []string{"xyzzy"},
		Static: []gen.FLOSS4Static{{String: "hello", Offset: 2, Tags: []string{"#winapi"}, Section: ".text", Structure: "import table"}}}))
	f.Add([]byte(`{"layout":{"children":[{"name":"macho: x","children":[{"name":"a","strings":[{"string":"s","offset":-1}]}]}]}}`))
	data := make([]byte, 4096)
	copy(data[2:], "hello")
	buf := memBuf(data)
	static, err := staticStrings(context.Background(), buf)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		doc, err := ParseFLOSS(in)
		if err != nil {
			return
		}
		ev, _ := flossEvidence(buf, nil, buf.Format, doc, static)
		for _, e := range ev {
			for _, sp := range e.Spans {
				if !sp.Valid(buf.Size) {
					t.Fatalf("span %+v", sp)
				}
			}
			for _, c := range e.Children {
				if tags := c.Meta[MetaTags]; strings.Trim(tags, "#abcdefghijklmnopqrstuvwxyz0123456789- ") != "" {
					t.Fatalf("tags %q", tags)
				}
			}
		}
		_ = flossFacts(doc, nil, buf.Size)
	})
}
