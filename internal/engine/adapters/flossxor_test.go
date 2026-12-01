package adapters

import (
	"context"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
)

// A FLOSS-GO whose --help names -xor is run with it; one that does not
// is run as before, and a template keeps its own flags.
func TestFLOSSGoXorFlag(t *testing.T) {
	bin := flosstest.Binary(t)
	t.Setenv("FAKEFLOSS_DIALECT", "go")
	if p := ProbeFLOSS(context.Background(), bin, false); p.Dialect != FLOSSDialectGo || p.Xor {
		t.Errorf("a floss-go with no -xor in its help: %+v", p)
	}
	t.Setenv("FAKEFLOSS_HELP", "USAGE\n  flogg [flags] FILE\n  -only TYPES\n  -xor   Also try every one-byte XOR, add and rotate key on the data.")
	p := ProbeFLOSS(context.Background(), bin, false)
	if p.Dialect != FLOSSDialectGo || !p.Xor {
		t.Fatalf("a flogg with -xor in its help: %+v", p)
	}

	pe := evidence.FormatInfo{Format: format.PE}
	with := flossRun{probe: p}
	a, err := with.args(pe, "p")
	if err != nil || strings.Join(a[len(a)-3:], " ") != "-xor -- p" {
		t.Errorf("args %v, %v", a, err)
	}
	without := flossRun{probe: FLOSSProbe{Dialect: FLOSSDialectGo}}
	if a, _ := without.args(pe, "p"); slices.Contains(a, "-xor") {
		t.Errorf("an older build was given -xor: %v", a)
	}
	// The result cache keeps the two apart.
	if with.config() == (flossRun{probe: FLOSSProbe{Dialect: FLOSSDialectGo, Path: p.Path, Version: p.Version}}).config() {
		t.Error("a run with -xor and one without share a cache key")
	}
	tmpl := flossRun{probe: p, opts: FLOSSOptions{Args: []string{"-j", "-only", "static"}}}
	if a, _ := tmpl.args(pe, "p"); slices.Contains(a, "-xor") {
		t.Errorf("a template was given -xor: %v", a)
	}
	// FLOSS itself has no such flag, whatever its help says.
	if a, _ := (flossRun{probe: FLOSSProbe{Dialect: FLOSSDialectV4, Xor: true}}).args(pe, "p"); slices.Contains(a, "-xor") {
		t.Errorf("FLOSS 4 was given -xor: %v", a)
	}
}

// "flogg".xor_strings become strings of type decoded with a child that
// says a scan found them (evidence.FromScan): a span over the encoded
// bytes for one in the file's data, the function for one in a stack
// string. What is not flogg's vocabulary, or not in the file, is dropped.
func TestFLOSSGoXorStrings(t *testing.T) {
	doc, err := ParseFLOSS([]byte(`{"metadata": {"version": "flogg 0.1.0-dev"},
	 "analysis": {"enable_static_strings": true, "enable_stack_strings": true, "enable_tight_strings": true, "enable_decoded_strings": true},
	 "strings": {"static_strings": [], "stack_strings": [], "tight_strings": [], "decoded_strings": []},
	 "flogg": {"schema_version": 3, "xor_strings": [
	  {"offset": 2048, "length": 23, "method": "xor", "key": 161, "string": "https://a.example.com/x", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 3072, "length": 23, "method": "xor", "key": 161, "string": "https://a.example.com/x", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 512, "length": 22, "method": "add", "key": 5, "string": "C:\\Windows\\cmd.exe", "encoding": "UTF-16LE", "score": 0.8, "source": "data"},
	  {"offset": 3, "length": 12, "method": "rol", "key": 3, "string": "cmd.exe /c x", "encoding": "ASCII", "score": 0.7, "source": "stack_string", "function": 4198400},
	  {"offset": 4090, "length": 23, "method": "xor", "key": 1, "string": "past the end of it", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 100, "length": 9, "method": "rc4", "key": 1, "string": "no method", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 100, "length": 9, "method": "xor", "key": 256, "string": "no such key", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 100, "length": 9, "method": "ror", "key": 8, "string": "no such turn", "encoding": "ASCII", "score": 1, "source": "data"},
	  {"offset": 100, "length": 9, "method": "xor", "key": 7, "string": "no source", "encoding": "ASCII", "score": 1, "source": "heap"}],
	  "recovered_tags": {"xor": [["#url", "<b>"], ["#url"]]}}}`)) // a tag is cut to FLOSS's alphabet
	if err != nil {
		t.Fatal(err)
	}
	buf := memBuf(make([]byte, 4096))
	ev, gaps := flossEvidence(buf, nil, buf.Format, doc, newStringSet(buf.ID, "strx"))
	if len(gaps) != 0 {
		t.Errorf("gaps %v", gaps)
	}
	got := byKey(ev)
	if len(got) != 3 {
		t.Fatalf("%d strings: %v", len(got), ev)
	}
	url := got[evidence.StringValueKey(evidence.EncASCII, "https://a.example.com/x").String()]
	if url.Meta["type"] != "decoded" || len(url.Children) != 2 || !url.Scanned() {
		t.Fatalf("the URL: %+v", url)
	}
	c := url.Children[0]
	if c.Source != "floss" || c.Value != "decoded" || c.Meta["from"] != evidence.FromScan || c.Meta["key"] != "xor 0xa1" || c.Meta["tags"] != "#url #b" || c.Meta["score"] != "1.00" ||
		len(c.Spans) != 1 || c.Spans[0].Offset != 2048 || c.Spans[0].Length != 23 || !strings.HasSuffix(c.Spans[0].Label, evidence.FromData) {
		t.Errorf("its first child: %+v", c)
	}
	if sp, known, ok := url.BuildSpan(); !ok || !known || sp.Offset != 2048 {
		t.Errorf("build span %+v %v %v", sp, known, ok)
	}
	wide := got[evidence.StringValueKey(evidence.EncUTF16LE, `C:\Windows\cmd.exe`).String()]
	if len(wide.Children) != 1 || wide.Children[0].Meta["key"] != "add 0x05" || wide.Meta["encoding"] != evidence.EncUTF16LE {
		t.Errorf("the wide string under add: %+v", wide)
	}
	st := got[evidence.StringValueKey(evidence.EncASCII, "cmd.exe /c x").String()]
	if len(st.Children) != 1 || st.Children[0].Meta["key"] != "rol 3" || st.Children[0].Meta["function"] != "0x401000" || len(st.Children[0].Spans) != 0 || !st.Scanned() {
		t.Errorf("the one in a stack string: %+v", st)
	}
	if n := len(doc.Flogg.XorStrings); n != 9 {
		t.Errorf("%d xor strings read", n)
	}
}
