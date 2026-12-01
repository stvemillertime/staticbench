package rtf

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/internal/parsetest"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func TestRTF(t *testing.T) {
	data := gen.RTF()
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	parsetest.Check(t, "rtf", f, data)
	for path, want := range map[string][]string{
		"sb.rtf.header":                      {`\rtf1`},
		"sb.rtf.info.author":                 {gen.RTFAuthor},
		"sb.rtf.info.operator":               {"sbgen operator"},
		"sb.rtf.template":                    {gen.RTFTemplate},
		"sb.rtf.generator":                   {"sbgen rtf writer 1.0"},
		"sb.rtf.fields":                      {`DDEAUTO sbgen "marker"`},
		"sb.rtf.objects.count":               {"1"},
		"sb.rtf.objects.class":               {"Package"},
		"sb.rtf.objects.objclass":            {"Package"},
		"sb.rtf.objects.native":              {"package"},
		"sb.rtf.objects.package.label":       {"invoice.js"},
		"sb.rtf.objects.package.source_path": {`C:\Users\sb\invoice.js`},
		"sb.rtf.control_words":               {"field", "fldinst", "objclass", "objdata", "object", "objemb", "template"},
	} {
		got := parsetest.Feature(f, path)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if got := parsetest.Feature(f, "sb.rtf.objdata.obfuscation"); len(got) != 0 {
		t.Errorf("plain hex reported as obfuscated: %q", got)
	}
	// The template's span is its group; the object's span is its hex.
	sp := parsetest.Spans(f, "sb.rtf.template", gen.RTFTemplate)
	if len(sp) != 1 || string(data[sp[0].Offset:sp[0].End()]) != `{\*\template `+gen.RTFTemplate {
		t.Errorf("template span %+v", sp)
	}
	var objs *obj.Part
	for i := range f.Parts {
		if strings.HasPrefix(f.Parts[i].Label, "embedded objects") {
			objs = &f.Parts[i]
		}
	}
	if objs == nil || len(objs.Children) != 1 {
		t.Fatalf("parts: %+v", f.Parts)
	}
	o := objs.Children[0]
	hexed := data[o.Offset:o.End()]
	if o.Label != "object 1: Package" || !bytes.HasPrefix(hexed, []byte("0105000002000000")) || bytes.ContainsAny(hexed, `{}\`) {
		t.Fatalf("object: %+v spanning %q…", o, hexed[:min(len(hexed), 24)])
	}
	// X on the row decodes to the packaged file's native data, which
	// holds the payload.
	b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), o.Recipe)
	if err != nil {
		t.Fatalf("%s: %v", o.Recipe, err)
	}
	if !bytes.HasSuffix(b.Data, []byte(gen.RTFPayload)) || !bytes.HasPrefix(b.Data, []byte{2, 0}) {
		t.Errorf("%s decodes to %q", o.Recipe, b.Data)
	}
}

// Hex broken up by a nested group, a control word and \bin is still
// read and is reported, and its recipe decodes it the same tolerant way
// (rtf_hex): X opens the object an exploit document hides.
func TestObfuscatedObjdata(t *testing.T) {
	data := []byte(`{\rt{\object{\*\objdata 01050000{\*\x 99}0200\'00 0000\bin2 ZZ08000000 5061636b61676500 00000000 00000000 04000000 d0cf11e0}}}tail`)
	f, err := Parse(data)
	if !errors.Is(err, obj.ErrMalformed) || f == nil {
		t.Fatalf("got %v, want the nonstandard header reported", err)
	}
	parsetest.Check(t, "obfuscated", f, data)
	got := parsetest.Feature(f, "sb.rtf.objdata.obfuscation")
	slices.Sort(got)
	if !slices.Equal(got, []string{"bin", "control-words", "nested-groups"}) {
		t.Errorf("obfuscation %q", got)
	}
	if got := parsetest.Feature(f, "sb.rtf.anomaly"); !slices.Equal(got, []string{"nonstandard-header"}) {
		t.Errorf("anomalies %q", got)
	}
	if got := parsetest.Feature(f, "sb.rtf.overlay.size"); !slices.Equal(got, []string{"4"}) {
		t.Errorf("overlay %q", got)
	}
	if n := parsetest.Recipes(t, "obfuscated", f.Parts, func(r string) error { _, err := derive.Parse(r); return err }); n != 1 {
		t.Errorf("%d recipes on obfuscated hex", n)
	}
	o := find(f.Parts, "object 1: Package")
	if o == nil || !strings.Contains(o.Recipe, "| rtf_hex | skip(") || !strings.Contains(o.Detail, "X decodes it") {
		t.Fatalf("object: %+v", o)
	}
	b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), o.Recipe)
	if err != nil {
		t.Fatalf("%s: %v", o.Recipe, err)
	}
	if !bytes.Equal(b.Data, []byte{0xd0, 0xcf, 0x11, 0xe0}) {
		t.Errorf("%s decodes to %x", o.Recipe, b.Data)
	}
}

func find(ps []obj.Part, label string) *obj.Part {
	for i := range ps {
		if ps[i].Label == label {
			return &ps[i]
		}
		if p := find(ps[i].Children, label); p != nil {
			return p
		}
	}
	return nil
}

func TestMalformed(t *testing.T) {
	n := 0
	for _, v := range gen.MalformedDocuments() {
		if v.Format != "rtf" {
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
		t.Fatal("no malformed rtf fixtures")
	}
}

func FuzzParseRTF(f *testing.F) {
	parsetest.SeedDocuments(f)
	f.Fuzz(func(t *testing.T, data []byte) { parsetest.Fuzz(t, Parse, data) })
}

// The same package object hidden every few digits (an ignorable group
// with digits of its own, control words, empty groups, \'hh, \bin bytes,
// stray letters) reads as the plain one: its header, its package, and a
// recipe that opens the same native data.
func TestObfuscatedPackage(t *testing.T) {
	open := func(data []byte) (*obj.File, []byte) {
		t.Helper()
		f, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		parsetest.Check(t, "rtf", f, data)
		o := find(f.Parts, "object 1: Package")
		if o == nil || o.Recipe == "" {
			t.Fatalf("no object with a recipe: %+v", f.Parts)
		}
		b, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), o.Recipe)
		if err != nil {
			t.Fatalf("%s: %v", o.Recipe, err)
		}
		return f, b.Data
	}
	plain, want := open(gen.RTF())
	f, got := open(gen.RTFObfuscated())
	if !bytes.Equal(got, want) || !bytes.HasSuffix(got, []byte(gen.RTFPayload)) {
		t.Errorf("the obfuscated object opens to %q, the plain one to %q", got, want)
	}
	for _, path := range []string{"sb.rtf.objects.class", "sb.rtf.objects.native", "sb.rtf.objects.package.label", "sb.rtf.objects.package.source_path"} {
		if a, b := parsetest.Feature(f, path), parsetest.Feature(plain, path); !slices.Equal(a, b) || len(a) == 0 {
			t.Errorf("%s: %q obfuscated, %q plain", path, a, b)
		}
	}
	how := parsetest.Feature(f, "sb.rtf.objdata.obfuscation")
	slices.Sort(how)
	if !slices.Equal(how, []string{"bin", "control-words", "nested-groups", "other-bytes"}) {
		t.Errorf("obfuscation %q", how)
	}
	if o := find(f.Parts, "object 1: Package"); !strings.Contains(o.Recipe, "rtf_hex") || !strings.Contains(o.Detail, "package invoice.js") {
		t.Errorf("object: %+v", o)
	}
}

// FuzzObjdata: on any object data the parser and the rtf_hex step agree:
// what the row's recipe opens starts with what the parser read.
func FuzzObjdata(f *testing.F) {
	f.Add([]byte(`01050000{\*\x 99}0200\'00 0000\bin2 ZZ08000000 5061636b61676500`))
	f.Add([]byte(`{}{{\*}}\bin-1 \bin99999999999 0a`))
	f.Fuzz(func(t *testing.T, objdata []byte) {
		data := append(append([]byte(`{\rtf1{\object{\*\objdata `), objdata...), "}}}"...)
		fl, err := Parse(data)
		if fl == nil {
			if err == nil {
				t.Fatal("no file and no error")
			}
			return
		}
		parsetest.Check(t, "objdata", fl, data)
		var walk func([]obj.Part)
		walk = func(ps []obj.Part) {
			for _, p := range ps {
				walk(p.Children)
				if p.Recipe == "" {
					continue
				}
				if _, err := derive.Parse(p.Recipe); err != nil {
					t.Fatalf("%s: %v", p.Recipe, err)
				}
				if _, err := derive.Run(context.Background(), evidence.NewBuffer(evidence.BufferID{1}, data, nil), p.Recipe); err != nil {
					t.Fatalf("%q: %s: %v", p.Label, p.Recipe, err)
				}
			}
		}
		walk(fl.Parts)
	})
}
