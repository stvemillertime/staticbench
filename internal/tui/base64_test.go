package tui

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

// TestDecodeBase64: transform.base64 (g ^) decodes the target span into
// a derived buffer in one step, leaving out the quotes and spaces around
// the text; a span that is not base64 says why on the status line and
// opens no tab.
func TestDecodeBase64(t *testing.T) {
	const plainText = "hello, base64 world: a decoded stage"
	const encoded = "aGVsbG8sIGJhc2U2NCB3b3JsZDogYSBkZWNvZGVkIHN0YWdl"
	quoted := []byte(` "` + encoded + `"  `)
	junk := []byte("not*base64*at*all!!")
	data := gen.PE(gen.PE64, gen.DLL, gen.Seed(9), gen.Section(".rdata", append(append([]byte{}, quoted...), junk...)))
	a := newSampleApp(t, data, 140, 44, nil)
	off := int64(bytes.Index(data, quoted))
	if off < 0 {
		t.Fatal("the quoted text is not in the fixture")
	}
	run := func(id CommandID, args Args) {
		t.Helper()
		a.focus = PanelCenter
		drain(a, a.Run(id, args))
	}

	// The quoted span, quotes and spaces included, decodes to the text.
	run("tab.select", Args{View: 1})
	run("jump.to", Args{Offset: off, Length: int64(len(quoted)), HasOffset: true})
	if ok, why := a.Can("transform.base64", Args{}); !ok {
		t.Fatalf("Can: %q", why)
	}
	a.focus = PanelCenter
	pressDrain(a, "g", "^")
	if a.Tabs() != 2 || !a.isDerived() || string(a.buf.Data) != plainText {
		t.Fatalf("g ^: %d tabs, derived %v, status %q", a.Tabs(), a.isDerived(), a.Status())
	}
	if r := a.buf.Lineage; r == nil || !strings.HasSuffix(r.Recipe, "| base64") {
		t.Errorf("lineage: %+v", r)
	}
	run("tab.close", Args{})

	// Bytes that are not base64: a reason, no tab.
	jo := int64(bytes.Index(data, junk))
	run("jump.to", Args{Offset: jo, Length: int64(len(junk)), HasOffset: true})
	run("transform.base64", Args{})
	if a.Tabs() != 1 || !strings.Contains(a.Status(), "base64") {
		t.Fatalf("junk: %d tabs, status %q", a.Tabs(), a.Status())
	}

	// Reachable from the palette and the bytes, structure and string menus.
	if !slices.ContainsFunc(a.Registry().Palette(), func(e PaletteEntry) bool { return e.Command == "transform.base64" }) {
		t.Error("no palette entry")
	}
	for _, o := range []string{"BYTES", "STRUCTURE", "STRING"} {
		found := false
		for obj, specs := range menuTable {
			if objectHeads[obj] == o {
				found = slices.ContainsFunc(specs, func(s menuSpec) bool { return s.Command == "transform.base64" && s.Key == "g ^" })
			}
		}
		if !found {
			t.Errorf("%s menu has no Decode base64", o)
		}
	}
}

// TestTrimQuoted: the span loses the quotes and whitespace at its ends,
// and never reaches past the data.
func TestTrimQuoted(t *testing.T) {
	data := []byte("x \"QUJD\"\n y")
	if off, n := trimQuoted(data, 1, 8); string(data[off:off+n]) != "QUJD" {
		t.Errorf("trim: %q", data[off:off+n])
	}
	if off, n := trimQuoted(data, 1, 100); string(data[off:off+n]) != "QUJD\"\n y" {
		t.Errorf("past the end: %q", data[off:off+n])
	}
	if _, n := trimQuoted([]byte(`" '`), 0, 3); n != 0 {
		t.Errorf("all quotes: n = %d", n)
	}
}
