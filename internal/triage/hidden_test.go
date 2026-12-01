package triage

import (
	"strings"
	"testing"

	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/engine/yarax/modschema"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// TestHiddenEvidence is card C-17: each kind of hidden character in the
// file's name and its evidence's text is one row, feature:sb.hidden.char=
// U+XXXX (0xXX for a byte that is not UTF-8), saying where it is and
// what the name reads as; tabs and line ends are not findings; the rules'
// own text is not the sample's.
func TestHiddenEvidence(t *testing.T) {
	var id evidence.BufferID
	id[0] = 1
	st := session.NewStore(id, 4096)
	k1, _ := evidence.FeatureKey("pe.sections.name", ".t\x1b[2J\u009b")
	f1 := evidence.New(k1, "pe", ".t\x1b[2J\u009b")
	f1.Meta = map[string]string{"path": "pe.sections.name"}
	f1.Spans = []evidence.Span{{BufferID: id, Offset: 0x200, Length: 8}}
	k2, _ := evidence.FeatureKey("pe.imports", "k\u2066x.dll!get\u202eproc")
	f2 := evidence.New(k2, "pe", "k\u2066x.dll!get\u202eproc")
	s1 := evidence.New(evidence.StringValueKey("ascii", "line one\r\nline two\tok"), "strings", "line one\r\nline two\tok")
	s2 := evidence.New(evidence.StringValueKey("utf-8", "zw\u200bsp\x07"), "strings", "zw\u200bsp\x07")
	s2.Spans = []evidence.Span{{BufferID: id, Offset: 0x400, Length: 9}}
	yk, _ := evidence.YaraKey("prod", "R")
	y := evidence.New(yk, "prod", "R\u202e") // a rule's text: not scanned
	st.Apply(CodeBatch(id, "t", []evidence.Evidence{f1, f2, s1, s2, y}))

	got := HiddenEvidence(id, HiddenItems("x.exe\u202eexe.txt\x9b", st), st)
	var keys []string
	by := map[string]evidence.Evidence{}
	for _, e := range got {
		keys = append(keys, e.Key)
		by[e.Key] = e
	}
	want := []string{"U+0007", "U+001B", "U+009B", "U+200B", "U+202E", "U+2066", "0x9B"}
	if len(keys) != len(want) {
		t.Fatalf("rows %q", keys)
	}
	for i, w := range want {
		if keys[i] != "feature:sb.hidden.char="+w {
			t.Errorf("row %d: %s, want %s", i, keys[i], w)
		}
	}
	rlo := by["feature:sb.hidden.char=U+202E"]
	if rlo.Meta["in"] != "the file name · pe.imports" || rlo.Meta["reads_as"] != `x.exe\x9btxt.exe` ||
		rlo.Meta["escape"] != `\u202e` || !strings.Contains(rlo.Meta["name"], "RLO") {
		t.Errorf("U+202E: in %q reads %q escape %q name %q", rlo.Meta["in"], rlo.Meta["reads_as"], rlo.Meta["escape"], rlo.Meta["name"])
	}
	esc := by["feature:sb.hidden.char=U+001B"]
	if esc.Meta["in"] != "pe.sections.name" || len(esc.Spans) != 1 || esc.Spans[0].Offset != 0x200 {
		t.Errorf("ESC: %+v %v", esc.Meta, esc.Spans)
	}
	if zw := by["feature:sb.hidden.char=U+200B"]; zw.Meta["in"] != "1 string" || len(zw.Spans) != 1 {
		t.Errorf("ZWSP: %+v %v", zw.Meta, zw.Spans)
	}
	// The Rich header's blobs are bytes, not text: no rows from them.
	blobs := session.NewStore(id, 64)
	var batch []evidence.Evidence
	for _, p := range []string{"pe.rich_signature.raw_data", "pe.rich_signature.clear_data"} {
		bk, _ := evidence.FeatureKey(p, "DanS\x00\x93\x9b\x1a")
		b := evidence.New(bk, "pe", "DanS\x00\x93\x9b\x1a")
		b.Meta = map[string]string{"path": p}
		batch = append(batch, b)
	}
	blobs.Apply(CodeBatch(id, "t", batch))
	if ev := HiddenEvidence(id, HiddenItems("plain.exe", blobs), blobs); len(ev) != 0 {
		t.Errorf("the Rich header's bytes: %d rows", len(ev))
	}
	// Nothing hidden: no rows.
	clean := session.NewStore(id, 1)
	if ev := HiddenEvidence(id, HiddenItems("plain.exe", clean), clean); len(ev) != 0 {
		t.Errorf("a clean file: %v", ev)
	}
}

// TestHiddenUTF16Features: a .NET user string or a resource name is
// UTF-16 text. Its zero bytes are not U+0000 rows (every .NET file had
// one), and an RLO inside it, which the raw bytes hid, is found. A blob
// shown as hex is not scanned.
func TestHiddenUTF16Features(t *testing.T) {
	var id evidence.BufferID
	id[0] = 2
	u16 := modschema.EncodeUTF16
	outs := []yarax.Output{{Module: "dotnet", Tree: yarax.Tree{
		"is_dotnet":     true,
		"user_strings":  []any{u16("Form1"), u16("invoice\xe2\x80\xaefdp.exe")},
		"assembly_refs": []any{yarax.Tree{"name": "mscorlib", "public_key_or_token": []byte{0xb7, 0x00, 0x1b, 0x56}}},
	}}}
	res, err := adapters.BuildFeatures(&evidence.Buffer{ID: id}, outs, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := session.NewStore(id, 64)
	st.Apply(CodeBatch(id, "features", res.Features))
	got := HiddenEvidence(id, HiddenItems("a.exe", st), st)
	if len(got) != 1 || got[0].Key != "feature:sb.hidden.char=U+202E" || got[0].Meta["in"] != "dotnet.user_strings" {
		for _, e := range got {
			t.Logf("%s in %s", e.Key, e.Meta["in"])
		}
		t.Fatalf("%d rows, want the one U+202E in dotnet.user_strings", len(got))
	}
}
