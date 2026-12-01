package structure

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// factStore is a store with the features a signed .NET PE gets from
// YARA-X and the similarity hashes (the shapes of a real one's).
func factStore(t *testing.T) *session.Store {
	t.Helper()
	st := session.NewStore(evidence.BufferID{1}, 1<<20)
	feat := func(path, value string, spans ...evidence.Span) evidence.Evidence {
		return evidence.Evidence{Key: "feature:" + path + "=" + value, Kind: evidence.KindFeature, Value: value,
			Meta: map[string]string{"path": path}, Spans: spans}
	}
	sp := func(off, n int64, label string) evidence.Span {
		return evidence.Span{BufferID: evidence.BufferID{1}, Offset: off, Length: n, Label: label}
	}
	imphash := feat("pe.imphash", "f34d5f2d4577ed6d9ceec516c1f5a744", sp(0x200, 40, "import directory"))
	imphash.Meta["sb"] = "sb.pe.imphash"
	st.Apply(bus.EvidenceBatch{Buffer: evidence.BufferID{1}, Engine: "features", Evidence: []evidence.Evidence{
		feat("pe.number_of_sections", "3"),
		feat("pe.version_info", "CompanyName=Alexander Roshal"),
		feat("pe.version_info", "FileVersion=3.71"),
		feat("pe.pdb_path", `C:\Users\dev\buildagent.pdb`),
		feat("pe.signatures.verified", "true"),
		feat("pe.signatures.subject", "/O= Microsoft Corporation/CN=Microsoft Code Signing PCA"),
		feat("pe.signatures.not_after", "1356998399"),
		feat("pe.signatures.certificates.issuer", "/C=US/O=VeriSign, Inc./CN=VeriSign Time Stamping Services CA"),
		feat("pe.signatures.certificates.issuer", "/O= Microsoft Corporation/CN=Microsoft Code Signing PCA"),
		feat("pe.signatures.countersignatures.chain.serial", "79:a2:a5:85"),
		feat("pe.rich_signature.tools.toolid", "259"),
		feat("sb.pe.sections.sha256", "8a6674de", sp(0x1000, 0x200, ".text")),
		feat("sb.pe.authentihash", "5d70d095", sp(0x1f600, 0x1800, "certificate table")),
		feat("sb.dotnet.mvid", "00112233-4455-6677-8899-aabbccddeeff", sp(54252, 16, "MVID")),
		feat("sb.pe.sections.sha256", "094c72b7", sp(0x400, 0x200, ".rsrc")),
		imphash,
	}})
	return st
}

// TestFacts: the engines' facts are branches of their own, each row the
// feature's evidence with its span, version info by name, a signature's
// fields before its sub-branches and its dates as dates, and the hashes
// the file's first, then each section's by offset, named by section.
func TestFacts(t *testing.T) {
	st := factStore(t)
	got := Facts(st.Kind(evidence.KindFeature))
	var labels []string
	for _, n := range got {
		labels = append(labels, n.Label)
	}
	if want := "version info (2)|signatures (6)|rich header (1)|PDB path (1)|hashes (5)"; strings.Join(labels, "|") != want {
		t.Fatalf("branches %q, want %q", strings.Join(labels, "|"), want)
	}
	vi := got[0].Children
	if vi[0].Label != "CompanyName" || vi[0].Cells[0] != "Alexander Roshal" || vi[0].Key != "feature:pe.version_info=CompanyName=Alexander Roshal" {
		t.Errorf("version info row %+v", vi[0])
	}
	var sig []string
	for _, c := range got[1].Children {
		sig = append(sig, c.Label+"="+strings.Join(c.Cells, ","))
	}
	if want := "subject=/O= Microsoft Corporation/CN=Microsoft Code Signing PCA|not_after=2012-12-31 23:59:59 UTC|verified=true|certificates (2)=|countersignatures (1)="; strings.Join(sig, "|") != want {
		t.Errorf("signatures\n got %s\nwant %s", strings.Join(sig, "|"), want)
	}
	if c := got[1].Children[4].Children[0]; c.Label != "chain (1)" || c.Children[0].Label != "serial" {
		t.Errorf("countersignatures: %+v", c)
	}
	if pdb := got[3].Children[0]; pdb.Label != `C:\Users\dev\buildagent.pdb` {
		t.Errorf("PDB row %+v", pdb)
	}
	var hs []string
	for _, c := range got[4].Children {
		hs = append(hs, c.Label)
		if c.Key == "" || c.Len == 0 {
			t.Errorf("hash row %q: key %q span %d", c.Label, c.Key, c.Len)
		}
	}
	if want := "imphash|authentihash|.NET MVID|.rsrc sha256|.text sha256"; strings.Join(hs, "|") != want {
		t.Errorf("hashes %q, want %q", strings.Join(hs, "|"), want)
	}
	if Facts(nil) != nil {
		t.Error("facts of nothing")
	}
}

// The view puts the facts under the format's row, before the features
// branch, as the evidence lands; a branch folded stays folded when more
// arrives, and a fact's row is its evidence for the Inspector.
func TestFactsInTree(t *testing.T) {
	st := session.NewStore(evidence.BufferID{1}, 1<<20)
	root := &Node{Label: "PE32 x86", Open: true, Children: []*Node{
		{Label: "entry", Cells: []string{"0x401000"}},
		{Label: "features (1)", Children: []*Node{{Label: "x"}}},
	}}
	Align(root)
	v := New(func() *session.Store { return st }, false)
	v.SetTree(root, "")
	draw := func() string {
		return ansi.Strip(v.Render(views.Context{W: 80, H: 30, Tokens: theme.Resolve(theme.MonoTheme())}))
	}
	if strings.Contains(draw(), "version info") {
		t.Fatal("facts before any evidence")
	}
	full := factStore(t)
	st.Apply(bus.EvidenceBatch{Buffer: evidence.BufferID{1}, Engine: "features", Evidence: evAll(full)[:3]})
	frame := draw()
	if !strings.Contains(frame, "▾ version info (2)") || strings.Index(frame, "version info") > strings.Index(frame, "features (1)") {
		t.Fatalf("no version info before the features:\n%s", frame)
	}
	if !v.SelectLabel("version info") {
		t.Fatal("no row")
	}
	v.Fold(nil)
	st.Apply(bus.EvidenceBatch{Buffer: evidence.BufferID{1}, Engine: "features", Evidence: evAll(full)[3:]})
	frame = draw()
	if !strings.Contains(frame, "▸ version info (2)") || !strings.Contains(frame, "hashes (5)") || v.CursorLabel() != "version info (2)" {
		t.Fatalf("after more evidence (cursor %q):\n%s", v.CursorLabel(), frame)
	}
	if !v.SelectLabel(".text sha256") {
		t.Fatal("no hash row")
	}
	if k, ok := v.InspectKey(); !ok || k != "feature:sb.pe.sections.sha256=8a6674de" {
		t.Errorf("the hash row's key %q %v", k, ok)
	}
	if off, n, ok := v.CursorSpan(); !ok || off != 0x1000 || n != 0x200 {
		t.Errorf("the hash row's span %#x+%d %v", off, n, ok)
	}
}

func evAll(st *session.Store) []evidence.Evidence {
	var out []evidence.Evidence
	for _, e := range st.Kind(evidence.KindFeature) {
		out = append(out, e.Evidence)
	}
	return out
}

// TestInspectRow: a row that is no evidence gives the Inspector its whole
// text, its cells under their headings; a bare heading gives none, nor
// does a row with evidence.
func TestInspectRow(t *testing.T) {
	st := session.NewStore(evidence.BufferID{1}, 4096)
	st.Apply(bus.EvidenceBatch{Buffer: evidence.BufferID{1}, Engine: "features", Evidence: []evidence.Evidence{
		{Key: "feature:pe.sections.name=.text", Kind: evidence.KindFeature, Value: ".text"}}})
	long := "embedded object · Package (X opens it)" + strings.Repeat(" more", 30)
	root := &Node{Label: "OLE", Open: true, Children: []*Node{
		{Label: "sections (1)", Open: true, Heads: []string{HeadOffset, HeadSize}, Children: []*Node{
			{Label: ".text", Cells: []string{"0x400", "1 KB"}, Key: "feature:pe.sections.name=.text"},
			{Label: "Ole10Native", Cells: []string{"0x600", "2 KB"}, Detail: long, Off: 0x600, Len: 2048, Recipe: "slice(4,100)"},
		}},
	}}
	Align(root)
	v := New(func() *session.Store { return st }, false)
	v.SetTree(root, "")
	if _, ok := v.InspectRow(); ok {
		t.Error("the root's bare label is a row text")
	}
	v.Move(0, 2)
	if _, ok := v.InspectRow(); ok {
		t.Error("a row with evidence is a row text")
	}
	v.Move(0, 1)
	r, ok := v.InspectRow()
	if !ok || r.Title != "Ole10Native" {
		t.Fatalf("%+v %v", r, ok)
	}
	want := []views.RowField{{Label: HeadOffset, Value: "0x600"}, {Label: HeadSize, Value: "2 KB"}, {Label: FieldDetail, Value: long},
		{Label: FieldBytes, Value: "0x600 +2,048"}, {Label: FieldRecipe, Value: "slice(4,100)"}}
	if len(r.Fields) != len(want) {
		t.Fatalf("fields %+v", r.Fields)
	}
	for i := range want {
		if r.Fields[i] != want[i] {
			t.Errorf("field %d %+v, want %+v", i, r.Fields[i], want[i])
		}
	}
}
