package structure

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/testdata/gen"
)

func walk(n *Node, fn func(*Node)) {
	fn(n)
	for _, c := range n.Children {
		walk(c, fn)
	}
}

// Every wellformed fixture builds a tree with no anomaly marker, spans
// inside the file, and keys on its sections; every malformed one with a
// partial File builds a tree whose anomalies are marked "△".
func TestBuildFixtures(t *testing.T) {
	for _, v := range gen.Wellformed() {
		f, err := parsers.Parse(v.Data)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		root, err := Build(f, v.Data, nil)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		keyed := 0
		walk(root, func(n *Node) {
			if n.Anomaly {
				t.Errorf("%s: %q marked as an anomaly", v.Name, n.Label)
			}
			if n.Len > 0 && (n.Off < 0 || n.Off+n.Len > int64(len(v.Data))) {
				t.Errorf("%s: %q span %#x+%d outside the file", v.Name, n.Label, n.Off, n.Len)
			}
			if n.Key != "" {
				keyed++
			}
		})
		if keyed == 0 {
			t.Errorf("%s: no node has an evidence key", v.Name)
		}
	}
	marked := 0
	for _, v := range gen.Malformed() {
		f, _ := parsers.Parse(v.Data)
		if f == nil {
			continue
		}
		root, err := Build(f, v.Data, nil)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if !root.Anomaly {
			t.Errorf("%s: root not marked", v.Name)
		}
		var an *Node
		for _, c := range root.Children {
			if strings.HasPrefix(c.Label, "anomalies") {
				an = c
			}
		}
		if an == nil || len(an.Children) != len(f.Anomalies) {
			t.Errorf("%s: anomalies branch %+v", v.Name, an)
			continue
		}
		marked++
	}
	if marked == 0 {
		t.Error("no malformed fixture produced a partial tree")
	}
}

// The view draws "△" for anomalies and folds with Space semantics.
// Every document fixture builds a tree from its Parts: the parser's
// title at the root, spans inside the file, a key on each row that
// states a feature, and the recipe of each row whose bytes are encoded.
func TestBuildDocuments(t *testing.T) {
	for _, v := range gen.Documents() {
		f, err := parsers.Document(v.Data)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		root, err := Build(f, v.Data, nil)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if root.Label != f.Title || len(root.Children) < 2 {
			t.Errorf("%s: root %q with %d children", v.Name, root.Label, len(root.Children))
		}
		keyed, recipes := 0, 0
		walk(root, func(n *Node) {
			if n.Anomaly {
				t.Errorf("%s: %q marked as an anomaly", v.Name, n.Label)
			}
			if n.Len < 0 || n.Off < 0 || n.Off+n.Len > int64(len(v.Data)) {
				t.Errorf("%s: %q spans [%d,+%d) of %d", v.Name, n.Label, n.Off, n.Len, len(v.Data))
			}
			if n.Key != "" {
				keyed++
			}
			if n.Recipe != "" {
				recipes++
			}
		})
		if keyed == 0 {
			t.Errorf("%s: no row has an evidence key", v.Name)
		}
		switch v.Name {
		case "ole-macros", "pdf", "rtf", "zip", "jar", "apk", "docx":
			if recipes == 0 {
				t.Errorf("%s: no row has a recipe", v.Name)
			}
		}
	}
	// A malformed document's partial tree marks its anomalies.
	for _, v := range gen.MalformedDocuments() {
		f, _ := parsers.Document(v.Data)
		if f == nil || len(f.Anomalies) == 0 {
			continue
		}
		root, err := Build(f, v.Data, nil)
		if err != nil || !root.Anomaly {
			t.Errorf("%s: %v, root anomaly %v", v.Name, err, root != nil && root.Anomaly)
		}
	}
}

func TestViewRendersAnomalies(t *testing.T) {
	v := gen.Malformed()[0]
	f, _ := parsers.Parse(v.Data)
	if f == nil {
		t.Skip("first malformed variant has no partial file")
	}
	root, err := Build(f, v.Data, nil)
	if err != nil {
		t.Fatal(err)
	}
	sv := New(func() *session.Store { return nil }, false)
	sv.SetTree(root, "")
	out := sv.Render(views.Context{W: 80, H: 40, Tokens: theme.Resolve(theme.MonoTheme())})
	if !strings.Contains(out, AnomalyMark) || !strings.Contains(out, "anomalies (") {
		t.Errorf("no anomaly marker:\n%s", out)
	}
	n := sv.Rows()
	sv.Top()
	if !sv.Fold(nil) || sv.Rows() != 1 {
		t.Errorf("folding the root: %d rows", sv.Rows())
	}
	sv.Fold(nil)
	if sv.Rows() != n {
		t.Errorf("unfold: %d rows, want %d", sv.Rows(), n)
	}
}

// The carved branch: it is the root's last child, or the
// whole view when there is no parse; a carved row is its own object,
// shows its note at the right edge, and keeps the cursor and its fold
// when the branch is replaced.
func TestCarvedBranch(t *testing.T) {
	carved := func(pw string) *Node {
		return &Node{Label: "carved (2)", Open: true, Heads: []string{HeadOffset, HeadSize}, Right: []bool{true, true}, Children: []*Node{
			{Label: "PE32 x86", Cells: []string{"0x400", "2 KB"}, Off: 0x400, Len: 0x800, Ref: 1, Note: "in the corpus", Hot: true},
			{Label: "ZIP archive", Cells: []string{"0x1000", "1 KB"}, Detail: pw, Off: 0x1000, Len: 0x400, Ref: 2, Open: true, Children: []*Node{
				{Label: "a.exe", Off: 0x1000, Len: 0x100, Ref: 3},
			}},
		}}
	}
	draw := func(v *View) string {
		return ansi.Strip(v.Render(views.Context{W: 90, H: 12, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}))
	}
	// No parse: the message moves to the header and the rows are there.
	v := New(func() *session.Store { return nil }, true)
	v.SetTree(nil, "no native parser for zip")
	if out := draw(v); !strings.Contains(out, "no native parser for zip") || v.Rows() != 0 {
		t.Fatalf("no tree:\n%s", out)
	}
	v.SetCarved(carved(""))
	out := draw(v)
	// The carved branch is the last of "Found in the bytes" (card C-21).
	for _, want := range []string{"no native parser for zip · found in the bytes", "▾ Found in the bytes (2)", "▾ carved (2)", "PE32 x86      0x400  2 KB", "▾ ZIP archive  0x1000  1 KB", "in the corpus", "▾ ZIP archive", "a.exe"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if v.Rows() != 5 || v.Carved() != 2 {
		t.Errorf("%d rows, %d carved", v.Rows(), v.Carved())
	}
	if v.CursorObject() != views.ObjFold { // the found branch's header
		t.Errorf("header object %v", v.CursorObject())
	}
	if !v.SelectCarved(3) {
		t.Fatal("SelectCarved(3)")
	}
	if ref, ok := v.CursorCarved(); !ok || ref != 3 || v.CursorObject() != views.ObjCarved {
		t.Errorf("cursor: ref %d %v, object %v", ref, ok, v.CursorObject())
	}
	if off, n, ok := v.CursorSpan(); !ok || off != 0x1000 || n != 0x100 {
		t.Errorf("member span %#x+%#x %v", off, n, ok)
	}
	// Fold the archive, replace the branch: the fold and the cursor stay.
	v.SelectCarved(2)
	if !v.Fold(nil) || v.Rows() != 4 {
		t.Fatalf("fold: %d rows", v.Rows())
	}
	v.SetCarved(carved(" · password \"x\""))
	if ref, _ := v.CursorCarved(); ref != 2 || v.Rows() != 4 || !strings.Contains(draw(v), `password "x"`) {
		t.Errorf("after replacing: ref %d, %d rows:\n%s", ref, v.Rows(), draw(v))
	}
	// With a tree, the branch is the root's last child, and goes when
	// the carver finds nothing.
	f, err := parsers.Parse(gen.Wellformed()[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := Build(f, gen.Wellformed()[0].Data, nil)
	if err != nil {
		t.Fatal(err)
	}
	v.SetTree(root, "")
	before := v.Rows()
	if !v.SelectCarved(1) || v.flat[v.nav.Cur].depth != 3 || v.flat[len(v.flat)-1].n.Ref == 0 {
		t.Errorf("the branch is not the root's last child (%d rows)", before)
	}
	v.SetCarved(nil)
	if v.Rows() != before-4 || v.Carved() != 0 {
		t.Errorf("%d rows after removing the branch, %d before", v.Rows(), before)
	}
	if _, ok := v.CursorCarved(); ok {
		t.Error("a carved row is still under the cursor")
	}
}

// Align gives the rows under one parent one label column and one column
// a cell: as wide as the widest of them, the headings counted, a long
// label capped, and the first column clear of the parent's own label.
func TestAlign(t *testing.T) {
	long := strings.Repeat("x", 50)
	n := &Node{Label: "sections (3)", Heads: []string{HeadPerm, HeadEntropy, HeadOffset, HeadSize}, Children: []*Node{
		{Label: ".text", Cells: []string{"r-x", "6.1", "0x400", "12 KB"}},
		{Label: ".rdata", Cells: []string{"r--", "4.9", "0x123400", "512 B"}},
		{Label: ".bss", Cells: []string{"rw-"}, Detail: "no file bytes"},
	}}
	Align(n)
	if n.labelN != 6 || n.labelW != 10 { // ".rdata"; "sections (3)" less the two cells its rows are further in
		t.Errorf("label column %d (%d with the headings)", n.labelN, n.labelW)
	}
	if got, want := n.colN, []int{3, 3, 8, 5}; !slices.Equal(got, want) {
		t.Errorf("columns %v, want %v", got, want)
	}
	if got, want := n.colW, []int{4, 7, 8, 5}; !slices.Equal(got, want) {
		t.Errorf("columns with the headings %v, want %v", got, want)
	}
	// 4 + 2 + 10 and four columns two apart: 48 cells in full.
	if _, _, gap, full := n.table(2, 48); !full || gap != "  " {
		t.Errorf("48 cells: full %v, gap %q", full, gap)
	}
	if lw, cw, gap, full := n.table(2, 47); full || gap != " " || lw != 6 || !slices.Equal(cw, n.colN) {
		t.Errorf("47 cells: full %v, gap %q, label %d, columns %v", full, gap, lw, cw)
	}
	// A label over the cap does not widen the column, and a row with
	// nothing after its label does not count.
	g := &Node{Label: "g", Children: []*Node{{Label: long, Detail: "d"}, {Label: "ab", Detail: "d"}, {Label: "longer, and alone"}}}
	Align(g)
	if g.labelW != maxLabelW {
		t.Errorf("capped label column %d", g.labelW)
	}
	g.Children = g.Children[1:]
	Align(g)
	if g.labelW != 2 {
		t.Errorf("label column %d, want 2", g.labelW)
	}
	Align(nil)
}

// The rows of a group are a table: every cell of a column starts (or,
// for a number, ends) at the same cell on every row, under its heading,
// and the corpus counts at the right edge are two columns. A panel too
// narrow for the table keeps the columns, closer, with no headings, and
// drops whole cells from the right before it cuts a label.
func TestStructureColumns(t *testing.T) {
	st := session.NewStore(evidence.BufferID{1}, 4096)
	res := map[string]evidence.Prevalence{
		"feature:pe.sections.name=.text":  {MalFiles: 1200, MalTotal: 50000, GoodTotal: 50000},
		"feature:pe.sections.name=.rdata": {MalFiles: 9, GoodFiles: 412, MalTotal: 50000, GoodTotal: 50000},
	}
	batch := bus.EvidenceBatch{Buffer: evidence.BufferID{1}, Engine: "features"}
	var keys []string
	for k := range res {
		batch.Evidence = append(batch.Evidence, evidence.Evidence{Key: k, Kind: evidence.KindFeature})
		keys = append(keys, k)
	}
	st.Apply(batch)
	st.ApplyPrevalence(bus.PrevalenceBatch{Keys: keys, Results: res})
	root := &Node{Label: "PE32+ x86_64", Open: true, Children: []*Node{
		{Label: "entry", Cells: []string{"0x180001000"}, Detail: "file offset 0x400"},
		{Label: "image base", Cells: []string{"0x180000000"}},
		{Label: "sections (3)", Open: true, Heads: []string{HeadPerm, HeadEntropy, HeadOffset, HeadSize}, Right: []bool{false, true, true, true}, Children: []*Node{
			{Label: ".text", Cells: []string{"r-x", "6.1", "0x400", "12 KB"}, Key: "feature:pe.sections.name=.text"},
			{Label: ".rdata", Cells: []string{"r--", "4.9", "0x3400", "512 B"}, Key: "feature:pe.sections.name=.rdata", Anomaly: true},
			{Label: ".bss", Cells: []string{"rw-"}, Detail: "no file bytes"},
		}},
	}}
	Align(root)
	v := New(func() *session.Store { return st }, true)
	v.SetTree(root, "")
	v.Move(0, 1) // off the rows compared, so none is the cursor's
	draw := func(w int) []string {
		return strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: 12, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true})), "\n")
	}
	want := []string{
		"native parsers + module features                                mal/good",
		"▾ PE32+ x86_64                                                          ",
		"    entry       0x180001000  file offset 0x400                          ",
		"    image base  0x180000000                                             ",
		"  ▾ sections (3)  perm  entropy  offset   size                          ",
		"      .text       r-x       6.1   0x400  12 KB              ! 1.2km   0g",
		"      .rdata      r--       4.9  0x3400  512 B             △     9m 412g",
		"      .bss        rw-  no file bytes                                    ",
	}
	got := draw(72)
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("72 cells, row %d:\n got %q\nwant %q\nall:\n%s", i, got[min(i, len(got)-1)], w, strings.Join(got, "\n"))
		}
	}
	// 40 cells: the table does not fit beside the counts. The right edge
	// is 14 cells (gap, mark, space, "1.2km", space, " 412g"), so 26 are
	// left: the offset column (a space and 6 cells after the 20 used)
	// is one too many and is dropped whole.
	want = []string{
		"native parsers + module featur… mal/good",
		"▾ PE32+ x86_64                          ",
		"    entry      0x180001000  file offset…",
		"    image base 0x180000000              ",
		"  ▾ sections (3)                        ",
		"      .text  r-x 6.1        ! 1.2km   0g",
		"      .rdata r-- 4.9       △     9m 412g",
		"      .bss   rw-  no file bytes         ",
	}
	got = draw(40)
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("40 cells, row %d:\n got %q\nwant %q\nall:\n%s", i, got[min(i, len(got)-1)], w, strings.Join(got, "\n"))
		}
	}
}

var update = flag.Bool("update", false, "rewrite the golden trees in testdata/")

// fatFixture is a universal binary whose two slices load the same dylib
// with different imports.
func fatFixture() []byte {
	return gen.Fat(
		gen.MachO(gen.X86_64, gen.Section(".cstring", []byte("sbgen fat x86_64\x00")), gen.Symbols("_sb_main"),
			gen.Imports("/usr/lib/libSystem.B.dylib", "_malloc", "_free"), gen.Needed("/usr/lib/libobjc.A.dylib")),
		gen.MachO(gen.ARM64, gen.Symbols("_sb_arm"), gen.Imports("/usr/lib/libSystem.B.dylib", "_malloc")))
}

// A universal binary's tree is a branch per slice (arch, offset, size)
// holding the tree a thin Mach-O of that arch gets, at offsets in the
// fat file; the root keeps the fat header, its own features and the
// anomalies.
func TestFatMachO(t *testing.T) {
	data := fatFixture()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := Build(f, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, c := range root.Children {
		labels = append(labels, c.Label)
	}
	if want := []string{"fat header", "slice x86_64", "slice arm64", "features (2)"}; !slices.Equal(labels, want) {
		t.Fatalf("root rows %q, want %q", labels, want)
	}
	fns := map[string]string{"x86_64": "imports (2 libs, 2 fns)", "arm64": "imports (1 libs, 1 fns)"}
	for i, sl := range f.Slices {
		n := root.Children[1+i]
		r := sl.SliceRange
		if n.Off != r.Offset || n.Len != r.Length || n.Region == "" || !n.Open || n.Cells[0] != fmt.Sprintf("%#x", r.Offset) {
			t.Errorf("slice %d row %+v, range %+v", i, n, r)
		}
		got := map[string]*Node{}
		for _, c := range n.Children {
			got[strings.Fields(c.Label)[0]] = c
		}
		for _, want := range []string{"entry", "Mach-O", "sections", "imports", "exports", "features"} { // Mach-O: its header and load commands
			if got[want] == nil {
				t.Errorf("slice %s has no %s row", sl.Arch, want)
			}
		}
		if imp := got["imports"]; imp != nil && imp.Label != fns[sl.Arch] {
			t.Errorf("slice %s: %q, want %q", sl.Arch, imp.Label, fns[sl.Arch])
		}
		if secs := got["sections"]; secs != nil {
			for _, s := range secs.Children {
				if s.Off < r.Offset || s.Off+s.Len > r.End() || s.Region == "" || len(s.Cells) != 4 {
					t.Errorf("slice %s: section %q at %#x+%d, cells %q, region %q", sl.Arch, s.Label, s.Off, s.Len, s.Cells, s.Region)
				}
			}
		}
		if e := got["entry"]; e != nil && (e.Off != sl.EntryOffset || e.Key == "") {
			t.Errorf("slice %s: entry %+v, want offset %#x and a key", sl.Arch, e, sl.EntryOffset)
		}
		walk(n, func(m *Node) {
			if m.Len > 0 && (m.Off < r.Offset || m.Off+m.Len > r.End()) {
				t.Errorf("slice %s: %q at %#x+%d is outside it", sl.Arch, m.Label, m.Off, m.Len)
			}
		})
	}
	if len(f.Libraries) != 2 {
		t.Errorf("fat libraries %q, want each once", f.Libraries)
	}

	v := New(func() *session.Store { return nil }, false)
	v.SetTree(root, "")
	frame := ansi.Strip(v.Render(views.Context{W: 110, H: v.Rows() + 1, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}))
	var b strings.Builder
	for l := range strings.SplitSeq(frame, "\n") {
		b.WriteString(strings.TrimRight(l, " ") + "\n")
	}
	path := filepath.Join("testdata", "fat_macho.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if b.String() != string(want) {
		t.Errorf("%s differs (rerun with -update if intended):\n--- got\n%s--- want\n%s", path, b.String(), want)
	}
}

// FuzzBuildFat builds the tree of mutated universal binaries: no panic,
// and every row's span inside the file.
func FuzzBuildFat(f *testing.F) {
	f.Add(fatFixture())
	for _, v := range append(gen.Wellformed(), gen.Malformed()...) {
		if v.Format == "macho-fat" {
			f.Add(v.Data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pf, _ := parsers.Parse(data)
		if pf == nil {
			return
		}
		root, err := Build(pf, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		walk(root, func(n *Node) {
			if n.Len > 0 && (n.Off < 0 || n.Off+n.Len > int64(len(data))) {
				t.Fatalf("%q span %#x+%d outside %d bytes", n.Label, n.Off, n.Len, len(data))
			}
		})
	})
}

// A shortcut's tree: the header, the strings with the
// padded command line counted and readable, the extra data blocks, the
// overlay with the payload, and the anomalies a dropper has. The
// goldens are the dropper and the every-block fixture as the view draws
// them.
func TestLNKTree(t *testing.T) {
	drop, _ := gen.LNKDropper()
	for name, data := range map[string][]byte{"lnk_dropper": drop, "lnk_full": gen.LNKFull()} {
		t.Run(name, func(t *testing.T) {
			f, _ := parsers.Document(data)
			if f == nil {
				t.Fatal("not parsed")
			}
			root, err := Build(f, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			v := New(func() *session.Store { return nil }, false)
			v.SetTree(root, "")
			frame := ansi.Strip(v.Render(views.Context{W: 120, H: v.Rows() + 1, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}))
			var b strings.Builder
			for l := range strings.SplitSeq(frame, "\n") {
				b.WriteString(strings.TrimRight(l, " ") + "\n")
			}
			if name == "lnk_dropper" {
				var overlay *Node
				walk(root, func(n *Node) {
					if n.Label == "overlay" {
						overlay = n
					}
				})
				if overlay == nil || overlay.Region == "" || overlay.Off+overlay.Len != int64(len(data)) {
					t.Fatalf("overlay row %+v", overlay)
				}
				if !strings.Contains(b.String(), "300 leading padding characters (0x1c ×300) · "+gen.LNKArgsPayload) {
					t.Errorf("the arguments row is not readable:\n%s", b.String())
				}
			}
			path := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -update to create it)", err)
			}
			if b.String() != string(want) {
				t.Errorf("%s differs (rerun with -update if intended):\n--- got\n%s--- want\n%s", path, b.String(), want)
			}
		})
	}
}

// A .NET assembly's tree has a .NET branch: the CLR header, the metadata
// root and streams, the tables, the assembly, its references, P/Invoke
// imports, types with their methods (each row its IL), resources (each
// with a recipe) and user strings, every row at its bytes and the rows
// that state a fact keyed by YARA-X's path.
func TestDotNet(t *testing.T) {
	data, info := gen.Assembly(gen.DotNetAssembly())
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	root, err := Build(f, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	var net *Node
	for _, c := range root.Children {
		if c.Label == ".NET" {
			net = c
		}
	}
	if net == nil {
		t.Fatal("no .NET branch")
	}
	rows := map[string]*Node{}
	walk(net, func(n *Node) { rows[n.Label] = n })
	if m := rows["Main"]; m == nil || m.Off != info.Bodies["Program.Main"]+1 || m.Len != 7 || m.Key != "feature:dotnet.classes.methods.name=Main" {
		t.Errorf("Main: %+v (body at %#x)", m, info.Bodies["Program.Main"])
	}
	if m := rows["Run"]; m == nil || m.Off != info.Bodies["Program.Run"]+12 || m.Cells[0] != "fat" {
		t.Errorf("Run: %+v", m)
	}
	if r := rows["Sb.Gen.payload.bin"]; r == nil || r.Off != info.Resources["Sb.Gen.payload.bin"] || r.Recipe == "" || r.Key != "feature:dotnet.resources.name=Sb.Gen.payload.bin" {
		t.Errorf("resource: %+v", r)
	}
	if u := rows["oeh"]; u == nil || u.Off != info.UserStrings[0] || u.Len != 6 || u.Key != "feature:dotnet.user_strings=oeh" {
		t.Errorf("user string: %+v", u)
	}
	if p := rows["VirtualAlloc"]; p == nil || p.Detail != "Sb.Gen.Program::Alloc" || p.Key != "feature:sb.dotnet.pinvoke=kernel32!VirtualAlloc" {
		t.Errorf("P/Invoke: %+v", p)
	}
	if e := rows["entry point"]; e == nil || e.Cells[0] != "Sb.Gen.Program::Main" || e.Off != info.Bodies["Program.Main"]+1 {
		t.Errorf("entry point: %+v", e)
	}
	walk(root, func(n *Node) {
		if n.Len > 0 && (n.Off < 0 || n.Off+n.Len > int64(len(data))) {
			t.Errorf("%q span %#x+%d outside the file", n.Label, n.Off, n.Len)
		}
	})

	v := New(func() *session.Store { return nil }, false)
	walk(net, func(n *Node) { n.Open = true })
	v.SetTree(&Node{Label: root.Label, Open: true, Children: []*Node{net}}, "")
	frame := ansi.Strip(v.Render(views.Context{W: 110, H: 200, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}))
	var b strings.Builder
	for l := range strings.SplitSeq(frame, "\n") {
		if l = strings.TrimRight(l, " "); l != "" {
			b.WriteString(l + "\n")
		}
	}
	path := filepath.Join("testdata", "dotnet.golden")
	if *update {
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if b.String() != string(want) {
		t.Errorf("%s differs (rerun with -update if intended):\n--- got\n%s--- want\n%s", path, b.String(), want)
	}
}
