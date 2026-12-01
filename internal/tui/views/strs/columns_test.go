package strs

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// values are the strings listed, in order.
func values(v *View) []string {
	v.sync()
	var out []string
	for _, i := range v.rows {
		out = append(out, v.ent(i).Value)
	}
	return out
}

// headX is a cell of heading title in the frame's heading row.
func headX(t *testing.T, v *View, lines []string, title string) views.Point {
	t.Helper()
	y := v.hdr() - 1
	i := strings.Index(lines[y], title)
	if i < 0 {
		t.Fatalf("no heading %q in %q", title, lines[y])
	}
	return views.Point{X: len([]rune(lines[y][:i])), Y: y}
}

// Item 3: a click on a heading sorts by it and a second reverses it; the
// heading carries the mark; s steps through the headings; there is no
// sort chip.
func TestSortByHeading(t *testing.T) {
	st := newStore()
	st.add(true, str(0x10, ascii, "delta"), str(0x20, wide, "alpha string"), str(0x30, ascii, "charlie!"), str(0x40, utf8s, "Браво"))
	v := New(st.get, 1<<12, false)
	lines := render(v, 100, 8)
	if strings.Contains(lines[0], "sort:") {
		t.Errorf("the sort chip is still drawn: %q", lines[0])
	}
	if !strings.Contains(lines[1], "offset▾") {
		t.Errorf("heading %q", lines[1])
	}
	click := func(title string) {
		t.Helper()
		p := headX(t, v, render(v, 100, 8), title)
		if z := v.Hit(p); z != views.ZoneSort {
			t.Fatalf("%s: zone %v", title, z)
		}
		if !v.SortAt(p) {
			t.Fatalf("%s: the click sorted nothing", title)
		}
	}
	for _, tc := range []struct {
		title, mark string
		want        []string
	}{
		{"string", "string▾", []string{"alpha string", "charlie!", "delta", "Браво"}},
		{"string", "string▴", []string{"Браво", "delta", "charlie!", "alpha string"}},
		{"len", "len▾", []string{"alpha string", "charlie!", "delta", "Браво"}}, // longest first, in characters: Браво is 5, not 10
		{"len", "len▴", []string{"delta", "Браво", "charlie!", "alpha string"}},
		{"kind", "kind▾", []string{"delta", "charlie!", "Браво", "alpha string"}},
		{"offset", "offset▾", []string{"delta", "alpha string", "charlie!", "Браво"}},
		{"offset", "offset▴", []string{"Браво", "charlie!", "alpha string", "delta"}},
	} {
		click(tc.title)
		if got := values(v); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.mark, got, tc.want)
		}
		if h := render(v, 100, 8)[1]; !strings.Contains(h, tc.mark) {
			t.Errorf("heading %q lacks %q", h, tc.mark)
		}
	}
	// s: offset, kind, len, gw, string (no tags without FLOSS's words).
	v.SetSort(ColOffset, true)
	var got []string
	for range 5 {
		v.CycleSort()
		c, desc := v.Sort()
		if desc {
			t.Errorf("%s: a step kept the order reversed", c)
		}
		got = append(got, c.String())
	}
	if want := []string{"kind", "len", "gw", "string", "offset"}; !slices.Equal(got, want) {
		t.Errorf("s steps %q, want %q", got, want)
	}
	v.ReverseSort()
	if v.SortOrder() != "offset, reversed" {
		t.Errorf("order %q", v.SortOrder())
	}
	// The cursor stays on its string through a sort.
	v.SetSort(ColOffset, false)
	v.Move(0, 2)
	click("string")
	if k, _ := v.CursorKey(); k != str(0x30, ascii, "charlie!").Key {
		t.Errorf("the cursor left its string: %s", k)
	}
	// A string with no offset is last whichever way offset is sorted.
	built := evidence.New(evidence.StringValueKey(ascii, "built"), "floss", "built")
	built.Meta = map[string]string{"type": "stack", "encoding": ascii}
	st.add(true, built)
	for _, desc := range []bool{false, true} {
		v.SetSort(ColOffset, desc)
		if got := values(v); got[len(got)-1] != "built" {
			t.Errorf("reversed %v: %q", desc, got)
		}
	}
}

// Sorted by gw, a verdict that lands moves its row; the least goodware
// is first and a string not scored is last.
func TestSortByGoodware(t *testing.T) {
	st, ev := chaffStore()
	v := New(st.get, 1<<12, true)
	v.SetSort(ColGW, false)
	st.score(ev[:3], exact, kept, covered)
	want := []string{"evil stager", "GetProcAddress", "kernel32.dll", "mostly goodware", "c2.example.net"}
	if got := values(v); !slices.Equal(got, want) {
		t.Errorf("gw: %q", got)
	}
	st.score(ev[3:], rare, chaffScore(0.05))
	want = []string{"c2.example.net", "evil stager", "GetProcAddress", "mostly goodware", "kernel32.dll"}
	if got := values(v); !slices.Equal(got, want) {
		t.Errorf("after late verdicts: %q", got)
	}
	got := slices.Clone(v.rows)
	v.rebuild()
	if !slices.Equal(got, v.rows) {
		t.Error("the incremental order differs from a rebuild")
	}
}

// Items 5 and 6: kinds: stack lists stack, tight and decoded strings in
// one list, with from in place of tags, sorted by it: the finds of one
// function sit together.
func TestStackList(t *testing.T) {
	st := newStore()
	built := func(s, typ string, meta map[string]string) evidence.Evidence {
		e := evidence.New(evidence.StringValueKey(ascii, s), "floss", s)
		e.Meta = map[string]string{"type": typ, "encoding": ascii}
		m := map[string]string{"type": typ}
		for k, x := range meta {
			m[k] = x
		}
		val := typ
		if typ == "decoded" {
			delete(m, "type") // as flossjson: a decoded child has no Meta type
		}
		e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: val, Meta: m}}
		return e
	}
	st.add(true, str(0x10, ascii, "static only"),
		built("second fn", "stack", map[string]string{"function": "0x1400010000", "pc": "0x1400010020"}),
		built("first fn b", "stack", map[string]string{"function": "0x401000", "pc": "0x401050"}),
		built("tight one", "tight", map[string]string{"function": "0x401000", "pc": "0x401090"}),
		built("decoded one", "decoded", map[string]string{"decoder": "0x402000", "decoded_at": "0x403000"}),
		built("first fn a", "stack", map[string]string{"function": "0x401000", "pc": "0x401010"}))
	v := New(st.get, 1<<12, false)
	all := strings.Join(render(v, 100, 10), "\n")
	if strings.Contains(all, "from") || strings.Contains(all, " tight ") {
		t.Errorf("kinds: all\n%s", all)
	}
	v.StepKind(-1)
	lines := render(v, 100, 10)
	if !strings.Contains(lines[0], "kinds: stack") || !strings.Contains(lines[1], "from▾") || strings.Contains(lines[1], "tags") {
		t.Fatalf("stack list:\n%s", strings.Join(lines, "\n"))
	}
	want := []string{"decoded one", "first fn a", "first fn b", "second fn", "tight one"}
	if got := values(v); !slices.Equal(got, want) {
		t.Errorf("order %q, want %q", got, want)
	}
	for i, from := range []string{"decoded by 0x402000", "stack 0x401000", "stack 0x401000", "stack 0x1400010000", "tight 0x401000"} {
		if !strings.Contains(lines[2+i], " stack  ") || !strings.Contains(lines[2+i], from+" ") {
			t.Errorf("row %d %q lacks kind stack and %q", i, lines[2+i], from)
		}
	}
	// A narrow panel keeps from: it takes the place of kind, len and gw.
	narrow := render(v, 50, 10)
	if h := narrow[v.hdr()-1]; !strings.Contains(h, "from▾") || strings.Contains(h, "kind") {
		t.Errorf("narrow headings %q", h)
	}
	if r := narrow[v.hdr()]; !strings.HasPrefix(r, ` —        decoded by 0x402000    "decoded·one"`) {
		t.Errorf("narrow row %q", r)
	}
	if !v.SortAt(headX(t, v, narrow, "from")) {
		t.Error("a click on the narrow from heading sorted nothing")
	}
	v.SetSort(ColFrom, false)
	render(v, 100, 10)
	// s reaches from in the stack list; leaving it, the sort is offset.
	v.SetSort(ColGW, false)
	v.CycleSort()
	if c, _ := v.Sort(); c != ColFrom {
		t.Errorf("after gw comes %s", c)
	}
	v.StepKind(1)
	if c, _ := v.Sort(); c != ColOffset {
		t.Errorf("out of the stack list the sort is %s", c)
	}
	// A string built in two places says the first and how many more.
	two := built("twice", "stack", map[string]string{"function": "0x405000"})
	two.Children = append(two.Children, built("twice", "tight", map[string]string{"function": "0x406000"}).Children...)
	st.add(true, two)
	v.StepKind(-1)
	if f := strings.Join(render(v, 100, 12), "\n"); !strings.Contains(f, "stack 0x405000 +1") {
		t.Errorf("two origins:\n%s", f)
	}
}

// Item 4: the kind cell and, for a kind that is not plain file text, the
// string are in the kind's role; tags are in their class's; the cursor's
// row keeps one role.
func TestKindAndTagColours(t *testing.T) {
	tk := theme.Resolve(theme.Mocha())
	st := flossStore()
	st.add(true, str(0x80, wide, "wide text"), flossStatic(0x50, ascii, "strx alone", "#msvc", ".rdata", ""))
	v := New(st.get, 1<<12, false)
	v.Move(0, 1) // off the rows looked at
	frame := strings.Split(v.Render(views.Context{W: 140, H: 12, Tokens: tk}), "\n")
	row := func(s string) string {
		t.Helper()
		for _, l := range frame {
			if strings.Contains(ansi.Strip(l), `"`+strings.ReplaceAll(s, " ", theme.SpaceDot)+`"`) { // a space is a dot
				return l
			}
		}
		t.Fatalf("no row %q", s)
		return ""
	}
	has := func(line string, role theme.Role, text string) bool {
		return strings.Contains(line, tk.Render(role, text))
	}
	if r := row("wide text"); !has(r, theme.KindWide, "wide") || !strings.Contains(r, tk.RenderEsc(theme.KindWide, quoteEsc(tk, "wide text"))) {
		t.Errorf("wide row %q", r)
	}
	if r := row("main.main"); !has(r, theme.KindLang, "go") || !has(r, theme.KindLang, `"main.main"`) {
		t.Errorf("go row %q", r)
	}
	if r := row("RegOpenKeyExA"); !has(r, theme.TagAPI, "#winapi") || !has(r, theme.Dim, "#common") || !strings.Contains(r, "  ascii  ") {
		t.Errorf("api row %q", r)
	}
	if r := row("capa says so"); !has(r, theme.Rare, "#capa") {
		t.Errorf("capa row %q", r)
	}
	if r := row("strx alone"); !has(r, theme.TagLib, "#msvc") || !strings.Contains(r, `  `+quoteEsc(tk, "strx alone")) {
		t.Errorf("lib row, ascii text plain: %q", r)
	}
	if r := row("code bytes"); !has(r, theme.TagLib, "#code") {
		t.Errorf("code row %q", r)
	}
	// Every row is as wide as its plain text: the colours add no cells.
	plain := render(v, 140, 12)
	// (A chip's brackets are the ends of its block in a theme with colour.)
	block := strings.NewReplacer("[", " ", "]", " ")
	for i, l := range frame {
		if ansi.StringWidth(l) != ansi.StringWidth(plain[i]) || ansi.Strip(l) != block.Replace(plain[i]) && ansi.Strip(l) != plain[i] {
			t.Errorf("row %d differs from its plain text:\n%q\n%q", i, ansi.Strip(l), plain[i])
		}
	}
	// A hidden character in a coloured string: the kind's colour goes on
	// again after the escape.
	st2 := newStore()
	st2.add(true, str(0, ascii, "first"), str(0x10, wide, "a\x1bb"))
	v2 := New(st2.get, 1<<12, false)
	out := strings.Split(v2.Render(views.Context{W: 80, H: 6, Tokens: tk}), "\n")[3]
	open, _ := tk.SGR(theme.KindWide)
	if !strings.Contains(ansi.Strip(out), `"a\x1bb"`) || strings.Count(out, open) < 3 {
		t.Errorf("escaped row %q", out)
	}
	// Mono tells the kinds apart too.
	seen := map[string]theme.Role{}
	for _, r := range []theme.Role{theme.Text, theme.KindWide, theme.KindUTF8, theme.KindDotnet, theme.KindStack, theme.KindLang} {
		s := mono.Render(r, "x")
		if o, dup := seen[s]; dup {
			t.Errorf("mono draws roles %d and %d the same", o, r)
		}
		seen[s] = r
	}
}

// Item 7: hidden chaff takes the strings FLOSS tags #common, #duplicate
// or #reloc at every place it found them, counts them in the chip, and
// works with no chaff build. A repeated string keeps its first place.
func TestHideFLOSSNoise(t *testing.T) {
	st := flossStore()
	st.add(true, str(0x80, ascii, "a duplicate"), flossStatic(0x80, ascii, "a duplicate", "#duplicate", ".rdata", ""))
	twice := flossStatic(0x90, ascii, "common once", "#common", ".rdata", "")
	twice.Children = append(twice.Children, flossStatic(0x98, ascii, "common once", "", ".text", "").Children...)
	st.add(true, str(0x90, ascii, "common once"), twice)
	// FLOSS leaves a repeated string's first place bare: the row stays.
	again := flossStatic(0xa0, ascii, "here twice", "", ".text", "")
	again.Children = append(again.Children, flossStatic(0xa8, ascii, "here twice", "#duplicate", ".text", "").Children...)
	named := flossStatic(0xb0, ascii, "capa twice", "#capa", ".rdata", "")
	named.Children = append(named.Children, flossStatic(0xb8, ascii, "capa twice", "#duplicate", ".rdata", "").Children...)
	st.add(true, str(0xa0, ascii, "here twice"), again, str(0xb0, ascii, "capa twice"), named,
		str(0xc0, ascii, "0)1/1=1D1p1"), flossStatic(0xc0, ascii, "0)1/1=1D1p1", "#reloc", ".reloc", ""))
	const all = 12
	v := New(st.get, 1<<12, false) // no chaff build
	if l := render(v, 140, 16)[0]; !strings.Contains(l, "filter: all") {
		t.Fatalf("chip %q", l)
	}
	hide(v, views.Uncommon) // FLOSS tagged noise: uncommon leaves it out with no build
	// 0x10 is #common #winapi and 0x20 #common: gone, with the row that is
	// only a repeat (0x80) and the #reloc (0xc0). 0xa0 is a repeat with its
	// first place: kept. 0x40 is #common and 0xb0 a duplicate, but #capa
	// names them; 0x90 is #common at one place only.
	if got := offsets(v); !slices.Equal(got, []int64{0x30, 0x40, 0x50, 0x60, 0x70, 0x90, 0xa0, 0xb0}) {
		t.Errorf("hidden: %#x", got)
	}
	if l := render(v, 140, 16)[0]; !strings.Contains(l, "filter: uncommon") || !strings.Contains(l, "8 of 12") {
		t.Errorf("chip %q", l)
	}
	hide(v, views.ShowAll)
	if v.Rows() != all {
		t.Errorf("shown again: %d rows", v.Rows())
	}

	// With a build: what is left out is the chaff filter's and FLOSS's.
	v = New(st.get, 1<<12, true)
	st.score([]evidence.Evidence{str(0x20, ascii, "common words"), str(0x50, ascii, "strx alone")}, exact, exact)
	hide(v, views.Uncommon)
	if l := render(v, 140, 16)[0]; !strings.Contains(l, "filter: uncommon") || !strings.Contains(l, "7 of 12") {
		t.Errorf("with a build: %q", l)
	}

	// #reloc alone is left out without a build.
	st = newStore()
	st.add(true, str(0x10, ascii, "0Q0d0"), flossStatic(0x10, ascii, "0Q0d0", "#reloc", ".reloc", ""))
	if v = New(st.get, 1<<12, false); v.Rows() != 1 {
		t.Errorf("#reloc alone, all: %d rows", v.Rows())
	}
	if hide(v, views.Uncommon); v.Rows() != 0 {
		t.Errorf("#reloc alone: %d rows", v.Rows())
	}
}

// Item 8: the option row wraps: every option and the count are drawn at
// any width, the count on the first row, and a click finds each chip on
// its own row; the list starts under them.
func TestOptionRowWraps(t *testing.T) {
	st := flossStore()
	v := New(st.get, 1<<12, true)
	v.SetDeob(func() string { return "run FLOSS" })
	opts := []string{"len≥5", "kinds: all", "filter: all", "source: all", "tags: all", "section: all", "structure: all", "[run FLOSS]"}
	zones := []views.Zone{views.ZoneMinLen, views.ZoneKind, views.ZoneEvProfile, views.ZoneFLOSSSource, views.ZoneFLOSSTags, views.ZoneFLOSSSection, views.ZoneFLOSSStructure, views.ZoneDeob}
	rowsAt := map[int]int{}
	for _, w := range []int{200, 98, 70, 40, 24} {
		lines := render(v, w, 20)
		n := v.hdr() - 1
		rowsAt[w] = n
		if !strings.HasPrefix(lines[0], "7 of 7") {
			t.Errorf("w=%d: the count is not first: %q", w, lines[0])
		}
		for i, o := range opts {
			found := false
			for y := range n {
				x := strings.Index(lines[y], o)
				if x < 0 {
					continue
				}
				found = true
				if z := v.Hit(views.Point{X: len([]rune(lines[y][:x])) + 1, Y: y}); z != zones[i] {
					t.Errorf("w=%d: %q at row %d has zone %v", w, o, y, z)
				}
			}
			if !found {
				t.Errorf("w=%d: no %q in\n%s", w, o, strings.Join(lines[:n], "\n"))
			}
		}
		for y, l := range lines {
			if ansi.StringWidth(l) > w {
				t.Errorf("w=%d: row %d is %d cells", w, y, ansi.StringWidth(l))
			}
		}
		// The first string is under the headings, and a click there is it.
		if !strings.Contains(lines[n+1], "RegOpenKey") {
			t.Errorf("w=%d: first row %q", w, lines[n+1])
		}
		if off, _, ok := v.SpanAt(views.Point{X: 1, Y: n + 2}); !ok || off != 0x20 {
			t.Errorf("w=%d: the second row's span is %#x", w, off)
		}
		if v.Drawn() != 7 {
			t.Errorf("w=%d: %d rows drawn", w, v.Drawn())
		}
	}
	if rowsAt[200] != 1 || rowsAt[98] < 2 || rowsAt[24] <= rowsAt[70] {
		t.Errorf("option rows by width: %v", rowsAt)
	}
}

// Item 9: len is as wide as the longest length needs (three at least),
// gw is four, and one space is between kind, len and gw.
func TestColumnWidths(t *testing.T) {
	st := newStore()
	st.add(true, str(0x10, ascii, "hello"))
	v := New(st.get, 1<<12, false)
	lines := render(v, 80, 5)
	if want := `  offset▾   kind   len   gw  string`; lines[1] != want {
		t.Errorf("headings\n got %q\nwant %q", lines[1], want)
	}
	if want := `  0x000010  ascii    5    —  "hello"`; strings.TrimRight(lines[2], " ") != want {
		t.Errorf("row\n got %q\nwant %q", lines[2], want)
	}
	st.add(true, str(0x40, ascii, strings.Repeat("x", 12345)))
	lines = render(v, 80, 5)
	if want := `  0x000040  ascii  12345    —  "xxx`; !strings.HasPrefix(lines[3], want) {
		t.Errorf("a long string's row\n got %q\nwant %q…", lines[3][:60], want)
	}
	if want := `  offset▾   kind     len   gw  string`; lines[1] != want {
		t.Errorf("headings\n got %q\nwant %q", lines[1], want)
	}
	// Narrow: the gutter is the cart's cell alone.
	lines = render(v, 50, 5)
	if want := ` 0x000010 ascii      5    —  "hello"`; strings.TrimRight(lines[2], " ") != want {
		t.Errorf("narrow row\n got %q\nwant %q", lines[2], want)
	}
}
