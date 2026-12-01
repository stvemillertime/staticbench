package strs

import (
	"context"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/strx"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

var mono = theme.Resolve(theme.MonoTheme())

var buf = evidence.BufferID{1}

func render(v *View, w, h int) []string {
	return strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: h, Tokens: mono})), "\n")
}

// wide marks a string as UTF-16LE in str.
const (
	ascii = evidence.EncASCII
	wide  = evidence.EncUTF16LE
	utf8s = evidence.EncUTF8
)

// str is static string Evidence at off, as the strings slot emits it.
func str(off int64, enc, s string) evidence.Evidence {
	n := int64(len(s))
	if enc == wide {
		n *= 2
	}
	e := evidence.New(evidence.StringValueKey(enc, s), "strx", s)
	e.Meta = map[string]string{"type": "static", "encoding": enc}
	e.Spans = []evidence.Span{{BufferID: buf, Offset: off, Length: n, Label: enc}}
	return e
}

// testStore is a session store the view reads, with helpers to feed it.
type testStore struct{ st *session.Store }

func newStore() *testStore { return &testStore{st: session.NewStore(buf, 1<<20)} }

func (t *testStore) get() *session.Store { return t.st }

func (t *testStore) add(done bool, ev ...evidence.Evidence) {
	t.st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: ev, Done: done})
}

func (t *testStore) score(ev []evidence.Evidence, scores ...chaff.Score) {
	keys := make([]string, len(scores))
	for i := range scores {
		keys[i] = ev[i].Key
	}
	t.st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf, Keys: keys, Scores: scores})
}

func offsets(v *View) []int64 {
	v.sync()
	var out []int64
	for _, i := range v.rows {
		out = append(out, firstOffset(v.ent(i)))
	}
	return out
}

func TestStreamingKeepsOffsetOrder(t *testing.T) {
	st := newStore()
	v := New(st.get, 1<<20, false)
	if got := render(v, 80, 6); !strings.Contains(strings.Join(got, "\n"), "scanning…") {
		t.Errorf("before the first batch: %q", got)
	}
	st.add(false, str(10, ascii, "alpha"), str(100, ascii, "bravo"))
	v.Move(0, 1) // cursor on "bravo"
	// A string found later (FLOSS) arrives with an earlier offset than
	// what is already shown.
	st.add(true, str(50, wide, "charlie"), str(200, ascii, "delta"))
	if got := offsets(v); !slices.Equal(got, []int64{10, 50, 100, 200}) {
		t.Errorf("order %v", got)
	}
	if off, _, _ := v.CursorSpan(); off != 100 {
		t.Errorf("cursor moved off its string: now at %d", off)
	}
	lines := render(v, 80, 8)
	if !strings.Contains(lines[0], "4 of 4") || strings.Contains(lines[0], "scanning") {
		t.Errorf("chip line %q", lines[0])
	}
	if want := `  0x000032  wide     7    —  "charlie"`; lines[3] != want {
		t.Errorf("row:\n got %q\nwant %q", lines[3], want)
	}
	if v.Where() != "str 3/4 0x64" {
		t.Errorf("where %q", v.Where())
	}
}

func TestFiltersAndSort(t *testing.T) {
	st := newStore()
	st.add(true, str(0, ascii, "short"), str(8, wide, "wide string"), str(40, ascii, "a much longer one"), str(80, ascii, "tab\there"))
	v := New(st.get, 100, false)
	v.SetSort(ColLen, false) // longest first
	if got := offsets(v); !slices.Equal(got, []int64{40, 8, 80, 0}) {
		t.Errorf("length sort %v", got)
	}
	v.SetSort(ColOffset, false)
	v.StepKind(1)
	if got := offsets(v); !slices.Equal(got, []int64{0, 40, 80}) {
		t.Errorf("ascii %v", got)
	}
	v.StepKind(1)
	if got := offsets(v); !slices.Equal(got, []int64{8}) {
		t.Errorf("wide %v", got)
	}
	for _, k := range []string{"utf8", "dotnet", "xor", "stack"} {
		v.StepKind(1) // none here
		if got := offsets(v); len(got) != 0 || v.kind.String() != k {
			t.Errorf("%s (%s) %v", k, v.kind, got)
		}
	}
	v.StepKind(1)
	v.StepMinLen(3) // len≥10
	if got := offsets(v); !slices.Equal(got, []int64{8, 40}) {
		t.Errorf("len≥10 %v", got)
	}
	v.StepMinLen(-3)
	if got := render(v, 80, 8); !strings.Contains(got[5], `"tab\there"`) {
		t.Errorf("tab not escaped: %q", got[5])
	}
	// Strings that arrive while sorted by length are merged in sort order.
	v.SetSort(ColLen, false)
	st.add(false, str(90, ascii, "the very longest string of all"))
	if got := offsets(v); got[0] != 90 {
		t.Errorf("late string not sorted in: %v", got)
	}
}

func TestHitZones(t *testing.T) {
	st := newStore()
	st.add(true, str(0x10, ascii, "hello"), str(0x20, ascii, "world"))
	v := New(st.get, 100, false)
	lines := render(v, 80, 6)
	at := func(s string) int { return strings.Index(lines[0], s) }
	for _, tc := range []struct {
		p    views.Point
		want views.Zone
	}{
		{views.Point{X: at("len"), Y: 0}, views.ZoneMinLen}, // byte index = cell index before the ≥
		{views.Point{X: 60, Y: 0}, views.ZoneNone},
		{views.Point{X: 3, Y: 1}, views.ZoneSort}, // a column heading sorts
		{views.Point{X: 0, Y: 1}, views.ZoneNone}, // the gutter has none
		{views.Point{X: 0, Y: 2}, views.ZoneMark}, // gutter: a click marks the row
		{views.Point{X: 3, Y: 2}, views.ZoneAddress},
		{views.Point{X: 30, Y: 3}, views.ZoneData},
		{views.Point{X: 30, Y: 4}, views.ZoneNone}, // no third row
	} {
		if got := v.Hit(tc.p); got != tc.want {
			t.Errorf("%+v: zone %d, want %d", tc.p, got, tc.want)
		}
	}
	kindX := strings.Index(lines[0], "kinds")
	if got := v.Hit(views.Point{X: len([]rune(lines[0][:kindX])), Y: 0}); got != views.ZoneKind {
		t.Errorf("kind chip zone %d", got)
	}
	if off, n, ok := v.SpanAt(views.Point{X: 30, Y: 3}); !ok || off != 0x20 || n != 5 {
		t.Errorf("span %#x+%d", off, n)
	}
	// Narrow frames keep the cart's cell of the gutter, so the address
	// starts at column 1 (under the option rows, which wrap).
	render(v, 40, 6)
	if v.Hit(views.Point{X: 1, Y: v.hdr()}) != views.ZoneAddress || v.Hit(views.Point{X: 0, Y: v.hdr()}) == views.ZoneMark {
		t.Error("narrow: column 1 is not the address, or column 0 marks")
	}
}

// FLOSS strings: a stack string with no static occurrence sorts after the
// file's strings, shows its kind, and is what the stack chip keeps; a
// decoded string FLOSS adds to a static one (children, no Meta) stays a
// static row, "stack+", that the stack chip keeps too.
func TestFLOSSRows(t *testing.T) {
	st := newStore()
	st.add(false, str(0x10, ascii, "static only"), str(0x20, ascii, "also decoded"))
	stack := evidence.New(evidence.StringValueKey(ascii, "stack built"), "floss", "stack built")
	stack.Meta = map[string]string{"type": "stack", "encoding": ascii}
	stack.Children = []evidence.Evidence{{Value: "stack", Meta: map[string]string{"va": "0x401000"}}}
	add := evidence.New(evidence.StringValueKey(ascii, "also decoded"), "floss", "also decoded")
	add.Children = []evidence.Evidence{{Value: "decoded", Spans: []evidence.Span{{BufferID: buf, Offset: 0x90, Length: 1, Label: "decoded by 0x401090"}}}}
	st.add(true, stack, add)
	v := New(st.get, 1<<12, false)
	if got := offsets(v); !slices.Equal(got, []int64{0x10, 0x20, -1}) {
		t.Errorf("order %v", got)
	}
	lines := render(v, 80, 8)
	if !strings.HasPrefix(strings.TrimSpace(lines[4]), "—") || !strings.Contains(lines[4], " stack ") || !strings.Contains(lines[4], `"stack·built"`) {
		t.Errorf("stack row %q", lines[4])
	}
	if !strings.Contains(lines[3], " stack+ ") {
		t.Errorf("static and decoded row %q", lines[3])
	}
	v.StepKind(-1) // stack: every string a deobfuscation built
	if got := offsets(v); !slices.Equal(got, []int64{0x20, -1}) {
		t.Errorf("stack chip %v", got)
	}
	v.StepKind(1)
	v.Bottom()
	if k, ok := v.CursorKey(); !ok || k != stack.Key {
		t.Errorf("cursor key %q", k)
	}
	if _, _, ok := v.CursorSpan(); ok {
		t.Error("a string with no bytes in the file has a span")
	}
	if w := v.Where(); !strings.Contains(w, "not in file") {
		t.Errorf("where %q", w)
	}
}

func TestNavigationInvariants(t *testing.T) {
	data := make([]byte, 64<<10)
	rng := rand.New(rand.NewPCG(5, 6))
	for i := range data {
		if rng.IntN(8) > 0 {
			data[i] = byte('a' + rng.IntN(26))
		}
	}
	st := newStore()
	v := New(st.get, int64(len(data)), false)
	err := strx.Extract(context.Background(), data, strx.Options{RegionSize: 997}, func(b strx.Batch) error {
		var ev []evidence.Evidence
		seen := map[string]bool{}
		for _, s := range b.Strings {
			enc := ascii
			if s.Kind == strx.Wide {
				enc = wide
			}
			e := str(s.Offset, enc, s.Value)
			if !seen[e.Key] {
				seen[e.Key] = true
				ev = append(ev, e)
			}
		}
		st.add(b.Final, ev...)
		for range 20 {
			switch rng.IntN(8) {
			case 0:
				v.Move(0, rng.IntN(11)-5)
			case 1:
				v.Page(rng.IntN(5) - 2)
			case 2:
				v.Scroll(rng.IntN(9) - 4)
			case 3:
				v.Bottom()
			case 4:
				v.StepMinLen(rng.IntN(3) - 1)
			case 5:
				v.StepKind(1)
			case 6:
				v.CycleSort()
				if rng.IntN(2) == 0 {
					v.ReverseSort()
				}
			case 7:
				v.MoveTo(views.Point{X: 5, Y: rng.IntN(12)})
			}
			render(v, 80, 2+rng.IntN(20))
			if n := len(v.rows); n > 0 && (v.nav.Cur < 0 || v.nav.Cur >= n || v.nav.Cur < v.nav.Top || v.nav.Cur >= v.nav.Top+v.nav.Vis) {
				t.Fatalf("cur %d top %d vis %d rows %d", v.nav.Cur, v.nav.Top, v.nav.Vis, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// After the stream, the index matches a from-scratch rebuild.
	got := slices.Clone(v.rows)
	v.rebuild()
	if !slices.Equal(got, v.rows) {
		t.Error("incremental index differs from a rebuild")
	}
}

func TestCommas(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := commas(n); got != want {
			t.Errorf("commas(%d) = %q", n, got)
		}
	}
}

// chaffStore holds five strings, with a chaff build loaded.
func chaffStore() (*testStore, []evidence.Evidence) {
	st := newStore()
	ev := []evidence.Evidence{
		str(0x10, ascii, "kernel32.dll"), str(0x20, ascii, "evil stager"), str(0x30, wide, "GetProcAddress"),
		str(0x40, ascii, "mostly goodware"), str(0x50, ascii, "c2.example.net"),
	}
	st.add(false, ev[:3]...)
	st.add(true, ev[3:]...)
	return st, ev
}

var (
	exact = chaff.Score{Verdict: chaff.ExactHit, Files: 412}
	// Goodware windows cover it and no goodware file holds it: kept.
	covered = chaff.Score{Coverage: 0.94, HasCoverage: true}
	kept    = chaff.Score{Coverage: 0.31, HasCoverage: true}
	rare    = chaff.Score{Verdict: chaff.ExactHit, Rare: true, Below: 2}
)

func TestGwColumn(t *testing.T) {
	// Without a build the column says so.
	plain := newStore()
	plain.add(true, str(0x10, ascii, "kernel32.dll"))
	pv := New(plain.get, 1<<12, false)
	lines := render(pv, 80, 4)
	if !strings.Contains(lines[0], "filter: all") || !strings.Contains(lines[1], " gw ") || !strings.Contains(lines[2], "    —  ") {
		t.Errorf("no build:\n%s", strings.Join(lines, "\n"))
	}

	st, ev := chaffStore()
	v := New(st.get, 1<<12, true)
	lines = render(v, 80, 8)
	if !strings.Contains(lines[2], "…") || !strings.Contains(lines[0], "filter: all") {
		t.Errorf("before scores:\n%s", strings.Join(lines, "\n"))
	}
	st.score(ev[:3], exact, kept, covered)
	lines = render(v, 80, 8)
	for i, want := range []string{" 412  ", " 0.31  ", " 0.94  ", "  …  ", "  …  "} {
		if !strings.Contains(lines[2+i], want) {
			t.Errorf("row %d %q lacks %q", i, lines[2+i], want)
		}
	}
	if w := v.Where(); w != "str 1/5 0x10 · chaff: exact (412 gw)" {
		t.Errorf("Where = %q", w)
	}
	// A rare exact hit (rare.fuse) shows "<T" and is chaff.
	st.score(ev[3:], rare, kept)
	lines = render(v, 80, 8)
	if !strings.Contains(lines[5], "  <2  ") {
		t.Errorf("rare row %q", lines[5])
	}
	v.Move(0, 3)
	if w := v.Where(); w != "str 4/5 0x40 · chaff: exact (<2 gw)" {
		t.Errorf("Where on a rare hit = %q", w)
	}
}

func TestHideChaff(t *testing.T) {
	st, ev := chaffStore()
	v := New(st.get, 1<<12, true)
	st.score(ev[:3], exact, kept, covered)
	v.Move(0, 1) // cursor on "evil stager"
	hide(v, views.Uncommon)
	if got := offsets(v); !slices.Equal(got, []int64{0x20, 0x30, 0x40, 0x50}) {
		t.Errorf("hidden: %v", got)
	}
	if off, _, _ := v.CursorSpan(); off != 0x20 {
		t.Errorf("cursor left its string: %#x", off)
	}
	if lines := render(v, 80, 8); !strings.Contains(lines[0], "filter: uncommon") || !strings.Contains(lines[0], "4 of 5") {
		t.Errorf("chip line %q", lines[0])
	}
	// Verdicts that land while hiding prune rows; the cursor moves to the
	// next survivor when its own string goes.
	v.Move(0, 2) // cursor on 0x40
	st.score(ev[3:], exact, kept)
	if got := offsets(v); !slices.Equal(got, []int64{0x20, 0x30, 0x50}) {
		t.Errorf("after late verdicts: %v", got)
	}
	if off, _, _ := v.CursorSpan(); off != 0x50 {
		t.Errorf("cursor after its string was hidden: %#x", off)
	}
	// Showing again restores everything, cursor kept.
	hide(v, views.ShowAll)
	if got := offsets(v); len(got) != 5 {
		t.Errorf("shown again: %v", got)
	}
	if off, _, _ := v.CursorSpan(); off != 0x50 {
		t.Errorf("cursor after showing: %#x", off)
	}
}

func TestChaffChipHit(t *testing.T) {
	st, _ := chaffStore()
	v := New(st.get, 1<<12, true)
	lines := render(v, 120, 6)
	x := strings.Index(lines[0], "filter: all")
	if x < 0 {
		t.Fatalf("chip line %q", lines[0])
	}
	x = len([]rune(lines[0][:x]))
	if z := v.Hit(views.Point{X: x + 1, Y: 0}); z != views.ZoneEvProfile {
		t.Errorf("zone %v at the filter chip", z)
	}
}

// A store reset (a strings re-run) rebuilds the rows.
func TestStoreReset(t *testing.T) {
	st, _ := chaffStore()
	v := New(st.get, 1<<12, true)
	if v.Rows() != 5 {
		t.Fatalf("%d rows", v.Rows())
	}
	st.st.Reset("strings")
	if v.Rows() != 0 {
		t.Errorf("after reset: %d rows", v.Rows())
	}
	st.add(true, str(0x10, ascii, "rerun string"))
	if v.Rows() != 1 {
		t.Errorf("after rerun: %d rows", v.Rows())
	}
}

// TestMarks: Space marks the cursor's row and goes to the next, a range
// is marked from the cursor to a point and shrinks with the drag, a marks
// every row shown, and the marks hold through a sort and a filter.
func TestMarks(t *testing.T) {
	st := newStore()
	ev := []evidence.Evidence{str(0, ascii, "alpha string"), str(0x20, wide, "wide string"), str(0x40, ascii, "a much longer one"), str(0x60, ascii, "delta")}
	st.add(true, ev...)
	v := New(st.get, 0x100, false)
	render(v, 80, 10)
	for range 2 {
		if !v.ToggleMark(nil) {
			t.Fatal("space marked nothing")
		}
	}
	if got := v.MarkedText(); !slices.Equal(got, []string{"alpha string", "wide string"}) || v.CursorRow() != 2 {
		t.Fatalf("after two spaces: %q, cursor %d", got, v.CursorRow())
	}
	out := render(v, 80, 10)
	if !strings.Contains(out[1], "✓ 2 marked") || !strings.Contains(out[1], "[cart] [copy] [YARA-X] [mutate] [clear]") {
		t.Errorf("bar: %q", out[1])
	}
	if !strings.HasPrefix(out[2], " ✓") || strings.HasPrefix(out[4], " ✓") {
		t.Errorf("gutter: %q / %q", out[2], out[4])
	}
	if z := v.Hit(views.Point{X: strings.Index(out[1], "[cart]") - (len("✓") - 1), Y: 1}); z != views.ZoneMarkCart {
		t.Errorf("the cart button's zone is %v", z)
	}
	if z := v.Hit(views.Point{X: 0, Y: 3}); z != views.ZoneMark {
		t.Errorf("the gutter's zone is %v", z)
	}
	// Sorted by length and filtered to ASCII, the marks are the same
	// strings; the wide one is hidden and still marked.
	v.SetSort(ColLen, false)
	v.StepKind(1)
	if got := v.MarkedText(); !slices.Equal(got, []string{"alpha string", "wide string"}) {
		t.Errorf("after sort and filter: %q", got)
	}
	v.StepKind(-1)
	v.SetSort(ColOffset, false)
	// A drag from row 2 to row 3 and back to row 2's neighbour above.
	v.ClearMarks()
	v.MoveTo(views.Point{Y: 2 + 2})
	v.ExtendTo(views.Point{Y: 2 + 3})
	if n := v.Marks(); n != 2 {
		t.Fatalf("drag over two rows marked %d", n)
	}
	v.ExtendTo(views.Point{Y: 2 + 0})
	if got := v.MarkedText(); len(got) != 3 || slices.Contains(got, "delta") {
		t.Errorf("drag back up: %q", got)
	}
	// A press that does not leave its row marks nothing.
	v.ClearMarks()
	v.MoveTo(views.Point{Y: 2 + 1})
	v.ExtendTo(views.Point{Y: 2 + 1})
	if v.Marks() != 0 {
		t.Error("a press on one row marked it")
	}
	if n := v.MarkAll(); n != 4 {
		t.Errorf("a marked %d of 4", n)
	}
	if n := v.MarkAll(); n != 0 {
		t.Errorf("a again left %d marked", n)
	}
	v.ToggleSelect()
	if v.Marks() != 1 {
		t.Error("v marked nothing")
	}
	v.ToggleSelect()
	if v.Marks() != 0 || len(render(v, 80, 10)) == 0 || strings.Contains(render(v, 80, 10)[1], "marked") {
		t.Error("v did not unmark")
	}
}

// TestKindsOfFound: the kind column and chip say how a string was found.
// A static string a stack string also builds is "stack+", not "ascii";
// stack, tight and decoded strings are all kind stack, whoever found
// them; a .NET user string (type us) is dotnet; utf8 is its own chip.
func TestKindsOfFound(t *testing.T) {
	st := newStore()
	both := str(16, ascii, "cmd.exe /c whoami")
	both.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack",
		Meta: map[string]string{"pc": "0x401000"}, Spans: []evidence.Span{{BufferID: buf, Offset: 300, Length: 8}}}}
	onlyStack := evidence.New(evidence.StringValueKey(ascii, "built on the stack"), "stackstr", "built on the stack")
	onlyStack.Meta = map[string]string{"type": "stack", "encoding": ascii}
	onlyStack.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack",
		Spans: []evidence.Span{{BufferID: buf, Offset: 400, Length: 8}}}}
	decoded := evidence.New(evidence.StringValueKey(ascii, "decoded at run time"), "floss", "decoded at run time")
	decoded.Meta = map[string]string{"type": "decoded", "encoding": ascii}
	decoded.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded",
		Spans: []evidence.Span{{BufferID: buf, Offset: 500, Length: 1}}}}
	tight := str(32, wide, "tight one")
	tight.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "tight",
		Meta: map[string]string{"type": "tight"}}}
	// .NET user strings: one strx did not find (three characters), and
	// one it did, which keeps the type the strings slot gave it first.
	short := evidence.New(evidence.StringValueKey(wide, "oeh"), "strx", "oeh")
	short.Meta = map[string]string{"type": "us", "encoding": wide}
	short.Spans = []evidence.Span{{BufferID: buf, Offset: 600, Length: 6}}
	us := evidence.New(evidence.StringValueKey(wide, "http://gate"), "strx", "http://gate")
	us.Meta = map[string]string{"type": "us", "encoding": wide}
	us.Spans = []evidence.Span{{BufferID: buf, Offset: 700, Length: 22}}
	st.add(true, str(0, utf8s, "Файл не найден"), both, tight, onlyStack, decoded, short, us, str(700, wide, "http://gate"))
	v := New(st.get, 1<<10, false)
	lines := strings.Join(render(v, 100, 12), "\n")
	for _, want := range []string{"utf8  ", "stack+ ", "stack  ", "dotnet ", `"oeh"`} {
		if !strings.Contains(lines, want) {
			t.Errorf("no %q in\n%s", want, lines)
		}
	}
	for _, old := range []string{" us ", " tight", " dec "} {
		if strings.Contains(lines, old) {
			t.Errorf("%q is still a kind:\n%s", old, lines)
		}
	}
	want := map[string][]int64{
		"ascii":  {16, 400, 500},
		"wide":   {32, 600, 700},
		"utf8":   {0},
		"dotnet": {600, 700},
		"stack":  {16, 32, 400, 500},
		"all":    {0, 16, 32, 400, 500, 600, 700},
	}
	for range numKinds {
		v.StepKind(1)
		got := offsets(v)
		slices.Sort(got) // the stack list is sorted by from
		if !slices.Equal(got, want[v.kind.String()]) {
			t.Errorf("%s: %v, want %v", v.kind, got, want[v.kind.String()])
		}
	}
}

// chaffScore is a kept string's score with n-gram coverage c.
func chaffScore(c float64) chaff.Score { return chaff.Score{Coverage: c, HasCoverage: true} }

// A stack, tight or decoded string is never chaff:
// with a chaff verdict, or FLOSS's #common on the copy the file holds,
// it stays when chaff is hidden, is not dimmed, keeps its kind's colour
// and is not in the chip's count. Enter shows the instructions that
// build it, not the one byte FLOSS saw it at.
func TestStackStringsAreNeverChaff(t *testing.T) {
	built := func(text, typ string, kids ...evidence.Evidence) evidence.Evidence {
		e := evidence.New(evidence.StringValueKey(ascii, text), "floss", text)
		e.Meta = map[string]string{"type": typ, "encoding": ascii}
		e.Children = kids
		return e
	}
	kid := func(src, val string, off, n int64, tags string) evidence.Evidence {
		c := evidence.Evidence{Kind: evidence.KindString, Source: src, Value: val, Meta: map[string]string{},
			Spans: []evidence.Span{{BufferID: buf, Offset: off, Length: n, Label: val}}}
		if val != "static" {
			c.Meta["type"] = val
		}
		if tags != "" {
			c.Meta["tags"] = tags
		}
		return c
	}
	st := newStore()
	ev := []evidence.Evidence{
		str(0x10, ascii, "GetProcAddress"),
		built("kernel32.dll", "stack", kid("floss", "stack", 0x300, 1, ""), kid("stackstr", "stack", 0x200, 28, "")),
		built("LoadLibraryA", "tight", kid("floss", "tight", 0x400, 1, "")),
		built("http://c2.example/gate", "decoded"),
		// In the file too, where FLOSS calls it #common: stack+.
		built("advapi32.dll", "stack", kid("floss", "static", 0x500, 12, "#common"), kid("stackstr", "stack", 0x600, 28, "")),
		built("ntdll.dll", "static", kid("floss", "static", 0x700, 9, "#common")),
	}
	st.add(true, ev...)
	v := New(st.get, 1<<12, true)
	hit := chaff.Score{Verdict: chaff.ExactHit, Files: 900}
	st.score(ev, hit, hit, hit, hit, hit)
	hide(v, views.Uncommon)
	v.sync()
	var got []string
	for _, i := range v.rows {
		got = append(got, v.ent(i).Value)
	}
	slices.Sort(got)
	if want := []string{"LoadLibraryA", "advapi32.dll", "http://c2.example/gate", "kernel32.dll"}; !slices.Equal(got, want) {
		t.Fatalf("kept with chaff hidden: %v, want %v", got, want)
	}
	// Hidden: GetProcAddress (the verdict) and ntdll.dll (#common).
	if lines := render(v, 140, 10); !strings.Contains(lines[0], "filter: uncommon") || !strings.Contains(lines[0], "4 of 6") {
		t.Errorf("chip line %q", lines[0])
	}
	// No goodware keeps them too, whatever goodware has: only the kinds
	// chip takes a built string off the list.
	hide(v, views.NoGoodware)
	got = got[:0]
	for _, i := range v.rows {
		got = append(got, v.ent(i).Value)
	}
	slices.Sort(got)
	if want := []string{"LoadLibraryA", "advapi32.dll", "http://c2.example/gate", "kernel32.dll"}; !slices.Equal(got, want) {
		t.Errorf("kept under no goodware: %v, want %v", got, want)
	}
	hide(v, views.ShowAll)
	v.Top() // the cursor's row is drawn in the cursor's role
	raw := v.Render(views.Context{W: 140, H: 12, Tokens: mono})
	for _, s := range []string{"kernel32.dll", "LoadLibraryA", "http://c2.example/gate", "advapi32.dll"} {
		if !strings.Contains(raw, mono.RenderEsc(theme.KindStack, `"`+s+`"`)) {
			t.Errorf("%s is not drawn in the stack colour:\n%q", s, raw)
		}
	}
	for r := range v.Rows() {
		v.Top()
		v.Move(0, r)
		e := v.cursorEntry()
		off, n, ok := v.CursorSpan()
		note := v.SpanNote(nil)
		switch e.Value {
		case "kernel32.dll": // the detector's run, not FLOSS's byte
			if !ok || off != 0x200 || n != 28 || note != "" {
				t.Errorf("%s: span %#x+%d %v, note %q", e.Value, off, n, ok, note)
			}
		case "LoadLibraryA": // only FLOSS's byte is known
			if !ok || off != 0x400 || n != 1 || note != views.BuildUnknown {
				t.Errorf("%s: span %#x+%d %v, note %q", e.Value, off, n, ok, note)
			}
		}
	}
}

// hide gives v the strings' filter h, as the shell gives it the one the
// Evidence panel's STRINGS section reads.
func hide(v *View, h views.Hide) {
	v.SetFilters(func() views.StringFilters { return views.StringFilters{Hide: h} })
	v.sync()
}

// TestCartMarker: a string in the cart leads its row with ● in the Flag
// role, the Evidence panel's marker: on a plain row, a dimmed one, the
// cursor's and a marked one. The mark and the ✦ are in the gutter's
// second cell, so neither hides it; a narrow frame keeps the first cell.
func TestCartMarker(t *testing.T) {
	st, ev := chaffStore()
	st.score(ev[:1], exact) // row 0 is chaff: dimmed
	cart := map[string]bool{ev[0].Key: true, ev[2].Key: true, ev[3].Key: true}
	v := New(st.get, 1<<12, true)
	v.SetCarted(func(k string) bool { return cart[k] })
	v.SetKept(func(k string) bool { return k == ev[2].Key || k == ev[4].Key })
	v.Move(0, 1) // the cursor on row 1, which is not carted
	tk := theme.Resolve(theme.Mocha())
	flag := tk.Render(theme.Flag, CartGlyph)
	frame := func(w int) (raw, plain []string) {
		out := v.Render(views.Context{W: w, H: 10, Tokens: tk, Focused: true})
		return strings.Split(out, "\n"), strings.Split(ansi.Strip(out), "\n")
	}
	raw, plain := frame(80)
	for i, want := range []string{"● ", "  ", "●✦", "● ", " ✦"} {
		if got := plain[2+i]; !strings.HasPrefix(got, want+"0x") {
			t.Errorf("row %d gutter: %q, want %q", i, got, want)
		}
	}
	for _, i := range []int{0, 2, 3} { // dimmed, kept and plain: the ● in Flag
		if !strings.HasPrefix(raw[2+i], flag) {
			t.Errorf("row %d does not lead with the Flag ●: %q", i, raw[2+i])
		}
	}
	// The cursor's row and a marked one hold it in the row's own role.
	v.Move(0, 2)
	v.ToggleMark(nil) // marks row 3; the cursor goes to row 4
	v.Move(0, -2)     // the cursor on row 2
	raw, plain = frame(80)
	if !strings.HasPrefix(plain[4], "●✦0x") || strings.HasPrefix(raw[4], flag) {
		t.Errorf("cursor row: %q", raw[4])
	}
	if !strings.HasPrefix(plain[5], "●"+MarkGlyph+"0x") || strings.HasPrefix(raw[5], flag) {
		t.Errorf("marked row: %q", raw[5])
	}
	for i, l := range plain[2:7] {
		if n := ansi.StringWidth(l); n > 80 {
			t.Errorf("row %d is %d cells wide", i, n)
		}
	}
	// Taken out of the cart, the marker goes.
	v.ClearMarks()
	delete(cart, ev[3].Key)
	if _, plain = frame(80); !strings.HasPrefix(plain[5], "  0x") {
		t.Errorf("out of the cart: %q", plain[5])
	}
	// Under wideCols and slimCols the gutter is the cart's cell alone.
	for _, w := range []int{wideCols - 1, slimCols - 1} {
		raw, plain = frame(w)
		if h := v.hdr(); !strings.HasPrefix(plain[h], "●0x") || !strings.HasPrefix(raw[h], flag) || !strings.HasPrefix(plain[h+1], " 0x") {
			t.Errorf("at %d columns: %q / %q", w, plain[h], plain[h+1])
		}
	}
}

// xorHit is a string the scan for XOR-encoded addresses found at off, as
// triage.XorEvidence makes it; typed is false for a text the store had.
func xorHit(off int64, s string, typed bool) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(ascii, s), "xorscan", s)
	if typed {
		e.Meta = map[string]string{"type": "decoded", "encoding": ascii}
	}
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "xorscan", Value: "decoded",
		Meta:  map[string]string{"from": evidence.FromScan, "key": "xor 0x5a", "ioc": "url"},
		Spans: []evidence.Span{{BufferID: buf, Offset: off, Length: int64(len(s)), Label: "url under xor 0x5a" + evidence.FromData}}}}
	return e
}

// The kind xor: a string the scan alone found. With
// the plain text in the file too it is xor+, and one FLOSS also decoded
// is stack. The xor chip lists the first two, the stack chip the third.
func TestXorKind(t *testing.T) {
	st := newStore()
	// As flossjson gives a decoded string: its child has no Meta type.
	both := evidence.New(evidence.StringValueKey(ascii, "http://both.example.com/a"), "floss", "http://both.example.com/a")
	both.Meta = map[string]string{"type": "decoded", "encoding": ascii}
	both.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded",
		Meta: map[string]string{"decoder": "0x401000", "decoded_at": "0x401234"}}}
	st.add(false, str(0x10, ascii, "plain text here"), str(0x20, ascii, "http://plain.example.com/a"), both)
	st.add(true, xorHit(0x100, "http://only.example.com/a", true), xorHit(0x200, "http://plain.example.com/a", false),
		xorHit(0x300, "http://both.example.com/a", false))
	v := New(st.get, 1<<12, false)
	frame := strings.Join(render(v, 100, 12), "\n")
	for _, w := range []string{` xor    `, ` xor+ `, `"http://only.example.com/a"`, ` stack `} {
		if !strings.Contains(frame, w) {
			t.Errorf("no %q in\n%s", w, frame)
		}
	}
	kinds := func() map[string]string {
		v.sync()
		out := map[string]string{}
		for _, i := range v.rows {
			out[v.ent(i).Value] = views.RowKind(v.ent(i))
		}
		return out
	}
	all := kinds()
	if all["http://only.example.com/a"] != "xor" || all["http://plain.example.com/a"] != "xor+" || all["http://both.example.com/a"] != "stack" || len(all) != 4 {
		t.Fatalf("kinds %v", all)
	}
	// The scan's own row is at its encoded bytes.
	v.StepKind(-2) // xor
	if v.kind.String() != "xor" {
		t.Fatalf("two steps back from all is %s", v.kind)
	}
	if got := offsets(v); !slices.Equal(got, []int64{0x20, 0x100}) {
		t.Errorf("xor chip %v", got)
	}
	if c, _ := v.Sort(); c == ColFrom {
		t.Error("the xor list is sorted by from, which it has no column for")
	}
	v.StepKind(1) // stack
	if got := kinds(); len(got) != 1 || got["http://both.example.com/a"] != "stack" {
		t.Errorf("stack chip %v", got)
	}
	// Its from column is FLOSS's decoder, not the scan.
	if f := strings.Join(render(v, 100, 12), "\n"); !strings.Contains(f, "decoded by 0x401000") || strings.Contains(f, "+1") {
		t.Errorf("the stack list's from column:\n%s", f)
	}
}

// TestClearFilters: [clear all] empties the search and puts the view's
// chips back, keeps the cursor on its string and the marks, and is false
// with nothing set. Filtered is what lights it: the goodware filter too.
func TestClearFilters(t *testing.T) {
	st := newStore()
	st.add(true, str(0, ascii, "short"), str(8, wide, "wide string"), str(40, ascii, "a much longer one"), str(80, ascii, "tab\there"))
	v := New(st.get, 100, false)
	if v.Filtered() || v.ClearFilters() {
		t.Fatal("a new view has something to clear")
	}
	sets := map[string]func(){
		"search": func() { v.SetFilter("longer", false) },
		"len":    func() { v.StepMinLen(3) },
		"kind":   func() { v.StepKind(1) },
		"source": func() { v.fl.source = "floss"; v.rebuild() },
		"tags":   func() { v.fl.tags = tagsInteresting; v.rebuild() },
	}
	for name, set := range sets {
		set()
		if !v.Filtered() || len(offsets(v)) == 4 {
			t.Errorf("%s: not filtered (%v)", name, offsets(v))
		}
		if !v.ClearFilters() || v.Filtered() || v.Filter() != "" {
			t.Errorf("%s: not cleared (search %q)", name, v.Filter())
		}
		if got := offsets(v); !slices.Equal(got, []int64{0, 8, 40, 80}) {
			t.Errorf("%s: cleared lists %v", name, got)
		}
	}
	// Every one at once, with the cursor on a string that passes them and
	// a row marked: both are kept, and the sort.
	v.SetSort(ColLen, false)
	v.SetFilter("longer", false)
	v.StepMinLen(3)
	v.StepKind(1)
	key, _ := v.CursorKey()
	v.ToggleMark(nil)
	if !v.ClearFilters() {
		t.Fatal("nothing cleared")
	}
	if k, _ := v.CursorKey(); k != key || v.Marks() != 1 {
		t.Errorf("the cursor is on %q (was %q), %d marked", k, key, v.Marks())
	}
	if c, desc := v.Sort(); c != ColLen || desc {
		t.Errorf("the sort is %v %v", c, desc)
	}
	if got := offsets(v); !slices.Equal(got, []int64{40, 8, 80, 0}) {
		t.Errorf("cleared lists %v", got)
	}
	// A sort by from goes with the stack list.
	v.StepKind(-1)
	if c, _ := v.Sort(); c != ColFrom {
		t.Fatalf("kinds: stack sorts by %v", c)
	}
	v.ClearFilters()
	if c, _ := v.Sort(); c != ColOffset {
		t.Errorf("cleared, the sort is still %v", c)
	}
	// The goodware filter is the shell's: it lights the button, and the
	// view's own clear has nothing to do.
	hide(v, views.Uncommon)
	if !v.Filtered() || v.ClearFilters() {
		t.Error("the goodware filter: Filtered or ClearFilters is wrong")
	}
	if b := v.SearchButtons()[0]; b.Role != theme.Button {
		t.Errorf("[clear all] with a filter set is drawn in %v", b.Role)
	}
}
