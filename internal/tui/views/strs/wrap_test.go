package strs

import (
	"strconv"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// wrapView is a Strings view over short strings with long ones at rows
// 1 (200 characters) and 3 (5,000), and [wrap lines] on.
func wrapView(on *bool) (*View, string, string) {
	st := newStore()
	long, huge := strings.Repeat("abcdefghij", 20), strings.Repeat("0123456789", 500)
	st.add(true,
		str(0x10, ascii, "short one"), str(0x100, ascii, long), str(0x400, ascii, "short two"),
		str(0x1000, ascii, huge), str(0x4000, ascii, "short three"), str(0x4100, ascii, "the last one"))
	v := New(st.get, 1<<20, false)
	v.SetWrap(func() bool { return *on })
	return v, long, huge
}

// The [wrap lines] switch: off, a string is one row, cut; on,
// a long string goes on over the next rows under the string column, all
// of it, and a click on any of its lines is its row.
func TestWrapLongStrings(t *testing.T) {
	on := false
	v, long, _ := wrapView(&on)
	const w, h = 80, 40
	lines := render(v, w, h)
	hdr := v.hdr()
	if !strings.HasSuffix(lines[hdr+1], "…") || strings.Contains(lines[hdr+2], "abcdefghij") && !strings.Contains(lines[hdr+2], "0x") {
		t.Fatalf("off: the long string is not one cut row:\n%s", strings.Join(lines, "\n"))
	}
	// The switch is the search row's, not a chip of the view's.
	if strings.Contains(lines[0], "wrap") {
		t.Errorf("the view draws a wrap chip: %q", lines[0])
	}
	bs := v.SearchButtons()
	if b := bs[len(bs)-1]; b.Label != "[wrap lines]" || b.Short != "[wrap]" || b.Role != theme.Chip || b.Zone != views.ZoneStrWrap {
		t.Errorf("the search row's switch: %+v", b)
	}
	if b := bs[0]; len(bs) != 2 || b.Label != "[clear all]" || b.Short != "" || b.Role != theme.Dim || b.Zone != views.ZoneStrClear {
		t.Errorf("the search row's [clear all]: %+v of %d", b, len(bs))
	}

	on = true
	lines = render(v, w, h)
	strX := v.lay.strX
	sw := w - strX
	text := `"` + long + `"`
	want := (len(text) + sw - 1) / sw
	var got strings.Builder
	for i := range want {
		l := []rune(lines[hdr+1+i])
		if i > 0 && strings.TrimSpace(string(l[:strX])) != "" {
			t.Errorf("line %d of the string is not under the string column: %q", i, string(l))
		}
		got.WriteString(string(l[strX:]))
	}
	if got.String() != text {
		t.Errorf("wrapped to %q, want %q", got.String(), text)
	}
	if l := lines[hdr+1+want]; !strings.Contains(l, `"short·two"`) {
		t.Errorf("the next row is not under the string's %d lines: %q", want, l)
	}
	for _, l := range lines {
		if n := ansi.StringWidth(l); n > w {
			t.Errorf("a line is %d cells of %d: %q", n, w, l)
		}
	}
	// Every line of the string is row 1, and the row under it row 2.
	for i := range want {
		p := views.Point{X: strX + 2, Y: hdr + 1 + i}
		if r, ok := v.RangeRow(p); !ok || r != 1 {
			t.Errorf("line %d: row %d, %v", i, r, ok)
		}
		if z := v.Hit(p); z != views.ZoneData {
			t.Errorf("line %d: zone %v", i, z)
		}
	}
	if !v.MoveTo(views.Point{X: strX, Y: hdr + 1 + want}) || v.CursorRow() != 2 {
		t.Errorf("a click under the string put the cursor on row %d", v.CursorRow())
	}
	if !v.MoveTo(views.Point{X: strX, Y: hdr + want}) || v.CursorRow() != 1 {
		t.Errorf("a click on the string's last line put the cursor on row %d", v.CursorRow())
	}
	// The cursor's row is filled on every line of it.
	raw := strings.Split(v.Render(views.Context{W: w, H: h, Tokens: mono, Focused: true}), "\n")
	for i := range want {
		if n := ansi.StringWidth(raw[hdr+1+i]); n != w {
			t.Errorf("the cursor's line %d is %d cells wide, want %d", i, n, w)
		}
	}
}

// tallView is a Strings view with [wrap lines] on over short strings, one of
// 1,900 characters at row 1 and one of 5,000 at row 3: both taller than
// a 20-line frame's list.
func tallView() (*View, string, string) {
	st := newStore()
	var a, b strings.Builder
	for i := 0; a.Len() < 1900; i++ {
		a.WriteString(strconv.Itoa(i) + ",")
	}
	for i := 0; b.Len() < 5000; i++ {
		b.WriteString(strconv.Itoa(i) + ";")
	}
	long, huge := a.String()[:1900], b.String()[:5000]
	st.add(true,
		str(0x10, ascii, "short one"), str(0x100, ascii, long), str(0x4000, ascii, "short two"),
		str(0x8000, ascii, huge), str(0x10000, ascii, "short three"), str(0x10100, ascii, "the last one"))
	v := New(st.get, 1<<20, false)
	v.SetWrap(func() bool { return true })
	return v, long, huge
}

// seen is what was read of the wrapped string at row r in a frame: the
// text of each of its lines that is on the screen, by the string's line.
func seen(t *testing.T, v *View, lines []string, w, r int, into map[int]string) (note string) {
	t.Helper()
	i := r - v.rowTop
	if i < 0 || i+1 >= len(v.rowY) {
		return ""
	}
	hdr, strX, in := v.hdr(), v.lay.strX, w-v.wrapRest
	for y := max(v.rowY[i], 0); y < v.rowY[i+1]; y++ {
		l := []rune(lines[hdr+y])
		k, x := y-v.rowY[i], in
		if k == 0 {
			x = strX
		}
		if text := strings.TrimSpace(string(l)); strings.HasPrefix(text, CutMark) {
			note = text
			continue
		}
		into[k] = strings.TrimRight(string(l[min(x, len(l)):]), " ")
	}
	return note
}

func joined(m map[int]string) string {
	var b strings.Builder
	for k := 0; k < len(m); k++ {
		b.WriteString(m[k])
	}
	return b.String()
}

// A wrapped string is all on the screen, up to wrapChars characters
// (it was 12 lines, and the list's height): one taller
// than the list is read to its end with the arrow keys, a line a key,
// and the next key is the next row.
func TestWrapShowsTheWholeString(t *testing.T) {
	v, long, huge := tallView()
	const w, h = 80, 20
	render(v, w, h)
	read := func(r int, next func()) (string, string, int) {
		got, note, keys := map[int]string{}, "", 0
		for ; v.CursorRow() <= r && keys < 500; keys++ {
			lines := render(v, w, h)
			if len(lines) > h {
				t.Fatalf("row %d: %d lines of %d", r, len(lines), h)
			}
			for _, l := range lines {
				if n := ansi.StringWidth(l); n > w {
					t.Fatalf("a line is %d cells of %d: %q", n, w, l)
				}
			}
			if v.CursorRow() == r {
				if n := seen(t, v, lines, w, r, got); n != "" {
					note = n
				}
			}
			next()
		}
		return joined(got), note, keys
	}
	down := func() { v.Move(0, 1) }
	text, note, keys := read(1, down)
	if text != `"`+long+`"` {
		t.Errorf("the 1,900-character string read as %d characters:\n%q", len(text), text)
	}
	if note != "" {
		t.Errorf("it is not cut, and says %q", note)
	}
	if keys < 10 {
		t.Errorf("%d keys took the cursor past a string taller than the list", keys)
	}
	if v.CursorRow() != 2 {
		t.Fatalf("after it the cursor is on row %d", v.CursorRow())
	}
	text, note, _ = read(3, down)
	if text != `"`+huge[:wrapChars]+`"` {
		t.Errorf("the 5,000-character string read as %d characters, want its first %d:\n%q", len(text), wrapChars, text)
	}
	if want := CutMark + " cut at 2,000 of 5,000 characters"; !strings.HasPrefix(note, want) {
		t.Errorf("the line under it is %q, want %q…", note, want)
	}

	// The wheel reads it too, and takes the cursor only when its row has
	// left the screen.
	v.Top()
	render(v, w, h)
	got, n := map[int]string{}, ""
	for range 200 {
		lines := render(v, w, h)
		if x := seen(t, v, lines, w, 3, got); x != "" {
			n = x
		}
		v.Scroll(1)
	}
	if joined(got) != `"`+huge[:wrapChars]+`"` || n == "" {
		t.Errorf("the wheel read %d characters of it, note %q", len(joined(got)), n)
	}
	render(v, w, h)
	if v.rowTop+len(v.rowY)-1 != v.Rows() || v.rowY[len(v.rowY)-1] != h-v.hdr() {
		t.Errorf("scrolled to the end: rows %d.. of %d, %d lines drawn", v.rowTop, v.Rows(), v.rowY[len(v.rowY)-1])
	}
	if c := v.CursorRow(); c < v.rowTop {
		t.Errorf("the cursor (row %d) is over the screen (from row %d)", c, v.rowTop)
	}
}

// Coming up onto a row taller than the list shows its end, and the keys
// read it back to its start; G is the last row's end, g the first's
// start; a click on a line of a row that is half over the list is that
// row, and does not move it.
func TestWrapTallRowKeysAndClicks(t *testing.T) {
	v, long, _ := tallView()
	const w, h = 80, 20
	render(v, w, h)
	hdr, listH := v.hdr(), h-v.hdr()
	v.nav.Cur = 2
	render(v, w, h)
	v.Move(0, -1)
	lines := render(v, w, h)
	if v.CursorRow() != 1 || v.rowTop != 1 || v.rowY[1] != listH {
		t.Fatalf("up onto the tall row: cursor %d, top %d, rows at %v", v.CursorRow(), v.rowTop, v.rowY)
	}
	if last := strings.TrimRight(lines[h-1], " "); !strings.HasSuffix(last, long[len(long)-1:]+`"`) {
		t.Errorf("its end is not the last line: %q", last)
	}
	got, keys := map[int]string{}, 0
	for ; v.CursorRow() == 1 && keys < 200; keys++ {
		seen(t, v, render(v, w, h), w, 1, got)
		v.Move(0, -1)
	}
	if joined(got) != `"`+long+`"` || v.CursorRow() != 0 {
		t.Errorf("read back up: %d characters, cursor on row %d", len(joined(got)), v.CursorRow())
	}

	// A click on a line of the row that starts over the list.
	v.nav.Cur = 0
	render(v, w, h)
	v.Scroll(5)
	render(v, w, h)
	if v.rowTop != 1 || v.rowY[0] != -4 {
		t.Fatalf("five lines down: top %d, rows at %v", v.rowTop, v.rowY)
	}
	if !v.MoveTo(views.Point{X: v.lay.strX, Y: hdr + 3}) || v.CursorRow() != 1 {
		t.Fatalf("the click put the cursor on row %d", v.CursorRow())
	}
	render(v, w, h)
	if v.rowTop != 1 || v.rowY[0] != -4 {
		t.Errorf("the click moved the row: top %d, rows at %v", v.rowTop, v.rowY)
	}

	v.Bottom()
	render(v, w, h)
	if v.CursorRow() != v.Rows()-1 || v.rowY[len(v.rowY)-1] != listH || v.rowTop+len(v.rowY)-1 != v.Rows() {
		t.Errorf("G: cursor %d, top %d, rows at %v", v.CursorRow(), v.rowTop, v.rowY)
	}
	// A mark on the last row leaves it where it is being read.
	v.Top()
	render(v, w, h)
	for n := 0; v.CursorRow() < 3 && n < 200; n++ {
		v.Move(0, 1)
		render(v, w, h)
	}
	for range 5 {
		v.Move(0, 1)
	}
	render(v, w, h)
	at := v.rowY[0]
	if v.CursorRow() != 3 || at != -5 {
		t.Fatalf("five lines into the tall row: cursor %d, rows at %v", v.CursorRow(), v.rowY)
	}
	v.nav.N, v.rows = 4, v.rows[:4] // it is the last row now
	if !v.ToggleMark(nil) {
		t.Fatal("no mark")
	}
	render(v, w, h)
	if v.CursorRow() != 3 || v.rowY[0] != at {
		t.Errorf("the mark moved the row: cursor %d, rows at %v, was %d", v.CursorRow(), v.rowY, at)
	}
	v.ClearMarks()
	v.Top()
	render(v, w, h)
	if v.CursorRow() != 0 || v.rowTop != 0 || v.rowY[0] != 0 {
		t.Errorf("g: cursor %d, top %d, rows at %v", v.CursorRow(), v.rowTop, v.rowY)
	}
	// The page keys get to both ends.
	for range 40 {
		v.Page(1)
		render(v, w, h)
	}
	if v.CursorRow() != v.Rows()-1 {
		t.Errorf("paged down: cursor on row %d of %d", v.CursorRow(), v.Rows())
	}
	for range 40 {
		v.Page(-1)
		render(v, w, h)
	}
	if v.CursorRow() != 0 || v.rowTop != 0 || v.rowY[0] != 0 {
		t.Errorf("paged up: cursor %d, top %d, rows at %v", v.CursorRow(), v.rowTop, v.rowY)
	}
}

// A row that fits is whole on the screen when the cursor is on it, and
// the cut string's line is in the warning role, not the string's.
func TestWrapCursorRowWholeAndCutLine(t *testing.T) {
	on := true
	v, _, _ := wrapView(&on)
	const w, h = 80, 60
	render(v, w, h)
	for r := range v.Rows() {
		v.nav.Cur = r
		render(v, w, h)
		i := r - v.rowTop
		if i < 0 || i+1 >= len(v.rowY) || v.rowY[i] < 0 {
			t.Fatalf("cursor on row %d: not whole (top %d, %v)", r, v.rowTop, v.rowY)
		}
		if n, want := v.rowY[i+1]-v.rowY[i], v.rowH(r); n != want {
			t.Errorf("cursor on row %d: %d of its %d lines drawn", r, n, want)
		}
	}
	v.nav.Cur = 0
	th := theme.Resolve(theme.Mocha())
	raw := strings.Split(v.Render(views.Context{W: w, H: h, Tokens: th}), "\n")
	note := ""
	for _, l := range raw {
		if strings.Contains(l, CutMark) {
			note = l
		}
	}
	if want := th.Render(theme.LintWarning, cutNote(5000, v.noteW)); !strings.Contains(note, want) {
		t.Errorf("the cut line is %q, want %q in it", note, want)
	}
}

// A hidden character is an escape in the Hidden role on whichever line
// it lands, and a line cut inside one keeps the role.
func TestWrapKeepsHiddenEscapes(t *testing.T) {
	st := newStore()
	s := strings.Repeat("x", 30) + "\u202e" + strings.Repeat("y", 60) + "\t" + strings.Repeat("z", 40)
	st.add(true, str(0x10, utf8s, s))
	v := New(st.get, 1<<20, false)
	v.SetWrap(func() bool { return true })
	for w := 50; w < 90; w++ {
		raw := v.Render(views.Context{W: w, H: 12, Tokens: mono})
		if strings.ContainsAny(raw, "\u202e\t") {
			t.Fatalf("w=%d: a hidden character is drawn raw", w)
		}
		plain := strings.Split(ansi.Strip(raw), "\n")
		var got strings.Builder
		for i, l := range plain[v.hdr():] {
			if ansi.StringWidth(l) > w {
				t.Errorf("w=%d: a line is %d cells: %q", w, ansi.StringWidth(l), l)
			}
			r, in := []rune(l), w-v.wrapRest // the next lines' indent
			if i == 0 {
				in = v.lay.strX
			}
			got.WriteString(string(r[min(in, len(r)):]))
		}
		want := ansi.Strip(quoteEsc(mono, s))
		if strings.TrimRight(got.String(), " ") != want {
			t.Errorf("w=%d: wrapped to %q, want %q", w, got.String(), want)
		}
		// Each piece of an escape is in the Hidden role.
		for _, piece := range wrapLines(quoteEsc(mono, s), v.wrapFirst, v.wrapRest) {
			if esc := mono.Render(theme.Hidden, "x"); strings.Contains(ansi.Strip(piece), `\u`) && esc != "x" && !strings.Contains(piece, "\x1b[") {
				t.Errorf("w=%d: an escape lost its role: %q", w, piece)
			}
		}
	}
}

// Under wrapMin cells of string column a row stays one line.
func TestWrapNotInANarrowFrame(t *testing.T) {
	on := true
	v, _, _ := wrapView(&on)
	lines := render(v, 18, 20)
	if got := len(lines) - v.hdr(); got != v.Rows() {
		t.Errorf("18 cells wide: %d lines for %d rows:\n%s", got, v.Rows(), strings.Join(lines, "\n"))
	}
	if len(v.rowY) != 0 {
		t.Errorf("rowY %v", v.rowY)
	}
}

// A line never draws more than its width: a two-cell character that
// would straddle a line's end starts the next one, and nothing is lost.
func TestWrapLinesWideCharacters(t *testing.T) {
	text := strings.Repeat("ab日本語cd", 9)
	for w := 3; w < 40; w++ {
		ls := wrapLines(text, w, w)
		for _, l := range ls {
			if n := ansi.StringWidth(l); n > w || n == 0 {
				t.Errorf("w=%d: a line of %d cells: %q", w, n, l)
			}
		}
		if got := strings.Join(ls, ""); got != text {
			t.Errorf("w=%d: %q", w, got)
		}
	}
}

// Where the string column is under wrapCol cells (the Inspector beside a
// small center), a wrapped string's next lines have the row from
// wrapIndent, not a dozen cells under the column.
func TestWrapUsesTheRowInANarrowPanel(t *testing.T) {
	on := true
	v, long, _ := wrapView(&on)
	const w = 42
	lines := render(v, w, 30)
	hdr, strX := v.hdr(), v.lay.strX
	if w-strX >= wrapCol || v.wrapRest != w-wrapIndent {
		t.Fatalf("string column %d cells, next lines %d", w-strX, v.wrapRest)
	}
	var got strings.Builder
	got.WriteString(string([]rune(lines[hdr+1])[strX:]))
	for _, l := range lines[hdr+2:] {
		if !strings.HasPrefix(l, strings.Repeat(" ", wrapIndent)) || strings.Contains(l, "0x") {
			break
		}
		if n := ansi.StringWidth(l); n > w {
			t.Errorf("a line of %d cells: %q", n, l)
		}
		got.WriteString(l[wrapIndent:])
	}
	if want := `"` + long + `"`; got.String() != want {
		t.Errorf("wrapped to %q, want %q:\n%s", got.String(), want, strings.Join(lines, "\n"))
	}
}

// A space of a string is a faded centre dot: one
// cell as the space was, in the Space role, on a plain row, a coloured
// one and the cursor's, which keeps its role after the dot; and wrapped.
func TestSpacesAreDots(t *testing.T) {
	tk := theme.Resolve(theme.Mocha())
	if got, want := ansi.Strip(quoteEsc(tk, "  cmd  /c x ")), `"··cmd··/c·x·"`; got != want {
		t.Errorf("drawn %q, want %q", got, want)
	}
	open, closeSeq := tk.SGR(theme.Space)
	if open == "" {
		t.Fatal("the Space role has no style")
	}
	if got, want := quoteEsc(tk, "a  b"), `"a`+open+"··"+closeSeq+`b"`; got != want {
		t.Errorf("a run of spaces is not one span: %q, want %q", got, want)
	}
	if got := quoteEsc(tk, "nospace"); got != `"nospace"` {
		t.Errorf("a string with no space: %q", got)
	}
	// U+00A0 is not a space: it stays blank.
	if got := ansi.Strip(quoteEsc(tk, "a\u00a0b")); got != "\"a\u00a0b\"" {
		t.Errorf("a no-break space: %q", got)
	}
	if n := ansi.StringWidth(quoteEsc(tk, " a b ")); n != 7 {
		t.Errorf("width %d, want 7", n)
	}
	// The cursor row keeps its role after the dots.
	row := tk.RenderEsc(theme.Cursor, quoteEsc(tk, "a b"))
	cur, _ := tk.SGR(theme.Cursor)
	if !strings.Contains(row, closeSeq+cur+`b"`) {
		t.Errorf("the cursor's role is not put back after a dot: %q", row)
	}
	// Wrapped: every cell of the string, dots among them.
	lines := wrapLines(quoteEsc(tk, "one two three four"), 8, 8)
	var all strings.Builder
	for _, l := range lines {
		all.WriteString(ansi.Strip(l))
	}
	if all.String() != `"one·two·three·four"` {
		t.Errorf("wrapped to %q", all.String())
	}
}
