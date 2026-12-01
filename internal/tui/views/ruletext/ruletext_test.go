package ruletext

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
)

func TestEditorOps(t *testing.T) {
	e := New("ab\n\tcd\n")
	if strings.Join(e.lines, "|") != "ab|    cd" || e.Dirty() {
		t.Fatalf("lines %q dirty %v", e.lines, e.Dirty())
	}
	e.col = 1
	e.Insert("X\nY")
	if strings.Join(e.lines, "|") != "aX|Yb|    cd" || e.row != 1 || e.col != 1 || !e.Dirty() {
		t.Fatalf("insert %q %d:%d", e.lines, e.row, e.col)
	}
	e.col = 0
	e.backspace() // joins with the line above
	if strings.Join(e.lines, "|") != "aXYb|    cd" || e.row != 0 || e.col != 2 {
		t.Fatalf("backspace %q %d:%d", e.lines, e.row, e.col)
	}
	e.col = len(e.lines[0])
	e.del() // joins the next line
	if strings.Join(e.lines, "|") != "aXYb    cd" {
		t.Fatalf("del %q", e.lines)
	}
	e.Insert("\x1b[31mé\x00")
	if e.lines[0] != "aXYb[31mé    cd" {
		t.Errorf("control characters kept: %q", e.lines[0])
	}
	e.moveCol(-1)
	if !strings.HasPrefix(e.lines[0][e.col:], "é") {
		t.Errorf("moveCol split a rune: %d", e.col)
	}
	if e.Value() != strings.Join(e.lines, "\n")+"\n" {
		t.Error("value")
	}
	e.Saved()
	if e.Dirty() {
		t.Error("dirty after Saved")
	}
}

// TestRender: Render draws the lines around the cursor inside the width,
// the cursor's long line on the rows it needs with the cursor on the last
// of them, and a click lands on the line and column drawn there.
func TestRender(t *testing.T) {
	var ls []string
	for i := range 200 {
		ls = append(ls, strings.Repeat("x", i))
	}
	e := New(strings.Join(ls, "\n"))
	tk := theme.Resolve(theme.MonoTheme())
	e.SetCursor(150)
	e.Key(key("end"), 5)
	out := e.Render(tk, Opts{W: 40, H: 8, Editing: true})
	if len(out) != 8 {
		t.Fatalf("%d lines drawn", len(out))
	}
	for _, l := range out {
		if w := ansi.StringWidth(l); w > 40 {
			t.Errorf("a line is %d wide: %q", w, ansi.Strip(l))
		}
	}
	// The cursor is after the line's end, on its last row, the last drawn.
	if last := out[7]; !strings.HasPrefix(ansi.Strip(last), "     "+FoldMark+"x") || !strings.HasSuffix(last, tk.Render(theme.Cursor, " ")) {
		t.Errorf("the cursor's row: %q", ansi.Strip(last))
	}
	first := slices.IndexFunc(out, func(l string) bool { return strings.HasPrefix(ansi.Strip(l), "150  x") })
	if first < 0 {
		t.Fatalf("line 150 does not start on screen: %q", out)
	}
	if !e.Click(Gutter+3, first) {
		t.Fatal("click on the line's first row")
	}
	if line, col := e.Cursor(); line != 150 || col != 4 {
		t.Errorf("click: line %d col %d", line, col)
	}
	if e.Click(0, 5000) {
		t.Error("a click past the text landed")
	}
}

func key(name string) tea.KeyPressMsg {
	if name == "end" {
		return tea.KeyPressMsg{Code: tea.KeyEnd}
	}
	return tea.KeyPressMsg{Code: []rune(name)[0], Text: name}
}

func press(e *Editor, keys ...string) {
	for _, k := range keys {
		e.Key(keyMsg(k), 10)
	}
}

// keyMsg is a key as bubbletea names it ("shift+down", "ctrl+a", "x").
func keyMsg(name string) tea.KeyPressMsg {
	codes := map[string]rune{
		"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
		"home": tea.KeyHome, "end": tea.KeyEnd, "pgup": tea.KeyPgUp, "pgdown": tea.KeyPgDown,
		"backspace": tea.KeyBackspace, "delete": tea.KeyDelete, "enter": tea.KeyEnter,
		"tab": tea.KeyTab, "space": tea.KeySpace,
	}
	var mod tea.KeyMod
	rest := name
	for {
		switch {
		case strings.HasPrefix(rest, "shift+"):
			mod |= tea.ModShift
			rest = rest[6:]
			continue
		case strings.HasPrefix(rest, "ctrl+"):
			mod |= tea.ModCtrl
			rest = rest[5:]
			continue
		case strings.HasPrefix(rest, "alt+"):
			mod |= tea.ModAlt
			rest = rest[4:]
			continue
		}
		break
	}
	if c, ok := codes[rest]; ok {
		return tea.KeyPressMsg{Code: c, Mod: mod}
	}
	r := []rune(rest)[0]
	if mod != 0 {
		return tea.KeyPressMsg{Code: r, Mod: mod}
	}
	return tea.KeyPressMsg{Code: r, Text: rest}
}

func text(e *Editor) string { return strings.Join(e.lines, "|") }

// TestSelectBackspaceJoins: a selection over three lines, deleted with
// backspace, joins what is left of the first and the last.
func TestSelectBackspaceJoins(t *testing.T) {
	e := New("one\ntwo\nthree\nfour")
	e.ClickLine(1, Gutter+1) // after "o"
	press(e, "shift+down", "shift+down", "shift+right")
	if got := e.Selection(); got != "ne\ntwo\nth" {
		t.Fatalf("selection %q", got)
	}
	press(e, "backspace")
	if text(e) != "oree|four" || e.row != 0 || e.col != 1 || e.HasSelection() {
		t.Fatalf("after backspace %q %d:%d", text(e), e.row, e.col)
	}
}

// TestShiftDownExtends: shift+down from the middle of a line selects to
// the same column below, and another one goes further; a plain move drops it.
func TestShiftDownExtends(t *testing.T) {
	e := New("abcd\nefgh\nijkl")
	e.ClickLine(1, Gutter+2)
	press(e, "shift+down")
	if got := e.Selection(); got != "cd\nef" {
		t.Fatalf("one shift+down: %q", got)
	}
	press(e, "shift+down")
	if got := e.Selection(); got != "cd\nefgh\nij" {
		t.Fatalf("two: %q", got)
	}
	press(e, "shift+end", "shift+home")
	if got := e.Selection(); got != "cd\nefgh\n" {
		t.Fatalf("shift+home: %q", got)
	}
	press(e, "left")
	if e.HasSelection() {
		t.Error("a plain move kept the selection")
	}
}

// TestSelectAllType: ctrl+a then typing replaces everything; Home is
// still the start of the line.
func TestSelectAllType(t *testing.T) {
	e := New("rule a {\n  condition: true\n}")
	press(e, "ctrl+a", "x", "y")
	if e.Value() != "xy\n" {
		t.Fatalf("value %q", e.Value())
	}
	press(e, "home")
	if e.col != 0 || e.HasSelection() {
		t.Errorf("home: col %d", e.col)
	}
	press(e, "ctrl+z")
	if e.Value() != "rule a {\n  condition: true\n}\n" {
		t.Errorf("undo of the replacing typing: %q", e.Value())
	}
}

// TestUndoMultiLineDelete: undo puts back a deleted selection, redo
// takes it out again; typing in a row is one step.
func TestUndoMultiLineDelete(t *testing.T) {
	e := New("a1\nb2\nc3")
	press(e, "end", "x", "y", "z")
	if text(e) != "a1xyz|b2|c3" {
		t.Fatalf("typed %q", text(e))
	}
	press(e, "home", "shift+down", "shift+down", "delete")
	if text(e) != "c3" {
		t.Fatalf("deleted %q", text(e))
	}
	press(e, "ctrl+z")
	if text(e) != "a1xyz|b2|c3" {
		t.Fatalf("undo %q", text(e))
	}
	press(e, "ctrl+y")
	if text(e) != "c3" {
		t.Fatalf("redo %q", text(e))
	}
	press(e, "ctrl+z", "ctrl+z")
	if text(e) != "a1|b2|c3" {
		t.Fatalf("the typing is one step: %q", text(e))
	}
	if e.Undo() || e.Dirty() {
		t.Error("an undo past the start, or the start is not clean")
	}
}

// TestClearUndo: Replace (rule.clear) is a step ctrl+z takes back.
func TestClearUndo(t *testing.T) {
	e := New("rule old {\n  condition: false\n}")
	press(e, "down", "end", "!")
	before := e.Value()
	e.Replace("rule blank {\n  condition:\n}")
	if !strings.HasPrefix(e.Value(), "rule blank") || !e.Dirty() || e.row != 0 {
		t.Fatalf("replace %q dirty %v", e.Value(), e.Dirty())
	}
	press(e, "ctrl+z")
	if e.Value() != before {
		t.Fatalf("undo of the clear: %q", e.Value())
	}
}

// TestCutKill: Cut returns the selection and takes it out; ctrl+k deletes
// a selection, and without one deletes to the line's end.
func TestCutKill(t *testing.T) {
	e := New("hello world\nnext")
	press(e, "shift+right", "shift+right")
	if got := e.Cut(); got != "he" || text(e) != "llo world|next" {
		t.Fatalf("cut %q left %q", got, text(e))
	}
	if e.Cut() != "" {
		t.Error("a cut with nothing selected")
	}
	press(e, "shift+end", "ctrl+k")
	if text(e) != "|next" {
		t.Fatalf("ctrl+k on a selection %q", text(e))
	}
	press(e, "ctrl+k")
	if text(e) != "next" {
		t.Fatalf("ctrl+k at a line's end %q", text(e))
	}
}

// TestDragSelects: a press then a drag selects from the press to the
// pointer, across lines, and the selection is drawn in its role.
func TestDragSelects(t *testing.T) {
	e := New("alpha\nbravo\ncharlie")
	e.Click(Gutter+2, 0)
	e.Drag(Gutter+3, 2)
	if got := e.Selection(); got != "pha\nbravo\ncha" {
		t.Fatalf("drag %q", got)
	}
	e.Drag(Gutter+1, 0) // back over the press: the other way
	if got := e.Selection(); got != "l" {
		t.Fatalf("drag back %q", got)
	}
	e.Drag(Gutter, 99) // below the text: its last line
	if e.row != 2 {
		t.Errorf("drag below: row %d", e.row)
	}
	tk := theme.Resolve(theme.MonoTheme())
	for _, l := range e.Render(tk, Opts{W: 30, H: 5, Editing: true}) {
		if w := ansi.StringWidth(l); w > 30 {
			t.Errorf("a line is %d wide", w)
		}
	}
	if !strings.Contains(e.RenderRow(tk, 2, 0, Opts{W: 30, Editing: true}), tk.Render(theme.Selection, "bravo")) {
		t.Error("the selected line is not drawn in the selection role")
	}
	e.Click(Gutter, 0)
	if e.HasSelection() {
		t.Error("a click kept the selection")
	}
}

// FuzzEditor: no key sequence panics, and the cursor stays on a rune
// start inside the text.
func FuzzEditor(f *testing.F) {
	f.Add([]byte("\x00\x01\x02abc\x03\x04\x10\x11\x12"))
	f.Add([]byte{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24})
	keys := []string{"up", "down", "left", "right", "home", "end", "pgup", "pgdown",
		"shift+up", "shift+down", "shift+left", "shift+right", "shift+home", "shift+end",
		"shift+pgup", "shift+pgdown", "ctrl+a", "ctrl+e", "ctrl+k", "ctrl+z", "ctrl+y", "ctrl+d",
		"backspace", "delete", "enter", "tab", "space", "x", "é", "{", "世"}
	f.Fuzz(func(t *testing.T, ops []byte) {
		e := New("rule a {\n  strings:\n    $a = \"é世\"\n  condition:\n    $a\n}")
		tk := theme.Resolve(theme.MonoTheme())
		for i, b := range ops {
			switch b % 40 {
			case 33:
				e.Insert("p\nq\r\nr")
			case 34:
				e.Cut()
			case 35:
				e.Click(int(b), int(b)%7)
			case 36:
				e.Drag(int(b)%13, int(b)%9-2)
			case 37:
				e.Replace("rule b {\n}")
			case 38:
				e.Render(tk, Opts{W: 12 + i%20, H: 4, Editing: true})
			case 39:
				e.Undo()
			default:
				e.Key(keyMsg(keys[int(b)%len(keys)]), 3)
			}
			if e.row < 0 || e.row >= len(e.lines) || e.col < 0 || e.col > len(e.lines[e.row]) {
				t.Fatalf("cursor %d:%d out of %d lines", e.row, e.col, len(e.lines))
			}
			if l := e.lines[e.row]; e.col < len(l) && !utf8.RuneStart(l[e.col]) {
				t.Fatalf("cursor inside a rune: %q at %d", l, e.col)
			}
			if a := e.anchor; e.selecting && (a.row >= len(e.lines) || a.col > len(e.lines[a.row])) {
				t.Fatalf("anchor %v out of the text", a)
			}
			_ = e.Selection()
		}
	})
}

// TestSoftWrap: a line longer than the text is wide is drawn on the rows
// under it, nothing cut ("the rules area does not wrap,
// and the strings scroll off the page"): every character is on a row, no
// row is wider than the editor, the later rows start with FoldMark; a
// click on a later row puts the cursor in that part of the line, up and
// down step through the rows, a drag selects across them, and the wheel
// stops at the last row.
func TestSoftWrap(t *testing.T) {
	long := `        $s1 = "` + strings.Repeat("ABCDEFGHIJ", 9) + `" ascii wide`
	e := New("rule r {\n    strings:\n" + long + "\n    condition:\n        any of them\n}")
	tk := theme.Resolve(theme.MonoTheme())
	const W, H = 40, 30
	rows := e.Render(tk, Opts{W: W, H: H})
	if len(rows) != e.Rows() || e.Rows() <= e.Lines() {
		t.Fatalf("%d rows drawn, %d in the layout, %d lines", len(rows), e.Rows(), e.Lines())
	}
	text := ""
	for i, r := range rows {
		p := ansi.Strip(r)
		if w := ansi.StringWidth(p); w > W {
			t.Errorf("row %d is %d cells: %q", i, w, p)
		}
		if strings.Contains(p, "…") {
			t.Errorf("row %d is cut: %q", i, p)
		}
		body := p[Gutter:]
		if rest, ok := strings.CutPrefix(body, FoldMark); ok {
			text += rest
		} else {
			text += "\n" + body
		}
	}
	if want := strings.TrimSuffix(e.Value(), "\n"); strings.TrimPrefix(text, "\n") != want {
		t.Errorf("drawn text\n%q\nwant\n%q", text, want)
	}
	if n := e.LineRows(3); n < 3 || e.LineRows(1) != 1 {
		t.Fatalf("the long line has %d rows", n)
	}
	// Every place in the text is on one row, and that row gives it back.
	for row, l := range e.lines {
		for col := 0; col <= len(l); col++ {
			v, k := e.layout().visual(row, col)
			x := e.cellX(row, k, col)
			if x > W-Gutter-1 {
				t.Fatalf("%d:%d is at cell %d", row, col, x)
			}
			if r2, c2 := e.place(v, x); r2 != row || c2 != col {
				t.Fatalf("%d:%d → row %d cell %d → %d:%d", row, col, v, x, r2, c2)
			}
		}
	}
	// A click on the long line's second row.
	if !e.Click(Gutter+foldW+3, 3) {
		t.Fatal("no text under the click")
	}
	from, _ := e.rowOf(2, 1)
	if e.row != 2 || e.col != from+3 {
		t.Fatalf("click on the second row: %d:%d, want 2:%d", e.row, e.col, from+3)
	}
	if line, sub := e.CursorRow(); line != 3 || sub != 1 {
		t.Errorf("CursorRow %d, %d", line, sub)
	}
	// Up is the row above in the same line; down twice is its third row.
	press(e, "up")
	if e.row != 2 || e.col >= from {
		t.Errorf("up: %d:%d", e.row, e.col)
	}
	press(e, "down", "down")
	if _, sub := e.CursorRow(); e.row != 2 || sub != 2 {
		t.Errorf("down, down: line %d row %d", e.row+1, sub)
	}
	// The cursor's row is drawn with the cursor on it, and no other.
	lit := 0
	for _, r := range e.Render(tk, Opts{W: W, H: H, Editing: true}) {
		lit += strings.Count(r, tk.Render(theme.Cursor, string(e.lines[e.row][e.col])))
	}
	if lit != 1 {
		t.Errorf("the cursor is drawn %d times", lit)
	}
	// A drag from the first row of the long line to its third selects
	// what is between, over the fold.
	e.Click(Gutter+10, 2)
	a := e.col
	e.Drag(Gutter+foldW+4, 4)
	if e.row != 2 || e.Selection() != e.lines[2][a:e.col] || e.col <= a+20 {
		t.Errorf("drag over the fold: %q", e.Selection())
	}
	// A line's own row of the wizard's: the same places.
	e.ClickLineRow(3, 2, Gutter+foldW)
	if from2, _ := e.rowOf(2, 2); e.col != from2 {
		t.Errorf("ClickLineRow: col %d, want %d", e.col, from2)
	}
	// The wheel stops with the last row at the bottom, and says so.
	if !e.Scroll(100, 4) || e.Top() != e.Rows()-4 || e.Scroll(1, 4) {
		t.Errorf("scrolled to row %d of %d", e.Top(), e.Rows())
	}
	if got := e.Render(tk, Opts{W: W, H: 4}); len(got) != 4 || !strings.HasSuffix(ansi.Strip(got[3]), "}") {
		t.Errorf("the last rows: %q", got)
	}
	// Typing where the editor has not been drawn yet does not wrap.
	n := New(long)
	n.MoveRow(1)
	if n.Rows() != 1 {
		t.Errorf("an editor not drawn yet has %d rows", n.Rows())
	}
}

// FuzzWrap: at any width, over any text, each place of a line is on one
// row that gives it back, no row is wider than the editor, and the rows
// of a line are its text.
func FuzzWrap(f *testing.F) {
	f.Add("rule a { strings: $a = \"0123456789012345678901234567890123456789\" condition: $a }", 12)
	f.Add("世界世界世界世界世界世界 é\u0301 wide", 7)
	f.Add("", 6)
	f.Add("a\nb\n\nccccccccccccccc", 1)
	f.Fuzz(func(t *testing.T, text string, w int) {
		if w < -2 || w > 200 || len(text) > 4096 {
			return
		}
		e := New(text)
		tk := theme.Resolve(theme.MonoTheme())
		rows := e.Render(tk, Opts{W: w, H: 1 << 20, Editing: true})
		if w <= Gutter {
			return
		}
		if len(rows) != e.Rows() {
			t.Fatalf("%d rows drawn, %d laid out", len(rows), e.Rows())
		}
		for row, l := range e.lines {
			st := e.layout().starts[row]
			for k := range st {
				from, to := e.rowOf(row, k)
				if from > to || !utf8.RuneStart(byteAt(l, from)) {
					t.Fatalf("row %d of line %d is [%d,%d)", k, row, from, to)
				}
				// A row holds at least one character, however narrow.
				if cells := ansi.StringWidth(l[from:to]); w-Gutter >= 6 && e.cellX(row, k, to) > w-Gutter-1 {
					t.Fatalf("row %d of line %d is %d cells in %d", k, row, cells, w-Gutter)
				}
			}
			for col := 0; col <= len(l); col++ {
				if !utf8.RuneStart(byteAt(l, col)) {
					continue
				}
				v, k := e.layout().visual(row, col)
				// The same cell of the same row (a character the
				// terminal joins to its neighbours may share one).
				x := e.cellX(row, k, col)
				r2, c2 := e.place(v, x)
				if _, k2 := e.layout().visual(r2, c2); r2 != row || (c2 != col && (k2 != k || e.cellX(row, k, c2) > x)) {
					t.Fatalf("%d:%d (cell %d) came back as %d:%d", row, col, x, r2, c2)
				}
			}
		}
	})
}

func byteAt(s string, i int) byte {
	if i >= len(s) {
		return 'a'
	}
	return s[i]
}
