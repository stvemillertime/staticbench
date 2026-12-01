// Package ruletext is the rule text editor that is part of a view:
// the Wizard's rule and the Library's drawer are typed
// into where they are drawn. The analyst, on the editor that opened over
// the screen: "Why can I not edit directly in that view? I dont like a
// separate pop up editor."
//
// An Editor holds the text as lines and a cursor. The view that owns it
// draws it with Render and tells it where a click landed; the shell sends
// it the keys while the text is being edited (Key). It does no I/O and
// knows nothing of rules: what the text means is its owner's business.
package ruletext

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
)

// Bounds of the text an editor holds.
const (
	MaxLines = 4096
	MaxBytes = 1 << 20
)

// Gutter is the width of the line-number column Render draws.
const Gutter = 5

// Span is a run of text in one role (the highlighter's output).
type Span struct {
	Text string
	Role theme.Role
}

// Editor is rule text being shown and typed into.
type Editor struct {
	lines    []string
	row, col int // the cursor: line, byte offset in it (on a rune start)
	top      int // the first screen row shown (a long line is several rows)
	// A line longer than the text is wide is drawn on several rows
	// ("the strings scroll off the page"). wrapW is the
	// text's width in cells as last drawn (0: not drawn yet, no wrap), and
	// lay is where each line's rows start, for that width and text.
	wrapW int
	lay   layout
	base  string
	ver   uint64
	// The selection runs from anchor to the cursor while selecting
	// (shift+keys, ctrl+a, a drag): typing, a paste, backspace or delete
	// replaces it.
	anchor    pos
	selecting bool
	// Undo and redo are snapshots of the text, MaxUndo deep. Typing in a
	// row is one step; every delete, cut, paste or clear is its own.
	undo, redo []snap
	typing     bool // the last change was typing: the next typing joins its step
}

// MaxUndo is how many steps ctrl+z can go back.
const MaxUndo = 200

// pos is a place in the text: a line and a byte offset in it.
type pos struct{ row, col int }

func (p pos) before(q pos) bool { return p.row < q.row || p.row == q.row && p.col < q.col }

type snap struct {
	lines    []string
	row, col int
}

// New holds text, with the cursor at its start.
func New(text string) *Editor {
	e := &Editor{}
	e.Set(text)
	return e
}

// Set replaces the text and forgets the edit: the editor is clean.
func (e *Editor) Set(text string) {
	text = strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\r\n", "\n")
	ls := strings.Split(text, "\n")
	for i, l := range ls {
		ls[i] = cleanLine(strings.ReplaceAll(l, "\t", "    "))
	}
	e.lines, e.row, e.col, e.top = ls, 0, 0, 0
	e.base = e.Value()
	e.selecting, e.undo, e.redo, e.typing = false, nil, nil, false
	e.ver++
}

// Replace puts text in place of all of it as one step that ctrl+z takes
// back (rule.clear), the cursor at its start. The text is not saved.
func (e *Editor) Replace(text string) {
	e.step(false)
	text = strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\r\n", "\n")
	ls := strings.Split(text, "\n")
	for i, l := range ls {
		ls[i] = cleanLine(strings.ReplaceAll(l, "\t", "    "))
	}
	e.lines, e.row, e.col, e.top, e.selecting = ls, 0, 0, 0, false
	e.ver++
}

// --- undo ---

// step records the text before a change. A typed change joins the step of
// the typing before it.
func (e *Editor) step(typed bool) {
	if typed && e.typing {
		return
	}
	e.typing = typed
	e.undo = append(e.undo, e.snapshot())
	if len(e.undo) > MaxUndo {
		e.undo = slices.Delete(e.undo, 0, len(e.undo)-MaxUndo)
	}
	e.redo = nil
}

func (e *Editor) snapshot() snap {
	return snap{lines: slices.Clone(e.lines), row: e.row, col: e.col}
}

func (e *Editor) restore(s snap) {
	e.lines, e.row, e.col, e.selecting, e.typing = s.lines, s.row, s.col, false, false
	e.ver++
}

// Undo takes back the last step; false when there is none.
func (e *Editor) Undo() bool {
	if len(e.undo) == 0 {
		return false
	}
	e.redo = append(e.redo, e.snapshot())
	e.restore(e.undo[len(e.undo)-1])
	e.undo = e.undo[:len(e.undo)-1]
	return true
}

// Redo puts back the step Undo took; false when there is none.
func (e *Editor) Redo() bool {
	if len(e.redo) == 0 {
		return false
	}
	e.undo = append(e.undo, e.snapshot())
	e.restore(e.redo[len(e.redo)-1])
	e.redo = e.redo[:len(e.redo)-1]
	return true
}

// CanUndo reports a step to take back.
func (e *Editor) CanUndo() bool { return len(e.undo) > 0 }

// --- the selection ---

// sel is the selection, start before end; false when nothing is selected.
func (e *Editor) sel() (start, end pos, ok bool) {
	if !e.selecting {
		return pos{}, pos{}, false
	}
	a, c := e.anchor, pos{e.row, e.col}
	if a == c {
		return a, c, false
	}
	if c.before(a) {
		return c, a, true
	}
	return a, c, true
}

// HasSelection reports selected text.
func (e *Editor) HasSelection() bool { _, _, ok := e.sel(); return ok }

// Selection is the selected text ("" when none).
func (e *Editor) Selection() string {
	a, b, ok := e.sel()
	if !ok {
		return ""
	}
	if a.row == b.row {
		return e.lines[a.row][a.col:b.col]
	}
	parts := []string{e.lines[a.row][a.col:]}
	parts = append(parts, e.lines[a.row+1:b.row]...)
	parts = append(parts, e.lines[b.row][:b.col])
	return strings.Join(parts, "\n")
}

// SelectAll selects the whole text, the cursor at its end.
func (e *Editor) SelectAll() {
	e.anchor, e.selecting = pos{}, true
	e.row = len(e.lines) - 1
	e.col = len(e.lines[e.row])
	e.typing = false
}

// Unselect drops the selection; the text stays.
func (e *Editor) Unselect() { e.selecting = false }

// extend starts a selection at the cursor if none is being made.
func (e *Editor) extend() {
	if !e.selecting {
		e.anchor, e.selecting = pos{e.row, e.col}, true
	}
}

// cutSel takes the selected text out (no undo step: the caller's).
func (e *Editor) cutSel() bool {
	a, b, ok := e.sel()
	e.selecting = false
	if !ok {
		return false
	}
	head, tail := e.lines[a.row][:a.col], e.lines[b.row][b.col:]
	e.lines = slices.Replace(e.lines, a.row, b.row+1, head+tail)
	e.row, e.col = a.row, a.col
	e.ver++
	return true
}

// DeleteSelection deletes the selected text as a step of its own.
func (e *Editor) DeleteSelection() bool {
	if !e.HasSelection() {
		return false
	}
	e.step(false)
	return e.cutSel()
}

// Cut takes the selected text out as a step of its own and returns it
// for the clipboard; "" when nothing is selected.
func (e *Editor) Cut() string {
	s := e.Selection()
	if s != "" {
		e.DeleteSelection()
	}
	return s
}

// Saved marks the text as it is now as the saved one.
func (e *Editor) Saved() { e.base = e.Value() }

// Value is the text, ending in a newline.
func (e *Editor) Value() string { return strings.Join(e.lines, "\n") + "\n" }

// Dirty reports whether the text differs from what was set or saved.
func (e *Editor) Dirty() bool { return e.Value() != e.base }

// Ver changes with every change of the text.
func (e *Editor) Ver() uint64 { return e.ver }

// Lines is how many lines the text has.
func (e *Editor) Lines() int { return len(e.lines) }

// Cursor is the cursor's line and screen column, both from 1.
func (e *Editor) Cursor() (line, col int) {
	return e.row + 1, ansi.StringWidth(e.lines[e.row][:e.col]) + 1
}

// SetCursor puts the cursor on a line (from 1), at its first non-blank.
func (e *Editor) SetCursor(line int) {
	e.row = min(max(line-1, 0), len(e.lines)-1)
	l := e.lines[e.row]
	e.col = len(l) - len(strings.TrimLeft(l, " "))
	e.selecting, e.typing = false, false
}

func (e *Editor) size() int {
	n := 0
	for _, l := range e.lines {
		n += len(l) + 1
	}
	return n
}

// cleanLine drops control characters: pasted text is drawn as typed.
func cleanLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// Insert puts s at the cursor, in place of the selection, as a step of
// its own; "\n" in s splits lines (a paste).
func (e *Editor) Insert(s string) {
	e.step(false)
	e.put(s)
}

// typ is typed text: in place of the selection, and in the step of the
// typing before it.
func (e *Editor) typ(s string) {
	if e.HasSelection() {
		e.step(false) // what replaced a selection undoes on its own
		e.typing = true
	} else {
		e.step(true)
	}
	e.put(s)
}

func (e *Editor) put(s string) {
	e.cutSel()
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.ReplaceAll(s, "\t", "    ")
	if room := MaxBytes - e.size(); len(s) > room {
		s = s[:max(room, 0)]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	parts := strings.Split(s, "\n")
	if len(e.lines)+len(parts)-1 > MaxLines {
		return
	}
	for i, p := range parts {
		parts[i] = cleanLine(p)
	}
	l := e.lines[e.row]
	head, tail := l[:e.col], l[e.col:]
	if len(parts) == 1 {
		e.lines[e.row] = head + parts[0] + tail
		e.col += len(parts[0])
	} else {
		mid := append([]string{head + parts[0]}, parts[1:len(parts)-1]...)
		last := parts[len(parts)-1]
		mid = append(mid, last+tail)
		e.lines = append(e.lines[:e.row:e.row], append(mid, e.lines[e.row+1:]...)...)
		e.row += len(parts) - 1
		e.col = len(last)
	}
	e.ver++
}

func (e *Editor) backspace() {
	if !e.HasSelection() && e.row == 0 && e.col == 0 {
		e.selecting = false
		return
	}
	e.step(false)
	if e.cutSel() {
		return
	}
	switch {
	case e.col > 0:
		l := e.lines[e.row]
		_, n := utf8.DecodeLastRuneInString(l[:e.col])
		e.lines[e.row] = l[:e.col-n] + l[e.col:]
		e.col -= n
	case e.row > 0:
		prev := e.lines[e.row-1]
		e.lines[e.row-1] = prev + e.lines[e.row]
		e.lines = append(e.lines[:e.row], e.lines[e.row+1:]...)
		e.row--
		e.col = len(prev)
	default:
		return
	}
	e.ver++
}

func (e *Editor) del() {
	if !e.HasSelection() && e.row == len(e.lines)-1 && e.col == len(e.lines[e.row]) {
		e.selecting = false
		return
	}
	e.step(false)
	if e.cutSel() {
		return
	}
	l := e.lines[e.row]
	switch {
	case e.col < len(l):
		_, n := utf8.DecodeRuneInString(l[e.col:])
		e.lines[e.row] = l[:e.col] + l[e.col+n:]
	case e.row < len(e.lines)-1:
		e.lines[e.row] = l + e.lines[e.row+1]
		e.lines = append(e.lines[:e.row+1], e.lines[e.row+2:]...)
	default:
		return
	}
	e.ver++
}

// moveCol steps the cursor one rune left or right, across line ends.
func (e *Editor) moveCol(d int) {
	l := e.lines[e.row]
	switch {
	case d < 0 && e.col > 0:
		_, n := utf8.DecodeLastRuneInString(l[:e.col])
		e.col -= n
	case d < 0 && e.row > 0:
		e.row--
		e.col = len(e.lines[e.row])
	case d > 0 && e.col < len(l):
		_, n := utf8.DecodeRuneInString(l[e.col:])
		e.col += n
	case d > 0 && e.row < len(e.lines)-1:
		e.row++
		e.col = 0
	}
}

// MoveRow steps the cursor up or down by screen rows, keeping its screen
// column: inside a long line it moves to the row above or below of the
// same line.
func (e *Editor) MoveRow(d int) {
	lay := e.layout()
	v, k := lay.visual(e.row, e.col)
	x := e.cellX(e.row, k, e.col)
	e.row, e.col = e.place(min(max(v+d, 0), lay.total()-1), x)
}

// --- rows ---

// FoldMark starts a row that continues the line above it.
const FoldMark = "↪ "

const foldW = 2 // FoldMark's cells

// layout is where the rows of each line start: starts[n] are the byte
// offsets in line n (the first is 0), and cum[n] is how many rows the
// lines before n take.
type layout struct {
	ver    uint64
	w      int
	starts [][]int
	cum    []int
}

func (l *layout) total() int { return l.cum[len(l.cum)-1] }

// line is the line that holds screen row v (from 0), and which of its
// rows that is.
func (l *layout) line(v int) (n, k int) {
	n = sort.Search(len(l.starts), func(i int) bool { return l.cum[i+1] > v })
	n = min(n, len(l.starts)-1)
	return n, min(max(v-l.cum[n], 0), len(l.starts[n])-1)
}

// visual is the screen row of byte col of line row, and which of the
// line's rows that is. A col where a row starts is on that row.
func (l *layout) visual(row, col int) (v, k int) {
	st := l.starts[row]
	k = sort.SearchInts(st, col+1) - 1
	return l.cum[row] + k, k
}

// rowWidths are the cells of a line's first row and of its later ones:
// a cell is kept for the cursor after the line's end, and a later row
// starts with FoldMark.
func rowWidths(w int) (first, rest int) {
	if w <= 0 {
		return 0, 0
	}
	return max(w-1, 1), max(w-1-foldW, 1)
}

// wrapStarts is where the rows of l start when the first holds first
// cells and the others rest (first 0: one row).
func wrapStarts(l string, first, rest int) []int {
	if first <= 0 || len(l) <= first { // bytes ≥ cells: it fits
		return []int{0}
	}
	starts := []int{0}
	room, c := first, 0
	for i, r := range l {
		rw := 1
		if r >= 0x7f {
			rw = ansi.StringWidth(string(r))
		}
		if c+rw > room && c > 0 {
			starts, room, c = append(starts, i), rest, 0
		}
		c += rw
	}
	return starts
}

// layout is the rows of the text as it is, at the width last drawn.
func (e *Editor) layout() *layout {
	l := &e.lay
	if l.cum != nil && l.ver == e.ver && l.w == e.wrapW && len(l.starts) == len(e.lines) {
		return l
	}
	first, rest := rowWidths(e.wrapW)
	l.ver, l.w = e.ver, e.wrapW
	l.starts = make([][]int, len(e.lines))
	l.cum = make([]int, len(e.lines)+1)
	for n, s := range e.lines {
		l.starts[n] = wrapStarts(s, first, rest)
		l.cum[n+1] = l.cum[n] + len(l.starts[n])
	}
	return l
}

// SetWidth says how wide the text is drawn, gutter and all: Render does
// it itself; a view that draws the rows one at a time (RenderRow) says it
// before it asks how many rows a line has.
func (e *Editor) SetWidth(w int) { e.wrapW = max(w-Gutter, 0) }

// LineRows is how many screen rows a line (from 1) takes.
func (e *Editor) LineRows(line int) int {
	if line < 1 || line > len(e.lines) {
		return 0
	}
	return len(e.layout().starts[line-1])
}

// CursorRow is the cursor's line (from 1) and which of the line's rows
// it is on (from 0).
func (e *Editor) CursorRow() (line, sub int) {
	_, k := e.layout().visual(e.row, e.col)
	return e.row + 1, k
}

// rowOf is the bytes [from, to) of line n that its k-th row holds.
func (e *Editor) rowOf(n, k int) (from, to int) {
	st := e.layout().starts[n]
	k = min(max(k, 0), len(st)-1)
	from, to = st[k], len(e.lines[n])
	if k+1 < len(st) {
		to = st[k+1]
	}
	return min(from, len(e.lines[n])), min(to, len(e.lines[n]))
}

// cellX is the cell, from the text's left edge, of byte col on the k-th
// row of line n.
func (e *Editor) cellX(n, k, col int) int {
	from, to := e.rowOf(n, k)
	x := ansi.StringWidth(e.lines[n][from:min(max(col, from), to)])
	if k > 0 {
		x += foldW
	}
	return x
}

// place is the line and byte at cell x (from the text's left edge) of
// screen row v. Past the end of a row that the line goes on from, it is
// the row's last character: the place after it is the next row's first.
func (e *Editor) place(v, x int) (row, col int) {
	n, k := e.layout().line(v)
	return n, e.placeIn(n, k, x)
}

func (e *Editor) placeIn(n, k, x int) int {
	st := e.layout().starts[n]
	k = min(max(k, 0), len(st)-1)
	from, to := e.rowOf(n, k)
	if k > 0 {
		x -= foldW
	}
	l := e.lines[n]
	col := from + colAt(l[from:to], max(x, 0))
	if k+1 < len(st) && col >= to && to > from {
		_, sz := utf8.DecodeLastRuneInString(l[from:to])
		col = to - sz
	}
	return col
}

// colAt is the byte offset in l at screen column w (or l's end).
func colAt(l string, w int) int {
	c := 0
	for i, r := range l {
		if c >= w {
			return i
		}
		c += ansi.StringWidth(string(r))
	}
	return len(l)
}

// Key is one key while the text is edited; page is how many lines a page
// key moves. It reports whether the key was the editor's: Esc, ctrl+s,
// ctrl+x, ctrl+t and alt+c (the clipboard: Cut and Selection) and the like are
// its owner's.
//
// shift with a moving key selects; ctrl+a selects all. Typing, a paste,
// backspace, delete, enter and ctrl+k replace or delete the selection.
// ctrl+z undoes a step and ctrl+y redoes it.
func (e *Editor) Key(m tea.KeyPressMsg, page int) bool {
	k := m.String()
	if mv, ok := strings.CutPrefix(k, "shift+"); ok && e.move(mv) {
		e.extend()
		e.moveTo(mv, page)
		return true
	}
	if e.move(k) {
		e.selecting = false
		e.moveTo(k, page)
		return true
	}
	switch k {
	case "enter":
		// Keep the line's indent, as editors do.
		l := e.lines[e.row]
		ind := l[:len(l)-len(strings.TrimLeft(l, " "))]
		if a, _, ok := e.sel(); ok {
			ind = e.lines[a.row][:len(e.lines[a.row])-len(strings.TrimLeft(e.lines[a.row], " "))]
			ind = ind[:min(len(ind), a.col)]
		} else {
			ind = ind[:min(len(ind), e.col)]
		}
		e.typ("\n" + ind)
	case "tab":
		e.typ("    ")
	case "backspace":
		e.backspace()
	case "delete", "ctrl+d":
		e.del()
	case "ctrl+a":
		e.SelectAll()
	case "ctrl+z":
		e.Undo()
	case "ctrl+y":
		e.Redo()
	case "ctrl+k":
		if e.DeleteSelection() {
			return true
		}
		e.selecting = false
		if l := e.lines[e.row]; e.col < len(l) {
			e.step(false)
			e.lines[e.row] = l[:e.col]
			e.ver++
		} else {
			e.del()
		}
	case "space":
		e.typ(" ")
	default:
		if m.Text == "" || m.Mod&^tea.ModShift != 0 {
			return false
		}
		e.typ(m.Text)
	}
	return true
}

// move reports whether k is a key that moves the cursor.
func (e *Editor) move(k string) bool {
	switch k {
	case "left", "right", "up", "down", "pgup", "pgdown", "home", "end", "ctrl+e":
		return true
	}
	return false
}

func (e *Editor) moveTo(k string, page int) {
	e.typing = false
	switch k {
	case "left":
		e.moveCol(-1)
	case "right":
		e.moveCol(1)
	case "up":
		e.MoveRow(-1)
	case "down":
		e.MoveRow(1)
	case "pgup":
		e.MoveRow(-max(page, 1))
	case "pgdown":
		e.MoveRow(max(page, 1))
	case "home":
		e.col = 0
	case "end", "ctrl+e":
		e.col = len(e.lines[e.row])
	}
}

// Scroll moves the text shown by d rows without moving the cursor (the
// wheel, and the keys while the text is only read); h is how many rows
// are shown. It reports whether the text moved.
func (e *Editor) Scroll(d, h int) bool {
	was := e.top
	e.top = min(max(e.top+d, 0), max(e.layout().total()-h, 0))
	return e.top != was
}

// Click puts the cursor at column x (from the gutter's left edge) of the
// y-th row shown. It reports whether text is there.
func (e *Editor) Click(x, y int) bool {
	v := e.top + y
	if y < 0 || v >= e.layout().total() {
		return false
	}
	e.row, e.col = e.place(v, x-Gutter)
	e.selecting, e.typing = false, false
	return true
}

// Drag moves the cursor to column x of the y-th row shown with the
// button held: the text from where it was pressed (Click) to there is
// selected. A y above or below the text is its first or last row.
func (e *Editor) Drag(x, y int) {
	e.extend()
	e.typing = false
	e.row, e.col = e.place(min(max(e.top+y, 0), e.layout().total()-1), x-Gutter)
}

// DragLine is Drag on a line (from 1), the column from the gutter's left
// edge.
func (e *Editor) DragLine(line, x int) { e.DragLineRow(line, 0, x) }

// DragLineRow is Drag on the sub-th row (from 0) of a line (from 1).
func (e *Editor) DragLineRow(line, sub, x int) {
	e.extend()
	e.typing = false
	e.row = min(max(line-1, 0), len(e.lines)-1)
	e.col = e.placeIn(e.row, sub, x-Gutter)
}

// Opts say how Render draws.
type Opts struct {
	W, H int
	// Editing draws the cursor and keeps it in view: keys go to the text.
	Editing bool
	// Marks colour a line's number (lint findings), by line from 1.
	Marks map[int]theme.Role
	// HL colours a line; nil draws it plain.
	HL func(string) []Span
}

// Render draws up to H rows of the text, W wide: a gutter of line
// numbers and the lines, the cursor's cell lit while editing. A line
// longer than the text is wide goes on over the rows under it, each
// started with FoldMark. Rows past the text's end are not drawn.
func (e *Editor) Render(tk *theme.Tokens, o Opts) []string {
	if o.W <= Gutter || o.H <= 0 {
		return nil
	}
	e.SetWidth(o.W)
	lay := e.layout()
	if o.Editing {
		v, _ := lay.visual(e.row, e.col)
		if v < e.top {
			e.top = v
		}
		if v >= e.top+o.H {
			e.top = v - o.H + 1
		}
	}
	e.top = min(max(e.top, 0), max(lay.total()-o.H, 0))
	out := make([]string, 0, o.H)
	for v := e.top; v < lay.total() && len(out) < o.H; v++ {
		n, k := lay.line(v)
		out = append(out, e.RenderRow(tk, n+1, k, o))
	}
	return out
}

// RenderRow draws the sub-th row (from 0) of a line (from 1), at the
// width last set (SetWidth, Render): what Render draws for it. The first
// row has the line's number, the others FoldMark. A view that lays the
// rule's lines out among its own rows draws them with this. The selected
// text is drawn in the theme's selection role, a selected line end as a
// selected cell; while editing, the cursor's cell is lit.
func (e *Editor) RenderRow(tk *theme.Tokens, line, sub int, o Opts) string {
	n := line - 1
	if n < 0 || n >= len(e.lines) || sub < 0 || sub >= len(e.layout().starts[n]) {
		return ""
	}
	var b strings.Builder
	if sub == 0 {
		role, ok := o.Marks[line]
		if !ok {
			role = theme.Dim
		}
		b.WriteString(tk.Render(role, fmt.Sprintf("%3d", line)) + "  ")
	} else {
		b.WriteString(strings.Repeat(" ", Gutter) + tk.Render(theme.Dim, FoldMark))
	}
	l := e.lines[n]
	from, to := e.rowOf(n, sub)
	last := sub == len(e.layout().starts[n])-1
	s0, s1, eol := e.lineSel(n)
	cur := -1
	if o.Editing && n == e.row {
		if _, k := e.layout().visual(e.row, e.col); k == sub {
			cur = e.col
		}
	}
	// Each run of characters in one role: the cursor's over the
	// selection's over the highlighter's.
	var spans []Span
	if o.HL != nil {
		spans = o.HL(l)
	}
	si, sEnd := 0, 0 // spans[si] ends at byte sEnd of l
	if len(spans) > 0 {
		sEnd = len(spans[0].Text)
	}
	run, runRole := from, theme.Text
	flush := func(end int) {
		if end > run {
			b.WriteString(tk.Render(runRole, l[run:end]))
		}
		run = end
	}
	for i := from; i < to; {
		for si < len(spans) && i >= sEnd {
			if si++; si < len(spans) {
				sEnd += len(spans[si].Text)
			}
		}
		role := theme.Text
		if si < len(spans) {
			role = spans[si].Role
		}
		if i >= s0 && i < s1 {
			role = theme.Selection
		}
		if i == cur {
			role = theme.Cursor
		}
		if role != runRole {
			flush(i)
			runRole = role
		}
		_, sz := utf8.DecodeRuneInString(l[i:])
		i += sz
	}
	flush(to)
	switch {
	case cur == len(l) && last:
		b.WriteString(tk.Render(theme.Cursor, " "))
	case eol && last:
		b.WriteString(tk.Render(theme.Selection, " "))
	}
	return b.String()
}

// lineSel is the selection on line n: the byte range [s0, s1) and whether
// the line's end is selected too. s0 == s1 when none of it is.
func (e *Editor) lineSel(n int) (s0, s1 int, eol bool) {
	a, b, ok := e.sel()
	if !ok || n < a.row || n > b.row {
		return 0, 0, false
	}
	s0, s1 = 0, len(e.lines[n])
	if n == a.row {
		s0 = a.col
	}
	if n == b.row {
		s1 = b.col
	}
	return s0, s1, n < b.row
}

// ClickLine puts the cursor on a line (from 1) at column x, counted from
// the gutter's left edge.
func (e *Editor) ClickLine(line, x int) { e.ClickLineRow(line, 0, x) }

// ClickLineRow is ClickLine on the sub-th row (from 0) of the line.
func (e *Editor) ClickLineRow(line, sub, x int) {
	e.row = min(max(line-1, 0), len(e.lines)-1)
	e.col = e.placeIn(e.row, sub, x-Gutter)
	e.selecting, e.typing = false, false
}

// Top is the first screen row shown (from 0).
func (e *Editor) Top() int { return e.top }

// Rows is how many screen rows the text takes at the width last drawn.
func (e *Editor) Rows() int { return e.layout().total() }
