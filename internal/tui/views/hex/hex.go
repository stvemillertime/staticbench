// Package hex is the hex view:
// an offset column, hex bytes and an ASCII column, with a byte cursor and
// a selection that can be set from either column.
//
// The view only ever touches the rows it draws. Rows are built with a
// precomputed hex table, the theme's SGR prefixes and a presized
// strings.Builder: no per-byte style rendering, so a keystroke costs well
// under a millisecond against the 16 ms budget. Reads of the mapping run
// under buffer.Guard, so a file truncated while open shows a message
// instead of crashing the UI.
package hex

import (
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// hexDigits[2*b : 2*b+2] is b as two lowercase hex digits.
const hexDigits = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
	"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
	"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" +
	"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
	"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
	"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf" +
	"c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf" +
	"e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"

// asciiCell is the ASCII column's glyph for each byte value.
var asciiCell = func() (t [256]byte) {
	for i := range t {
		t[i] = '.'
		if i >= 0x20 && i <= 0x7e {
			t[i] = byte(i)
		}
	}
	return t
}()

// Widths tried, widest first: 16 bytes per row, falling back to 8, then 4.
var perRowChoices = [...]int{16, 8, 4}

// minOffsetDigits keeps the offset column steady for files under 4 GiB.
const minOffsetDigits = 8

// View is the hex view of one buffer.
type View struct {
	data []byte // mapped PROT_READ; never written
	size int

	cur       int // cursor byte
	anchor    int // selection anchor, when selecting
	selecting bool
	top       int // first byte of the first visible row (a multiple of per)

	marker Marker
	marks  []uint8 // per visible byte: role+1 of its evidence mark, 0 = none

	mapper    Mapper
	mapRows   []MapRow // the strip drawn in the last frame
	mapX      int      // first cell of the Map column; 0 when it is not drawn
	mapN      int      // strip rows drawn
	mapLegend []MapLegend
	legendN   int // legend lines drawn

	// Geometry of the last frame. Navigation pages by it.
	per   int // bytes per row
	rows  int // data rows that fit
	od    int // offset column width
	drawn int // data rows drawn last frame

	// The search (find.go): what was typed, what the scan found (by
	// offset), whether there is more than it kept, and whether it still
	// runs. findGen moves with every search, so a scan knows it was
	// replaced. origin is the cursor when the typing began.
	search  string
	found   []match
	more    bool
	busy    bool
	typing  bool
	origin  int
	findGen atomic.Int64
	async   views.Async
}

// New makes a hex view over data, which must stay mapped while the view
// lives.
func New(data []byte) *View {
	v := &View{data: data, size: len(data), per: 16, rows: 16}
	v.od = max(minOffsetDigits, hexLen(max(v.size-1, 0)))
	return v
}

func hexLen(n int) int {
	d := 1
	for n >= 16 {
		n >>= 4
		d++
	}
	return d
}

// Name implements views.View.
func (v *View) Name() string { return "Hex" }

// Marker paints evidence spans onto the visible bytes [start, end): it
// calls paint for each span to draw, lowest priority first, so later
// paints win where spans overlap. The shell paints other evidence's
// matches as underlines, then the selected evidence's spans with its
// kind's background. It runs on the UI goroutine
// for the visible rows only.
type Marker func(start, end int64, paint func(off, end int64, role theme.Role))

// SetMarker installs the evidence highlighter (nil: none).
func (v *View) SetMarker(m Marker) { v.marker = m }

// Mark is the evidence role drawn on byte off in the last frame, for
// tests.
func (v *View) Mark(off int) (theme.Role, bool) {
	i := off - v.top
	if i < 0 || i >= len(v.marks) || v.marks[i] == 0 {
		return 0, false
	}
	return theme.Role(v.marks[i] - 1), true
}

// paintMarks fills v.marks for the visible bytes.
func (v *View) paintMarks() {
	start := v.top
	end := min(v.top+v.rows*v.per, v.size)
	n := max(end-start, 0)
	if cap(v.marks) < n {
		v.marks = make([]uint8, n)
	}
	v.marks = v.marks[:n]
	clear(v.marks)
	if n == 0 {
		return
	}
	if v.marker != nil {
		v.marker(int64(start), int64(end), func(off, e int64, role theme.Role) {
			lo := max(off, int64(start)) - int64(start)
			hi := min(e, int64(end)) - int64(start)
			for i := lo; i < hi; i++ {
				v.marks[i] = uint8(role) + 1 //nolint:gosec // roles are few
			}
		})
	}
	v.paintFound(start, end) // what the search found, over the evidence
}

// MapRow is one row of the Map column's strip:
// a slice of the whole file, its section, its region class and
// the hits in it. The shell builds the rows (from the region classifier
// and the evidence store) and caches them; the view adds the cursor and
// viewport marks.
type MapRow struct {
	Off, End int64  // the file range the row stands for
	Label    string // its section, drawn in 4 cells ("text", "rdat", "ovly")
	// Glyph and Role draw the region class (two cells).
	Glyph string
	Role  theme.Role
	// Entropy is the highest block entropy in the row, 0–8.
	Entropy float32
	// Hit is a one-letter mark (y yara, c capa, k constant), drawn
	// in HitRole; 0 for none.
	Hit     byte
	HitRole theme.Role
}

// MapLegend is a line under the strip: a glyph in its role and a word.
type MapLegend struct {
	Glyph string
	Role  theme.Role
	Text  string
}

// Mapper builds the strip: MapRows cuts the whole file into n rows (nil
// draws no Map column: the classifier has not landed, or the file is
// empty), MapLegend explains the glyphs. Both run on the UI goroutine
// and must not read the file: the shell caches what the region job
// computed.
type Mapper interface {
	MapRows(n int) []MapRow
	MapLegend() []MapLegend
}

// MapWidth is the Map column's width in cells, its gap included.
const MapWidth = 12

// SetMapper installs the Map column's strip (nil: none).
func (v *View) SetMapper(m Mapper) { v.mapper = m }

// MapShown reports whether the last frame drew the Map column.
func (v *View) MapShown() bool { return v.mapX > 0 }

// MapAt is the file offset the strip row under p stands for.
func (v *View) MapAt(p views.Point) (int64, bool) {
	if v.mapX == 0 || p.X < v.mapX || p.Y < 1 || p.Y > v.mapN {
		return 0, false
	}
	return v.mapRows[p.Y-1].Off, true
}

// MapRowAt is the file range the strip row under p stands for.
func (v *View) MapRowAt(p views.Point) (lo, hi int64, ok bool) {
	if _, ok := v.MapAt(p); !ok {
		return 0, 0, false
	}
	r := v.mapRows[p.Y-1]
	return r.Off, r.End, true
}

// Cursor is the cursor's byte offset.
func (v *View) Cursor() int { return v.cur }

// Selection is the selected span, inclusive of both ends.
func (v *View) Selection() (lo, hi int, ok bool) {
	if !v.selecting {
		return 0, 0, false
	}
	return min(v.anchor, v.cur), max(v.anchor, v.cur), true
}

// TopOffset is the first visible byte.
func (v *View) TopOffset() int { return v.top }

// Pos is where the view is: cursor, selection and viewport. Navigation
// history saves and restores it.
type Pos struct {
	Cur, Anchor, Top int
	Selecting        bool
}

// Pos reports the view's position.
func (v *View) Pos() Pos {
	return Pos{Cur: v.cur, Anchor: v.anchor, Top: v.top, Selecting: v.selecting}
}

// SetPos restores a position, clamped to the buffer, keeping the cursor
// visible at the current geometry.
func (v *View) SetPos(p Pos) {
	v.cur, v.anchor = v.clampCur(p.Cur), v.clampCur(p.Anchor)
	v.selecting = p.Selecting && v.size > 0
	v.top = p.Top
	v.clampTop()
	v.ensureVisible()
}

// Drawn is the number of data rows drawn in the last frame.
func (v *View) Drawn() int { return v.drawn }

// --- geometry ---

// rowWidth is the cell width of a row of n bytes: offset, space, n hex
// cells of "hh " plus one extra gap per 8 bytes, space, n ASCII cells.
func (v *View) rowWidth(n int) int { return v.od + 1 + n*3 + (n-1)/8 + 1 + n }

func (v *View) hexCol(i int) int { return v.od + 1 + i*3 + i/8 }

func (v *View) asciiCol() int { return v.od + 1 + v.per*3 + (v.per-1)/8 + 1 }

func (v *View) layout(w, h int) {
	per := perRowChoices[len(perRowChoices)-1]
	for _, n := range perRowChoices {
		if v.rowWidth(n) <= w {
			per = n
			break
		}
	}
	if per != v.per {
		v.per = per
		v.top = v.top / per * per
	}
	v.rows = max(h-1, 1) // the first line is the column header
	if h < 2 {
		v.rows = max(h, 1)
	}
	v.ensureVisible()
}

func (v *View) lastRowStart() int { return max(v.size-1, 0) / v.per * v.per }

func (v *View) maxTop() int { return max(v.lastRowStart()-(v.rows-1)*v.per, 0) }

func (v *View) clampTop() { v.top = min(max(v.top, 0), v.maxTop()) / v.per * v.per }

// ensureVisible scrolls just enough to show the cursor's row.
func (v *View) ensureVisible() {
	row := v.cur / v.per * v.per
	if row < v.top {
		v.top = row
	} else if bottom := v.top + (v.rows-1)*v.per; row > bottom {
		v.top = row - (v.rows-1)*v.per
	}
	v.clampTop()
}

func (v *View) clampCur(c int) int { return min(max(c, 0), max(v.size-1, 0)) }

// --- navigation (views.Navigator) ---

func (v *View) Scroll(rows int) {
	if v.size == 0 {
		return
	}
	v.top += rows * v.per
	v.clampTop()
	// Drag the cursor along, keeping its column, only if it left the view.
	col := v.cur % v.per
	if v.cur < v.top {
		v.cur = v.clampCur(v.top + col)
	} else if bottom := v.top + (v.rows-1)*v.per; v.cur >= bottom+v.per {
		v.cur = v.clampCur(bottom + col)
	}
}

func (v *View) Page(halves int) {
	if v.size == 0 {
		return
	}
	d := halves * max(v.rows/2, 1)
	row := v.cur/v.per - v.top/v.per // the cursor's screen row
	v.cur = v.clampCur(v.cur + d*v.per)
	v.top += d * v.per
	v.clampTop()
	// Keep the cursor on the same screen row when the viewport could move.
	if want := v.cur/v.per*v.per - row*v.per; want >= 0 && want <= v.maxTop() {
		v.top = want
	}
	v.ensureVisible()
}

func (v *View) Top() {
	v.cur, v.top = 0, 0
}

func (v *View) Bottom() {
	v.cur = v.clampCur(v.size - 1)
	v.ensureVisible()
}

func (v *View) Move(dx, dy int) {
	if v.size == 0 {
		return
	}
	n := v.cur + dx + dy*v.per
	if dy != 0 && (n < 0 || n >= v.size) {
		return // vertical moves past either end stay put, like vim
	}
	v.cur = v.clampCur(n)
	v.ensureVisible()
}

// byteAt maps a content point to a byte offset and its zone.
func (v *View) byteAt(p views.Point) (int, views.Zone) {
	if p.Y < 1 || p.Y > v.rows || p.X < 0 {
		return 0, views.ZoneNone
	}
	rowOff := v.top + (p.Y-1)*v.per
	if rowOff >= v.size {
		return 0, views.ZoneNone
	}
	switch asc := v.asciiCol(); {
	case p.X < v.od:
		return rowOff, views.ZoneAddress
	case p.X >= asc && p.X < asc+v.per:
		i := rowOff + p.X - asc
		if i >= v.size {
			return 0, views.ZoneNone
		}
		return i, views.ZoneData
	case p.X >= v.hexCol(0) && p.X < asc-1:
		i := 0
		for i+1 < v.per && p.X >= v.hexCol(i+1) {
			i++
		}
		if rowOff+i >= v.size {
			return 0, views.ZoneNone
		}
		return rowOff + i, views.ZoneData
	}
	return 0, views.ZoneNone
}

func (v *View) Hit(p views.Point) views.Zone {
	if _, ok := v.MapAt(p); ok {
		return views.ZoneData // a click on the strip moves the cursor there
	}
	_, z := v.byteAt(p)
	return z
}

func (v *View) MoveTo(p views.Point) bool {
	if off, ok := v.MapAt(p); ok {
		v.cur = v.clampCur(int(off))
		v.selecting = false
		v.top = v.cur/v.per*v.per - (v.rows/3)*v.per
		v.clampTop()
		v.ensureVisible()
		return true
	}
	off, z := v.byteAt(p)
	if z == views.ZoneNone {
		return false
	}
	v.cur = off
	v.ensureVisible()
	return true
}

// --- selection (views.Selecter) ---

func (v *View) ToggleSelect() {
	if v.size == 0 {
		return
	}
	v.selecting = !v.selecting
	v.anchor = v.cur
}

func (v *View) startSelect() {
	if !v.selecting && v.size > 0 {
		v.selecting, v.anchor = true, v.cur
	}
}

func (v *View) Extend(dx, dy int) {
	v.startSelect()
	v.Move(dx, dy)
}

func (v *View) ExtendTo(p views.Point) bool {
	off, z := v.byteAt(p)
	if z != views.ZoneData {
		return false
	}
	v.startSelect()
	v.cur = off
	v.ensureVisible()
	return true
}

func (v *View) Selecting() bool { return v.selecting }

// ClearSelection drops the selection, if any.
func (v *View) ClearSelection() { v.selecting = false }

// --- locating (views.Locator, views.Seeker) ---

func (v *View) CursorSpan() (off, length int64, ok bool) {
	if v.size == 0 {
		return 0, 0, false
	}
	if lo, hi, sel := v.Selection(); sel {
		return int64(lo), int64(hi - lo + 1), true
	}
	return int64(v.cur), 1, true
}

func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	if o, ok := v.MapAt(p); ok {
		return o, 1, true
	}
	o, z := v.byteAt(p)
	if z == views.ZoneNone {
		return 0, 0, false
	}
	return int64(o), 1, true
}

func (v *View) Show(off, length int64) bool {
	if off < 0 || off >= int64(v.size) {
		return false
	}
	v.cur = int(off)
	v.selecting = false
	if length > 1 {
		v.selecting = true
		v.anchor = v.clampCur(int(off + length - 1))
	}
	// Show some context above the target instead of pinning it to the top.
	v.top = v.cur/v.per*v.per - (v.rows/3)*v.per
	v.clampTop()
	v.ensureVisible()
	return true
}

// Where implements views.Describer.
func (v *View) Where() string {
	if v.size == 0 {
		return "empty"
	}
	if lo, hi, ok := v.Selection(); ok {
		return fmt.Sprintf("sel %#x+%d", lo, hi-lo+1)
	}
	return fmt.Sprintf("%#x", v.cur)
}

// --- rendering ---

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.layout(c.W, c.H)
	v.drawn = 0
	if v.size == 0 {
		return c.Tokens.Render(theme.Dim, "(empty file)")
	}
	v.layoutMap(c.W, c.H)
	var b strings.Builder
	b.Grow(c.H * (v.rowWidth(v.per) + 64 + MapWidth*8))
	if c.H >= 2 {
		v.header(&b, c.Tokens)
	}
	v.paintMarks()
	if err := buffer.Guard(func() { v.rowsInto(&b, c.Tokens) }); err != nil {
		return c.Tokens.Render(theme.Dim, "cannot read the file: it changed on disk while open")
	}
	v.mapTail(&b, c.Tokens, c.H)
	return b.String()
}

// layoutMap decides whether the Map column fits beside the rows the
// panel already shows: it never costs bytes per row.
func (v *View) layoutMap(w, h int) {
	v.mapX, v.mapN, v.mapRows = 0, 0, nil
	if v.mapper == nil || h < 6 || v.rowWidth(v.per)+MapWidth > w {
		return
	}
	n := h - 1
	legend := v.mapper.MapLegend()
	v.legendN = legendRows(n, len(legend))
	rows := v.mapper.MapRows(n - v.legendN - min(v.legendN, 1)) // a blank line above the legend
	if len(rows) == 0 {
		return
	}
	v.mapRows, v.mapLegend = rows, legend
	v.mapN = min(len(rows), n)
	v.mapX = v.rowWidth(v.per) + 2
}

// legendRows is how many of n strip lines go to the legend (of k items).
func legendRows(n, k int) int {
	if n < 16 {
		return 0
	}
	return min(k, n/3)
}

func (v *View) header(b *strings.Builder, tk *theme.Tokens) {
	open, closeSeq := tk.SGR(theme.Dim)
	b.WriteString(open)
	b.WriteString("offset")
	b.WriteString(strings.Repeat(" ", v.od-len("offset")+1))
	for i := range v.per {
		if i > 0 && i%8 == 0 {
			b.WriteByte(' ')
		}
		b.WriteString(hexDigits[2*i : 2*i+2])
		b.WriteByte(' ')
	}
	b.WriteString(" ascii")
	if v.mapX > 0 {
		b.WriteString(strings.Repeat(" ", v.mapX-v.rowWidth(v.per)+v.per-len(" ascii")+1))
		b.WriteString("map")
	}
	b.WriteString(closeSeq)
}

// emitter writes runs of one role, switching SGR only at role changes.
type emitter struct {
	b    *strings.Builder
	tk   *theme.Tokens
	role theme.Role
	on   bool
}

func (e *emitter) set(r theme.Role, on bool) {
	if on == e.on && (!on || r == e.role) {
		return
	}
	if e.on {
		_, closeSeq := e.tk.SGR(e.role)
		e.b.WriteString(closeSeq)
	}
	if on {
		open, _ := e.tk.SGR(r)
		e.b.WriteString(open)
	}
	e.role, e.on = r, on
}

func (v *View) rowsInto(b *strings.Builder, tk *theme.Tokens) {
	lo, hi, sel := v.Selection()
	inSel := func(i int) bool { return sel && i >= lo && i <= hi }
	mark := func(i int) uint8 {
		if j := i - v.top; j >= 0 && j < len(v.marks) {
			return v.marks[j]
		}
		return 0
	}
	roleOf := func(i int) (theme.Role, bool) {
		switch {
		case i == v.cur:
			return theme.Cursor, true
		case inSel(i):
			return theme.Selection, true
		}
		if m := mark(i); m != 0 {
			return theme.Role(m - 1), true
		}
		return 0, false
	}
	e := emitter{b: b, tk: tk}
	var offBuf [16]byte
	for r := range v.rows {
		off := v.top + r*v.per
		if off >= v.size {
			break
		}
		if r > 0 || b.Len() > 0 {
			b.WriteByte('\n')
		}
		// Offset column.
		for i, x := v.od-1, off; i >= 0; i-- {
			offBuf[i] = hexDigits[2*(x&0xf)+1]
			x >>= 4
		}
		b.Write(offBuf[:v.od])
		b.WriteByte(' ')
		n := min(v.per, v.size-off)
		row := v.data[off : off+n]
		for i, c := range row {
			if i > 0 && i%8 == 0 {
				b.WriteByte(' ')
			}
			e.set(roleOf(off + i))
			b.WriteString(hexDigits[2*int(c) : 2*int(c)+2])
			// The gap after a byte joins a selection, or a mark, that
			// continues past it.
			if i+1 < n && i%8 != 7 && inSel(off+i) && inSel(off+i+1) {
				e.set(theme.Selection, true)
			} else if m := mark(off + i); i+1 < n && i%8 != 7 && m != 0 && m == mark(off+i+1) &&
				!inSel(off+i) && !inSel(off+i+1) && off+i != v.cur && off+i+1 != v.cur {
				e.set(theme.Role(m-1), true)
			} else {
				e.set(0, false)
			}
			b.WriteByte(' ')
		}
		e.set(0, false)
		for i := n; i < v.per; i++ {
			if i > 0 && i%8 == 0 {
				b.WriteByte(' ')
			}
			b.WriteString("   ")
		}
		b.WriteByte(' ')
		for i, c := range row {
			e.set(roleOf(off + i))
			b.WriteByte(asciiCell[c])
		}
		e.set(0, false)
		v.drawn++
		if v.mapX > 0 {
			b.WriteString(strings.Repeat(" ", v.per-n+2))
			v.mapLine(b, tk, r)
		}
	}
}

// mapTail draws the strip's lines below the last byte row, then the
// legend.
func (v *View) mapTail(b *strings.Builder, tk *theme.Tokens, h int) {
	if v.mapX == 0 {
		return
	}
	pad := strings.Repeat(" ", v.mapX)
	for r := v.drawn; r < h-1; r++ {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(pad)
		v.mapLine(b, tk, r)
	}
}

// mapLine draws line r of the Map column: a strip row, then the legend
// below the strip.
func (v *View) mapLine(b *strings.Builder, tk *theme.Tokens, r int) {
	if r < v.mapN {
		v.mapCell(b, tk, r)
		return
	}
	if k := r - v.mapN - 1; k >= 0 && k < len(v.mapLegend) && k < v.legendN {
		l := v.mapLegend[k]
		b.WriteString(tk.Render(l.Role, l.Glyph))
		b.WriteString(tk.Render(theme.Dim, " "+l.Text))
	}
}

// entGlyph shades entropy: blank under 1, then light to full blocks.
func entGlyph(e float32) (string, theme.Role) {
	switch {
	case e < 1:
		return " ", theme.Dim
	case e < 4:
		return "░", theme.EntropyLow
	case e < 6:
		return "▒", theme.EntropyLow
	case e < 7.2:
		return "▓", theme.Text
	}
	return "█", theme.EntropyHigh
}

// mapCell draws strip row r: label, class, entropy, hit and the cursor or
// viewport mark.
func (v *View) mapCell(b *strings.Builder, tk *theme.Tokens, r int) {
	if r >= v.mapN {
		return
	}
	m := v.mapRows[r]
	// The section's name, its hidden characters shown, in
	// four cells.
	label := m.Label
	if plainASCII(label) { // the common case, on every row of every frame: no allocation
		label = label[:min(len(label), 4)]
		label += "    "[:4-len(label)]
	} else {
		label = ansi.Truncate(tk.Esc(label), 4, "")
		label += strings.Repeat(" ", max(4-ansi.StringWidth(label), 0))
	}
	in := func(lo, hi int64) bool { return lo < m.End && hi > m.Off }
	lrole := theme.Dim
	if in(int64(v.top), int64(min(v.top+v.rows*v.per, v.size))) {
		lrole = theme.Text
	}
	b.WriteString(tk.RenderEsc(lrole, label))
	b.WriteByte(' ')
	b.WriteString(tk.Render(m.Role, m.Glyph))
	g, er := entGlyph(m.Entropy)
	b.WriteString(tk.Render(er, g))
	if m.Hit != 0 {
		b.WriteString(tk.Render(m.HitRole, string(m.Hit)))
	} else {
		b.WriteByte(' ')
	}
	switch {
	case int64(v.cur) >= m.Off && int64(v.cur) < m.End:
		b.WriteString(tk.Render(theme.Cursor, "◂"))
	case in(int64(v.top), int64(min(v.top+v.rows*v.per, v.size))):
		b.WriteString(tk.Render(theme.Dim, "│"))
	}
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) {
	return v.top / v.per, v.rows, (v.size + v.per - 1) / v.per
}

// plainASCII reports whether s is printable ASCII only: drawn as it is,
// one cell a byte.
func plainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}
