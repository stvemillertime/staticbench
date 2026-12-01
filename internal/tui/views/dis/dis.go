// Package dis is the center Dis tab:
// a linear disassembly of a file range, one
// instruction per row, for every architecture the disasm registry knows.
// The view draws a disasm.Listing; it never decodes or reads the mapped
// file. The listing is built by a bus job, which copies the range out of
// the mapping first.
//
// Rows are address, bytes, mnemonic and operands. Branch, call and
// return mnemonics, registers, immediates and addresses each take a theme
// role; a branch target is a clickable jump (ZoneBranch). Enter jumps to
// the instruction's bytes in Hex. Only the visible rows are formatted.
//
// The same view is the function view (mockup 9): SetFunction
// installs one function after recursive descent, drawn block by block
// with a separator row before each block and a header naming the
// function and how its boundary was found. The hit that opened it
// is drawn in its evidence role. The cursor never rests on a
// separator.
package dis

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/code"
	"staticbench/internal/disasm"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// View is the Dis tab.
type View struct {
	l     *disasm.Listing
	msg   string // why there is no listing, or "decoding…"
	where string // the range's label: ".text", "selection"
	nav   views.ListNav

	// Geometry of the last frame (Hit reads it).
	ad     int  // address column width
	bytesW int  // bytes column width; 0 when hidden
	mnW    int  // mnemonic column width
	w      int  // content width
	maxB   int  // bytes shown before "…"
	header bool // a header row is drawn

	hiAddr uint64 // the listing's highest address and longest instruction,
	maxLen int    // which size the columns

	// The function view: g is the function (nil for a linear listing),
	// rows interleave block separators with lines, and lineRow maps a
	// line to its row.
	g       *code.Graph
	rows    []row
	lineRow []int
	hit     Hit
	note    string
	// marks are the blocks (by start) marked for a code signature
	// (g v or a click on the separator); kept while the same
	// function is shown.
	marks map[uint64]bool

	// annot names what an instruction references: a string,
	// an import, a table, a function. nil, or no text from it, keeps the
	// "; 0x…" comment.
	annot Annotator

	// uses is what the function references (its neighborhood), most
	// telling first. They are the first rows of the function view:
	// a heading, a row a use that the cursor walks and
	// Enter follows to the instruction, and a last row that unfolds the
	// list when it is longer than usesFold. gut is the width of the
	// gutter that marks the instructions using a string.
	uses     []Use
	usesOpen bool
	gut      int

	fd finds // the search (find.go)
}

// Use is one thing the function references: a string, an import, a
// table. The Functions list ranks a function by these, so the function
// view lists them where the analyst lands, each with the instruction
// that references it; a click on one goes to that instruction.
type Use struct {
	Kind string // "str", "imp", "tab", "yara", "capa"
	Text string
	Tag  string     // "rare", "inject", "via table"
	Role theme.Role // the tag's role
	VA   uint64     // the first instruction referencing it
	Has  bool       // VA is set
	// Past is set instead of VA when the instruction that references it
	// is not in the listing: it lies in the bytes after the function's
	// last instruction, where no function is known to start.
	Past uint64
	Rare bool // a string not seen in goodware
}

// SetUses lists what the function shown references; nil for none. The
// cursor stays on its instruction.
func (v *View) SetUses(u []Use) {
	v.uses = u
	if v.g == nil || v.l == nil {
		return
	}
	li, onLine := -1, false
	if v.nav.Cur >= 0 && v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].line >= 0 {
		li, onLine = v.rows[v.nav.Cur].line, true
	}
	v.buildRows()
	if onLine && li < len(v.lineRow) {
		v.nav.Cur = v.lineRow[li]
	} else {
		v.nav.Cur = 0
		v.fixCur(1)
	}
	v.showCursor()
}

// Uses are the uses listed.
func (v *View) Uses() []Use { return v.uses }

// usesFold is how many uses the folded list shows: enough for the rare
// strings of most functions, and few enough that the code starts on the
// first screen.
func (v *View) usesFold() int { return 6 }

// showCursor scrolls so that the cursor is a third of the way down, and
// to the top when the cursor is on the first screen, so that the uses
// list is seen on landing.
func (v *View) showCursor() {
	v.nav.Top = max(v.nav.Cur-v.nav.Vis/3, 0)
	if v.nav.Cur < v.nav.Vis {
		v.nav.Top = 0
	}
	v.nav.EnsureVisible()
}

// StringCounts is how many strings the function uses, and how many of
// them are rare.
func (v *View) StringCounts() (strs, rare int) {
	for _, u := range v.uses {
		if u.Kind == "str" {
			strs++
			if u.Rare {
				rare++
			}
		}
	}
	return strs, rare
}

// CursorUse is the use under the cursor; more is set on the row that
// unfolds the list.
func (v *View) CursorUse() (u Use, more, ok bool) {
	if v.nav.Cur < 0 || v.nav.Cur >= len(v.rows) {
		return Use{}, false, false
	}
	switch k := v.rows[v.nav.Cur].use; {
	case k == useMore:
		return Use{}, true, true
	case k >= useFirst && k-useFirst < len(v.uses):
		return v.uses[k-useFirst], false, true
	}
	return Use{}, false, false
}

// GoUse puts the cursor on the instruction that references the use under
// the cursor; false when the cursor is not on a use, or nothing in the
// function references it directly.
func (v *View) GoUse() bool {
	u, more, ok := v.CursorUse()
	if !ok || more || !u.Has {
		return false
	}
	if !v.seekVA(u.VA, true) {
		return false
	}
	v.showLine()
	return true
}

// showLine keeps the cursor's instruction off the very top of the view.
func (v *View) showLine() {
	if v.nav.Cur-v.nav.Top < 2 || v.nav.Cur >= v.nav.Top+v.nav.Vis-2 {
		v.nav.Top = max(v.nav.Cur-v.nav.Vis/3, 0)
	}
	v.nav.EnsureVisible()
}

// Fold implements views.Folder: the uses list, when it is longer than
// its folded form, shows every use or the first few.
func (v *View) Fold(_ *views.Point) bool {
	if v.g == nil || len(v.uses) <= v.usesFold() {
		return false
	}
	u, more, onUse := v.CursorUse()
	li, onLine := -1, false
	if !onUse && v.nav.Cur >= 0 && v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].line >= 0 {
		li, onLine = v.rows[v.nav.Cur].line, true
	}
	v.usesOpen = !v.usesOpen
	v.buildRows()
	switch {
	case onLine:
		v.nav.Cur = v.lineRow[li]
	case onUse && !more:
		v.nav.Cur = 1
		for r, rw := range v.rows {
			if k := rw.use; k >= useFirst && k-useFirst < len(v.uses) && v.uses[k-useFirst] == u {
				v.nav.Cur = r
			}
		}
	default: // the row that folds: the first use it showed, or itself
		v.nav.Cur = min(1+v.usesFold(), len(v.rows)-1)
	}
	v.fixCur(1)
	v.nav.EnsureVisible()
	return true
}

// UsesOpen reports whether the uses list is unfolded.
func (v *View) UsesOpen() bool { return v.usesOpen }

// StepUse moves the cursor to the next (dir > 0) or previous instruction
// that references a string, or with rare only a rare one, wrapping at
// the ends; what it references is returned.
func (v *View) StepUse(dir int, rare bool) (Note, bool) {
	if v.l == nil || v.annot == nil || len(v.l.Lines) == 0 {
		return Note{}, false
	}
	n := len(v.l.Lines)
	at := -1 // before the first line (the cursor is on a use row)
	if dir < 0 {
		at = n
	}
	if li, ok := v.lineAt(v.nav.Cur); ok && (v.rows == nil || v.rows[v.nav.Cur].use == 0) {
		at = li
	}
	for k := 1; k <= n; k++ {
		i := ((at+dir*k)%n + n) % n
		nt := v.annot(v.l.Lines[i])
		if !nt.Str || (rare && !nt.Rare) {
			continue
		}
		if v.rows != nil {
			v.nav.Cur = v.lineRow[i]
		} else {
			v.nav.Cur = i
		}
		v.showLine()
		return nt, true
	}
	return Note{}, false
}

// Note is what an instruction references, for its comment and its mark
// in the gutter: the text (`"krnl32.dll"`, `kernel32.dll!VirtualAlloc`),
// whether it is a string, and whether that string is rare (not seen in
// goodware).
type Note struct {
	Text string
	Str  bool
	Rare bool
}

// Annotator names what line ln references. It runs for visible rows (and
// over a function for StepUse) and must not do I/O.
type Annotator func(ln disasm.Line) Note

// SetAnnotator installs the inline annotations (strings and imports from
// the xref scanners).
func (v *View) SetAnnotator(a Annotator) {
	v.annot = a
	v.fd.textFor = nil // the comments the search reads are made again
}

// row is one row of the function view: a line, the separator before
// block blk (line -1), or a row of the uses list (line -1, use set).
type row struct {
	line int
	blk  int
	use  int // 0, useHead, useMore, or useFirst + an index into uses
}

const (
	useHead  = 1 // the list's heading
	useMore  = 2 // "+ 9 more": unfolds or folds the list
	useFirst = 3
)

// lands reports whether the cursor can be on row r: an instruction, a
// use, or the row that unfolds the uses.
func (rw row) lands() bool { return rw.line >= 0 || rw.use >= useMore }

// Hit is the span that opened a function view, drawn in Role.
type Hit struct {
	Off, Len int64
	Role     theme.Role
	Label    string // "yara:prod/Qak_Loader_A $s1", for the header
}

func (h Hit) overlaps(off int64, n int) bool {
	return h.Len > 0 && off < h.Off+h.Len && h.Off < off+int64(n)
}

// emptyMsg is what a new Dis view says.
const emptyMsg = "nothing disassembled yet · select bytes in Hex (v) and press g d, or right-click → Disassemble selection"

// New makes an empty Dis view.
func New() *View {
	v := &View{msg: emptyMsg, header: true}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Dis" }

// SetPending shows msg until a listing arrives.
func (v *View) SetPending(msg string) {
	v.l, v.msg = nil, msg
	v.clearFunc()
	v.nav = views.ListNav{Vis: v.nav.Vis}
}

func (v *View) clearFunc() {
	v.uses, v.usesOpen, v.gut = nil, false, 0
	v.g, v.rows, v.lineRow, v.hit, v.note, v.marks = nil, nil, nil, Hit{}, "", nil
}

// CursorBlock is the block under the cursor in the function view.
func (v *View) CursorBlock() (code.Block, bool) {
	if v.g == nil || v.rows == nil || v.nav.Cur < 0 || v.nav.Cur >= len(v.rows) {
		return code.Block{}, false
	}
	bi := v.rows[v.nav.Cur].blk
	if bi < 0 || bi >= len(v.g.Blocks) {
		return code.Block{}, false
	}
	return v.g.Blocks[bi], true
}

// ToggleMark marks or unmarks the block under the cursor; on says which.
func (v *View) ToggleMark() (b code.Block, on, ok bool) {
	if b, ok = v.CursorBlock(); !ok {
		return b, false, false
	}
	if v.marks[b.Start] {
		delete(v.marks, b.Start)
		return b, false, true
	}
	if v.marks == nil {
		v.marks = map[uint64]bool{}
	}
	v.marks[b.Start] = true
	return b, true, true
}

// Marked are the starts of the marked blocks, in address order.
func (v *View) Marked() []uint64 {
	if v.g == nil || len(v.marks) == 0 {
		return nil
	}
	out := make([]uint64, 0, len(v.marks))
	for _, b := range v.g.Blocks {
		if v.marks[b.Start] {
			out = append(out, b.Start)
		}
	}
	return out
}

// ClearMarks unmarks every block.
func (v *View) ClearMarks() { v.marks = nil }

// SetListing installs a listing over the range named where, with the
// cursor on the line holding file offset cur (or the first line).
func (v *View) SetListing(l *disasm.Listing, where string, cur int64) {
	v.install(l, where)
	v.clearFunc()
	v.nav.N = len(l.Lines)
	if i, ok := l.Index(cur); ok {
		v.nav.Cur = i
		v.nav.Top = max(i-v.nav.Vis/3, 0)
	}
	v.nav.EnsureVisible()
}

func (v *View) install(l *disasm.Listing, where string) {
	v.l, v.where, v.msg = l, where, ""
	v.nav = views.ListNav{Vis: v.nav.Vis}
	v.hiAddr, v.maxLen = 0, 1
	for _, ln := range l.Lines { // once per listing, not per frame
		v.hiAddr = max(v.hiAddr, ln.Addr)
		v.maxLen = max(v.maxLen, ln.Len)
	}
}

// SetFunction installs function g, whose instructions l holds in address
// order, as the function view, with the cursor on the instruction holding
// cur (or the first one) and hit drawn in its role. note is shown after
// the header (how a heuristic start was found).
func (v *View) SetFunction(l *disasm.Listing, g *code.Graph, cur uint64, hit Hit, note string) {
	if v.g == nil || v.g.Func.Start != g.Func.Start {
		v.marks = nil
	}
	v.install(l, g.Func.Label())
	v.g, v.hit, v.note = g, hit, note
	v.uses, v.usesOpen = nil, false
	v.buildRows()
	v.nav.Cur = min(1, max(len(v.rows)-1, 0))
	if !v.seekVA(cur, true) {
		v.fixCur(1)
	}
	v.showCursor()
}

// buildRows lays the function view's rows out: the uses list, then each
// block's separator and instructions.
func (v *View) buildRows() {
	l, g := v.l, v.g
	v.rows = make([]row, 0, len(l.Lines)+len(g.Blocks)+len(v.uses)+2)
	v.lineRow = make([]int, len(l.Lines))
	v.gut = 0
	if n := len(v.uses); n > 0 {
		v.gut = 2
		show := n
		if !v.usesOpen {
			show = min(n, v.usesFold())
		}
		v.rows = append(v.rows, row{line: -1, blk: -1, use: useHead})
		for i := range show {
			v.rows = append(v.rows, row{line: -1, blk: -1, use: useFirst + i})
		}
		if n > v.usesFold() {
			v.rows = append(v.rows, row{line: -1, blk: -1, use: useMore})
		}
	}
	li := 0
	for bi, b := range g.Blocks {
		v.rows = append(v.rows, row{line: -1, blk: bi})
		for k := 0; k < b.Insts && li < len(l.Lines); k++ {
			v.lineRow[li] = len(v.rows)
			v.rows = append(v.rows, row{line: li, blk: bi})
			li++
		}
	}
	for ; li < len(l.Lines); li++ { // lines no block claims (none, from descent)
		v.lineRow[li] = len(v.rows)
		v.rows = append(v.rows, row{line: li, blk: max(len(g.Blocks)-1, 0)})
	}
	v.nav.N = len(v.rows)
}

// Function is the function shown, or nil for a linear listing.
func (v *View) Function() *code.Graph { return v.g }

// HitSpan is the span that opened the function view.
func (v *View) HitSpan() Hit { return v.hit }

// Note is the function view's note (how a heuristic start was chosen).
func (v *View) Note() string { return v.note }

// lineAt is the line drawn on row r; a separator row gives the first line
// of its block, a row of the uses list none.
func (v *View) lineAt(r int) (int, bool) {
	if v.l == nil {
		return 0, false
	}
	if v.rows == nil {
		return r, r >= 0 && r < len(v.l.Lines)
	}
	if r >= 0 && r < len(v.rows) && v.rows[r].use != 0 {
		return 0, false
	}
	for ; r >= 0 && r < len(v.rows); r++ {
		if v.rows[r].line >= 0 {
			return v.rows[r].line, true
		}
	}
	return 0, false
}

// fixCur moves the cursor off a separator, in direction dir.
func (v *View) fixCur(dir int) {
	if len(v.rows) == 0 {
		return
	}
	c := min(max(v.nav.Cur, 0), len(v.rows)-1)
	for c >= 0 && c < len(v.rows) && !v.rows[c].lands() {
		c += dir
	}
	if c < 0 || c >= len(v.rows) { // ran off an end: go the other way
		c = min(max(v.nav.Cur, 0), len(v.rows)-1)
		for c >= 0 && c < len(v.rows) && !v.rows[c].lands() {
			c -= dir
		}
	}
	if c >= 0 && c < len(v.rows) {
		v.nav.Cur = c
	}
	v.nav.EnsureVisible()
}

// seekVA puts the cursor on the instruction starting at va, or (within)
// the one holding it.
func (v *View) seekVA(va uint64, within bool) bool {
	if v.l == nil {
		return false
	}
	i, ok := v.l.IndexVA(va)
	if !ok && within {
		for k, ln := range v.l.Lines {
			if va >= ln.Addr && va < ln.Addr+uint64(max(ln.Len, 1)) { //nolint:gosec // Len >= 1
				i, ok = k, true
				break
			}
		}
	}
	if !ok {
		return false
	}
	if v.rows != nil {
		v.nav.Cur = v.lineRow[i]
	} else {
		v.nav.Cur = i
	}
	v.nav.EnsureVisible()
	return true
}

// SetError shows why there is no listing.
func (v *View) SetError(msg string) {
	v.l, v.msg = nil, msg
	v.clearFunc()
	v.nav = views.ListNav{Vis: v.nav.Vis}
}

// Listing is the listing shown, or nil.
func (v *View) Listing() *disasm.Listing { return v.l }

// Empty reports whether nothing was ever asked of the view: no listing,
// no function, and its first message.
func (v *View) Empty() bool { return v.l == nil && v.g == nil && v.msg == emptyMsg }

// Message is the text shown when there is no listing.
func (v *View) Message() string { return v.msg }

// Cursor is the line under the cursor.
func (v *View) Cursor() (disasm.Line, bool) {
	i, ok := v.lineAt(v.nav.Cur)
	if !ok {
		return disasm.Line{}, false
	}
	return v.l.Lines[i], true
}

// Seek puts the cursor on the instruction that starts at va; false when
// the listing has none.
func (v *View) Seek(va uint64) bool { return v.seekVA(va, false) }

// SeekWithin puts the cursor on the instruction that holds va.
func (v *View) SeekWithin(va uint64) bool { return v.seekVA(va, true) }

// --- navigation (views.Navigator) ---

func (v *View) Scroll(rows int) { v.nav.ScrollRows(rows); v.fixCur(sign(rows)) }
func (v *View) Page(halves int) { v.nav.PageHalves(halves); v.fixCur(sign(halves)) }
func (v *View) Top()            { v.nav.Cur, v.nav.Top = 0, 0; v.fixCur(1) }
func (v *View) Bottom()         { v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible(); v.fixCur(-1) }
func (v *View) Move(_, dy int)  { v.nav.MoveRows(dy); v.fixCur(sign(dy)) }

func sign(n int) int {
	if n < 0 {
		return -1
	}
	return 1
}

func (v *View) MoveTo(p views.Point) bool {
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
		if v.rows != nil && !v.rows[r].lands() { // a separator: its block's first instruction
			v.fixCur(1)
		}
	}
	return ok
}

func (v *View) hdr() int {
	if v.header {
		return 1
	}
	return 0
}

// Hit implements views.Navigator: the address column copies (click) or
// jumps (double-click), a branch target follows the branch, the rest is a
// row.
func (v *View) Hit(p views.Point) views.Zone {
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if !ok || p.X < 0 || v.l == nil {
		return views.ZoneNone
	}
	if v.rows != nil {
		switch k := v.rows[r].use; {
		case k == useHead:
			return views.ZoneNone
		case k == useMore:
			return views.ZoneFold // the row that unfolds the uses
		case k >= useFirst:
			return views.ZoneData // a use: the click puts the cursor on it, a double-click goes to its instruction
		}
	}
	if v.rows != nil && v.rows[r].line < 0 {
		return views.ZoneBlock // a block separator: click marks the block (the cursor goes to its first instruction)
	}
	if p.X < v.gut+v.ad {
		return views.ZoneAddress
	}
	li, _ := v.lineAt(r)
	ln := v.l.Lines[li]
	if ln.HasTarget {
		x := v.opsX(ln)
		for i, o := range ln.Operands {
			if i > 0 {
				x += 2
			}
			w := len(o.Text)
			if o.HasRef && o.Ref == ln.Target && p.X >= x && p.X < x+w {
				return views.ZoneBranch
			}
			x += w
		}
	}
	return views.ZoneData
}

// opsX is the first column of ln's operands.
func (v *View) opsX(ln disasm.Line) int {
	x := v.gut + v.ad + 2
	if v.bytesW > 0 {
		x += v.bytesW + 2
	}
	return x + max(v.mnW, len(ln.Mnemonic)) + 1
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// --- locating (views.Locator) ---

// CursorSpan implements views.Locator: the instruction's bytes.
func (v *View) CursorSpan() (off, length int64, ok bool) {
	ln, ok := v.Cursor()
	if !ok {
		return 0, 0, false
	}
	return ln.Off, int64(ln.Len), true
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if !ok || v.l == nil {
		return 0, 0, false
	}
	li, ok := v.lineAt(r)
	if !ok {
		return 0, 0, false
	}
	ln := v.l.Lines[li]
	return ln.Off, int64(ln.Len), true
}

// Target is the branch target under the cursor, or at p.
func (v *View) Target(p *views.Point) (uint64, bool) {
	if p != nil && !v.MoveTo(*p) {
		return 0, false
	}
	ln, ok := v.Cursor()
	if !ok || !ln.HasTarget {
		return 0, false
	}
	return ln.Target, true
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.Cursor(); ok {
		return views.ObjInst
	}
	if _, _, ok := v.CursorUse(); ok {
		return views.ObjUse
	}
	return views.ObjNone
}

// Where implements views.Describer: "x86_64 0x180002610 @0x1a10".
func (v *View) Where() string {
	ln, ok := v.Cursor()
	if !ok {
		return v.msg
	}
	if !ln.Mapped {
		return fmt.Sprintf("%s @%#x (not loaded)", v.l.Arch, ln.Off)
	}
	return fmt.Sprintf("%s %#x @%#x", v.l.Arch, ln.Addr, ln.Off)
}

// --- rendering ---

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	tk := c.Tokens
	var b strings.Builder
	if v.l == nil {
		return views.EmptyState(tk, v.msg, c.W, c.H)
	}
	v.layout(c.W)
	v.find()
	v.header = c.H > 1
	hdr := v.hdr()
	v.nav.Vis = max(c.H-hdr, 1)
	v.nav.N = len(v.l.Lines)
	if v.rows != nil {
		v.nav.N = len(v.rows)
	}
	v.nav.EnsureVisible()
	b.Grow(c.H * (c.W + 64))
	if v.header {
		b.WriteString(tk.RenderEsc(theme.Dim, ansi.Truncate(tk.Esc(v.title()), c.W, "…"))) // a function's or section's name is the sample's
	}
	for r := v.nav.Top; r < v.nav.N && r < v.nav.Top+v.nav.Vis; r++ {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		li := r
		if v.rows != nil {
			if v.rows[r].use != 0 {
				v.renderUse(&b, tk, v.rows[r].use, r == v.nav.Cur, c.Focused)
				continue
			}
			if v.rows[r].line < 0 {
				v.renderSep(&b, tk, v.rows[r].blk)
				continue
			}
			li = v.rows[r].line
		}
		v.renderRow(&b, tk, li, r == v.nav.Cur, c.Focused)
	}
	return b.String()
}

// useCounts is "5 strings (2 rare), 2 imports": what the uses are.
func (v *View) useCounts() string {
	counts := map[string]int{}
	for _, u := range v.uses {
		counts[u.Kind]++
	}
	_, rare := v.StringCounts()
	var parts []string
	for _, k := range [][2]string{{"str", "string"}, {"imp", "import"}, {"tab", "table"}, {"yara", "rule hit"}, {"capa", "capa hit"}, {"cnst", "constant"}} {
		if c := counts[k[0]]; c > 0 {
			p := plural(c, k[1])
			if k[0] == "str" && rare > 0 {
				p += fmt.Sprintf(" (%d rare)", rare)
			}
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

// renderUse draws a row of the uses list: its heading ("USES · 5 strings
// (2 rare), 2 imports · …"), a use with the instruction that references
// it, or the row that unfolds the list.
func (v *View) renderUse(b *strings.Builder, tk *theme.Tokens, k int, cur, focused bool) {
	w := v.w
	curRole := theme.Selection
	if focused {
		curRole = theme.Cursor
	}
	fill := func(line string) string {
		line = ansi.Truncate(line, w, "…")
		return line + strings.Repeat(" ", max(w-ansi.StringWidth(line), 0))
	}
	switch k {
	case useHead:
		head := "USES · " + v.useCounts() + " · Enter on one goes to the instruction that uses it · ] u steps through the strings"
		b.WriteString(tk.Render(theme.Title, ansi.Truncate(head, w, "…")))
	case useMore:
		line := fmt.Sprintf("  + %d more · space lists them all", len(v.uses)-v.usesFold())
		if v.usesOpen {
			line = fmt.Sprintf("  − space folds the list to its first %d", v.usesFold())
		}
		if cur {
			b.WriteString(tk.Render(curRole, fill(line)))
			return
		}
		b.WriteString(tk.Render(theme.StatusKey, ansi.Truncate(line, w, "…")))
	default:
		u := v.uses[k-useFirst]
		at := "  (no instruction of this function names it)"
		switch {
		case u.Has:
			at = fmt.Sprintf("  → %x", u.VA)
		case u.Past != 0:
			at = fmt.Sprintf("  → %x, after this listing's end (Enter opens it)", u.Past)
		case strings.Contains(u.Tag, "via table"):
			at = "  (one of the strings of a table this function references)"
		}
		tag := ""
		if u.Tag != "" {
			tag = "  " + u.Tag
		}
		lead := UseGlyph(u) + " " + fmt.Sprintf("%-4s ", u.Kind)
		text := ansi.Truncate(tk.Esc(u.Text), max(w-ansi.StringWidth(lead)-ansi.StringWidth(tag)-ansi.StringWidth(at), 8), "…")
		if cur {
			b.WriteString(tk.RenderEsc(curRole, fill(lead+text+tag+at)))
			return
		}
		markRole, textRole := theme.Dim, theme.Text
		switch {
		case u.Rare:
			markRole, textRole = theme.Rare, theme.Rare
		case u.Kind == "str":
			markRole, textRole = theme.SynLiteral, theme.SynLiteral
		}
		b.WriteString(tk.Render(markRole, lead) + tk.RenderEsc(textRole, text) + tk.Render(u.Role, tag) + tk.Render(theme.Dim, at))
	}
}

// The marks of the gutter and of the uses list: a rare string, any other
// string, and anything else a function uses.
const (
	GlyphRare = "★"
	GlyphStr  = "•"
)

// UseGlyph is the mark of use u.
func UseGlyph(u Use) string {
	switch {
	case u.Rare:
		return GlyphRare
	case u.Kind == "str":
		return GlyphStr
	}
	return " "
}

// renderSep draws the separator before block bi: "── block 0x263b ───".
func (v *View) renderSep(b *strings.Builder, tk *theme.Tokens, bi int) {
	blk := v.g.Blocks[bi]
	mark := ""
	if v.marks[blk.Start] {
		mark = "● "
	}
	s := fmt.Sprintf("── %sblock %#x ", mark, blk.Start)
	if blk.Unreached {
		s = fmt.Sprintf("── %sblock %#x (not reached by descent) ", mark, blk.Start)
	}
	if w := ansi.StringWidth(s); w < v.w {
		s += strings.Repeat("─", v.w-w)
	}
	role := theme.Dim
	if mark != "" {
		role = theme.Selection
	}
	b.WriteString(tk.Render(role, ansi.Truncate(s, v.w, "…")))
}

// title is the header: "linear x86_64 · .text · @0x400+0x100 · 64 insts".
func (v *View) title() string {
	l := v.l
	if g := v.g; g != nil {
		f := g.Func
		s := fmt.Sprintf("fn %s · %s · %#x–%#x · %s · %d insts", f.Label(), f.Source.Boundary(), f.Start, f.End,
			plural(len(g.Blocks), "block"), g.Insts)
		if len(f.Chunks) > 0 {
			s += " · " + plural(len(f.Chunks), "chunk")
		}
		if g.Capped {
			s += " (capped)"
		}
		if n := len(v.marks); n > 0 {
			s += fmt.Sprintf(" · %d marked", n)
		}
		if strs, rare := v.StringCounts(); strs > 0 {
			s += " · " + plural(strs, "string")
			if rare > 0 {
				s += fmt.Sprintf(" (%d rare)", rare)
			}
		}
		if v.hit.Label != "" {
			s += " · hit " + v.hit.Label
		}
		return s
	}
	s := "linear " + l.Arch
	if v.where != "" {
		s += " · " + v.where
	}
	s += fmt.Sprintf(" · @%#x+%#x · %d insts", l.Off, l.Len, len(l.Lines))
	if l.Truncated {
		s += fmt.Sprintf(" (first %d)", len(l.Lines))
	}
	return s
}

// layout sizes the columns for width w: the address column fits the
// widest address, the bytes column the longest instruction (up to 8
// bytes on x86, then "…") and is dropped when the row would be too
// narrow for the operands.
func (v *View) layout(w int) {
	v.w = w
	maxLen := v.maxLen
	v.ad = max(8, len(strconv.FormatUint(v.hiAddr, 16)))
	v.maxB = min(maxLen, 8)
	v.bytesW = 3*v.maxB - 1
	if maxLen > v.maxB {
		v.bytesW += 2 // " …"
	}
	v.mnW = 6
	if w < v.gut+v.ad+2+v.bytesW+2+v.mnW+1+24 {
		v.bytesW = 0
	}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

const hexDigits = "0123456789abcdef"

func (v *View) renderRow(b *strings.Builder, tk *theme.Tokens, r int, cur, focused bool) {
	ln := v.l.Lines[r]
	// Columns as plain text first; the cursor row draws them in one role.
	var addr string
	if ln.Mapped {
		addr = fmt.Sprintf("%0*x", v.ad, ln.Addr)
	} else {
		addr = "@" + fmt.Sprintf("%0*x", v.ad-1, ln.Off)
	}
	var bytesCol string
	if v.bytesW > 0 {
		raw := v.l.LineBytes(r)
		var bb strings.Builder
		for i, c := range raw {
			if i == v.maxB {
				bb.WriteString(" …")
				break
			}
			if i > 0 {
				bb.WriteByte(' ')
			}
			bb.WriteByte(hexDigits[c>>4])
			bb.WriteByte(hexDigits[c&15])
		}
		bytesCol = bb.String()
		bytesCol += strings.Repeat(" ", max(v.bytesW-ansi.StringWidth(bytesCol), 0))
	}
	mn := ln.Mnemonic
	if ln.Flow == disasm.Invalid && errors.Is(ln.Err, disasm.ErrTruncated) {
		mn = "(cut)"
	}
	mnCol := mn + strings.Repeat(" ", max(v.mnW-len(mn), 0))

	// The gutter: a mark on an instruction that uses a string.
	nt := v.noteOf(ln)
	gutter, gutRole := "", theme.Dim
	if v.gut > 0 {
		gutter = strings.Repeat(" ", v.gut)
		switch {
		case nt.Rare:
			gutter, gutRole = GlyphRare+strings.Repeat(" ", v.gut-1), theme.Rare
		case nt.Str:
			gutter, gutRole = GlyphStr+strings.Repeat(" ", v.gut-1), theme.SynLiteral
		}
	}
	hit := v.hit.overlaps(ln.Off, ln.Len)
	if cur || hit {
		role := v.hit.Role
		switch {
		case cur && focused:
			role = theme.Cursor
		case cur:
			role = theme.Selection
		}
		line := gutter + addr + "  "
		if v.bytesW > 0 {
			line += bytesCol + "  "
		}
		line += mnCol + " " + ln.OperandText() + tk.Esc(v.comment(ln, nt))
		line = ansi.Truncate(line, v.w, "…")
		line += strings.Repeat(" ", max(v.w-ansi.StringWidth(line), 0))
		b.WriteString(tk.RenderEsc(role, line))
		return
	}

	// Segments with roles, truncated to the width as they go.
	room := v.w
	put := func(role theme.Role, s string) {
		if room <= 0 || s == "" {
			return
		}
		if w := ansi.StringWidth(s); w > room {
			s = ansi.Truncate(s, room, "…")
		}
		room -= ansi.StringWidth(s)
		b.WriteString(tk.RenderEsc(role, s))
	}
	put(gutRole, gutter)
	if v.isFound(r) { // the search holds this line (find.go)
		put(theme.Found, addr)
		put(theme.Dim, "  ")
	} else {
		put(theme.Dim, addr+"  ")
	}
	if v.bytesW > 0 {
		put(theme.Dim, bytesCol+"  ")
	}
	mnRole := theme.Text
	switch {
	case ln.Flow == disasm.Invalid:
		mnRole = theme.LintError
	case ln.Flow.Branches(), ln.Flow == disasm.Stop:
		mnRole = theme.SynKeyword
	}
	put(mnRole, mnCol+" ")
	if ln.Flow == disasm.Invalid {
		return
	}
	for i, o := range ln.Operands {
		if i > 0 {
			put(theme.Dim, ", ")
		}
		put(operandRole(o, ln), o.Text)
	}
	// What the line references reads as what it is: a string as a
	// literal, an import as a name, anything else as a comment.
	cm := tk.Esc(v.comment(ln, nt)) // what it names is the sample's
	crole := theme.SynComment
	switch {
	case nt.Rare:
		crole = theme.Rare
	case nt.Str, strings.HasPrefix(cm, `  ; "`):
		crole = theme.SynLiteral
	case strings.Contains(cm, "!"):
		crole = theme.SynVariable
	}
	put(crole, cm)
}

// comment is the line's comment: the annotation when the xref scanners
// name what it references, else refComment.
func (v *View) comment(ln disasm.Line, nt Note) string {
	switch {
	case nt.Text != "" && nt.Rare:
		return "  ; " + nt.Text + "  rare"
	case nt.Text != "":
		return "  ; " + nt.Text
	}
	return refComment(ln)
}

// noteOf is what ln references, from the annotator.
func (v *View) noteOf(ln disasm.Line) Note {
	if v.annot == nil {
		return Note{}
	}
	return v.annot(ln)
}

// refComment is "  ; 0x180003000" for a memory operand whose address the
// encoding fixes ([rip+disp], [disp32]): the listing shows where it
// lands when the xref scanners have no name for it.
func refComment(ln disasm.Line) string {
	for _, o := range ln.Operands {
		if o.Kind == disasm.OpMem && o.HasRef {
			return fmt.Sprintf("  ; %#x", o.Ref)
		}
	}
	return ""
}

func operandRole(o disasm.Operand, ln disasm.Line) theme.Role {
	switch o.Kind {
	case disasm.OpReg:
		return theme.SynVariable
	case disasm.OpImm:
		return theme.SynNumber
	case disasm.OpAddr:
		if ln.HasTarget && o.Ref == ln.Target {
			return theme.SynLiteral // a clickable branch target
		}
		return theme.SynNumber
	}
	return theme.Text
}

// Rows is how many rows the view lists: the uses, the block separators
// and the instructions of a function, or a listing's lines.
func (v *View) Rows() int {
	if v.rows != nil {
		return len(v.rows)
	}
	if v.l == nil {
		return 0
	}
	return len(v.l.Lines)
}
