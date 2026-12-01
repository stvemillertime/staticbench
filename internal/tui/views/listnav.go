package views

// ListNav is the cursor and viewport of a one-row-per-item list. Views
// embed it, set N (the row count) and Vis (rows that fit) as they sync and
// render, and get vim-style navigation that keeps the cursor visible.
type ListNav struct {
	Cur, Top int
	N        int // rows in the list
	Vis      int // rows that fit, from the last frame
}

// Clamp keeps the cursor and viewport inside the list.
func (l *ListNav) Clamp() {
	l.Cur = min(max(l.Cur, 0), max(l.N-1, 0))
	l.Top = min(max(l.Top, 0), max(l.N-max(l.Vis, 1), 0))
}

// EnsureVisible scrolls just enough to show the cursor.
func (l *ListNav) EnsureVisible() {
	l.Cur = min(max(l.Cur, 0), max(l.N-1, 0))
	vis := max(l.Vis, 1)
	if l.Cur < l.Top {
		l.Top = l.Cur
	} else if l.Cur >= l.Top+vis {
		l.Top = l.Cur - vis + 1
	}
	l.Clamp()
}

// ScrollRows moves the viewport, dragging the cursor along only when it
// would leave it.
func (l *ListNav) ScrollRows(rows int) {
	vis := max(l.Vis, 1)
	l.Top += rows
	l.Clamp()
	if l.Cur < l.Top {
		l.Cur = l.Top
	} else if l.Cur >= l.Top+vis {
		l.Cur = l.Top + vis - 1
	}
	l.Clamp()
}

// PageHalves moves cursor and viewport by half pages.
func (l *ListNav) PageHalves(halves int) {
	d := halves * max(l.Vis/2, 1)
	l.Cur += d
	l.Top += d
	l.Clamp()
	l.EnsureVisible()
}

// MoveRows moves the cursor.
func (l *ListNav) MoveRows(dy int) {
	l.Cur += dy
	l.EnsureVisible()
}

// RowAt maps a content row (after header rows) to a list row.
func (l *ListNav) RowAt(y, header int) (int, bool) {
	r := l.Top + y - header
	if y < header || r < 0 || r >= l.N {
		return 0, false
	}
	return r, true
}

// ScrollPos implements Scroller.
func (l *ListNav) ScrollPos() (top, visible, total int) { return l.Top, l.Vis, l.N }

// RangeRows is what RowRange needs of a list whose rows are marked
// several at a time, with K a row's key: marks are by key, so a row that
// moves while a drag is under way (a sort, rows streaming in) keeps its
// own.
type RangeRows[K comparable] interface {
	// RangeRow is the list row at p (false: none there).
	RangeRow(p Point) (int, bool)
	// RangeCursor is the cursor's row, RangeMove moves it by dy rows, and
	// RangeKey is row i's key (false: no row i).
	RangeCursor() int
	RangeMove(dy int)
	RangeKey(i int) (K, bool)
	// RangeMarked and RangeMark read and set a row's mark.
	RangeMarked(k K) bool
	RangeMark(k K, on bool)
}

// RowRange is the drag-select of such a list: the Strings
// view's marks, the Common view's and the samples picked in the pivot
// list. A press puts the cursor on a row; a drag from it (or a
// shift-click) marks every row from the cursor's to the one under the
// pointer, and a drag that comes back unmarks what it had reached, so
// what is marked is what was marked before and the run dragged over. A
// list embeds it and is a views.Selecter through it, so sel.range, the
// shell's autoscroll past the panel's edge and shift+↑/↓ are the same in
// every list that has one.
type RowRange[K comparable] struct {
	anchor int
	ext    []K  // the rows this run marked
	on     bool // a run is under way (ext may be empty)
}

// Reset ends the run: the next drag or shift-click starts from the
// cursor. A list calls it when its cursor is moved or its marks are set
// another way.
func (d *RowRange[K]) Reset() { d.on, d.ext = false, d.ext[:0] }

// To marks the rows from the run's anchor (the cursor when it starts) to
// the one at p. False when no row is there.
func (d *RowRange[K]) To(l RangeRows[K], p Point) bool {
	r, ok := l.RangeRow(p)
	if !ok {
		return false
	}
	if !d.on {
		if r == l.RangeCursor() {
			return true // a press that has not left its row marks nothing
		}
		d.on, d.anchor, d.ext = true, l.RangeCursor(), d.ext[:0]
	}
	for _, k := range d.ext {
		l.RangeMark(k, false)
	}
	d.ext = d.ext[:0]
	for i := min(d.anchor, r); i <= max(d.anchor, r); i++ {
		k, ok := l.RangeKey(i)
		if !ok {
			break
		}
		if !l.RangeMarked(k) {
			l.RangeMark(k, true)
			d.ext = append(d.ext, k)
		}
	}
	return true
}

// Extend is shift+↑/↓: the cursor's row is marked, the cursor moves dy
// rows, and the row it lands on is marked.
func (d *RowRange[K]) Extend(l RangeRows[K], dy int) {
	if dy == 0 {
		return
	}
	mark := func() {
		if k, ok := l.RangeKey(l.RangeCursor()); ok {
			l.RangeMark(k, true)
		}
	}
	mark()
	l.RangeMove(dy)
	mark()
	d.Reset()
}
