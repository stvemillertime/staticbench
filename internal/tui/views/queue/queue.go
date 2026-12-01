// Package queue is the Queue page: the files of a folder
// that Open folder… is triaging in the background, one row each as it
// finishes, with its format, its top prod hits, its rarest evidence,
// the strings the chaff filter kept and whether the index knows its
// bytes. Rows sort by any column (s, or a click on a heading; again
// reverses), narrow by typed words (/) and by the show chips (all, new,
// known, hits, not triaged). Enter or a double-click opens the row's
// file in a sample tab: the shell does the opening.
//
// The shell owns the rows (append-only while the folder fills) and
// hands them over with a version; the view merges the rows that are
// new into its order, so a batch landing does not sort the whole list,
// and draws only the visible rows.
package queue

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/queue/qrow"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// State is the page as the shell has it.
type State struct {
	Ver uint64
	// Gen is the queue: a new folder is a new Gen, whose rows replace
	// the last one's. Within a Gen, Rows only grow.
	Gen  int
	Root string // the folder as shown ("~/x/y"); "" when none is queued
	Rows []qrow.Row
	// Line is the fill's progress or how it ended; Running while it runs.
	Line    string
	Running bool
	// Opened are the rows' paths open in a sample tab.
	Opened map[string]bool
}

// Column is a sortable column.
type Column int

const (
	ColSeq    Column = iota // the walk's order (name order)
	ColName                 // the file, from the folder
	ColFormat               // the sniffed format
	ColSize
	ColHits  // most prod hits first
	ColRare  // the rarest evidence first (fewest malware files)
	ColKept  // most kept strings first
	ColKnown // new first
	numCols
)

var colNames = [numCols]string{"order found", "file", "format", "size", "prod hits", "rarest", "kept strings", "known"}

func (c Column) String() string { return colNames[c] }

// Show narrows the rows by kind.
type Show int

const (
	ShowAll   Show = iota
	ShowNew        // triaged, and the index does not have the bytes
	ShowKnown      // triaged, and the index has them
	ShowHits       // matched a prod rule
	ShowOther      // skipped or failed: not triaged
	NumShows
)

var showNames = [NumShows]string{"all", "new", "known", "hits", "not triaged"}

func (s Show) String() string { return showNames[(s%NumShows+NumShows)%NumShows] }

func (s Show) keeps(r *qrow.Row) bool {
	switch s {
	case ShowNew:
		return r.State == qrow.Done && r.Known == qrow.New
	case ShowKnown:
		return r.State == qrow.Done && r.Known == qrow.InIndex
	case ShowHits:
		return r.HitCount > 0
	case ShowOther:
		return r.State != qrow.Done
	}
	return true
}

// Zones of the page's buttons and chips, as the shell routes them.
const (
	// ZoneFolder is [Open folder…].
	ZoneFolder = views.ZoneQueueFolder
	// ZoneStop is [stop] while the folder fills, [again] after.
	ZoneStop = views.ZoneQueueStop
	// ZoneShow is a show chip.
	ZoneShow = views.ZoneQueueShow
)

type colSpec struct {
	col   Column
	title string
	width int
	prio  int // lower is kept first when the panel is narrow
	right bool
}

// columns in display order; the file column takes what is left.
var columns = []colSpec{
	{ColName, "file", 0, 0, false},
	{ColFormat, "format", 12, 4, false},
	{ColSize, "size", 7, 5, true},
	{ColHits, "prod hits", 20, 3, false},
	{ColRare, "rarest", 30, 1, false},
	{ColKept, "kept", 5, 6, true},
	{ColKnown, "known", 9, 2, false},
}

// sortCycle is the order s steps through.
var sortCycle = []Column{ColSeq, ColRare, ColHits, ColKnown, ColName, ColFormat, ColSize, ColKept}

// nameMin is the narrowest file column.
const nameMin = 16

// head rows: the title line, the show chips, the column titles (and the
// filter row between them while there is a filter).
const headBase = 3

type span struct {
	x0, x1 int
	zone   views.Zone
	show   Show
}

// View is the Queue page.
type View struct {
	state func() State
	cur   State
	built bool
	ver   uint64
	gen   int
	seen  int // rows of cur.Rows merged into order

	order []int    // indexes into cur.Rows, as listed
	hay   []string // each row's text the filter searches, lowercased
	// keys are each row's value in the sort column, made once per sort
	// (keyCol) and for each row as it arrives, so a sort compares no
	// strings it has to build.
	keys   []skey
	keyCol Column
	items  []sitem  // the last sort's, kept for the next
	words  []string // the filter's words, lowercased
	nav    views.ListNav

	sortCol Column
	desc    bool
	show    Show
	filter  string
	typing  bool
	counts  [NumShows]int

	shown []colSpec // columns drawn in the last frame, with their x
	xs    []int
	nameW int
	spans map[int][]span // buttons and chips, by row of the view
	w     int
}

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, spans: map[int][]span{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Queue" }

func (v *View) hdr() int {
	if v.filter != "" || v.typing {
		return headBase + 1
	}
	return headBase
}

// sync takes the shell's state: a new queue rebuilds the list; rows that
// arrived since are merged in.
func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		// What changes without a row: the progress, the open tabs.
		v.cur.Line, v.cur.Running, v.cur.Opened = s.Line, s.Running, s.Opened
		return
	}
	v.ver = s.Ver
	if !v.built || s.Gen != v.gen || len(s.Rows) < v.seen {
		v.cur, v.gen, v.built = s, s.Gen, true
		v.nav.Cur, v.nav.Top = 0, 0
		v.hay, v.keys, v.seen, v.counts = v.hay[:0], v.keys[:0], 0, [NumShows]int{}
		v.merge()
		return
	}
	v.cur = s
	v.merge()
}

// skey is a row's value in the sort column; ok is false when it has none.
type skey struct {
	n  int64
	s  string
	ok bool
}

// rebuild lists every row again: after a sort, a show or a filter
// change, keeping the cursor on its row. The rows' text and counts are
// kept; the sort keys are made again only for another column.
func (v *View) rebuild() {
	at := v.cursorRow()
	rows := v.cur.Rows
	if v.keyCol != v.sortCol {
		v.keyCol = v.sortCol
		for i := range v.keys {
			v.keys[i] = keyOf(&rows[i], v.sortCol, v.hay[i])
		}
	}
	// The kept rows' keys side by side, sorted, then their indexes: the
	// sort reads one array in order, not the rows.
	items := v.items[:0]
	for i := range v.seen {
		if v.keeps(i) {
			k := &v.keys[i]
			items = append(items, sitem{n: k.n, s: k.s, seq: int32(rows[i].Seq), i: int32(i), bad: !k.ok}) //nolint:gosec // at most DefaultMaxFiles rows
		}
	}
	desc, bySeq := v.desc, v.sortCol == ColSeq
	slices.SortFunc(items, func(a, b sitem) int {
		if !bySeq {
			if a.bad != b.bad {
				if a.bad {
					return 1
				}
				return -1
			}
			c := 0
			switch {
			case a.n < b.n:
				c = -1
			case a.n > b.n:
				c = 1
			case a.s != b.s:
				c = strings.Compare(a.s, b.s)
			}
			if c != 0 {
				if desc {
					return -c
				}
				return c
			}
		}
		c := int(a.seq) - int(b.seq)
		if desc && bySeq {
			return -c
		}
		return c
	})
	v.order = v.order[:0]
	for _, it := range items {
		v.order = append(v.order, int(it.i))
	}
	v.items = items
	v.nav.N = len(v.order)
	v.place(at)
}

// sitem is a row's sort key with its order found and its index, as the
// sort of a whole list reads it (cmpKeys, written out).
type sitem struct {
	n      int64
	s      string
	seq, i int32
	bad    bool
}

// merge adds the rows that arrived since the last sync: they are sorted
// among themselves and merged into the order in one pass.
func (v *View) merge() {
	rows := v.cur.Rows
	if v.seen == len(rows) {
		return
	}
	at := v.cursorRow()
	if v.seen == 0 {
		v.order = v.order[:0]
	}
	var add []int
	v.keyCol = v.sortCol
	for i := v.seen; i < len(rows); i++ {
		v.hay = append(v.hay, hayOf(&rows[i]))
		v.keys = append(v.keys, keyOf(&rows[i], v.sortCol, v.hay[i]))
		v.count(&rows[i])
		if v.keeps(i) {
			add = append(add, i)
		}
	}
	v.seen = len(rows)
	if len(add) > 0 {
		slices.SortFunc(add, v.less)
		out := make([]int, 0, len(v.order)+len(add))
		i, j := 0, 0
		for i < len(v.order) && j < len(add) {
			if v.less(add[j], v.order[i]) < 0 {
				out = append(out, add[j])
				j++
			} else {
				out = append(out, v.order[i])
				i++
			}
		}
		out = append(append(out, v.order[i:]...), add[j:]...)
		v.order = out
	}
	v.nav.N = len(v.order)
	v.place(at)
}

func (v *View) count(r *qrow.Row) {
	for s := range NumShows {
		if s.keeps(r) {
			v.counts[s]++
		}
	}
}

// place puts the cursor back on row at (an index into the rows), or
// keeps it in the list.
func (v *View) place(at int) {
	if at >= 0 && v.nav.Cur < len(v.order) && v.order[v.nav.Cur] == at {
		v.nav.Clamp()
		return
	}
	if at >= 0 {
		if i := slices.Index(v.order, at); i >= 0 {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return
		}
	}
	v.nav.Clamp()
}

func (v *View) cursorRow() int {
	if v.nav.Cur >= 0 && v.nav.Cur < len(v.order) {
		return v.order[v.nav.Cur]
	}
	return -1
}

// hayOf is a row's text the filter searches, lowercased: its path, a
// NUL (the name sort's key is what is before it), and the rest.
func hayOf(r *qrow.Row) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(r.Rel))
	b.WriteByte(0)
	b.WriteString(formatText(r))
	b.WriteByte(' ')
	b.WriteString(r.KnownText())
	for _, c := range r.Corpora {
		b.WriteByte(' ')
		b.WriteString(c)
	}
	for _, h := range r.Hits {
		b.WriteByte(' ')
		b.WriteString(h.Rule)
	}
	if r.Rare != nil {
		b.WriteByte(' ')
		b.WriteString(r.Rare.Label)
	}
	if r.Reason != "" {
		b.WriteByte(' ')
		b.WriteString(r.Reason)
	}
	name, rest, _ := strings.Cut(b.String(), "\x00")
	return name + "\x00" + strings.ToLower(rest)
}

func (v *View) keeps(i int) bool {
	if !v.show.keeps(&v.cur.Rows[i]) {
		return false
	}
	for _, w := range v.words {
		if !strings.Contains(v.hay[i], w) {
			return false
		}
	}
	return true
}

// less orders rows i and j by the sort column; ties, and rows the
// column says nothing of (no hit, no rare key), keep the walk's order,
// with the empty ones last either way.
func (v *View) less(i, j int) int {
	return v.cmpKeys(&v.keys[i], &v.keys[j], v.cur.Rows[i].Seq, v.cur.Rows[j].Seq)
}

func (v *View) cmpKeys(a, b *skey, sa, sb int) int {
	// Written out (no cmp.Or): a resort of 50,000 rows makes about a
	// million of these, on a keystroke.
	if v.sortCol != ColSeq {
		if a.ok != b.ok {
			if a.ok {
				return -1
			}
			return 1
		}
		c := 0
		switch {
		case a.n < b.n:
			c = -1
		case a.n > b.n:
			c = 1
		case a.s != b.s:
			c = strings.Compare(a.s, b.s)
		}
		if c != 0 {
			if v.desc {
				return -c
			}
			return c
		}
	}
	c := 0
	switch {
	case sa < sb:
		c = -1
	case sa > sb:
		c = 1
	}
	if v.desc && v.sortCol == ColSeq {
		return -c
	}
	return c
}

func keyOf(r *qrow.Row, c Column, hay string) skey {
	if c == ColName {
		name, _, _ := strings.Cut(hay, "\x00")
		return skey{s: name, ok: true}
	}
	n, s, ok := sortKey(r, c)
	return skey{n, s, ok}
}

// sortKey is a row's value in column c, ascending is the column's
// useful end first; ok is false when the row has none.
func sortKey(r *qrow.Row, c Column) (int64, string, bool) {
	switch c {
	case ColName:
		return 0, strings.ToLower(r.Rel), true
	case ColFormat:
		return 0, formatText(r), r.State == qrow.Done
	case ColSize:
		return -r.Size, "", true // largest first
	case ColHits:
		if r.HitCount == 0 {
			return 0, "", false
		}
		first := ""
		if len(r.Hits) > 0 {
			first = r.Hits[0].Rule
		}
		return -int64(r.HitCount), first, true
	case ColRare:
		if r.Rare == nil {
			return 0, "", false
		}
		return int64(r.Rare.Prev.MalFiles), r.Rare.Label, true
	case ColKept:
		if r.State != qrow.Done || r.Kept < 0 {
			return 0, "", false
		}
		return -int64(r.Kept), "", true
	case ColKnown:
		if r.State != qrow.Done {
			return 0, "", false
		}
		k := int64(1)
		if r.Known == qrow.New {
			k = 0
		}
		return k, r.KnownText(), true
	}
	return 0, "", true
}

// --- sorting, showing, filtering ---

// Sort reports the sort column and direction.
func (v *View) Sort() (Column, bool) { return v.sortCol, v.desc }

// SetSort sorts by c (desc reverses it).
func (v *View) SetSort(c Column, desc bool) {
	v.sync()
	v.sortCol, v.desc = c, desc
	v.rebuild()
}

// CycleSort implements views.Sorter: the next column in sortCycle.
func (v *View) CycleSort() {
	i := slices.Index(sortCycle, v.sortCol)
	v.SetSort(sortCycle[(i+1)%len(sortCycle)], false)
}

// SortAt implements views.SortClicker: a click on a column title sorts
// by it, a second click reverses it.
func (v *View) SortAt(p views.Point) bool {
	v.sync()
	if p.Y != v.hdr()-1 {
		return false
	}
	for i, c := range v.shown {
		w := c.width
		if c.col == ColName {
			w = v.nameW
		}
		if p.X >= v.xs[i] && p.X < v.xs[i]+w+1 {
			if v.sortCol == c.col {
				v.SetSort(c.col, !v.desc)
			} else {
				v.SetSort(c.col, false)
			}
			return true
		}
	}
	return false
}

// Show is the chip that narrows the rows.
func (v *View) Show() Show { return v.show }

// SetShow lists only the rows of s.
func (v *View) SetShow(s Show) {
	v.sync()
	v.show = (s%NumShows + NumShows) % NumShows
	v.rebuild()
}

// StepShow steps through the chips.
func (v *View) StepShow(step int) Show {
	v.SetShow(v.show + Show(step))
	return v.show
}

// ShowAt is the chip at p, if one is drawn there.
func (v *View) ShowAt(p views.Point) (Show, bool) {
	for _, s := range v.spans[p.Y] {
		if s.zone == ZoneShow && p.X >= s.x0 && p.X < s.x1 {
			return s.show, true
		}
	}
	return 0, false
}

// Counts are the rows of each chip.
func (v *View) Counts() [NumShows]int { v.sync(); return v.counts }

// SetFilter implements views.Filterer.
func (v *View) SetFilter(text string, editing bool) {
	v.sync()
	v.typing = editing
	if text != v.filter {
		v.filter = text
		v.words = strings.Fields(strings.ToLower(text))
		v.rebuild()
	}
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.filter }

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, v.hdr())
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

// Hit implements views.Navigator.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	for _, s := range v.spans[p.Y] {
		if p.X >= s.x0 && p.X < s.x1 {
			return s.zone
		}
	}
	if v.filter != "" || v.typing {
		if p.Y == headBase-1 {
			return views.ZoneFilter
		}
	}
	if p.Y == v.hdr()-1 && v.cur.Root != "" {
		return views.ZoneSort
	}
	if _, ok := v.nav.RowAt(p.Y, v.hdr()); ok {
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter: every place of the page is the
// queue's; on a row it moves the cursor there.
func (v *View) ObjectAt(p views.Point) views.Object {
	v.MoveTo(p)
	return views.ObjQueue
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object { return views.ObjQueue }

// CursorRow is the row under the cursor.
func (v *View) CursorRow() (qrow.Row, bool) {
	v.sync()
	if i := v.cursorRow(); i >= 0 {
		return v.cur.Rows[i], true
	}
	return qrow.Row{}, false
}

// RowAt is the row at p, moving the cursor there.
func (v *View) RowAt(p views.Point) (qrow.Row, bool) {
	if !v.MoveTo(p) {
		return qrow.Row{}, false
	}
	return v.CursorRow()
}

// Listed is how many rows are listed, of how many the queue has.
func (v *View) Listed() (listed, all int) { v.sync(); return len(v.order), len(v.cur.Rows) }

// Where implements views.Describer: the row, and what its file is or
// why it was not triaged.
func (v *View) Where() string {
	v.sync()
	i := v.cursorRow()
	if i < 0 {
		if v.cur.Root == "" {
			return "no folder queued"
		}
		return "no rows listed"
	}
	r := &v.cur.Rows[i]
	s := fmt.Sprintf("row %s/%s · %s", views.Commas(v.nav.Cur+1), views.Commas(len(v.order)), r.Rel)
	switch {
	case r.State != qrow.Done:
		s += " · " + r.Reason
	default:
		s += " · " + r.SHA256.String()[:12] + "… · " + r.KnownText()
		if len(r.Corpora) > 0 {
			s += " (" + strings.Join(r.Corpora, ", ") + ")"
		}
		if r.Rare != nil {
			s += " · rarest " + r.Rare.Key
		}
	}
	return s
}

// --- rendering ---

func formatText(r *qrow.Row) string {
	if r.State != qrow.Done {
		if r.Mode != "" {
			return r.Mode
		}
		return "—"
	}
	f := views.FormatName(r.Format)
	if r.Format.Arch != "" && f != "data" {
		f += " " + r.Format.Arch
	}
	return f
}

// cell is row r's text in column c and its role.
func (v *View) cell(r *qrow.Row, c Column) (string, theme.Role) {
	switch c {
	case ColName:
		return r.Rel, theme.Text
	case ColFormat:
		if r.State != qrow.Done {
			return formatText(r), theme.Dim
		}
		return formatText(r), theme.Text
	case ColSize:
		if r.State == qrow.Failed && r.Size == 0 {
			return "—", theme.Dim
		}
		return views.HumanSize(r.Size), theme.Text
	case ColHits:
		if r.State != qrow.Done {
			role := theme.Dim
			if r.State == qrow.Failed {
				role = theme.LintWarning
			}
			return r.Reason, role
		}
		if r.HitCount == 0 {
			return "—", theme.Dim
		}
		names := make([]string, len(r.Hits))
		for i, h := range r.Hits {
			names[i] = h.Rule
		}
		s := strings.Join(names, ", ")
		if n := r.HitCount - len(r.Hits); n > 0 {
			s += fmt.Sprintf(" +%d", n)
		}
		return s, theme.Yara
	case ColRare:
		if r.State != qrow.Done {
			return "", theme.Dim
		}
		if r.Rare == nil {
			return "—", theme.Dim
		}
		b, _, stale := views.Badge(&r.Rare.Prev)
		if stale {
			b = "~" + b
		}
		return b + " " + r.Rare.Label, theme.Text
	case ColKept:
		if r.State != qrow.Done || r.Kept < 0 {
			return "—", theme.Dim
		}
		return views.Commas(r.Kept), theme.Text
	case ColKnown:
		k := r.KnownText()
		switch {
		case r.State != qrow.Done || r.Known == qrow.NoIndex:
			return k, theme.Dim
		case r.Known == qrow.New:
			return k, theme.Rare
		}
		return k, theme.Common
	}
	return "", theme.Text
}

// fit picks the columns that fit in w cells, by priority, and their x;
// the file column gets what is left.
func (v *View) fit(w int) {
	used := 2 + nameMin + 1 // the lead and the narrowest name
	keep := make([]bool, len(columns))
	order := make([]int, len(columns))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(columns[a].prio, columns[b].prio) })
	for _, i := range order {
		c := columns[i]
		if c.col == ColName {
			keep[i] = true
			continue
		}
		if used+c.width+1 <= w {
			keep[i] = true
			used += c.width + 1
		}
	}
	v.nameW = max(nameMin+(w-used), nameMin)
	v.shown, v.xs = v.shown[:0], v.xs[:0]
	x := 2
	for i, c := range columns {
		if !keep[i] {
			continue
		}
		v.shown = append(v.shown, c)
		v.xs = append(v.xs, x)
		if c.col == ColName {
			x += v.nameW + 1
		} else {
			x += c.width + 1
		}
	}
}

// FolderButton and the stop/again buttons as drawn.
const (
	FolderButton = "[Open folder…]"
	StopButton   = "[stop]"
	AgainButton  = "[again]"
)

// EmptyText is the page before any folder is queued.
const EmptyText = "No folder queued. Open folder… (ctrl+w o, the button above, or the palette) picks a folder: every file in it is triaged in the background, a few at a time, read-only and never run, and listed here as it finishes with its format, its top prod hits, its rarest evidence and whether your index already has it. Enter opens a row's file in a tab."

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	v.w = c.W
	tk := c.Tokens
	clear(v.spans)
	var b strings.Builder
	b.Grow(c.H * (c.W + 64))

	// The title line: the folder, the progress, the buttons at the right.
	btns := []span{{zone: ZoneFolder}}
	labels := []string{FolderButton}
	if v.cur.Root != "" {
		if v.cur.Running {
			labels = append(labels, StopButton)
		} else {
			labels = append(labels, AgainButton)
		}
		btns = append(btns, span{zone: ZoneStop})
	}
	bw := 0
	for _, l := range labels {
		bw += ansi.StringWidth(l) + 1
	}
	head := "QUEUE"
	if v.cur.Root != "" {
		head += "  " + tk.Esc(v.cur.Root)
	}
	if v.cur.Line != "" {
		head += "  · " + v.cur.Line
	}
	room := max(c.W-bw-1, 0)
	l := ansi.Truncate(head, room, "…")
	b.WriteString(tk.RenderEsc(theme.Title, l) + strings.Repeat(" ", max(room-ansi.StringWidth(l), 0)+1))
	x := room + 1
	for i, lb := range labels {
		w := ansi.StringWidth(lb)
		if x+w > c.W {
			break
		}
		btns[i].x0, btns[i].x1 = x, x+w
		v.spans[0] = append(v.spans[0], btns[i])
		b.WriteString(tk.Render(theme.Button, lb))
		if x+w < c.W {
			b.WriteString(" ")
		}
		x += w + 1
	}
	if c.H == 1 {
		return b.String()
	}
	if v.cur.Root == "" {
		b.WriteString("\n" + views.EmptyState(tk, EmptyText, c.W, c.H-1))
		return b.String()
	}

	// The show chips, and the sort.
	b.WriteByte('\n')
	x = 0
	lead := " show "
	b.WriteString(tk.Render(theme.Dim, lead))
	x += ansi.StringWidth(lead)
	for s := range NumShows {
		lb := fmt.Sprintf("[%s %s]", s, views.Commas(v.counts[s]))
		w := ansi.StringWidth(lb)
		if x+w > c.W {
			break
		}
		role := views.ChipRole(s == v.show)
		v.spans[1] = append(v.spans[1], span{x0: x, x1: x + w, zone: ZoneShow, show: s})
		b.WriteString(tk.Render(role, lb))
		x += w
		if x < c.W {
			b.WriteString(tk.Render(theme.Dim, "  "))
			x += 2
		}
	}
	if s := "sorted by " + v.sortCol.String(); x+ansi.StringWidth(s) < c.W {
		b.WriteString(tk.Render(theme.Dim, s))
	}

	if v.filter != "" || v.typing {
		f := "/ filter: " + tk.Esc(v.filter)
		if v.typing {
			f += "▏"
		}
		b.WriteString("\n" + tk.RenderEsc(theme.Text, ansi.Truncate(f, c.W, "…")))
	}

	v.nav.Vis = max(c.H-v.hdr(), 1)
	v.nav.EnsureVisible()
	v.fit(c.W)

	// Column titles; the sort column carries ▴ or ▾.
	var hb strings.Builder
	hb.WriteString("  ")
	for i, col := range v.shown {
		t := col.title
		if col.col == v.sortCol {
			if v.desc {
				t += "▴"
			} else {
				t += "▾"
			}
		}
		w := col.width
		if col.col == ColName {
			w = v.nameW
		}
		hb.WriteString(padCell(t, w, col.right && col.col != v.sortCol, i < len(v.shown)-1))
	}
	b.WriteString("\n" + views.SortHeads(tk, ansi.Truncate(hb.String(), c.W, ""), func(string) bool { return true }))

	if len(v.order) == 0 {
		msg := " nothing listed yet: the first rows come as the first files finish"
		switch {
		case len(v.cur.Rows) > 0:
			msg = " no row matches (the show chip or / filter hides them all)"
		case !v.cur.Running:
			msg = " the folder has no files"
		}
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(msg, c.W, "…")))
		return b.String()
	}
	for i := v.nav.Top; i < len(v.order) && i < v.nav.Top+v.nav.Vis; i++ {
		b.WriteByte('\n')
		r := &v.cur.Rows[v.order[i]]
		cur := i == v.nav.Cur
		mark := " "
		if v.cur.Opened[r.Path] {
			mark = "●"
		}
		lead := " " + mark
		if cur {
			lead = "▸" + mark
		}
		if cur {
			var lb strings.Builder
			lb.WriteString(lead)
			for j := 0; j < len(v.shown); j++ {
				col := v.shown[j]
				s, _ := v.cell(r, col.col)
				w, skip := v.cellW(r, j)
				if skip {
					j++
				}
				lb.WriteString(padCell(tk.Esc(s), w, col.right, j < len(v.shown)-1))
			}
			line := ansi.Truncate(lb.String(), c.W, "")
			role := theme.Selection
			if c.Focused {
				role = theme.Cursor
			}
			b.WriteString(tk.RenderEsc(role, line+strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))))
			continue
		}
		b.WriteString(tk.Render(theme.Common, lead))
		used := ansi.StringWidth(lead)
		for j := 0; j < len(v.shown); j++ {
			col := v.shown[j]
			s, role := v.cell(r, col.col)
			w, skip := v.cellW(r, j)
			if skip {
				j++
			}
			if col.col == ColRare && r.Rare != nil {
				// The badge in its counts' colours, then the key.
				badge, _, _ := views.Badge(&r.Rare.Prev)
				if r.Rare.Prev.Stale {
					badge = "~" + badge
				}
				bw := ansi.StringWidth(badge)
				if left := min(w, max(c.W-used, 0)); left > bw+1 {
					if r.Rare.Prev.Stale {
						b.WriteString(tk.Render(theme.Dim, "~"))
					}
					b.WriteString(views.BadgeColumns(tk, &r.Rare.Prev))
					rest := padCell(tk.Esc(r.Rare.Label), w-bw-1, false, j < len(v.shown)-1)
					rest = ansi.Truncate(" "+rest, max(c.W-used-bw, 0), "")
					b.WriteString(tk.RenderEsc(theme.Text, rest))
					used += bw + ansi.StringWidth(rest)
					continue
				}
			}
			cs := padCell(tk.Esc(s), w, col.right, j < len(v.shown)-1)
			cs = ansi.Truncate(cs, max(c.W-used, 0), "")
			used += ansi.StringWidth(cs)
			b.WriteString(tk.RenderEsc(role, cs))
		}
	}
	return b.String()
}

// cellW is the width of row r's cell in shown column j: a row not
// triaged writes its reason across the hits and rarest columns, which
// it has nothing for (skip: the next column is taken).
func (v *View) cellW(r *qrow.Row, j int) (w int, skip bool) {
	col := v.shown[j]
	w = col.width
	if col.col == ColName {
		w = v.nameW
	}
	if r.State != qrow.Done && col.col == ColHits && j+1 < len(v.shown) && v.shown[j+1].col == ColRare {
		return w + 1 + v.shown[j+1].width, true
	}
	return w, false
}

// padCell fits s in w cells, right-aligned when right, with one
// separating space unless it is the last column.
func padCell(s string, w int, right, sep bool) string {
	s = ansi.Truncate(s, w, "…")
	gap := strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
	if right {
		s = gap + s
	} else if sep {
		s += gap
	}
	if sep {
		s += " "
	}
	return s
}
