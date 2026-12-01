// Package hoods is the Functions list: every function, the ones whose
// neighborhood scores first, best first, with what each scored for, then
// the ones nothing scored. The bottom of the view shows the neighborhood of the function
// under the cursor: its strings with their chaff verdicts, its imports,
// tables and the YARA-X/capa rules hitting it. Enter (or a double click)
// opens the function, g n puts its neighborhood in the cart; the shell
// does both.
//
// The rows are ranked by the shell (hood.Set.Rank, cached per change of
// what it reads); the view sorts, draws only the visible rows, and asks
// for the cursor row's neighborhood when it moves.
package hoods

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Row is one ranked function.
type Row struct {
	Func     views.FuncRef
	Boundary string // ".pdata", "pclntab", "seed range"
	Score    float64
	// Strings by verdict, imports, tables.
	Rare, Plain, Chaff, Imports, Tables int
	Why                                 string // the ranker's reasons
	Hot                                 bool   // it has an import of interest or a rule hit
	// Members is set on a collapsed boilerplate row (Func.Group): how
	// many functions it stands for.
	Members int
}

// Member is one line of a neighborhood: "str", "imp", "tab", "rule".
type Member struct {
	Kind string
	Text string
	Tag  string     // "rare", "chaff", "inject", "capa"
	Role theme.Role // the tag's role
	// VA is the object's address (a string's, an import slot's, a
	// table's), when the function references it directly; Direct is set
	// then.
	VA     uint64
	Direct bool
}

// State is what the shell hands the view.
type State struct {
	// Ver changes whenever Rows does.
	Ver  uint64
	Rows []Row
	// Total is how many functions there are (Rows are all of them, less
	// the boilerplate collapsed into group rows) and Scored how many of
	// them score.
	Total, Scored int
	// Note replaces the list while there is nothing to rank
	// ("scanning…", "no function map").
	Note string
	// Chaff is set when a chaff build gave the verdicts.
	Chaff bool
	// Boiler counts the boilerplate functions collapsed into group rows.
	Boiler int
	// IL is set for a .NET assembly: its methods, listed in place of the
	// ranking (their code is IL, which nothing here decodes), with
	// ILNote under them saying so and ILWhat in the title ("v4.0.30319").
	IL     []ILRow
	ILNote string
	ILWhat string
}

// Thunk is the reason on an import thunk's row: it is listed and does
// not score (its callers carry the import).
const Thunk = "thunk"

// Sort orders.
type Sort int

const (
	SortScore Sort = iota
	SortAddr
	SortStrings
	SortName
	numSorts
)

var sortNames = [...]string{"score", "address", "strings", "name"}

const headerRows = 2

// View is the Functions list.
type View struct {
	state  func() State
	detail func(views.FuncRef) []Member

	ver    uint64
	sortX  [2]int // the sort chip's cells in the last frame
	built  bool
	note   string
	total  int
	scored int
	chaff  bool
	boiler int
	rows   []Row
	nav    views.ListNav
	sort   Sort

	il             []ILRow // a .NET assembly's methods (State.IL)
	ilNote, ilWhat string

	// search is the typed search (views.Searcher) and find its words: a
	// row is listed when what it shows holds each of them. all counts
	// the rows before it.
	search string
	find   []string
	all    int

	detFor  views.FuncRef
	detHave bool
	det     []Member
	listH   int // list rows drawn in the last frame
}

// New makes the view over the shell's ranking; detail is the
// neighborhood of one function.
func New(state func() State, detail func(views.FuncRef) []Member) *View {
	v := &View{state: state, detail: detail}
	v.nav.Vis = 12
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Functions" }

// Short implements views.Shorter.
func (v *View) Short() string { return "Fns" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	var at views.FuncRef
	had := false
	if v.nav.Cur < len(v.rows) {
		at, had = v.rows[v.nav.Cur].Func, true
	}
	v.built, v.ver, v.note, v.total, v.scored, v.chaff, v.boiler = true, s.Ver, s.Note, s.Total, s.Scored, s.Chaff, s.Boiler
	v.il, v.ilNote, v.ilWhat = s.IL, s.ILNote, s.ILWhat
	if v.il != nil {
		v.rows, v.all = nil, len(v.il)
		if len(v.find) > 0 {
			v.il = slices.DeleteFunc(slices.Clone(v.il), func(r ILRow) bool {
				return !views.MatchWords(v.find, r.Name, r.Kind, r.Note)
			})
		}
		v.nav.N = len(v.il)
		v.nav.Clamp()
		v.detHave = false
		return
	}
	v.rows, v.all = slices.Clone(s.Rows), len(s.Rows)
	if len(v.find) > 0 {
		v.rows = slices.DeleteFunc(v.rows, func(r Row) bool { return !v.found(r) })
	}
	v.sortRows()
	v.nav.N = len(v.rows)
	v.nav.Cur = 0
	if had {
		for i, r := range v.rows {
			if r.Func == at {
				v.nav.Cur = i
			}
		}
	}
	v.nav.Clamp()
	v.detHave = false
}

// found reports whether r holds the search: its name, its address, where
// its bounds came from, the ranker's reasons, or a group's name.
func (v *View) found(r Row) bool {
	return views.MatchWords(v.find, r.Func.Label, r.Boundary, r.Why, r.Func.Group, fmt.Sprintf("%#x", r.Func.VA))
}

// SetFilter implements views.Filterer: the search.
func (v *View) SetFilter(text string, _ bool) {
	if text == v.search {
		return
	}
	v.search, v.find, v.built = text, views.SearchWords(text), false
	v.sync()
	v.nav.Top = 0
	v.nav.EnsureVisible()
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	v.sync()
	return views.SearchCount{Shown: v.nav.N, Total: v.all}
}

func (v *View) sortRows() {
	slices.SortStableFunc(v.rows, func(a, b Row) int {
		// Collapsed boilerplate rows go last, in the shell's order.
		if ga, gb := a.Func.Group != "", b.Func.Group != ""; ga != gb {
			if ga {
				return 1
			}
			return -1
		} else if ga {
			return 0
		}
		switch v.sort {
		case SortAddr:
			return cmp.Or(cmp.Compare(a.Func.Slice, b.Func.Slice), cmp.Compare(a.Func.VA, b.Func.VA))
		case SortStrings:
			return cmp.Or(cmp.Compare(b.Rare, a.Rare), cmp.Compare(b.Rare+b.Plain, a.Rare+a.Plain), cmp.Compare(b.Score, a.Score))
		case SortName:
			return cmp.Or(strings.Compare(a.Func.Label, b.Func.Label), cmp.Compare(a.Func.VA, b.Func.VA))
		}
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Func.VA, b.Func.VA))
	})
}

// CycleSort implements views.Sorter: score, address, strings, name.
func (v *View) CycleSort() {
	v.sync()
	if v.il != nil {
		return // the methods stay in their metadata order
	}
	var at views.FuncRef
	if v.nav.Cur < len(v.rows) {
		at = v.rows[v.nav.Cur].Func
	}
	v.sort = (v.sort + 1) % numSorts
	v.sortRows()
	for i, r := range v.rows {
		if r.Func == at {
			v.nav.Cur = i
		}
	}
	v.nav.EnsureVisible()
}

// SortAt implements views.SortClicker: a click on the column titles
// cycles the order.
func (v *View) SortAt(p views.Point) bool {
	if !v.sortChipAt(p) {
		return false
	}
	v.CycleSort()
	return true
}

// SortChip starts the chip that names the order and steps it.
const SortChip = "sort: "

// sortChipAt: p is on the sort chip as the last frame drew it.
func (v *View) sortChipAt(p views.Point) bool {
	return p.Y == 0 && v.sortX[1] > v.sortX[0] && p.X >= v.sortX[0] && p.X < v.sortX[1]
}

// SortOrder is the current order's name.
func (v *View) SortOrder() string { return sortNames[v.sort] }

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	if p.Y >= headerRows+v.listH {
		return false // the neighborhood below the list
	}
	r, ok := v.nav.RowAt(p.Y, headerRows)
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

// Hit implements views.Navigator.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if v.sortChipAt(p) {
		return views.ZoneSort
	}
	if p.Y < headerRows+v.listH {
		if _, ok := v.nav.RowAt(p.Y, headerRows); ok {
			return views.ZoneData
		}
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// CursorFunc implements views.FuncPicker.
func (v *View) CursorFunc() (views.FuncRef, bool) {
	v.sync()
	if v.il == nil && v.nav.Cur < len(v.rows) {
		return v.rows[v.nav.Cur].Func, true
	}
	return views.FuncRef{}, false
}

// FuncAt implements views.FuncPicker.
func (v *View) FuncAt(p views.Point) (views.FuncRef, bool) {
	if !v.MoveTo(p) {
		return views.FuncRef{}, false
	}
	return v.CursorFunc()
}

// SelectFunc puts the cursor on the row for va; false when it is not
// listed.
func (v *View) SelectFunc(slice int, va uint64) bool {
	v.sync()
	for i, r := range v.rows {
		if r.Func.Slice == slice && r.Func.VA == va {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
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
	if _, ok := v.CursorFunc(); ok {
		return views.ObjFunc
	}
	if _, _, ok := v.CursorSpan(); ok {
		return views.ObjNode // a .NET method's IL: bytes in the file
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if v.il != nil {
		if v.nav.Cur >= len(v.il) {
			return "no methods"
		}
		return fmt.Sprintf("method %d/%d %s", v.nav.Cur+1, len(v.il), termsafe.Line(v.il[v.nav.Cur].Name))
	}
	if v.nav.Cur >= len(v.rows) {
		return "no functions"
	}
	r := v.rows[v.nav.Cur]
	return fmt.Sprintf("fn %d/%d %s", v.nav.Cur+1, len(v.rows), r.Func.Label)
}

// Rows is the number of listed functions.
func (v *View) Rows() int {
	v.sync()
	if v.il != nil {
		return len(v.il)
	}
	return len(v.rows)
}

// --- rendering ---

// detailRows is how many lines the neighborhood takes at height h.
func detailRows(h int) int {
	if h < 10 {
		return 0
	}
	return min(max(h/3, 4), 12)
}

func (v *View) cursorDetail() []Member {
	if v.nav.Cur >= len(v.rows) || v.detail == nil {
		return nil
	}
	f := v.rows[v.nav.Cur].Func
	if !v.detHave || v.detFor != f {
		v.det, v.detFor, v.detHave = v.detail(f), f, true
	}
	return v.det
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	if v.il != nil {
		return v.renderIL(c)
	}
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	head := "functions"
	right := ""
	switch {
	case v.note != "":
		right = v.note
	default:
		right = fmt.Sprintf("%s · %s score", views.Commas(v.total), views.Commas(v.scored))
		if v.boiler > 0 {
			right += fmt.Sprintf(" · %s boilerplate collapsed", views.Commas(v.boiler))
		}
		if !v.chaff {
			right += " · no chaff build"
		}
	}
	// The order is a chip: the columns do not sort one by one, so the
	// headings under it are plain.
	chip := SortChip + sortNames[v.sort]
	v.sortX = [2]int{}
	if x := ansi.StringWidth(head) + 2; x+ansi.StringWidth(chip)+2 <= c.W {
		v.sortX = [2]int{x, x + ansi.StringWidth(chip) + 2}
		b.WriteString(tk.Render(theme.Title, head+"  ") + views.Chip(tk, chip, v.sort != 0))
		b.WriteString(tk.Render(theme.Title, ansi.Truncate("  "+right, c.W-v.sortX[1], "…")))
	} else {
		b.WriteString(tk.Render(theme.Title, ansi.Truncate(head+"  "+right, c.W, "…")))
	}
	b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(" score function              src      rare  str  imp  why", c.W, "")))
	det := detailRows(c.H)
	if v.nav.N == 0 {
		det = 0
	}
	v.listH = max(c.H-headerRows-det, 1)
	if det > 0 {
		v.listH = max(c.H-headerRows-det-1, 1) // a separator line
	}
	v.nav.Vis = v.listH
	v.nav.EnsureVisible()
	if len(v.rows) == 0 {
		msg := " no functions found in this sample's code"
		switch {
		case v.note != "":
			msg = " " + v.note
		case v.search != "" && v.all > 0:
			msg = " " + views.NothingFound
		}
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(msg, c.W, "…")))
		return b.String()
	}
	drawn := 0
	for i := v.nav.Top; i < len(v.rows) && drawn < v.listH; i++ {
		b.WriteByte('\n')
		drawn++
		r := v.rows[i]
		lead := " "
		if i == v.nav.Cur {
			lead = "▸"
		}
		if r.Func.Group != "" {
			line := ansi.Truncate(fmt.Sprintf("%s  ··· %s: %s functions collapsed (↵ or g z lists them)", lead, r.Func.Group, views.Commas(r.Members)), c.W, "…")
			role := theme.Dim
			switch {
			case i == v.nav.Cur && c.Focused:
				role = theme.Cursor
			case i == v.nav.Cur:
				role = theme.Selection
			}
			if i == v.nav.Cur {
				line += strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))
			}
			b.WriteString(tk.Render(role, line))
			continue
		}
		// Two counts: the rare strings, in the rare colour,
		// and every string. It was one column, "17*" for 17 strings of
		// which at least one is rare, which read as 17 rare strings.
		rare := "·"
		if r.Rare > 0 {
			rare = fmt.Sprint(r.Rare)
		}
		src := r.Boundary
		score := "    ·" // nothing scored: listed, after the ones that do
		if r.Score > 0 {
			score = fmt.Sprintf("%5.1f", r.Score)
		}
		pre := fmt.Sprintf("%s%s %-20s %-8s ", lead, score, clip(termsafe.Line(r.Func.Label), 20), clip(src, 8)) // a sample's name, escaped
		rareCell := fmt.Sprintf("%4s", rare)
		rest := fmt.Sprintf(" %4d %4d  %s", r.Rare+r.Plain, r.Imports, termsafe.Line(r.Why))
		line := ansi.Truncate(pre+rareCell+rest, c.W, "…")
		role := theme.Text
		switch {
		case i == v.nav.Cur && c.Focused:
			role = theme.Cursor
		case i == v.nav.Cur:
			role = theme.Selection
		case r.Hot:
			role = theme.Rare
		case r.Score <= 0:
			role = theme.Dim
		}
		if i == v.nav.Cur {
			line += strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))
		}
		if n := len(pre) + len(rareCell); i != v.nav.Cur && r.Rare > 0 && len(line) >= n && strings.HasPrefix(line, pre+rareCell) {
			b.WriteString(tk.Render(role, pre) + tk.Render(theme.Rare, rareCell) + tk.Render(role, line[n:]))
			continue
		}
		b.WriteString(tk.Render(role, line))
	}
	for ; drawn < v.listH && det > 0; drawn++ {
		b.WriteByte('\n')
	}
	if det == 0 {
		return b.String()
	}
	r := v.rows[v.nav.Cur]
	sep := fmt.Sprintf("── neighborhood of %s ", tk.Esc(r.Func.Label))
	if r.Func.Group != "" {
		sep = fmt.Sprintf("── %s (boilerplate) ", r.Func.Group)
	}
	b.WriteString("\n" + tk.RenderEsc(theme.Title, ansi.Truncate(sep+strings.Repeat("─", max(c.W-ansi.StringWidth(sep), 0)), c.W, "")))
	ms := v.cursorDetail()
	for k := 0; k < det; k++ {
		b.WriteByte('\n')
		if k >= len(ms) {
			continue
		}
		if k == det-1 && len(ms) > det {
			b.WriteString(tk.Render(theme.Dim, fmt.Sprintf("  … %d more (g n adds the set to the cart)", len(ms)-det+1)))
			break
		}
		m := ms[k]
		left := fmt.Sprintf("  %-4s ", m.Kind)
		tag := ""
		if m.Tag != "" {
			tag = " " + m.Tag
		}
		text := ansi.Truncate(tk.Esc(m.Text), max(c.W-ansi.StringWidth(left)-ansi.StringWidth(tag), 1), "…")
		b.WriteString(tk.Render(theme.Dim, left) + tk.RenderEsc(theme.Text, text))
		if tag != "" {
			b.WriteString(tk.Render(m.Role, tag))
		}
	}
	return b.String()
}

func clip(s string, n int) string { return ansi.Truncate(s, n, "…") }
