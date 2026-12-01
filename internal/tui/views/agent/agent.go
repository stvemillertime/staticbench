// Package agent is the Agent page:
// the sample's threads with the agent as cards, one for each
// turn's answer with its buttons, a turn waiting for Send, the text
// streaming in while a turn runs, and the kept answers.
//
// The shell builds the cards (it owns the threads and runs every action);
// the view lays them out with a coloured bar down each card, folds and
// unfolds them, filters them by what they say, moves the cursor over every
// row and says which action a key or a click means. Rows are rebuilt only
// when State.Ver, the folds or the filter change, and only visible rows
// are drawn.
package agent

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Seg is a run of a line's text; Act, when set, makes it a button.
type Seg struct {
	Text string
	Role theme.Role
	Act  string
}

// Line is one line. Act is what Enter does on it; What says what it is,
// for the status bar.
type Line struct {
	Segs []Seg
	Act  string
	What string
}

// Card is one item of the page: its title line, always drawn, and its
// body, drawn when it is unfolded.
type Card struct {
	// ID names the card across rebuilds, so its fold is kept.
	ID    string
	Title []Seg
	// Act is what Enter does on the title; "" folds the card.
	Act, What string
	Body      []Line
	// Tone is the role of the bar down the card's left edge.
	Tone theme.Role
	// Folded is how the card starts.
	Folded bool
	// Sticky cards are never filtered out (the thread's own card).
	Sticky bool
}

// State is the page: lines above the cards and the cards.
type State struct {
	Ver   uint64
	Head  []Line
	Cards []Card
}

type rowKind uint8

const (
	rowHead rowKind = iota
	rowFilter
	rowTitle
	rowBody
	rowGap
)

type row struct {
	kind rowKind
	card int // rowTitle, rowBody
	line Line
}

type span struct {
	x0, x1 int
	act    string
}

// View is the Agent page.
type View struct {
	state  func() State
	ver    uint64
	built  bool
	cur    State
	rows   []row
	folded map[string]bool
	// def is each card's Folded as last given: a card's fold follows it
	// when it changes (a turn that is no longer the last folds), and the
	// analyst's own fold holds until then.
	def    map[string]bool
	filter string
	typing bool
	nav    views.ListNav
	spans  map[int][]span
}

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, folded: map[string]bool{}, def: map[string]bool{}, spans: map[int][]span{}}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Agent" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	v.rebuild(s)
}

// FoldGlyph is drawn before an unfolded card's title, FoldedGlyph before
// a folded one's.
const (
	FoldGlyph   = "▾"
	FoldedGlyph = "▸"
)

func (v *View) rebuild(s State) {
	keepID, keepLine := v.cursorPlace()
	v.cur, v.ver, v.built = s, s.Ver, true
	v.rows = v.rows[:0]
	for _, l := range s.Head {
		v.rows = append(v.rows, row{kind: rowHead, line: l})
	}
	if v.filter != "" || v.typing {
		v.rows = append(v.rows, row{kind: rowFilter})
	}
	words := strings.Fields(strings.ToLower(v.filter))
	shown := 0
	for i, c := range s.Cards {
		if d, ok := v.def[c.ID]; !ok || d != c.Folded {
			v.def[c.ID], v.folded[c.ID] = c.Folded, c.Folded
		}
		if !c.Sticky && !matches(c, words) {
			continue
		}
		if shown > 0 {
			v.rows = append(v.rows, row{kind: rowGap})
		}
		shown++
		v.rows = append(v.rows, row{kind: rowTitle, card: i})
		if v.folded[c.ID] && len(c.Body) > 0 {
			continue
		}
		for _, l := range c.Body {
			v.rows = append(v.rows, row{kind: rowBody, card: i, line: l})
		}
	}
	if shown == 0 && len(words) > 0 {
		v.rows = append(v.rows, row{kind: rowHead, line: Line{Segs: []Seg{{Text: "  nothing here says " + strings.Join(words, " "), Role: theme.Dim}}}})
	}
	v.nav.N = len(v.rows)
	if keepID != "" {
		v.place(keepID, keepLine)
	}
	v.nav.Clamp()
}

func matches(c Card, words []string) bool {
	if len(words) == 0 {
		return true
	}
	var b strings.Builder
	for _, s := range c.Title {
		b.WriteString(s.Text)
		b.WriteByte(' ')
	}
	for _, l := range c.Body {
		for _, s := range l.Segs {
			b.WriteString(s.Text)
		}
		b.WriteByte('\n')
	}
	text := strings.ToLower(b.String())
	for _, w := range words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

// cursorPlace is the card and line the cursor is on, to find again after
// a rebuild (-1: the title).
func (v *View) cursorPlace() (string, int) {
	if !v.built || v.nav.Cur < 0 || v.nav.Cur >= len(v.rows) {
		return "", 0
	}
	r := v.rows[v.nav.Cur]
	if r.kind != rowTitle && r.kind != rowBody {
		return "", 0
	}
	id := v.cur.Cards[r.card].ID
	line := -1
	for i := v.nav.Cur; i >= 0 && v.rows[i].kind == rowBody; i-- {
		line++
	}
	return id, line
}

func (v *View) place(id string, line int) {
	for i, r := range v.rows {
		if r.kind == rowTitle && v.cur.Cards[r.card].ID == id {
			j := i
			for k := 0; k <= line && j+1 < len(v.rows) && v.rows[j+1].kind == rowBody; k++ {
				j++
			}
			v.nav.Cur = j
			v.nav.EnsureVisible()
			return
		}
	}
}

func (v *View) act(r int) string {
	if r < 0 || r >= len(v.rows) {
		return ""
	}
	switch rw := v.rows[r]; rw.kind {
	case rowTitle:
		return v.cur.Cards[rw.card].Act
	case rowBody, rowHead:
		return rw.line.Act
	}
	return ""
}

// CursorAct is what Enter does on the cursor's row ("" for nothing, or a
// fold on a title).
func (v *View) CursorAct() string { v.sync(); return v.act(v.nav.Cur) }

// Select puts the cursor on the first row whose action is act, unfolding
// its card.
func (v *View) Select(act string) bool {
	v.sync()
	for _, c := range v.cur.Cards {
		hit := c.Act == act
		for _, l := range c.Body {
			hit = hit || l.Act == act
		}
		if hit && v.folded[c.ID] {
			v.folded[c.ID] = false
			v.rebuild(v.cur)
		}
	}
	for i := range v.rows {
		if v.act(i) == act {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// ActAt is the action of a click at p: the button under it, else the
// row's own; the cursor moves to the row.
func (v *View) ActAt(p views.Point) (string, bool) {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return "", false
	}
	v.nav.Cur = r
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return s.act, true
		}
	}
	return v.act(r), true
}

// Fold implements views.Folder: the card under p (or the cursor) folds
// or unfolds; the cursor goes to its title.
func (v *View) Fold(p *views.Point) bool {
	v.sync()
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	if v.nav.Cur < 0 || v.nav.Cur >= len(v.rows) {
		return false
	}
	r := v.rows[v.nav.Cur]
	if r.kind != rowTitle && r.kind != rowBody {
		return false
	}
	c := v.cur.Cards[r.card]
	if len(c.Body) == 0 {
		return false
	}
	v.folded[c.ID] = !v.folded[c.ID]
	v.rebuild(v.cur)
	v.place(c.ID, -1)
	return true
}

// FoldAll folds every card (fold true) or unfolds them all.
func (v *View) FoldAll(fold bool) {
	v.sync()
	for _, c := range v.cur.Cards {
		if len(c.Body) > 0 {
			v.folded[c.ID] = fold
		}
	}
	v.rebuild(v.cur)
}

// Folded reports whether the card id is folded.
func (v *View) Folded(id string) bool { return v.folded[id] }

// SetFilter implements views.Filterer: only the cards whose text holds
// every word are listed.
func (v *View) SetFilter(text string, editing bool) {
	v.filter, v.typing = text, editing
	v.built = false
	v.sync()
	v.nav.Cur, v.nav.Top = 0, 0
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.filter }

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// Navigation (views.Navigator): the cursor goes over every row, so the
// whole page can be read.
func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator: a button is ZoneSettings (a click runs
// it), a card's title ZoneFold, the filter row ZoneFilter.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return views.ZoneNone
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return views.ZoneSettings
		}
	}
	switch rw := v.rows[r]; rw.kind {
	case rowFilter:
		return views.ZoneFilter
	case rowTitle:
		if v.cur.Cards[rw.card].Act != "" {
			return views.ZoneSettings
		}
		return views.ZoneFold
	case rowGap:
		return views.ZoneNone
	}
	if v.act(r) != "" {
		return views.ZoneSettings
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	v.MoveTo(p)
	return views.ObjAgent
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object { return views.ObjAgent }

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if v.nav.Cur >= 0 && v.nav.Cur < len(v.rows) {
		switch r := v.rows[v.nav.Cur]; r.kind {
		case rowTitle:
			c := v.cur.Cards[r.card]
			if c.What != "" {
				return c.What
			}
			if v.folded[c.ID] {
				return "space unfolds the card"
			}
			return "space folds the card"
		case rowBody, rowHead:
			if r.line.What != "" {
				return r.line.What
			}
		}
	}
	return "agent"
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.sync()
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	clear(v.spans)
	tk := c.Tokens
	curRole := theme.Selection
	if c.Focused {
		curRole = theme.Cursor
	}
	var b strings.Builder
	b.Grow(c.H * (c.W + 64))
	for r := v.nav.Top; r < len(v.rows) && r < v.nav.Top+c.H; r++ {
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		rw := v.rows[r]
		cursor := r == v.nav.Cur
		x := 0
		draw := func(s Seg) {
			t := ansi.Truncate(s.Text, max(c.W-x, 0), "…")
			if t == "" {
				return
			}
			w := ansi.StringWidth(t)
			if s.Act != "" {
				v.spans[r] = append(v.spans[r], span{x0: x, x1: x + w, act: s.Act})
			}
			role := s.Role
			if cursor && s.Act == "" {
				role = curRole
			}
			b.WriteString(tk.Render(role, t))
			x += w
		}
		pad := func() {
			if cursor && x < c.W {
				b.WriteString(tk.Render(curRole, strings.Repeat(" ", c.W-x)))
			}
		}
		switch rw.kind {
		case rowGap:
			continue
		case rowFilter:
			text := "/ filter: " + v.filter
			if v.typing {
				text += "▏"
			}
			draw(Seg{Text: text, Role: theme.Uncommon})
		case rowHead:
			for _, s := range rw.line.Segs {
				draw(s)
			}
		case rowTitle:
			cd := v.cur.Cards[rw.card]
			glyph := FoldGlyph
			if v.folded[cd.ID] {
				glyph = FoldedGlyph
			}
			if len(cd.Body) == 0 {
				glyph = " "
			}
			draw(Seg{Text: "█", Role: cd.Tone})
			draw(Seg{Text: glyph + " ", Role: cd.Tone})
			for _, s := range cd.Title {
				draw(s)
			}
		case rowBody:
			cd := v.cur.Cards[rw.card]
			draw(Seg{Text: "▌ ", Role: cd.Tone})
			for _, s := range rw.line.Segs {
				draw(s)
			}
		}
		pad()
	}
	return b.String()
}
