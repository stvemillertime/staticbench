package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The chord popup: while a key sequence is pending ("g",
// "w", "]", "[", "ctrl+w", "\", "m", "'"), a box above the tray lists
// every key that may follow, with what it does. The next key works as it
// always did; a click on a row runs the row, and Esc or a click anywhere
// else drops the prefix. Rows for another view than the focused one come
// last and name that view (cmdViews). A row whose command cannot run now
// (App.Can) is dim with "·" and its reason in place
// of the view; a click on it runs nothing and gives the reason in full,
// while its key still runs the command, which answers for itself as any
// key does. The rows come from the keymap, so a new or remapped binding is
// listed without being added here.

// whichRow is one continuation.
type whichRow struct {
	keys  string     // the keys that complete it ("h/left")
	label string     // what it does
	tag   string     // the view it works in, when that is not the focused one
	why   string     // not "": it cannot run now (App.Can), and this is why
	can   KeyAction  // what App.Can was asked, to ask again on a click
	act   *KeyAction // nil: a letter is still to be typed (the marks' a–z)
	order int
}

// whichState is the popup as last drawn, for clicks.
type whichState struct {
	rect  layout.Rect
	rows  []whichRow // the drawn rows, column by column
	nrows int        // rows per column
	colW  int
}

// markRun is how many single-letter continuations of one command make a
// run that is listed as one row ("a–z" for the marks, "1–9" for the
// sample tabs).
const markRun = 9

// whichMinCol is the narrowest a popup column gets when the rows are
// squeezed into more columns to fit the height.
const whichMinCol = 24

// whichRows lists the pending prefix's continuations: the ones that work
// in the focused view first, then the others by view.
func (a *App) whichRows() []whichRow {
	conts := a.keys.Continuations()
	if len(conts) == 0 {
		return nil
	}
	view := a.focusView()
	type entry struct {
		row  whichRow
		b    *Binding
		c    *Command
		keys []string
	}
	var es []*entry
	byBind := map[*Binding]*entry{}
	perCmd := map[CommandID]int{}
	for _, ct := range conts {
		if ct.Action == nil {
			es = append(es, &entry{row: whichRow{label: "more keys…", order: 1 << 30}, keys: []string{ct.Key}})
			continue
		}
		c, b, order := a.bindingOf(*ct.Action)
		if c == nil || b == nil {
			continue
		}
		if !a.keyShown(ct.Key) {
			continue
		}
		if e := byBind[b]; e != nil { // an alias of a row already listed
			e.keys = append(e.keys, ct.Key)
			continue
		}
		e := &entry{row: whichRow{label: bindLabel(c, b), act: ct.Action, order: order}, b: b, c: c, keys: []string{ct.Key}}
		if ok, where := cmdHere(c.ID, view); !ok {
			e.row.tag = where
		}
		e.row.can = *ct.Action
		_, e.row.why = a.Can(c.ID, ct.Action.Args)
		byBind[b] = e
		es = append(es, e)
		if len([]rune(ct.Key)) == 1 {
			perCmd[c.ID]++
		}
	}
	rows := make([]whichRow, 0, len(es))
	runs := map[CommandID]*whichRow{}
	for _, e := range es {
		if e.c != nil && perCmd[e.c.ID] >= markRun { // m a…z, ' a…z: one row
			r := runs[e.c.ID]
			if r == nil {
				rows = append(rows, whichRow{keys: e.keys[0], label: shortLabel(e.c.Title), tag: e.row.tag, why: e.row.why, can: e.row.can, order: e.row.order})
				runs[e.c.ID] = &rows[len(rows)-1]
				continue
			}
			lo, hi, _ := strings.Cut(r.keys, "–")
			lo, hi = min(lo, e.keys[0]), max(cmp.Or(hi, lo), e.keys[0])
			r.keys, r.order = lo+"–"+hi, min(r.order, e.row.order)
			continue
		}
		if e.b != nil { // aliases in the binding's own order
			slices.SortFunc(e.keys, func(x, y string) int {
				return cmp.Compare(seqIndex(e.b, x), seqIndex(e.b, y))
			})
		}
		e.row.keys = strings.Join(e.keys, "/")
		rows = append(rows, e.row)
	}
	slices.SortStableFunc(rows, func(x, y whichRow) int {
		return cmp.Or(cmp.Compare(slices.Index(viewOrder, x.tag), slices.Index(viewOrder, y.tag)),
			cmp.Compare(x.order, y.order), cmp.Compare(x.keys, y.keys))
	})
	return rows
}

// seqIndex is where the sequence ending in key sits among b's keys.
func seqIndex(b *Binding, key string) int {
	for i, seq := range b.Keys {
		if seq == key || strings.HasSuffix(seq, " "+key) {
			return i
		}
	}
	return len(b.Keys)
}

// whichLayer draws the popup above the tray, the whole width; nil when
// nothing is pending or the terminal has no room for it.
func (a *App) whichLayer() *layer {
	a.which = whichState{}
	rows := a.whichRows()
	inner := a.w - 2
	maxRows := a.h - a.headRows() - a.footRows() - 2
	if len(rows) == 0 || inner < 12 || maxRows < 1 {
		return nil
	}
	kw := 1
	for _, r := range rows {
		kw = max(kw, ansi.StringWidth(r.keys))
	}
	// The columns are as wide as the labels and view names need; a reason
	// takes the view's place and is cut to what the column has left.
	tagged := func(r whichRow) string {
		if r.tag != "" {
			return r.label + " · " + r.tag
		}
		return r.label
	}
	cell := func(r whichRow) string {
		if r.why != "" {
			return r.label + " · " + r.why
		}
		return tagged(r)
	}
	colW := 0
	for _, r := range rows {
		colW = max(colW, 1+kw+2+ansi.StringWidth(tagged(r))+2)
	}
	colW = min(colW, inner)
	// As many columns as fit at full width; more, with the labels cut,
	// when the rows would otherwise not fit the height.
	ncols := max(inner/colW, 1)
	if need := (len(rows) + maxRows - 1) / maxRows; need > ncols {
		ncols = min(need, max(inner/whichMinCol, 1))
	}
	ncols = min(ncols, len(rows))
	colW = min(colW, inner/ncols)
	nrows := (len(rows) + ncols - 1) / ncols
	more := 0
	if nrows > maxRows {
		nrows = maxRows
		more = len(rows) - nrows*ncols
		rows = rows[:nrows*ncols]
	}
	tk := a.tk
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	var b strings.Builder
	b.WriteString(a.boxTop(" "+a.keys.Pending()+" … ", " press a key or click a row · Esc cancels ", inner))
	for y := range nrows {
		b.WriteString("\n" + border("│"))
		used := 0
		for x := range ncols {
			i := x*nrows + y
			w := colW
			if x == ncols-1 {
				w = inner - used
			}
			used += w
			if i >= len(rows) {
				b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", w)))
				continue
			}
			r := rows[i]
			gutter := " "
			if r.why != "" { // the mono theme has no dim colour
				gutter = "·"
			}
			keys := gutter + r.keys + strings.Repeat(" ", kw-ansi.StringWidth(r.keys)) + "  "
			rest := ansi.Truncate(cell(r), max(w-ansi.StringWidth(keys)-1, 0), "…")
			rest += strings.Repeat(" ", max(w-ansi.StringWidth(keys)-ansi.StringWidth(rest), 0))
			keyRole, textRole := theme.TitleFocus, theme.Text
			if r.why != "" {
				keyRole, textRole = theme.Dim, theme.Dim
			}
			b.WriteString(tk.Render(keyRole, keys) + tk.Render(textRole, rest))
		}
		b.WriteString(border("│"))
	}
	hint := ""
	if more > 0 {
		hint = fmt.Sprintf(" %d more: ? lists every key ", more)
	}
	b.WriteString("\n" + a.boxBottom(hint, inner))
	h := nrows + 2
	y := a.h - a.footRows() - h
	a.which = whichState{rect: layout.Rect{X: 0, Y: y, W: a.w, H: h}, rows: rows, nrows: nrows, colW: colW}
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(0).Y(y).Z(5).ID("whichkey")
}

// whichPress handles a press while a prefix is pending: on a row it runs
// the row; anywhere else it drops the prefix, and outside the popup the
// press then goes where it would have gone (handled false).
func (a *App) whichPress(m tea.Mouse) (tea.Cmd, bool) {
	w := a.which
	if !w.rect.Contains(m.X, m.Y) {
		a.keys.Reset()
		return nil, false
	}
	col, row := (m.X-w.rect.X-1)/max(w.colW, 1), m.Y-w.rect.Y-1
	i := col*w.nrows + row
	if m.Button != tea.MouseLeft || m.X <= w.rect.X || row < 0 || row >= w.nrows || i < 0 || i >= len(w.rows) {
		return nil, true
	}
	r := w.rows[i]
	if r.can.Command != "" { // asked again: a scan may have landed since the draw
		if ok, why := a.Can(r.can.Command, r.can.Args); !ok {
			a.status = r.label + ": " + why
			return nil, true
		}
	}
	if r.act == nil {
		a.status = fmt.Sprintf("%s: type %s then a letter %s", r.label, a.keys.Pending(), r.keys)
		return nil, true
	}
	a.keys.Reset()
	a.status = ""
	return a.Run(r.act.Command, r.act.Args), true
}

// WhichEntry is a drawn row of the chord popup, for tests and the gate.
type WhichEntry struct {
	Keys, Label string
	Tag         string // the view it works in when that is not the focused one
	Why         string // not "": greyed, and why (App.Can)
	X, Y        int    // a screen cell on the row
}

// WhichKey lists the chord popup's rows as last drawn; nil when it is
// not showing.
func (a *App) WhichKey() []WhichEntry {
	w := a.which
	if w.nrows == 0 {
		return nil
	}
	out := make([]WhichEntry, len(w.rows))
	for i, r := range w.rows {
		out[i] = WhichEntry{Keys: r.keys, Label: r.label, Tag: r.tag, Why: r.why, X: w.rect.X + 1 + (i/w.nrows)*w.colW + 1, Y: w.rect.Y + 1 + i%w.nrows}
	}
	return out
}
