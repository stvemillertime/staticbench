package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The cheat sheet: "?" (or the toolbar's "? Keys", the
// panel menu, the palette) lists the keys of the focused view, then the
// keys that work everywhere; Tab (or "g ?") lists every view's. A click
// on a key or its label runs it, as the key would. Esc, "?" or a click
// outside closes it. The rows come from the registry and cmdViews.

// sheetChip is one key of a row. A row of several bindings ("] t" and
// "[ t") has a chip for each, and a click on a chip runs that one.
type sheetChip struct {
	text string
	sep  string     // drawn before the chip
	act  *KeyAction // nil: a run of keys ("m a–z"), which is typed
}

// sheetRow is a line of the sheet: a section header, a row of keys with
// their label, or a blank line between sections.
type sheetRow struct {
	header string
	chips  []sheetChip
	label  string
}

// sheetHit is a clickable span of the sheet as last drawn.
type sheetHit struct {
	x0, x1, y int
	act       *KeyAction
	label     string
}

type keySheet struct {
	all  bool   // every view's keys, not only the focused view's
	view string // the focused view when it opened
	rows []sheetRow
	top  int
	page int // lines per column, as last drawn
	cols int
	rect layout.Rect
	hits []sheetHit
}

// sheetKeyW is the widest the key column gets; a row with more keys than
// that pushes its own label right.
const sheetKeyW = 16

func (a *App) cmdKeySheet(args Args) tea.Cmd {
	a.keys.Reset()
	a.sheet = &keySheet{all: args.Name == "all", view: a.focusView()}
	a.sheet.rows = a.sheetRows(a.sheet)
	return nil
}

// sheetRows builds the sheet's lines: the view's section then
// "Everywhere", or with all, "Everywhere" then one section a view.
func (a *App) sheetRows(s *keySheet) []sheetRow {
	var out []sheetRow
	section := func(title string, in func(views []string) bool) {
		var rows []sheetRow
		for _, c := range a.reg.All() {
			if in(cmdViews[c.ID]) {
				rows = append(rows, a.commandRows(c)...)
			}
		}
		if len(rows) == 0 {
			return
		}
		if len(out) > 0 {
			out = append(out, sheetRow{})
		}
		out = append(append(out, sheetRow{header: title}), rows...)
	}
	everywhere := func(vs []string) bool { return len(vs) == 0 }
	only := func(name string) func([]string) bool {
		return func(vs []string) bool { return slices.Contains(vs, name) }
	}
	if !s.all {
		section(s.view, only(s.view))
		section("Everywhere", everywhere)
		return out
	}
	section("Everywhere", everywhere)
	for _, v := range viewOrder {
		section(v, only(v))
	}
	return out
}

// stepless is args without what tells the bindings of one family apart:
// the direction, step or view number.
func stepless(x Args) Args {
	var zero Args
	x.Step, x.Dir, x.HasDir, x.DX, x.DY = 0, zero.Dir, false, 0, 0
	x.View, x.Delta, x.Axis, x.Rows = 0, 0, zero.Axis, 0
	return x
}

// commandRows are a command's lines. Bindings that differ only in
// direction ("h j k l", "] t" and "[ t", "m a–z") share a row; every
// other binding has its own.
func (a *App) commandRows(c *Command) []sheetRow {
	var out []sheetRow
	done := make([]bool, len(c.Bindings))
	for i := range c.Bindings {
		if done[i] {
			continue
		}
		b := &c.Bindings[i]
		fam := []int{i}
		if b.Args != stepless(b.Args) {
			for j := i + 1; j < len(c.Bindings); j++ {
				o := c.Bindings[j].Args
				if !done[j] && o != stepless(o) && stepless(o) == stepless(b.Args) {
					fam = append(fam, j)
				}
			}
		}
		var row sheetRow
		if len(fam) == 1 {
			for _, seq := range b.Keys {
				// Two keys at most, and not two chords ("ctrl+w w" and
				// "ctrl+w ctrl+w"): the second says nothing new.
				chords := len(row.chips) == 1 && strings.Contains(seq, " ") && strings.Contains(row.chips[0].text, " ")
				if a.keyShown(seq) && len(row.chips) < 2 && !chords {
					row.chips = append(row.chips, sheetChip{text: seq, act: &KeyAction{Seq: seq, Command: c.ID, Args: b.Args}})
				}
			}
			row.label = bindLabel(c, b)
		} else {
			var keys []sheetChip
			for _, j := range fam {
				done[j] = true
				fb := &c.Bindings[j]
				for _, seq := range fb.Keys {
					if a.keyShown(seq) {
						keys = append(keys, sheetChip{text: seq, act: &KeyAction{Seq: seq, Command: c.ID, Args: fb.Args}})
						break
					}
				}
			}
			row.chips = keys
			row.label = shortLabel(c.Title)
			if len(fam) == 2 {
				row.label = pairLabel(c, &c.Bindings[fam[0]], &c.Bindings[fam[1]])
			}
		}
		if len(row.chips) == 0 {
			continue
		}
		row.chips = joinChips(row.chips)
		out = append(out, row)
	}
	return out
}

// keySplit parts a key sequence into what comes before its last key and
// that key: "ctrl+w h" is "ctrl+w " and "h", "shift+left" is "shift+"
// and "left", "j" is "" and "j".
func keySplit(seq string) (string, string) {
	if seq == "" {
		return "", ""
	}
	if i := strings.LastIndexAny(seq[:len(seq)-1], " +"); i >= 0 { // the last key may be "+" itself
		return seq[:i+1], seq[i+1:]
	}
	return "", seq
}

// keyRun is how many keys counting up ("1", "2", "3"…) become one chip.
const keyRun = 5

// joinChips shortens a row's keys: keyRun or more that count up become
// one typed chip ("1–9"), and keys with one prefix share it
// ("ctrl+w h/j/k/l"). Everything else is set apart by spaces.
func joinChips(in []sheetChip) []sheetChip {
	var out []sheetChip
	ran := false
	for i := 0; i < len(in); {
		pre, last := keySplit(in[i].text)
		j := i
		for j+1 < len(in) && len(last) == 1 {
			p, l := keySplit(in[j+1].text)
			if _, prev := keySplit(in[j].text); p != pre || len(l) != 1 || l[0] != prev[0]+1 {
				break
			}
			j++
		}
		if j-i+1 >= keyRun {
			_, end := keySplit(in[j].text)
			out = append(out, sheetChip{text: pre + last + "–" + end})
			i, ran = j+1, true
			continue
		}
		out = append(out, in[i])
		i++
	}
	pre, _ := keySplit(out[0].text)
	shared := pre != "" && len(out) > 1 && !ran
	for _, c := range out[1:] {
		p, _ := keySplit(c.text)
		shared = shared && p == pre
	}
	wide := false
	for i := range out {
		wide = wide || strings.Contains(out[i].text, " ")
	}
	for i := range out {
		switch {
		case i == 0:
		case shared:
			_, l := keySplit(out[i].text)
			out[i].text, out[i].sep = l, "/"
		case wide:
			out[i].sep = "  "
		default:
			out[i].sep = " "
		}
	}
	return out
}

func (r *sheetRow) keysWidth() int {
	w := 0
	for _, c := range r.chips {
		w += ansi.StringWidth(c.sep) + ansi.StringWidth(c.text)
	}
	return w
}

func (s *keySheet) scroll(d int) {
	s.top = min(max(s.top+d, 0), max(len(s.rows)-s.page*s.cols, 0))
}

func (a *App) sheetKey(m tea.KeyPressMsg) tea.Cmd {
	s := a.sheet
	switch m.String() {
	case "esc", "q", "?":
		a.sheet = nil
	case "tab":
		s.all, s.top = !s.all, 0
		s.rows = a.sheetRows(s)
	case "j", "down":
		s.scroll(1)
	case "k", "up":
		s.scroll(-1)
	case "ctrl+d", "pgdown", "space":
		s.scroll(max(s.page, 1))
	case "ctrl+u", "pgup":
		s.scroll(-max(s.page, 1))
	case "g", "home":
		s.top = 0
	case "G", "end":
		s.scroll(len(s.rows))
	}
	return nil
}

// sheetPress runs the key or label clicked; a click outside closes the
// sheet.
func (a *App) sheetPress(m tea.Mouse) tea.Cmd {
	s := a.sheet
	if !s.rect.Contains(m.X, m.Y) {
		a.sheet = nil
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for _, h := range s.hits {
		if m.Y != h.y || m.X < h.x0 || m.X >= h.x1 {
			continue
		}
		if h.act == nil {
			a.status = h.label + ": that one is typed"
			return nil
		}
		a.sheet = nil
		a.status = ""
		return a.Run(h.act.Command, h.act.Args)
	}
	return nil
}

// sheetLayer draws the sheet centred: its lines flow down one column and
// on into the next, and scroll together.
func (a *App) sheetLayer() *layer {
	s := a.sheet
	w := min(a.w-2, 132)
	inner := w - 2
	s.cols = min(max(inner/46, 1), 3)
	if !s.all {
		s.cols = min(s.cols, 2)
	}
	colW := inner / s.cols
	s.page = min(max(a.h-4, 1), (len(s.rows)+s.cols-1)/s.cols)
	s.page = max(s.page, 1)
	s.scroll(0)
	h := s.page + 2
	x, y := (a.w-w)/2, max((a.h-h)/2, 0)
	s.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	s.hits = s.hits[:0]

	keyW := 1
	for i := range s.rows {
		keyW = max(keyW, min(s.rows[i].keysWidth(), sheetKeyW))
	}
	tk := a.tk
	border := func(t string) string { return tk.Render(theme.BorderFocus, t) }
	title, hint := " Keys · "+s.view+" ", " tab: every view · click runs it · Esc closes "
	if s.all {
		title, hint = " Keys · every view ", " tab: this view · click runs it · Esc closes "
	}
	if s.view == "" && !s.all {
		title = " Keys "
	}
	var b strings.Builder
	b.WriteString(a.boxTop(title, hint, inner))
	for ln := range s.page {
		b.WriteString("\n" + border("│"))
		used := 0
		for c := range s.cols {
			cw := colW
			if c == s.cols-1 {
				cw = inner - used
			}
			cx := x + 1 + used
			used += cw
			i := s.top + c*s.page + ln
			if i >= len(s.rows) {
				b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", cw)))
				continue
			}
			r := &s.rows[i]
			if r.header != "" || len(r.chips) == 0 {
				t := ansi.Truncate(" "+strings.ToUpper(r.header), cw, "")
				b.WriteString(tk.Render(theme.Title, t+strings.Repeat(" ", cw-ansi.StringWidth(t))))
				continue
			}
			col := 1 // cells used in this column
			b.WriteString(tk.Render(theme.Text, " "))
			for _, ch := range r.chips {
				sw, tw := ansi.StringWidth(ch.sep), ansi.StringWidth(ch.text)
				if col+sw+tw > cw-1 {
					break
				}
				b.WriteString(tk.Render(theme.Dim, ch.sep) + tk.Render(theme.TitleFocus, ch.text))
				s.hits = append(s.hits, sheetHit{x0: cx + col + sw, x1: cx + col + sw + tw, y: y + 1 + ln, act: ch.act, label: r.label})
				col += sw + tw
			}
			gap := max(keyW+1-col, 0) + 2
			label := ansi.Truncate(r.label, max(cw-col-gap, 0), "…")
			if lw := ansi.StringWidth(label); lw > 0 { // a click on the label runs the row's first key
				s.hits = append(s.hits, sheetHit{x0: cx + col + gap, x1: cx + col + gap + lw, y: y + 1 + ln, act: r.chips[0].act, label: r.label})
			}
			rest := strings.Repeat(" ", min(gap, max(cw-col, 0))) + label
			rest += strings.Repeat(" ", max(cw-col-ansi.StringWidth(rest), 0))
			b.WriteString(tk.Render(theme.Text, rest))
		}
		b.WriteString(border("│"))
	}
	foot := ""
	if n := len(s.rows); n > s.page*s.cols {
		foot = fmt.Sprintf(" j/k scroll · %d–%d of %d ", s.top+1, min(s.top+s.page*s.cols, n), n)
	}
	b.WriteString("\n" + a.boxBottom(foot, inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(30).ID("keysheet")
}

// KeySheet reports whether the cheat sheet is showing, with its lines
// ("g d  Disassemble selection"; a section header alone on its line).
func (a *App) KeySheet() (bool, []string) {
	if a.sheet == nil {
		return false, nil
	}
	var out []string
	for i := range a.sheet.rows {
		r := &a.sheet.rows[i]
		switch {
		case r.header != "":
			out = append(out, r.header)
		case len(r.chips) > 0:
			var k strings.Builder
			for _, c := range r.chips {
				k.WriteString(c.sep + c.text)
			}
			out = append(out, k.String()+"  "+r.label)
		}
	}
	return true, out
}
