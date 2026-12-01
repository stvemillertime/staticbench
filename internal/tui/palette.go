package tui

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The command palette: Ctrl-P or ":" opens
// it, typing filters the registry's palette entries by fuzzy match, Enter
// (or a click) runs the selected entry exactly as its keys would, and Esc
// (or a click outside) closes it. A query starting with ":" is goto: it
// resolves an offset or a typed target (rva:, va:, sym:, sec:, ev:; see
// goto.go) into jumps, and ":profile …" / ":filter …" into profile
// actions (profiles.go). "#" narrows to the open sample tabs, ">" to
// commands, "%" to the filter profiles and "@" to the open sample's
// evidence keys (built when "@" is first typed: a sample can have tens of
// thousands).

// paletteRows caps the visible entries.
const paletteRows = 10

type paletteItem struct {
	PaletteEntry
	runnable bool
	score    int
	order    int
}

type palette struct {
	query string
	all   []PaletteEntry
	// gotoItems resolves a ":" query (App.gotoItems).
	gotoItems func(string) []paletteItem
	// keyShown filters the keys an entry shows (Ctrl-I only where the
	// terminal tells it from Tab).
	keyShown func(string) bool
	// evidence builds the "@" entries on first use.
	evidence func() []PaletteEntry
	evAll    []PaletteEntry
	evBuilt  bool
	items    []paletteItem
	sel      int
	top      int
	rect     layout.Rect // where it was last drawn, for clicks
	shown    int         // the entry rows last drawn
}

// paletteCheck is App.Can for a palette entry: an
// entry that cannot run now is drawn dim with "·" and the line under the
// list says why. It is asked for the rows on screen as they are drawn, so
// the answer is never stale, and again on Enter.
func (a *App) paletteCheck(it *paletteItem) (bool, string) {
	if !it.runnable {
		return true, ""
	}
	return a.Can(it.Command, it.Args)
}

func (a *App) openPalette(query string) {
	a.keys.Reset()
	a.palette = &palette{query: query, all: slices.Concat(a.reg.Palette(), a.tabEntries(), a.profileEntries(), a.recipeEntries(), a.pluginTransformEntries(), a.pluginViewEntries()),
		gotoItems: a.gotoItems, keyShown: a.keyShown, evidence: a.evidenceEntries}
	a.palette.filter()
}

func (a *App) closePalette() { a.palette = nil }

// keyShown hides "ctrl+i" in the palette where the terminal sends Tab for
// it (no keyboard enhancements), so the entry shows its Alt-Right
// fallback.
func (a *App) keyShown(k string) bool { return k != "ctrl+i" || a.kbdEnhanced }

func (p *palette) filter() {
	p.items = p.items[:0]
	p.sel, p.top = 0, 0
	if target, ok := strings.CutPrefix(p.query, ":"); ok {
		p.items = append(p.items, p.gotoItems(strings.TrimSpace(target))...)
		return
	}
	samples := strings.HasPrefix(p.query, "#")
	profiles := strings.HasPrefix(p.query, "%")
	commands := strings.HasPrefix(p.query, ">") // every command has a key; samples and profiles have none
	all := p.all
	if strings.HasPrefix(p.query, "@") {
		if !p.evBuilt {
			p.evAll, p.evBuilt = p.evidence(), true
		}
		all = p.evAll
	}
	q := strings.TrimSpace(strings.TrimLeft(p.query, ">#%@"))
	for i, e := range all {
		if samples && !e.Sample || profiles && !e.Profile || commands && len(e.Keys) == 0 {
			continue
		}
		s, ok := fuzzy(q, e.Title)
		if !ok {
			continue
		}
		p.items = append(p.items, paletteItem{PaletteEntry: e, runnable: true, score: s, order: i})
	}
	slices.SortStableFunc(p.items, func(x, y paletteItem) int {
		return cmp.Or(cmp.Compare(y.score, x.score), cmp.Compare(x.order, y.order))
	})
}

// parseOffset reads a file offset: 0x-prefixed hex, or decimal.
func parseOffset(s string) (int64, error) {
	s = strings.ReplaceAll(s, "_", "")
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		return strconv.ParseInt(h, 16, 64)
	}
	return strconv.ParseInt(s, 10, 64)
}

// fuzzy matches q as a case-insensitive subsequence of s. Matches at word
// starts and runs of consecutive characters score higher; gaps cost.
func fuzzy(q, s string) (int, bool) {
	if q == "" {
		return 0, true
	}
	ql, sl := strings.ToLower(q), strings.ToLower(s)
	score, pos, prev := 0, 0, -2
	for _, c := range ql {
		i := strings.IndexRune(sl[pos:], c)
		if i < 0 {
			return 0, false
		}
		i += pos
		score++
		switch {
		case i == prev+1:
			score += 5
		case i == 0 || strings.ContainsRune(" :-/·.", rune(sl[i-1])):
			score += 8
		default:
			score -= min(i-pos, 5)
		}
		prev = i
		pos = i + utf8.RuneLen(c)
	}
	return score, true
}

func (p *palette) move(d int) {
	if len(p.items) == 0 {
		return
	}
	p.sel = (p.sel + d%len(p.items) + len(p.items)) % len(p.items)
	if p.sel < p.top {
		p.top = p.sel
	} else if p.sel >= p.top+paletteRows {
		p.top = p.sel - paletteRows + 1
	}
}

// runSelected closes the palette and runs entry i.
func (a *App) runPaletteItem(i int) tea.Cmd {
	p := a.palette
	if i < 0 || i >= len(p.items) || !p.items[i].runnable {
		return nil
	}
	it := p.items[i]
	if ok, why := a.paletteCheck(&it); !ok { // stays open, as a greyed menu item does
		p.sel = i
		a.status = shortLabel(it.Title) + ": " + why
		return nil
	}
	a.closePalette()
	a.status = ""
	return a.Run(it.Command, it.Args)
}

func (a *App) paletteKey(m tea.KeyPressMsg) tea.Cmd {
	p := a.palette
	switch k := m.String(); k {
	case "esc":
		a.closePalette()
	case "ctrl+k": // the same letters, over things instead of commands (jump.go)
		if a.isJumpKey(k) {
			a.openJump(strings.TrimLeft(p.query, ">#%@"))
		}
	case "enter":
		return a.runPaletteItem(p.sel)
	case "up", "ctrl+p", "shift+tab":
		p.move(-1)
	case "down", "ctrl+n", "tab":
		p.move(1)
	case "backspace":
		if p.query != "" {
			_, n := utf8.DecodeLastRuneInString(p.query)
			p.query = p.query[:len(p.query)-n]
			p.filter()
		}
	case "ctrl+u":
		p.query = ""
		p.filter()
	case "space":
		p.query += " "
		p.filter()
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 {
			p.query += m.Text
			p.filter()
		}
	}
	return nil
}

func (a *App) palettePress(m tea.Mouse) tea.Cmd {
	r := a.palette.rect
	if !r.Contains(m.X, m.Y) {
		a.closePalette() // a click outside closes the overlay
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	if row := m.Y - r.Y - 2; row >= 0 && row < a.palette.shown {
		return a.runPaletteItem(a.palette.top + row)
	}
	return nil
}

// paletteLayer draws the palette as a layer above the panels, near the top
// of the screen and centred.
func (a *App) paletteLayer() *layer {
	p := a.palette
	w := min(66, a.w-4)
	inner := w - 2
	avail := a.h - a.headRows() - a.footRows() - 4
	// The reason line and its rule, where the terminal has two rows to
	// spare: always drawn, so the box does not change height as the
	// selection moves.
	foot := 0
	if avail >= 3 {
		foot, avail = 2, avail-2
	}
	rows := min(max(len(p.items), 1), paletteRows, max(avail, 1))
	x, y := (a.w-w)/2, a.headRows()+1
	if y+rows+3+foot > a.h {
		y = 0
	}
	p.rect = layout.Rect{X: x, Y: y, W: w, H: rows + 3 + foot}
	p.shown = rows
	reason := ""
	tk := a.tk
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	pad := func(s string, n int) string { return s + strings.Repeat(" ", max(n-ansi.StringWidth(s), 0)) }

	var b strings.Builder
	title := " Command palette "
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, ansi.Truncate(title, max(inner-1, 0), "")) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐"))
	q := ansi.Truncate("> "+p.query+"▏", inner, "")
	b.WriteString("\n" + border("│") + tk.Render(theme.Text, pad(q, inner)) + border("│"))
	for r := range rows {
		i := p.top + r
		line := ""
		role := theme.Text
		if i < len(p.items) {
			it := p.items[i]
			keys := ""
			for _, k := range it.Keys {
				if p.keyShown == nil || p.keyShown(k) {
					keys = k
					break
				}
			}
			ok, why := a.paletteCheck(&it)
			lead := []rune("  ")
			if i == p.sel {
				lead[0] = '▸'
			}
			if !ok { // the mono theme has no dim colour
				lead[1] = '·'
			}
			left := ansi.Truncate(string(lead)+it.Title, max(inner-ansi.StringWidth(keys)-2, 1), "…")
			line = pad(left, inner-ansi.StringWidth(keys)-1) + keys + " "
			switch {
			case i == p.sel && !ok:
				reason = " · " + shortLabel(it.Title) + ": " + why
				role = theme.Dim
			case !it.runnable || !ok:
				role = theme.Dim
			case i == p.sel:
				role = theme.Cursor
			}
		} else if r == 0 {
			line, role = "  no matching command", theme.Dim
			switch {
			case strings.HasPrefix(p.query, "#"):
				line = "  one sample open"
			case strings.HasPrefix(p.query, "@"):
				line = "  no evidence key matches"
			case strings.HasPrefix(p.query, "%"):
				line = "  no profile matches (:profile save <name> makes one)"
			}
		}
		b.WriteString("\n" + border("│") + tk.Render(role, pad(ansi.Truncate(line, inner, ""), inner)) + border("│"))
	}
	if foot > 0 {
		b.WriteString("\n" + border("├"+strings.Repeat("─", inner)+"┤"))
		b.WriteString("\n" + border("│") + tk.Render(theme.Dim, pad(ansi.Truncate(reason, inner, "…"), inner)) + border("│"))
	}
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(10).ID("palette")
}
