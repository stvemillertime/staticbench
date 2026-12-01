package tui

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/pluginview"
	rulesview "staticbench/internal/tui/views/rules"
)

// Explanations. Two ways to ask what something on screen
// means, both answered from the glossary (glossary.go):
//
//   - Hover: the mouse resting on a word, a letter or a mark shows a small
//     box under it with what it means. The word is read off the frame as it
//     was drawn, in the scope of the place it is in (the view under the
//     pointer, or a row of the chrome), so no view says where its columns
//     are and a new column needs only a glossary entry. In an open context
//     menu the box says what the item under the pointer does and, when it
//     is dim, why it cannot run. On the hint line it says what a hint does.
//   - "explain.view" (F1, the toolbar's Explain, every menu's PANEL column,
//     the palette): an overlay that says what the focused view is for and
//     lists every term of it with its meaning.
//
// Nothing here does I/O; a hover costs one line of the frame stripped of
// its colour and a walk of the glossary.

// tip is the hover box: what is under the pointer cell (x, y).
type tip struct {
	x, y        int
	title, text string
}

// explainBox is the Explain overlay.
type explainBox struct {
	view string
	// title and help replace the box's own when set (the status
	// history uses the box, uxcmds.go).
	title, help string
	lines       []explainLine
	top         int
	page        int
}

type explainLine struct {
	text string
	role theme.Role
}

func explainCommands() []Command {
	return []Command{{
		ID: "explain.view", Title: "Explain this view: what it is for and what its columns, marks and letters mean",
		Bindings: []Binding{{Keys: []string{"f1"}, Short: "Explain this view"}},
		Run:      (*App).cmdExplain, Keep: true,
	}}
}

// --- hover ---

// frameLine is row y of the last frame, without colour, a rune a cell.
func (a *App) frameLine(y int) []rune {
	if a.frameLines == nil {
		a.frameLines = strings.Split(a.frame, "\n")
	}
	if y < 0 || y >= len(a.frameLines) {
		return nil
	}
	return []rune(ansi.Strip(a.frameLines[y]))
}

// overlayOpen reports an overlay that takes the mouse; nothing under it is
// explained.
func (a *App) overlayOpen() bool {
	return a.palette != nil || a.jump != nil || a.sheet != nil || a.histList != nil || a.picker != nil || a.editor != nil ||
		a.recipeEd != nil || a.mutPick != nil || a.xor != nil || a.wizEdit != nil || a.textEdit != nil || a.explain != nil
}

// hover sets the hover box for the pointer at (x, y), or clears it.
func (a *App) hover(x, y int) {
	a.tip = nil
	if a.mutPick != nil && a.explain == nil { // the picker's words are explained
		if title, text, ok := a.mutExplainAt(x, y); ok {
			a.tip = &tip{x: x, y: y, title: title, text: text}
		}
		return
	}
	if a.jump != nil && a.explain == nil { // and the jump prompt's
		if title, text, ok := a.jumpExplainAt(x, y); ok {
			a.tip = &tip{x: x, y: y, title: title, text: text}
		}
		return
	}
	if a.overlayOpen() {
		return
	}
	if title, text, ok := a.explainAt(x, y); ok {
		a.tip = &tip{x: x, y: y, title: title, text: text}
	}
}

// scopesAt names the glossary scopes of the place cell (x, y) is in, the
// first first: a row of the chrome or a view has one, and a plugin's
// view has its plugin's and the view's own (views.Scoped).
func (a *App) scopesAt(x, y int) []string {
	if a.intro != nil && a.introFits() { // the opening animation covers the screen
		return []string{"splash"}
	}
	sc := a.chromeScope(x, y)
	if sc != "" {
		return []string{sc}
	}
	if id, local, ok := a.hitPanel(x, y); ok && local.Y > 0 {
		if a.hasCompareBar(id) && local.Y == a.compareRow(id) {
			return []string{"compare"}
		}
		if a.hasSearchBar(id) && local.Y == a.searchRow(id) {
			return []string{"search"}
		}
		if p := a.panels[id]; p != nil && p.view() != nil {
			// On the Rules page, the part the cell is in.
			if pv, _ := p.viewAt(views.Point{X: local.X - 1, Y: local.Y - a.bodyTop(id)}); pv != nil {
				return viewScopes(pv)
			}
			return viewScopes(p.view())
		}
	}
	return nil
}

// viewScopes are the glossary scopes of v's own terms.
func viewScopes(v views.View) []string {
	if s, ok := v.(views.Scoped); ok {
		return s.GlossScopes()
	}
	return []string{glossScope(v.Name())}
}

// chromeScope is the row of the chrome cell (x, y) is in, or "".
func (a *App) chromeScope(x, y int) string {
	switch {
	case y == 0:
		return "header"
	case a.toolbarOn() && y == headerRows:
		return "toolbar"
	case a.hintOn() && y == a.hintRow():
		return "hint"
	case y == a.h-2:
		return "tray"
	case y == a.h-1:
		return "status"
	}
	if _, local, ok := a.hitPanel(x, y); ok && local.Y == 0 {
		return "tabs"
	}
	return ""
}

// glossScope is the glossary scope of view name.
func glossScope(name string) string { return name }

// explainAt is what the thing drawn at cell (x, y) means.
func (a *App) explainAt(x, y int) (title, text string, ok bool) {
	if a.menu != nil {
		if !a.menu.rect.Contains(x, y) {
			return "", "", false
		}
		for i := range a.menu.items {
			if it := &a.menu.items[i]; it.rect.Contains(x, y) {
				text := a.commandDoc(it.cmd, it.args)
				if it.key != "" {
					text += "  Key: " + it.key + "."
				}
				if it.off && it.why != "" {
					text += "  Not available now: " + it.why + "."
				}
				return it.title, text, true
			}
		}
		return "", "", false
	}
	if l := a.jobList; l != nil && l.rect.Contains(x, y) {
		line := a.frameLine(y)
		if x < 0 || x >= len(line) || line[x] == ' ' {
			return "", "", false
		}
		return lookupTermIn(a.pv.gloss, []string{"Jobs"}, line, x)
	}
	if y == 0 && len(a.samples) > 1 {
		for i, sp := range a.sampleSpans {
			if x >= sp.x0 && x < sp.x1 && i < len(a.samples) {
				title, text := a.sampleTabTip(i)
				return title, text, true
			}
		}
	}
	if id, ok := a.layout.PanelAt(x, y); ok && a.layout.Folded(id) {
		name := string(id)
		if p := a.panels[id]; p != nil && p.page() != nil {
			name = p.page().Name()
		}
		return name + " (folded)", "This panel is folded to a strip so the middle keeps its width: the window is narrower than 98 columns, or the page showing (Rules, Queue) is not about the sample. Click the strip, or move the focus to it (ctrl+w h or l, Tab), to open it; it folds again when the focus goes back to the middle.", true
	}
	scopes := a.scopesAt(x, y)
	if len(scopes) == 1 && scopes[0] == "hint" {
		for _, h := range a.hint.items {
			if h.span.x1 > 0 && x >= h.span.x0 && x < h.span.x1 {
				return h.key + "  " + h.label, a.commandDoc(h.cmd, h.args) + "  Press " + h.key + " or click.", true
			}
		}
	}
	line := a.frameLine(y)
	if x < 0 || x >= len(line) || line[x] == ' ' {
		return "", "", false
	}
	if title, text, ok := hiddenAt(line, x); ok { // a sample's hidden character, as its escape
		return title, text, true
	}
	if _, local, ok := a.hitPanel(x, y); ok && len(scopes) == 1 && scopes[0] == "compare" {
		if title, text, ok := a.compareTip(local.X); ok { // a button of the compare bar, with why it is greyed
			return title, text, true
		}
	}
	if id, local, ok := a.hitPanel(x, y); ok && len(scopes) == 1 && scopes[0] != "tabs" {
		// A view that says itself what a row it shortened holds (the
		// Evidence panel's feature paths).
		if p := a.panels[id]; p == nil {
		} else if pv, at := p.viewAt(views.Point{X: local.X - 1, Y: local.Y - a.bodyTop(id)}); pv != nil {
			if tv, ok := pv.(views.Tipper); ok {
				if title, text, ok := tv.TipAt(at); ok {
					return title, text, true
				}
			}
		}
	}
	if id, _, ok := a.hitPanel(x, y); ok {
		// A panel's words are read in its own cells: a quote cut short in
		// the panel beside it (a cart item in the Cart pane) is not
		// around them.
		if r, has := a.layout.Rect(id); has {
			for i := range line {
				if i < r.X || i >= r.X+r.W {
					line[i] = ' '
				}
			}
		}
	}
	title, text, ok = lookupTermIn(a.pv.gloss, scopes, line, x)
	if tok, cut := strings.CutSuffix(title, "  ·  "+goodwareFiles); ok && cut {
		if key, hit := a.keyAt(x, y); hit {
			if s := a.goodOSTip(key, tok); s != "" { // its split by folder first (goodos.go)
				text = s + "  " + text
			}
		}
	}
	return title, text, ok
}

// keyAt is the evidence of the row at cell (x, y), in a view that says
// (views.KeyPointer).
func (a *App) keyAt(x, y int) (string, bool) {
	id, local, ok := a.hitPanel(x, y)
	if !ok {
		return "", false
	}
	if p := a.panels[id]; p != nil {
		pv, at := p.viewAt(views.Point{X: local.X - 1, Y: local.Y - a.bodyTop(id)})
		if kv, ok := pv.(views.KeyPointer); ok {
			return kv.KeyAt(at)
		}
	}
	return "", false
}

// commandDoc is the long title of a command as the palette lists it for
// these Args.
func (a *App) commandDoc(id CommandID, args Args) string {
	c, ok := a.reg.Get(id)
	if !ok {
		return ""
	}
	args.Panel = ""
	for _, b := range c.Bindings {
		if b.Args == args && b.Title != "" {
			return b.Title + "."
		}
	}
	return c.Title + "."
}

// lookupTermIn finds the glossary entry for the term covering cell x of
// line, in each of scopes, the first first, and then everywhere; a
// view's own entries win, and of two that fit the longer term wins. The
// entries of extra are looked up beside the glossary's: the terms of the
// view plugins that are on.
func lookupTermIn(extra []gloss, scopes []string, line []rune, x int) (title, text string, ok bool) {
	if title, text, ok := hiddenAt(line, x); ok { // a sample's hidden character, as its escape
		return title, text, true
	}
	tok, quoted := tokenAt(line, x)
	if len(scopes) == 0 {
		scopes = []string{""}
	}
	if scopes[len(scopes)-1] != "" {
		scopes = append(slices.Clone(scopes), "")
	}
	for _, sc := range scopes {
		if sc == "" && len(scopes) == 1 && tok == "" {
			break
		}
		var best *gloss
		bestTerm := ""
		for _, list := range [][]gloss{extra, glossary} {
			for i := range list {
				g := &list[i]
				if g.scope != sc {
					continue
				}
				for _, t := range g.terms {
					if len(t) > len(bestTerm) && termCovers(line, x, t) && (!quoted || !wordy(t)) {
						best, bestTerm = g, t
					}
				}
			}
		}
		if best != nil {
			return bestTerm, best.text, true
		}
		if tok != "" && !quoted {
			for i := range glossPatterns {
				p := &glossPatterns[i]
				if p.scope == sc && p.re.MatchString(tok) {
					return tok + "  ·  " + p.name, p.text, true
				}
			}
		}
		if sc == "" {
			break
		}
	}
	return "", "", false
}

// wordy reports a term that is an ordinary word, which a quoted string of
// the sample's may hold by chance.
func wordy(t string) bool {
	for _, r := range t {
		if !unicode.IsLetter(r) && r != ' ' {
			return false
		}
	}
	return true
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// termCovers reports term drawn on line over cell x as a whole term: where
// it starts or ends with a letter or a digit, the cell beyond is not one.
func termCovers(line []rune, x int, term string) bool {
	t := []rune(term)
	for i := max(0, x-len(t)+1); i <= x && i+len(t) <= len(line); i++ {
		if !slices.Equal(line[i:i+len(t)], t) {
			continue
		}
		if isWord(t[0]) && i > 0 && isWord(line[i-1]) {
			continue
		}
		if e := i + len(t); isWord(t[len(t)-1]) && e < len(line) && isWord(line[e]) {
			continue
		}
		// A space's dot (theme.SpaceDot) is between a string's words: it is
		// the one mark that is explained there.
		if len(t) == 1 && !isWord(t[0]) && t[0] < 0x2000 && term != theme.SpaceDot { // an ASCII mark alone ("!", "~", "="), not part of a word
			if (i > 0 && isWord(line[i-1])) || (i+1 < len(line) && isWord(line[i+1])) {
				continue
			}
		}
		return true
	}
	return false
}

// tokenAt is the run of cells around x between blanks and box lines,
// without the brackets and the punctuation at its ends; quoted is set when
// x is inside a double-quoted string of the line.
func tokenAt(line []rune, x int) (tok string, quoted bool) {
	if x < 0 || x >= len(line) {
		return "", false
	}
	stop := func(r rune) bool {
		return r == ' ' || r == '│' || r == '┃' || r == '─' || r == '┌' || r == '┐' || r == '└' || r == '┘'
	}
	if stop(line[x]) {
		return "", false
	}
	lo, hi := x, x
	for lo > 0 && !stop(line[lo-1]) {
		lo--
	}
	for hi+1 < len(line) && !stop(line[hi+1]) {
		hi++
	}
	n := 0
	for _, r := range line[:x] {
		if r == '"' {
			n++
		}
	}
	tok = strings.Trim(string(line[lo:hi+1]), "()[]{}:·,;")
	return tok, n%2 == 1 && line[x] != '"'
}

// tipLayer draws the hover box on the rows under the pointer (above it
// near the bottom), never on the pointer's row: the frame's line there is
// what the next hover reads.
func (a *App) tipLayer() *layer {
	t := a.tip
	if t == nil || a.w < 24 {
		return nil
	}
	w := min(64, a.w-2)
	inner := w - 2
	var lines []string
	// The words may be a plugin's (its manifest's glossary) or a sample's:
	// their controls are drawn as escapes.
	lines = append(lines, a.tk.RenderEsc(theme.Cursor, pad(" "+ansi.Truncate(a.tk.Esc(t.title), inner-1, "…"), w)))
	for _, l := range strings.Split(ansi.Wordwrap(a.tk.Esc(t.text), inner, ""), "\n") {
		lines = append(lines, a.tk.RenderEsc(theme.Selection, pad(" "+l, w)))
	}
	room := a.h - 1 - t.y
	y := t.y + 1
	if len(lines) > room {
		switch {
		case t.y >= len(lines):
			y = t.y - len(lines)
		case t.y > room: // more room above: cut to it
			lines = lines[:t.y]
			y = 0
		default:
			lines = lines[:max(room, 1)]
		}
	}
	x := min(max(t.x-2, 0), a.w-w)
	return newLayer(strings.Join(lines, "\n")).X(x).Y(y).Z(60).ID("tip")
}

// pad fills s with blanks to w cells.
func pad(s string, w int) string {
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

// Tip is the hover box's heading and text ("" when there is none).
func (a *App) Tip() (title, text string) {
	if a.tip == nil {
		return "", ""
	}
	return a.tip.title, a.tip.text
}

// --- the Explain overlay ---

func (a *App) cmdExplain(args Args) tea.Cmd {
	id := a.target(args)
	name := ""
	what := explainOf{}
	if p := a.panels[id]; p != nil && p.view() != nil {
		name = p.view().Name()
		what = explainOf{name: name, about: viewAbout[name], scopes: viewScopes(p.view())}
		if a.hasCompareBar(id) { // the bar above the view: its words too (compare.go)
			what.scopes = append(slices.Clone(what.scopes), "compare")
		}
		if a.hasSearchBar(id) { // and the search row's (searchbar.go)
			what.scopes = append(slices.Clone(what.scopes), "search")
		}
		if _, ok := p.page().(*rulesview.View); ok {
			// The Rules page: the page, then the words of its three
			// parts, the one with the keys first.
			what.name, what.about = "Rules", viewAbout["Rules"]
			for _, sc := range []string{"Rules", "Cart", "Wizard"} {
				if !slices.Contains(what.scopes, sc) {
					what.scopes = append(what.scopes, sc)
				}
			}
			name = "Rules"
		}
		if pv, ok := p.view().(*pluginview.View); ok {
			what.about, what.extra = a.pluginAbout(pv.Plugin()), a.pv.gloss
		}
	}
	a.keys.Reset()
	a.tip = nil
	a.explain = &explainBox{view: name, lines: what.lines(min(a.w-6, 96))}
	return nil
}

// explainOf is what the Explain overlay explains: a view by its name,
// what it is for, and the glossary scopes of its own terms. extra are
// entries beside the glossary's (a plugin's).
type explainOf struct {
	name, about string
	scopes      []string
	extra       []gloss
}

// lines is the overlay's text for the view, wrapped to w cells:
// what the view is for, its own terms, the counts, then the marks every
// view shares and the rows of the chrome.
func (e explainOf) lines(w int) []explainLine {
	name := e.name
	w = max(w, 24)
	var out []explainLine
	para := func(role theme.Role, s string) {
		for _, l := range strings.Split(ansi.Wordwrap(s, w, ""), "\n") {
			out = append(out, explainLine{l, role})
		}
	}
	head := func(s string) {
		if len(out) > 0 {
			out = append(out, explainLine{})
		}
		out = append(out, explainLine{s, theme.Title})
	}
	const termW = 16
	entry := func(term, text string) {
		t := ansi.Truncate(term, termW, "…")
		lines := strings.Split(ansi.Wordwrap(text, max(w-termW-2, 16), ""), "\n")
		for i, l := range lines {
			lead := strings.Repeat(" ", termW+2)
			if i == 0 {
				lead = pad(t, termW) + "  "
			}
			out = append(out, explainLine{lead + l, theme.Text})
		}
	}
	scope := func(sc string) {
		for _, list := range [][]gloss{e.extra, glossary} {
			for i := range list {
				if g := &list[i]; g.scope == sc {
					entry(strings.Join(g.terms[:min(len(g.terms), 2)], ", "), g.text)
				}
			}
		}
		for i := range glossPatterns {
			if p := &glossPatterns[i]; p.scope == sc && sc != "" {
				entry(p.name, p.text)
			}
		}
	}
	if about := e.about; about != "" {
		head("WHAT " + strings.ToUpper(name) + " IS FOR")
		para(theme.Text, about)
		head("IN THIS VIEW")
		for _, sc := range e.scopes {
			scope(sc)
		}
	}
	head("THE COUNTS  (5m 0g)")
	entry("5m", gMal)
	entry("0g", gGood)
	head("MARKS AND WORDS USED EVERYWHERE")
	scope("")
	head("THE BARS")
	para(theme.Dim, "Top row: the open samples, one tab each. Second row: buttons; the lit one (Analysis, Status, Rules, Agent, Queue or Settings) is the page the middle panel is showing, and another of those six shows another page. Above the bottom two rows: what you can do with the thing under the cursor. Bottom rows: your cart, then the mode, where you are and the last message.")
	for _, sc := range []string{"toolbar", "tray", "status"} {
		scope(sc)
	}
	head("EVERY TAB")
	scope("tabs")
	return out
}

func (a *App) explainKey(k tea.KeyPressMsg) tea.Cmd {
	e := a.explain
	switch k.String() {
	case "esc", "q", "f1", "enter":
		a.explain = nil
	case "j", "down":
		e.top++
	case "k", "up":
		e.top--
	case "pgdown", "space", "ctrl+d":
		e.top += max(e.page-1, 1)
	case "pgup", "ctrl+u":
		e.top -= max(e.page-1, 1)
	case "g", "home":
		e.top = 0
	case "G", "end":
		e.top = len(e.lines)
	}
	return nil
}

func (a *App) explainLayer() *layer {
	e := a.explain
	w := min(a.w-2, 100)
	inner := w - 2
	e.page = max(min(a.h-4, len(e.lines)), 1)
	e.top = min(max(e.top, 0), max(len(e.lines)-e.page, 0))
	x, y := (a.w-w)/2, max((a.h-e.page-2)/2, 0)
	tk := a.tk
	title := " Explain "
	if e.view != "" {
		title = " Explain · " + e.view + " "
	}
	help := " hover the mouse over anything for just that · Esc closes "
	if e.title != "" {
		title, help = e.title, e.help
	}
	var b strings.Builder
	b.WriteString(a.boxTop(title, help, inner))
	for i := e.top; i < e.top+e.page; i++ {
		var l explainLine
		if i < len(e.lines) {
			l = e.lines[i]
		}
		b.WriteString("\n" + tk.Render(theme.BorderFocus, "│") + tk.Render(l.role, pad(" "+ansi.Truncate(l.text, inner-1, "…"), inner)) + tk.Render(theme.BorderFocus, "│"))
	}
	foot := ""
	if len(e.lines) > e.page {
		foot = fmt.Sprintf(" j/k or the wheel scrolls · %d–%d of %d ", e.top+1, min(e.top+e.page, len(e.lines)), len(e.lines))
	}
	b.WriteString("\n" + a.boxBottom(foot, inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(40).ID("explain")
}

// Explain reports whether the Explain overlay is showing, with its lines.
func (a *App) Explain() (bool, []string) {
	if a.explain == nil {
		return false, nil
	}
	out := make([]string, len(a.explain.lines))
	for i, l := range a.explain.lines {
		out[i] = l.text
	}
	return true, out
}
