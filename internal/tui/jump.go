package tui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/code"
	"staticbench/internal/evidence"
	"staticbench/internal/jump"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The jump prompt: ctrl+k, the tray's [ctrl+k] jump, the
// GO group of every context menu, or the palette ("Jump to anything…",
// or ctrl+k with a query typed, which carries it over). One fuzzy list
// over things to go to: the open sample's sections, functions, symbols,
// evidence and strings, the Library's rules and the recent files.
//
// How it sits beside the other two prompts: the palette (ctrl+p) finds
// commands by name; goto (":") resolves a typed target exactly (an
// offset, rva:, sym:…). The jump prompt finds things by a few letters
// of their name, of every kind at once. Its kind prefixes are goto's
// words ("sec:", "fn:", "sym:", "ev:", and "str:", "rule:", "file:") but
// filter the list instead of resolving one name; a query starting with
// ":", or with rva: or va:, is goto's, and an offset typed alone
// adds goto's row for it on top.
//
// Ranking (internal/jump): every word of the query must match, as a
// substring or as a subsequence with short gaps; a substring, a match at
// a word start, a prefix and the whole name score more. Ties go to the
// kind order (sec, fn, sym, ev, rule, file, str: a sample has the most
// strings and they are the noisiest), then the shorter name.
//
// Enter, per kind: a section or a symbol selects its bytes in Hex; a
// function opens in the function view (Dis); a string is put under the
// Strings view's cursor (Hex and Evidence when its filter hides it);
// evidence is selected in the Evidence panel and its first match shown
// in Hex (n / N's jump); a rule is shown in the Library; a recent file
// opens in a tab (or its open tab is switched to). Each is the command
// those already run (jump.to, library.open, file.open), so the history
// records the jump the same way.
//
// The index is built off the UI goroutine (a tea.Cmd) from copies taken
// when the prompt opens, and again whenever the tab's evidence, parse,
// function map, the Library or the recent files changed since: while a
// build runs the last index is shown, with "indexing…". The filter runs
// on the UI goroutine, narrowing the last query's matches as letters are
// added (bench TestBudgetJumpFilter).

// jumpRows caps the visible rows.
const jumpRows = 12

// jumpStrCap is the most strings indexed: past it the prompt says how
// many it left out, and the Strings view's filter has them all.
const jumpStrCap = 200_000

// jumpSrc is what an index was built from; an index whose source
// differs from the tab's now is stale.
type jumpSrc struct {
	ev      *session.Store
	evLen   int
	resets  int
	file    *obj.File
	code    *code.Model
	slices  int
	libVer  uint64
	recents int
	recent0 string
}

// jumpIndexMsg is an index built for tab.
type jumpIndexMsg struct {
	tab *sampleTab
	src jumpSrc
	ix  *jump.Index
}

type jumpChip struct {
	x0, x1 int
	all    bool
	kind   jump.Kind
}

type jumpPrompt struct {
	query string
	kind  jump.Kind // the chip picked, when all is false
	all   bool
	ix    *jump.Index
	f     jump.Filter
	q     jump.Query
	// gotos are goto's rows: a ":" query's, or the offset typed.
	gotos []paletteItem
	sel   int
	top   int
	rect  layout.Rect
	shown int
	chipY int
	chips []jumpChip
}

// rows is the number of rows listed.
func (p *jumpPrompt) rows() int { return len(p.gotos) + len(p.f.Hits) }

func jumpCommands() []Command {
	return []Command{{
		ID:       "jump.any",
		Title:    "Jump to anything: the sample's sections, functions, symbols, strings and evidence, the Library's rules, the recent files",
		Bindings: []Binding{{Keys: []string{"ctrl+k"}, Short: "Jump to anything…"}},
		Run:      (*App).cmdJumpAny, Keep: true,
	}}
}

func (a *App) cmdJumpAny(args Args) tea.Cmd {
	a.openJump(args.Prefix)
	return nil
}

func (a *App) openJump(query string) {
	a.keys.Reset()
	a.tip = nil
	a.palette = nil
	a.jump = &jumpPrompt{query: query, all: true}
	if a.publisher != nil && !a.lib.loaded {
		a.loadLibrary() // the rules come in when it lands
	}
	a.jumpSync()
	a.jumpFilter()
}

func (a *App) closeJump() { a.jump = nil }

// jumpSource is the active tab's source now.
func (a *App) jumpSource() jumpSrc {
	src := jumpSrc{libVer: a.lib.ver, recents: len(a.recents)}
	if len(a.recents) > 0 {
		src.recent0 = a.recents[0].Path
	}
	t := a.sampleTab
	if t == nil {
		return src
	}
	src.file, src.code = t.file, t.code
	for _, m := range t.codeSlices {
		if m != nil {
			src.slices++
		}
	}
	if t.ev != nil {
		src.ev, src.evLen, src.resets = t.ev, t.ev.Len(), t.ev.Changes().Resets
	}
	return src
}

// jumpSync gives the open prompt the tab's index, and starts a build
// when there is none or it is stale and none runs. Called after every
// update.
func (a *App) jumpSync() {
	p, t := a.jump, a.sampleTab
	if p == nil {
		return
	}
	if t == nil {
		if p.ix == nil {
			// No tab: the rules and recent files alone, built here (a few
			// hundred entries).
			p.ix = jump.NewIndex(slices.Concat(a.jumpRules(), a.jumpRecents()), 0)
			a.jumpFilter()
		}
		return
	}
	if t.jumpIx != nil && p.ix != t.jumpIx {
		p.ix = t.jumpIx
		sel, top := p.sel, p.top
		a.jumpFilter()
		p.sel, p.top = min(sel, max(p.rows()-1, 0)), min(top, max(p.rows()-1, 0))
	}
	if src := a.jumpSource(); (t.jumpIx == nil || t.jumpSrc != src) && !t.jumpBuilding {
		t.jumpBuilding = true
		a.queued = append(a.queued, a.jumpBuild(t, src))
	}
}

// jumpLanded keeps an index built for a tab that is still open.
func (a *App) jumpLanded(m jumpIndexMsg) {
	m.tab.jumpBuilding = false
	if slices.Contains(a.samples, m.tab) {
		m.tab.jumpIx, m.tab.jumpSrc = m.ix, m.src
	}
}

// jumpModel is a function map and the file its addresses are in.
type jumpModel struct {
	m *code.Model
	f *obj.File
}

// jumpBuild copies what the index is made of and builds it in a
// tea.Cmd. The copies are of what can change under the job: the
// evidence (a strings snapshot, and the other keys copied out), the
// rules and the recent files. The parse and the function maps are not
// written once they land (a descent job reads them the same way).
func (a *App) jumpBuild(t *sampleTab, src jumpSrc) tea.Cmd {
	var size int64
	if t.buf != nil {
		size = t.buf.Size
	}
	fixed := slices.Concat(a.jumpRules(), a.jumpRecents())
	var evs []jump.Entry
	var strs *session.Store
	if t.ev != nil {
		for _, e := range t.ev.All() {
			if e.Kind == evidence.KindString {
				continue
			}
			name := e.Key
			if e.Kind == evidence.KindFeature {
				name = strings.TrimPrefix(e.Key, "feature:")
			}
			evs = append(evs, jump.Entry{Kind: jump.Evidence, Name: name, Ref: e.Key})
		}
		strs = t.ev.StringsSnapshot()
	}
	file := t.file
	var models []jumpModel
	if file != nil {
		if file.Slices == nil {
			if t.code != nil {
				models = append(models, jumpModel{t.code, file})
			}
		} else {
			for i, sl := range file.Slices {
				if i < len(t.codeSlices) && t.codeSlices[i] != nil {
					models = append(models, jumpModel{t.codeSlices[i], sl})
				}
			}
		}
	}
	return func() tea.Msg {
		es := slices.Concat(fixed, evs)
		if file != nil {
			es = jumpSections(es, file, size)
			es = jumpSymbols(es, file, size)
		}
		for _, m := range models {
			es = jumpFuncs(es, m, size)
		}
		n := 0
		if strs != nil {
			n = strs.NumStrings()
			es = jumpStrings(es, strs, min(n, jumpStrCap))
		}
		return jumpIndexMsg{tab: t, src: src, ix: jump.NewIndex(es, n)}
	}
}

func jumpSections(es []jump.Entry, file *obj.File, size int64) []jump.Entry {
	for _, f := range files(file) {
		for _, s := range f.Sections {
			name := s.Name
			if s.Segment != "" {
				name = s.Segment + "," + s.Name
			}
			if name == "" || s.Size <= 0 || s.Offset < 0 || s.Offset >= size {
				continue
			}
			es = append(es, jump.Entry{Kind: jump.Section, Name: name, Off: s.Offset, Len: min(s.Size, size-s.Offset)})
		}
	}
	return es
}

func jumpSymbols(es []jump.Entry, file *obj.File, size int64) []jump.Entry {
	for _, f := range files(file) {
		for _, s := range f.Symbols {
			if s.Name == "" || s.Offset < 0 || s.Offset >= size {
				continue
			}
			name := s.Name
			if s.Library != "" {
				name = s.Library + "!" + s.Name
			}
			es = append(es, jump.Entry{Kind: jump.Symbol, Name: name, Off: s.Offset, Len: max(min(s.Size, size-s.Offset), 1)})
		}
	}
	return es
}

func jumpFuncs(es []jump.Entry, m jumpModel, size int64) []jump.Entry {
	sp := m.f.Space()
	if sp == nil {
		return es
	}
	seen := make(map[uint64]bool, len(m.m.Funcs))
	add := func(name string, va uint64) {
		if seen[va] {
			return
		}
		seen[va] = true
		if off, ok := sp.VAToOffset(va); ok && off >= 0 && off < size {
			es = append(es, jump.Entry{Kind: jump.Function, Name: name, Off: off, VA: va})
		}
	}
	for _, fn := range m.m.Funcs {
		add(fn.Label(), fn.Start)
	}
	for _, sd := range m.m.Seeds {
		if sd.Name != "" && !sd.NotExec {
			add(sd.Name, sd.VA)
		}
	}
	return es
}

func jumpStrings(es []jump.Entry, st *session.Store, n int) []jump.Entry {
	var sc session.Scratch
	for i := range n {
		sid := session.SID(i) //nolint:gosec // n is at most jumpStrCap
		e := st.StringInto(sid, &sc)
		off, length := int64(-1), int64(0)
		if len(e.Spans) > 0 {
			off, length = e.Spans[0].Offset, e.Spans[0].Length
		} else {
			for _, c := range e.Children {
				if len(c.Spans) > 0 {
					off, length = c.Spans[0].Offset, c.Spans[0].Length
					break
				}
			}
		}
		es = append(es, jump.Entry{Kind: jump.String, Name: st.StringValue(sid), Off: off, Len: length, SID: sid})
	}
	return es
}

// jumpRules are the Library's rules, when it has loaded.
func (a *App) jumpRules() []jump.Entry {
	d := a.lib.data
	if d == nil {
		return nil
	}
	out := make([]jump.Entry, 0, len(d.Entries))
	for _, e := range d.Entries {
		detail := string(e.Where)
		out = append(out, jump.Entry{Kind: jump.Rule, Name: e.Rule, Ref: e.Rule, Detail: detail})
	}
	return out
}

// jumpRecents are the files opened before.
func (a *App) jumpRecents() []jump.Entry {
	out := make([]jump.Entry, 0, len(a.recents))
	for _, f := range a.recents {
		out = append(out, jump.Entry{Kind: jump.File, Name: filepath.Base(f.Path), Ref: f.Path, Detail: filepath.Dir(f.Path)})
	}
	return out
}

// gotoOnly are the words of goto's targets that are not jump kinds: a
// query starting with one is goto's.
var gotoOnly = []string{"rva", "va"}

// looksOffset reports a query that is an offset alone: 0x and hex
// digits, or decimal digits.
func looksOffset(s string) bool {
	h, hex := strings.CutPrefix(strings.ToLower(s), "0x")
	if h == "" {
		return false
	}
	for _, c := range h {
		if !('0' <= c && c <= '9' || hex && 'a' <= c && c <= 'f' || c == '_') {
			return false
		}
	}
	return true
}

// jumpFilter lists the rows for the query.
func (a *App) jumpFilter() {
	p := a.jump
	p.sel, p.top = 0, 0
	p.gotos = nil
	q := strings.TrimSpace(p.query)
	if rest, ok := strings.CutPrefix(q, ":"); ok {
		p.gotos = a.gotoItems(strings.TrimSpace(rest))
		p.f.Hits, p.f.Total = p.f.Hits[:0], 0
		return
	}
	if k, _, ok := strings.Cut(q, ":"); ok && slices.Contains(gotoOnly, strings.ToLower(strings.TrimSpace(k))) {
		p.gotos = a.gotoItems(q)
		p.f.Hits, p.f.Total = p.f.Hits[:0], 0
		return
	}
	if a.buf != nil && looksOffset(q) {
		if off, err := parseOffset(q); err == nil && off >= 0 && off < a.buf.Size {
			p.gotos = []paletteItem{jumpItem(fmt.Sprintf("goto %#x", off), Args{Offset: off})}
		}
	}
	p.q = jump.Parse(p.query)
	kind, all := p.kind, p.all
	if p.q.HasKind {
		kind, all = p.q.Kind, false
	}
	p.f.Run(p.ix, p.q.Text, kind, all)
}

// jumpKindNow is the kind listed: the typed prefix's, else the chip's.
func (p *jumpPrompt) kindNow() (jump.Kind, bool) {
	if p.q.HasKind {
		return p.q.Kind, false
	}
	return p.kind, p.all
}

// stepKind moves the kind chip: all, sec, fn, … str, all.
func (a *App) jumpStepKind(d int) {
	p := a.jump
	if p.q.HasKind { // from the typed prefix's kind
		p.kind, p.all = p.q.Kind, false
	}
	n := int(jump.NumKinds) + 1 // all is the last slot
	i := int(p.kind)
	if p.all {
		i = int(jump.NumKinds)
	}
	i = ((i+d)%n + n) % n
	p.all = i == int(jump.NumKinds)
	if !p.all {
		p.kind = jump.Kind(i) //nolint:gosec // i < NumKinds
	}
	if p.q.HasKind { // the typed prefix gives way to the chip
		if _, rest, ok := strings.Cut(p.query, ":"); ok {
			p.query = strings.TrimLeft(rest, " ")
		}
	}
	a.jumpFilter()
}

func (p *jumpPrompt) move(d int) {
	n := p.rows()
	if n == 0 {
		return
	}
	p.sel = (p.sel + d%n + n) % n
	if p.sel < p.top {
		p.top = p.sel
	} else if p.sel >= p.top+max(p.shown, 1) {
		p.top = p.sel - max(p.shown, 1) + 1
	}
}

// jumpRun closes the prompt and goes to row i.
func (a *App) jumpRun(i int) tea.Cmd {
	p := a.jump
	if i < 0 || i >= p.rows() {
		return nil
	}
	if i < len(p.gotos) {
		it := p.gotos[i]
		if !it.runnable {
			return nil
		}
		if ok, why := a.paletteCheck(&it); !ok {
			p.sel = i
			a.status = shortLabel(it.Title) + ": " + why
			return nil
		}
		a.closeJump()
		a.status = ""
		return a.Run(it.Command, it.Args)
	}
	e := *p.ix.At(p.f.Hits[i-len(p.gotos)].I)
	a.closeJump()
	a.status = ""
	switch e.Kind {
	case jump.Section, jump.Symbol:
		return a.Run("jump.to", Args{Offset: e.Off, Length: e.Len, HasOffset: true})
	case jump.Function:
		return a.Run("jump.to", Args{Func: e.VA, HasFunc: true, Offset: e.Off})
	case jump.Evidence:
		return a.Run("jump.to", Args{Key: e.Ref})
	case jump.String:
		t := a.sampleTab
		if t == nil || t.ev == nil || t.ev != t.jumpSrc.ev || t.ev.Changes().Resets != t.jumpSrc.resets || int(e.SID) >= t.ev.NumStrings() {
			a.status = "the strings changed since the list was made: ctrl+k again"
			return nil
		}
		return a.Run("jump.to", Args{Key: t.ev.StringKey(e.SID), Str: true})
	case jump.Rule:
		return a.Run("library.open", Args{Name: e.Ref})
	case jump.File:
		return a.Run("file.open", Args{Text: e.Ref})
	}
	return nil
}

// showString puts string key under the Strings view's cursor and shows
// the view; a string its filter hides is selected in Evidence and shown
// in Hex instead.
func (a *App) showString(key string) {
	if a.strView == nil {
		a.selectEvidence(key)
		return
	}
	for _, id := range a.layout.Panels() {
		p := a.panels[id]
		if p == nil {
			continue
		}
		for i, v := range p.Views {
			if v != a.strView {
				continue
			}
			if !a.strView.SelectKey(key) {
				a.selectEvidence(key)
				a.status += " (the Strings view's filter hides it)"
				return
			}
			p.Active = i
			a.focus = id
			if off, _, ok := a.strView.CursorSpan(); ok {
				a.status = fmt.Sprintf("string at %#x", off)
			}
			return
		}
	}
	a.selectEvidence(key)
}

func (a *App) jumpKey(m tea.KeyPressMsg) tea.Cmd {
	p := a.jump
	switch k := m.String(); k {
	case "esc", "ctrl+k":
		a.closeJump()
	case "enter":
		return a.jumpRun(p.sel)
	case "up", "ctrl+p":
		p.move(-1)
	case "down", "ctrl+n":
		p.move(1)
	case "pgup":
		p.move(-max(p.shown, 1))
	case "pgdown":
		p.move(max(p.shown, 1))
	case "tab":
		a.jumpStepKind(1)
	case "shift+tab":
		a.jumpStepKind(-1)
	case "f1":
		a.jumpExplain()
	case "backspace":
		if p.query != "" {
			_, n := utf8.DecodeLastRuneInString(p.query)
			p.query = p.query[:len(p.query)-n]
			a.jumpFilter()
		}
	case "ctrl+u":
		p.query = ""
		a.jumpFilter()
	case "space":
		p.query += " "
		a.jumpFilter()
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 {
			p.query += m.Text
			a.jumpFilter()
		}
	}
	return nil
}

func (a *App) jumpPress(m tea.Mouse) tea.Cmd {
	p := a.jump
	if !p.rect.Contains(m.X, m.Y) {
		a.closeJump() // a click outside closes it
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	if m.Y == p.chipY {
		for _, c := range p.chips {
			if m.X >= c.x0 && m.X < c.x1 {
				p.all, p.kind = c.all, c.kind
				if p.q.HasKind {
					if _, rest, ok := strings.Cut(p.query, ":"); ok {
						p.query = strings.TrimLeft(rest, " ")
					}
				}
				a.jumpFilter()
				return nil
			}
		}
		return nil
	}
	if row := m.Y - p.chipY - 1; row >= 0 && row < p.shown {
		return a.jumpRun(p.top + row)
	}
	return nil
}

// jumpAbout is what the prompt is for, for Explain.
const jumpAbout = "Jump to anything finds what you name with a few letters, of every kind at once: this sample's sections, functions, symbols (imports and exports), evidence and strings, the Library's rules and the files you opened before. Every word you type must be in the name, whole or as letters in order with short gaps; whole words, word starts and names that begin with it come first. Tab (or a chip) keeps one kind; typing sec:, fn:, sym:, ev:, str:, rule: or file: first does the same. An offset (0x1a40) adds its goto row on top, and a query starting with : is goto's own (rva:, va:, sym:…). Enter goes there: Hex for a section or symbol, the function view for a function, Strings for a string, Evidence and Hex for evidence, the Library for a rule, a tab for a file. The command palette (ctrl+p) finds commands instead."

// jumpExplain is F1 in the prompt.
func (a *App) jumpExplain() {
	a.keys.Reset()
	a.tip = nil
	e := explainOf{name: "Jump to anything", about: jumpAbout, scopes: []string{"Jump"}}
	a.explain = &explainBox{view: "Jump to anything", lines: e.lines(min(a.w-6, 96))}
}

// jumpExplainAt is the hover box's text over the prompt: its words, not
// the sample's names.
func (a *App) jumpExplainAt(x, y int) (string, string, bool) {
	p := a.jump
	if !p.rect.Contains(x, y) {
		return "", "", false
	}
	line := a.frameLine(y)
	if x < 0 || x >= len(line) || line[x] == ' ' {
		return "", "", false
	}
	// On a row, only the kind column is the prompt's own word.
	if y > p.chipY && y < p.chipY+1+p.shown && x > p.rect.X+jumpLabelW+2 {
		return "", "", false
	}
	return lookupTermIn(nil, []string{"Jump"}, line, x)
}

// jumpLabelW is the kind column's width.
const jumpLabelW = 5

// jumpCount words a count short: 950, 1.2k, 31k, 1.2M.
func jumpCount(n int) string {
	switch {
	case n < 1000:
		return fmt.Sprint(n)
	case n < 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	case n < 1_000_000:
		return fmt.Sprintf("%dk", n/1000)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1e6)
}

// jumpDetail is a row's right column.
func jumpDetail(e *jump.Entry) string {
	switch e.Kind {
	case jump.Section:
		return fmt.Sprintf("%#x +%s", e.Off, commas(e.Len))
	case jump.Function:
		return fmt.Sprintf("%#x", e.VA)
	case jump.Symbol, jump.String:
		if e.Off < 0 {
			return ""
		}
		return fmt.Sprintf("%#x", e.Off)
	}
	return e.Detail
}

// commas writes n with thousands separators.
func commas(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// jumpWhat says what Enter does on the selected row.
func (a *App) jumpWhat() string {
	p := a.jump
	if p.sel < 0 || p.sel >= p.rows() {
		return ""
	}
	if p.sel < len(p.gotos) {
		if !p.gotos[p.sel].runnable {
			return ""
		}
		return "Enter goes there"
	}
	switch e := p.ix.At(p.f.Hits[p.sel-len(p.gotos)].I); e.Kind {
	case jump.Section, jump.Symbol:
		return "Enter shows it in Hex"
	case jump.Function:
		return "Enter opens it in Dis"
	case jump.String:
		return "Enter shows it in Strings"
	case jump.Evidence:
		return "Enter selects it in Evidence"
	case jump.Rule:
		return "Enter shows it in the Library"
	default:
		return "Enter opens it in a tab"
	}
}

// jumpLayer draws the prompt as a layer above the panels, near the top
// of the screen and centred.
func (a *App) jumpLayer() *layer {
	p := a.jump
	tk := a.tk
	w := min(96, a.w-4)
	inner := max(w-2, 10)
	avail := a.h - a.headRows() - a.footRows() - 5
	foot := 0
	if avail >= 3 {
		foot, avail = 2, avail-2
	}
	rows := min(max(p.rows(), 1), jumpRows, max(avail, 1))
	x, y := (a.w-w)/2, a.headRows()+1
	if y+rows+4+foot > a.h {
		y = 0
	}
	p.rect = layout.Rect{X: x, Y: y, W: w, H: rows + 4 + foot}
	p.shown, p.chipY = rows, y+2
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	padTo := func(s string, n int) string { return s + strings.Repeat(" ", max(n-ansi.StringWidth(s), 0)) }

	var b strings.Builder
	title := " Jump to anything "
	count := ""
	if p.ix != nil && len(p.gotos) == 0 {
		count = " " + commas(int64(p.f.Total)) + " found "
		if p.f.Total > len(p.f.Hits) {
			count = fmt.Sprintf(" %s of %s found ", commas(int64(len(p.f.Hits))), commas(int64(p.f.Total)))
		}
	}
	if ansi.StringWidth(title)+ansi.StringWidth(count) > inner-2 {
		count = "" // no room: the title alone
	}
	title = ansi.Truncate(title, max(inner-2, 0), "")
	fill := max(inner-2-ansi.StringWidth(title)-ansi.StringWidth(count), 0)
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, title) +
		border(strings.Repeat("─", fill)) + tk.Render(theme.Dim, count) + border("─┐"))
	q := ansi.Truncate("> "+tk.Esc(p.query)+"▏", inner, "")
	b.WriteString("\n" + border("│") + tk.RenderEsc(theme.Text, padTo(q, inner)) + border("│"))

	// The kind chips, with how many of each match.
	p.chips = p.chips[:0]
	kind, all := p.kindNow()
	var cb strings.Builder
	cx := x + 1
	cw := 0
	addChip := func(label string, n int, c jumpChip, on bool) {
		s := " " + label
		if p.ix != nil {
			s += " " + jumpCount(n)
		}
		s += " "
		sw := ansi.StringWidth(s)
		if cw+sw+1 > inner {
			return
		}
		role := theme.Chip
		switch {
		case on:
			role = theme.ChipOn
		case p.ix != nil && n == 0:
			role = theme.ButtonOff
		}
		if cw > 0 {
			cb.WriteString(tk.Render(theme.Text, " "))
			cw++
		}
		c.x0, c.x1 = cx+cw, cx+cw+sw
		p.chips = append(p.chips, c)
		cb.WriteString(tk.Render(role, s))
		cw += sw
	}
	total := 0
	for _, n := range p.f.Counts {
		total += n
	}
	addChip("all", total, jumpChip{all: true}, all)
	for k := range jump.NumKinds {
		addChip(k.String(), p.f.Counts[k], jumpChip{kind: k}, !all && kind == k)
	}
	b.WriteString("\n" + border("│") + cb.String() + tk.Render(theme.Text, strings.Repeat(" ", max(inner-cw, 0))) + border("│"))

	for r := range rows {
		i := p.top + r
		b.WriteString("\n" + border("│") + a.jumpRow(i, inner) + border("│"))
	}
	if foot > 0 {
		var parts []string
		if what := a.jumpWhat(); what != "" {
			parts = append(parts, what)
		}
		t := a.sampleTab
		switch {
		case t != nil && t.jumpBuilding && p.ix == nil:
			parts = append(parts, "indexing the sample…")
		case t != nil && t.jumpBuilding:
			parts = append(parts, "indexing…")
		}
		if p.ix != nil && p.ix.Strings > p.ix.Counts[jump.String] {
			parts = append(parts, fmt.Sprintf("strings: the first %s of %s", jumpCount(p.ix.Counts[jump.String]), jumpCount(p.ix.Strings)))
		}
		parts = append(parts, "Tab: next kind", "F1 explains")
		line := " " + strings.Join(parts, " · ")
		b.WriteString("\n" + border("├"+strings.Repeat("─", inner)+"┤"))
		b.WriteString("\n" + border("│") + tk.Render(theme.Dim, padTo(ansi.Truncate(line, inner, "…"), inner)) + border("│"))
	}
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(10).ID("jump")
}

// jumpRow draws row i, inner cells wide.
func (a *App) jumpRow(i, inner int) string {
	p, tk := a.jump, a.tk
	if i >= p.rows() {
		if i > 0 {
			return strings.Repeat(" ", inner)
		}
		msg := "  nothing matches"
		switch {
		case p.ix == nil:
			msg = "  indexing…"
		case strings.TrimSpace(p.query) == "" && p.ix.Len() == 0:
			msg = "  nothing to jump to yet"
		}
		return tk.Render(theme.Dim, ansi.Truncate(msg, inner, "")+strings.Repeat(" ", max(inner-ansi.StringWidth(msg), 0)))
	}
	lead := "  "
	if i == p.sel {
		lead = "▸ "
	}
	role, dim := theme.Text, theme.Dim
	if i == p.sel {
		role, dim = theme.Cursor, theme.Cursor
	}
	var label, name, detail string
	if i < len(p.gotos) {
		it := p.gotos[i]
		label, name = "go", it.Title // goto's own words, a name it found escaped below
		if !it.runnable {
			role, dim = theme.Dim, theme.Dim
		}
	} else {
		e := p.ix.At(p.f.Hits[i-len(p.gotos)].I)
		label, name, detail = e.Kind.String(), e.Name, jumpDetail(e)
	}
	label = lead + label + strings.Repeat(" ", max(jumpLabelW-len(label), 1))
	name, detail = tk.Esc(name), tk.Esc(detail)
	dw := ansi.StringWidth(detail)
	room := inner - ansi.StringWidth(label) - 1
	if dw > room/2 {
		detail = ansi.TruncateLeft(detail, dw-room/2, "…")
		dw = ansi.StringWidth(detail)
	}
	nw := max(room-dw-1, 1)
	name = ansi.Truncate(name, nw, "…")
	gap := max(inner-ansi.StringWidth(label)-ansi.StringWidth(name)-dw-1, 1)
	return tk.Render(dim, label) + tk.RenderEsc(role, name+strings.Repeat(" ", gap)) +
		tk.RenderEsc(dim, detail) + tk.Render(role, strings.Repeat(" ", max(inner-ansi.StringWidth(label)-ansi.StringWidth(name)-gap-dw, 0)))
}

// isJumpKey: k opens the jump prompt now ([keys] can move it).
func (a *App) isJumpKey(k string) bool {
	now, ok := a.reg.KeyNow("ctrl+k")
	return ok && k == now
}

// jumpButton is the tray's jump button: its key, as it is now.
func (a *App) jumpButton() string {
	if k, ok := a.reg.KeyNow("ctrl+k"); ok {
		return "[" + k + "] jump"
	}
	return "[jump]"
}

// JumpFound is the open jump prompt's matches, and whether it has an
// index yet (false when it is not open).
func (a *App) JumpFound() (int, bool) {
	if a.jump == nil || a.jump.ix == nil {
		return 0, false
	}
	return a.jump.f.Total, true
}
