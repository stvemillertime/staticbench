package tui

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/mutate"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
)

// String mutations into a rule.
// The mutation picker is an overlay, like the recipe editor:
// on the left the strings, one a line, typed or pasted, or filled in from
// the marked rows of the Strings view (M, the [mutate] button, the menu);
// on the right the catalogue of internal/mutate by group, each with a
// checkbox, and a preview of the cursor's mutation of the strings. Under
// them the condition, the PE gate and the live counts: patterns, weak
// atoms, and whether one rule can take them (mutate.MaxPatterns).
//
// [Make rule] opens the rule in a rule tab of its own (newRuleTab), where
// it is typed, tested and saved as any other. [Add to this rule], when the
// tab's wizard holds a hand-written rule, puts the patterns at the end of
// its strings (mutate.AppendStrings) and widens the condition if it does
// not cover them, saying so.
//
// What runs on the UI goroutine is the editor and the preview of one
// mutation over the first few strings; the counts over every string and
// every pick, and the rule itself, are made in a tea.Cmd keyed by the
// editor's version and the picks'.

func mutateCommands() []Command {
	return []Command{
		{
			ID: "strings.mutate", Title: "Strings: mutations of the marked strings (or the one under the cursor) into a rule…",
			Bindings: []Binding{{Keys: []string{"M"}, Short: "Mutate into a rule…"}},
			Run:      (*App).cmdStringsMutate, Keep: true,
		},
		{
			ID: "rule.mutate", Title: "New rule from mutations: type or paste strings, pick how they are hidden (flipflop, stack strings, base64…)",
			Bindings: []Binding{{Keys: []string{"w M"}, Short: "New rule from mutations…"}},
			Run:      (*App).cmdRuleMutate, Keep: true,
		},
	}
}

// --- the picker's state ---

// Panes of the picker, in Tab order.
const (
	mutPaneInput = iota
	mutPaneList
	mutPaneOpts
	mutPanes
)

// mutMaxN is the largest "N of them" the picker offers; the rule tab
// takes any other.
const mutMaxN = 10

// mutPreviewInputs is how many of the strings the preview mutates.
const mutPreviewInputs = 6

type mutPicker struct {
	ed   *ruletext.Editor
	pane int
	// rows are the list: a group's row, then its mutations'.
	rows     []mutRow
	cur, top int
	picked   map[string]bool
	pickVer  uint64
	n        int // "N of them"; 0 is "any of them"
	pe       bool

	// The counts over every string and pick, from a job.
	running, stale bool
	res            *mutStatsMsg
	// making: Make rule or Add to this rule is being made.
	making bool

	// The preview, kept until the text or the cursor moves.
	prevKey   [2]uint64
	prevLines []mutate.Line
	inputsVer uint64
	inputs    []string

	rect  layout.Rect
	hits  []mutHit
	edX   int // the editor's left cell, for clicks
	edY   int
	listX int
	listY int
	listH int
}

type mutRow struct {
	group string
	m     *mutate.Mutation // nil: the group's row
}

// mutHit is a clickable part of the picker.
type mutHit struct {
	y, x0, x1 int
	act       string
}

// mutStatsMsg is the counts for one version of the strings and the picks
// of one picker (a closed one's are dropped).
type mutStatsMsg struct {
	p            *mutPicker
	ver, pickVer uint64
	st           mutate.Stats
}

// mutRuleMsg is the rule Make rule asked for.
type mutRuleMsg struct {
	name, text string
	st         mutate.Stats
}

// mutAddMsg is the hand rule Add to this rule asked for.
type mutAddMsg struct {
	tab       *sampleTab
	base, out string
	st        mutate.Stats
	widened   bool
	err       error
}

// MutatePickerOpen reports whether the mutation picker is showing, and
// its strings.
func (a *App) MutatePickerOpen() ([]string, bool) {
	if a.mutPick == nil {
		return nil, false
	}
	return a.mutPick.lines(), true
}

func newMutPicker(text string, saved []string) *mutPicker {
	p := &mutPicker{ed: ruletext.New(text), picked: map[string]bool{}}
	ids, _ := mutate.Resolve(saved)
	if len(ids) == 0 {
		ids = mutate.Default()
	}
	for _, id := range ids {
		p.picked[id] = true
	}
	for _, g := range mutate.Groups() {
		p.rows = append(p.rows, mutRow{group: g})
		for _, m := range mutate.All() {
			if m.Group == g {
				p.rows = append(p.rows, mutRow{group: g, m: m})
			}
		}
	}
	if strings.TrimSpace(text) == "" {
		p.pane = mutPaneInput
	} else {
		p.pane = mutPaneList
	}
	return p
}

// lines are the strings: the editor's non-blank lines.
func (p *mutPicker) lines() []string {
	if p.inputs != nil && p.inputsVer == p.ed.Ver() {
		return p.inputs
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(p.ed.Value(), "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	if out == nil {
		out = []string{}
	}
	p.inputs, p.inputsVer = out, p.ed.Ver()
	return out
}

// ids are the picked mutations in catalogue order.
func (p *mutPicker) ids() []string {
	var out []string
	for _, m := range mutate.All() {
		if p.picked[m.ID] {
			out = append(out, m.ID)
		}
	}
	return out
}

// members are the mutations a row stands for: its own, or its group's.
func (p *mutPicker) members(r mutRow) []*mutate.Mutation {
	if r.m != nil {
		return []*mutate.Mutation{r.m}
	}
	var out []*mutate.Mutation
	for _, m := range mutate.All() {
		if m.Group == r.group {
			out = append(out, m)
		}
	}
	return out
}

// box is a row's checkbox: [x] picked, [ ] not, [-] some of a group.
func (p *mutPicker) box(r mutRow) string {
	n, on := 0, 0
	for _, m := range p.members(r) {
		n++
		if p.picked[m.ID] {
			on++
		}
	}
	switch on {
	case 0:
		return "[ ]"
	case n:
		return "[x]"
	}
	return "[-]"
}

// toggle picks a row's mutations, or drops them when all are picked.
func (p *mutPicker) toggle(i int) {
	if i < 0 || i >= len(p.rows) {
		return
	}
	ms := p.members(p.rows[i])
	all := true
	for _, m := range ms {
		all = all && p.picked[m.ID]
	}
	for _, m := range ms {
		p.picked[m.ID] = !all
	}
	p.pickVer++
}

func (p *mutPicker) pickAll(on bool) {
	for _, m := range mutate.All() {
		p.picked[m.ID] = on
	}
	p.pickVer++
}

func (p *mutPicker) opts() mutate.Opts { return mutate.Opts{N: p.n, PE: p.pe} }

func (p *mutPicker) cond() string {
	c := "any of them"
	if p.n > 1 {
		c = fmt.Sprintf("%d of them", p.n)
	}
	return c
}

// stepN moves "N of them" by d: any, 2 … mutMaxN.
func (p *mutPicker) stepN(d int) {
	switch {
	case p.n <= 1 && d > 0:
		p.n = 2
	case p.n <= 2 && d < 0:
		p.n = 0
	case p.n >= mutMaxN && d > 0:
		p.n = 0
	default:
		p.n += d
	}
}

// preview is the cursor row's patterns over the first strings, kept
// until the text or the cursor moves.
func (p *mutPicker) preview() []mutate.Line {
	k := [2]uint64{p.ed.Ver(), uint64(p.cur)} //nolint:gosec // a row index
	if p.prevKey == k && p.prevLines != nil {
		return p.prevLines
	}
	in := p.lines()
	in = in[:min(len(in), mutPreviewInputs)]
	var ids []string
	if p.cur < len(p.rows) {
		for _, m := range p.members(p.rows[p.cur]) {
			ids = append(ids, m.ID)
		}
	}
	lines, _ := mutate.Lines(in, ids, "", nil)
	if lines == nil {
		lines = []mutate.Line{}
	}
	p.prevKey, p.prevLines = k, lines
	return lines
}

// --- commands ---

// canAddMutations: the tab's wizard holds a hand-written rule.
func (a *App) canAddMutations() (bool, string) {
	switch {
	case a.sampleTab == nil || a.wizTab().wiz.draft == nil:
		return false, "no rule here to add to: Make rule opens a new one"
	case a.wizTab().wiz.draft.Hand == "":
		return false, "this tab's rule is built from the cart: Make rule opens a new one (or edit the rule text first)"
	case a.wizTab().wiz.draft.HandErr != "":
		return false, "the rule text does not read: " + a.wizTab().wiz.draft.HandErr
	}
	return true, ""
}

func canStringsMutate(a *App, args Args) (bool, string) {
	if ok, why := inStrings(a, args); !ok {
		return false, why
	}
	if _, keys := a.marksOf(args); keys != nil {
		return true, ""
	}
	if _, ok := a.cursorString(args); !ok {
		return false, "no string under the cursor"
	}
	return true, ""
}

func canRuleMutate(*App, Args) (bool, string) { return true, "" }

// cursorString is the text of the string row under the cursor (or the
// pointer).
func (a *App) cursorString(args Args) (string, bool) {
	p := a.panels[a.target(args)]
	if p == nil || a.ev == nil {
		return "", false
	}
	if args.Point {
		if mv, ok := p.view().(interface{ MoveTo(views.Point) bool }); ok {
			mv.MoveTo(views.Point{X: args.X, Y: args.Y})
		}
	}
	ec, ok := p.view().(views.EvidenceCursor)
	if !ok {
		return "", false
	}
	key, ok := ec.CursorKey()
	if !ok {
		return "", false
	}
	e, ok := a.ev.Key(key)
	if !ok || e.Value == "" {
		return "", false
	}
	return e.Value, true
}

// cmdStringsMutate is strings.mutate: the picker over the marked strings,
// or the one under the cursor.
func (a *App) cmdStringsMutate(args Args) tea.Cmd {
	if ok, why := canStringsMutate(a, args); !ok {
		a.status = why
		return nil
	}
	var texts []string
	if km, keys := a.marksOf(args); keys != nil {
		texts = km.MarkedText()
	} else {
		s, _ := a.cursorString(args)
		texts = []string{s}
	}
	for i, s := range texts {
		texts[i] = strings.NewReplacer("\r", "", "\n", " ").Replace(s)
	}
	return a.openMutPicker(strings.Join(texts, "\n"), fmt.Sprintf("mutations of %s: pick how they are hidden, then Make rule", plural(len(texts), "string")))
}

// cmdRuleMutate is rule.mutate: the picker with no strings yet.
func (a *App) cmdRuleMutate(Args) tea.Cmd {
	return a.openMutPicker("", "type or paste strings, one a line · Tab goes to the mutations")
}

func (a *App) openMutPicker(text, status string) tea.Cmd {
	a.endTextEdit()
	a.keys.Reset()
	a.menu, a.palette, a.tip = nil, nil, nil
	a.mutPick = newMutPicker(text, a.set.ui.Mutations.Picked)
	a.status = status
	return a.mutChanged()
}

// mutChanged starts the counts' job for the strings and picks as they
// are now, or notes that one is due when one is running.
func (a *App) mutChanged() tea.Cmd {
	p := a.mutPick
	if p == nil {
		return nil
	}
	if p.res != nil && p.res.ver == p.ed.Ver() && p.res.pickVer == p.pickVer {
		return nil
	}
	if p.running {
		p.stale = true
		return nil
	}
	p.running, p.stale = true, false
	inputs, ids := slices.Clone(p.lines()), p.ids()
	ver, pv := p.ed.Ver(), p.pickVer
	return func() tea.Msg {
		_, st := mutate.Lines(inputs, ids, "", nil)
		return mutStatsMsg{p: p, ver: ver, pickVer: pv, st: st}
	}
}

func (a *App) applyMutStats(m mutStatsMsg) tea.Cmd {
	p := a.mutPick
	if p == nil || m.p != p {
		return nil
	}
	p.running = false
	p.res = &m
	return a.mutChanged() // a later edit landed while this ran
}

// ready is the strings and picks when a rule can be made of them, or why
// not.
func (p *mutPicker) ready() ([]string, []string, string) {
	inputs, ids := p.lines(), p.ids()
	switch {
	case len(inputs) == 0:
		return nil, nil, "type or paste a string first, one a line"
	case len(ids) == 0:
		return nil, nil, "pick a mutation first (space on a row, a for all)"
	case p.making:
		return nil, nil, "making the rule…"
	}
	if r := p.res; r != nil && r.ver == p.ed.Ver() && r.pickVer == p.pickVer {
		switch {
		case r.st.OverCap:
			return nil, nil, fmt.Sprintf("%s patterns: one rule takes %s at most; pick fewer mutations or strings", views.Commas(r.st.Patterns), views.Commas(mutate.MaxPatterns))
		case r.st.Patterns == 0:
			return nil, nil, "no mutation applies to these strings"
		}
	}
	return inputs, ids, ""
}

// keepPicks writes the picks to ui.toml ([mutations] picked); the default
// set is written as none. The file is written off the UI goroutine: a
// failure is said when it comes back, and the picks hold for the session.
func (a *App) keepPicks(ids []string) {
	want := ids
	if slices.Equal(ids, mutate.Default()) {
		want = nil
	}
	if slices.Equal(want, a.set.ui.Mutations.Picked) {
		return
	}
	a.set.ui.Mutations.Picked = slices.Clone(want)
	// Written off the UI goroutine: a failure is said when it comes back
	// (applyUISaved), after the status line this action sets.
	a.saveUIAs("the picks were not kept")
}

// mutMake is Make rule: the rule, made in a job; the tab opens when it is.
func (a *App) mutMake() tea.Cmd {
	p := a.mutPick
	inputs, ids, why := p.ready()
	if why != "" {
		a.status = why
		return nil
	}
	p.making = true
	a.status = "making the rule…"
	o := p.opts()
	o.Name = fmt.Sprintf("NEW_Mutations_%d", a.ruleSeq+1)
	inputs = slices.Clone(inputs)
	return func() tea.Msg {
		text, st := mutate.Rule(inputs, ids, o)
		return mutRuleMsg{name: o.Name, text: text, st: st}
	}
}

func (a *App) applyMutRule(m mutRuleMsg) tea.Cmd {
	p := a.mutPick
	if p == nil {
		return nil
	}
	p.making = false
	switch {
	case m.st.OverCap:
		a.status = fmt.Sprintf("%s patterns: one rule takes %s at most; pick fewer mutations or strings", views.Commas(m.st.Patterns), views.Commas(mutate.MaxPatterns))
		return nil
	case m.text == "":
		a.status = "no mutation applies to these strings"
		return nil
	}
	a.keepPicks(p.ids())
	a.mutPick = nil
	// The tab's status line comes when its rule is read; a ui.toml that
	// could not be written by then is said there too (settings failNote).
	note := fmt.Sprintf("%s: %s from %s%s · T tests it over the corpora · S saves it as a draft",
		m.name, plural(m.st.Patterns, "pattern"), plural(m.st.Inputs, "string"), weakNote(m.st))
	return a.newRule(ruleStart{name: m.name, text: m.text, note: note, from: "mutation"})
}

func weakNote(st mutate.Stats) string {
	if st.Weak == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d with weak atoms: the lint names them)", st.Weak)
}

// mutAdd is Add to this rule: the tab's hand rule with the patterns at the
// end of its strings, made in a job.
func (a *App) mutAdd() tea.Cmd {
	p := a.mutPick
	if ok, why := a.canAddMutations(); !ok {
		a.status = why
		return nil
	}
	inputs, ids, why := p.ready()
	if why != "" {
		a.status = why
		return nil
	}
	p.making = true
	a.status = "adding the patterns…"
	t := a.wizTab()
	base := t.wiz.draft.Hand
	inputs = slices.Clone(inputs)
	return func() tea.Msg {
		out, st, widened, err := mutate.AppendStrings(base, inputs, ids)
		return mutAddMsg{tab: t, base: base, out: out, st: st, widened: widened, err: err}
	}
}

func (a *App) applyMutAdd(m mutAddMsg) tea.Cmd {
	p := a.mutPick
	if p == nil {
		return nil
	}
	p.making = false
	w := &m.tab.wiz
	switch {
	case m.err != nil:
		a.status = m.err.Error()
		return nil
	case w.draft == nil || w.draft.Hand != m.base:
		a.status = "the rule changed while the patterns were made: add them again"
		return nil
	}
	a.keepPicks(p.ids())
	a.mutPick = nil
	w.draft.SetHandText(m.out)
	if w.ed != nil {
		w.ed.Set(m.out)
	}
	w.saved, w.saveErr = "", false
	w.changed()
	if m.tab == a.wizTab() {
		a.showWizard()
	}
	a.status = fmt.Sprintf("added %s to %s%s", plural(m.st.Patterns, "pattern"), w.draft.Name, weakNote(m.st))
	if m.widened {
		a.status += " · the condition did not cover them: it now ends “or any of ($mut_*)”"
	} else {
		a.status += " · the condition already covers them"
	}
	return nil
}

// --- keys, paste, mouse ---

func (a *App) closeMutPicker() {
	a.mutPick = nil
	a.status = "mutations closed"
}

func (a *App) mutKey(m tea.KeyPressMsg) tea.Cmd {
	p := a.mutPick
	k := m.String()
	switch k {
	case "esc":
		a.closeMutPicker()
		return nil
	case "tab":
		p.pane = (p.pane + 1) % mutPanes
		return nil
	case "shift+tab":
		p.pane = (p.pane + mutPanes - 1) % mutPanes
		return nil
	case "ctrl+s":
		return a.mutMake()
	case "ctrl+r":
		return a.mutAdd()
	case "f1":
		a.mutExplain()
		return nil
	}
	switch p.pane {
	case mutPaneInput:
		p.ed.Key(m, max(p.listH-1, 1))
	case mutPaneList:
		page := max(p.listH-1, 1)
		switch k {
		case "up", "k":
			p.cur = max(p.cur-1, 0)
		case "down", "j":
			p.cur = min(p.cur+1, len(p.rows)-1)
		case "pgup":
			p.cur = max(p.cur-page, 0)
		case "pgdown":
			p.cur = min(p.cur+page, len(p.rows)-1)
		case "home", "g":
			p.cur = 0
		case "end", "G":
			p.cur = len(p.rows) - 1
		case "space", "x":
			p.toggle(p.cur)
		case "a":
			p.pickAll(true)
		case "n":
			p.pickAll(false)
		case "]":
			p.cur = p.nextGroup(1)
		case "[":
			p.cur = p.nextGroup(-1)
		case "enter":
			return a.mutMake()
		}
	case mutPaneOpts:
		switch k {
		case "left", "-", "h":
			p.stepN(-1)
		case "right", "+", "l":
			p.stepN(1)
		case "space", "p":
			p.pe = !p.pe
		case "enter":
			return a.mutMake()
		}
	}
	return a.mutChanged()
}

// nextGroup is the row of the next (d 1) or previous group's heading.
func (p *mutPicker) nextGroup(d int) int {
	for i := p.cur + d; i >= 0 && i < len(p.rows); i += d {
		if p.rows[i].m == nil {
			return i
		}
	}
	return p.cur
}

// mutPaste puts pasted text in the strings, its lines kept.
func (a *App) mutPaste(s string) tea.Cmd {
	p := a.mutPick
	p.pane = mutPaneInput
	p.ed.Insert(s)
	return a.mutChanged()
}

func (a *App) mutPress(m tea.Mouse) tea.Cmd {
	p := a.mutPick
	if !p.rect.Contains(m.X, m.Y) {
		a.closeMutPicker()
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for _, h := range p.hits {
		if m.Y != h.y || m.X < h.x0 || m.X >= h.x1 {
			continue
		}
		switch h.act {
		case "make":
			return a.mutMake()
		case "add":
			return a.mutAdd()
		case "cancel":
			a.closeMutPicker()
			return nil
		case "all":
			p.pickAll(true)
		case "none":
			p.pickAll(false)
		case "cond":
			p.pane = mutPaneOpts
			p.stepN(1)
		case "pe":
			p.pane = mutPaneOpts
			p.pe = !p.pe
		}
		return a.mutChanged()
	}
	switch {
	case m.X >= p.listX && m.Y >= p.listY && m.Y < p.listY+p.listH:
		p.pane = mutPaneList
		if i := p.top + m.Y - p.listY; i < len(p.rows) {
			p.cur = i
			if m.X < p.listX+boxEnd(p.rows[i]) { // on the checkbox
				p.toggle(i)
			}
		}
	case m.X >= p.edX && m.X < p.listX && m.Y >= p.edY && m.Y < p.edY+p.listH:
		p.pane = mutPaneInput
		if !p.ed.Click(m.X-p.edX, m.Y-p.edY) {
			p.ed.ClickLine(p.ed.Lines(), m.X-p.edX)
		}
	}
	return a.mutChanged()
}

// boxEnd is the cell after a list row's checkbox.
func boxEnd(r mutRow) int {
	if r.m == nil {
		return 5
	}
	return 7
}

func (a *App) mutWheel(m tea.Mouse) {
	p := a.mutPick
	d := 3
	if m.Button == tea.MouseWheelUp {
		d = -3
	}
	if m.X >= p.listX {
		p.top = min(max(p.top+d, 0), max(len(p.rows)-p.listH, 0))
		p.cur = min(max(p.cur, p.top), p.top+p.listH-1)
		return
	}
	p.ed.Scroll(d, p.listH)
}

// --- explain ---

// mutAbout is what the picker is for, for Explain.
const mutAbout = "Mutations turns strings into the forms malware hides them in: reversed, byte-swapped, ROT13 or FALLCHILL, hex or base64 text, pushed onto the stack one instruction at a time, and more. Type or paste strings on the left, one a line (or mark rows in Strings and press M). Pick the mutations on the right: a group's box picks all of it. The preview shows the cursor's mutation of your first strings. Make rule opens a rule tab with every pattern; Add to this rule puts them into the hand-written rule of this tab. YARA-X's own xor and nocase cover single-byte XOR and casing, so they are not here: the wizard's modifiers add them."

// mutGlosses are the catalogue's words: each mutation's label and each
// group's name, with what it is.
func mutGlosses() []gloss {
	out := make([]gloss, 0, len(mutate.All())+len(mutGroupText))
	for _, g := range mutate.Groups() {
		out = append(out, gloss{scope: "Mutations", terms: []string{g}, text: mutGroupText[g]})
	}
	for _, m := range mutate.All() {
		out = append(out, gloss{scope: "Mutations", terms: []string{m.Label}, text: sentence(m.Story)})
	}
	return out
}

// sentence is a story as a sentence: capitalised, with a full stop.
func sentence(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(r)) + s[n:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// mutGroupText says what each group of the catalogue is.
var mutGroupText = map[string]string{
	"YARA-X modifiers":        "Forms YARA-X writes as modifiers of a string (wide, base64, base64wide, a base64 alphabet): one pattern each, and base64 covers every alignment.",
	"Rearrange":               "The string's own bytes in another order: reversed, byte pairs or words swapped, halves swapped, UTF-16 big-endian.",
	"Substitution":            "Each letter replaced by another by a fixed table: ROT13, ROT47, Atbash, FALLCHILL's lowercase Atbash.",
	"Caesar shifts":           "Each letter moved n places along the alphabet. 24 shifts: off until you pick them, as they multiply the patterns.",
	"Byte arithmetic":         "Each byte added to, subtracted from, rotated or inverted. Off until you pick them, as they multiply the patterns.",
	"Hex & numbers":           "The string written out as hex, escapes or numbers: what a script or a config holds in place of the text.",
	"Web & escapes":           "The string percent-encoded, \\u-escaped or as HTML entities.",
	"Script obfuscation":      "The string built at run time by a script: fromCharCode, VBA Chr, PowerShell [char], split and concatenated, with carets or backticks inserted.",
	"Base-N":                  "The string in base64 variants YARA-X has no modifier for, base32, base58 and ascii85: each alignment written out.",
	"Stack strings (x86/x64)": "The string written onto the stack by code, one push or mov at a time: the hex patterns match the instructions, whatever the register or offset.",
}

// mutExplain is F1 in the picker: what it is and every word it draws.
func (a *App) mutExplain() {
	a.keys.Reset()
	a.tip = nil
	e := explainOf{name: "Mutations", about: mutAbout, scopes: []string{"Mutations"}, extra: mutGlosses()}
	a.explain = &explainBox{view: "Mutations", lines: e.lines(min(a.w-6, 96))}
}

// mutExplainAt is the hover box's text over the picker.
func (a *App) mutExplainAt(x, y int) (string, string, bool) {
	if !a.mutPick.rect.Contains(x, y) {
		return "", "", false
	}
	line := a.frameLine(y)
	if x < 0 || x >= len(line) || line[x] == ' ' {
		return "", "", false
	}
	return lookupTermIn(mutGlosses(), []string{"Mutations"}, line, x)
}

// --- drawing ---

// mutLayer draws the picker over the screen, under the header.
func (a *App) mutLayer() *layer {
	p := a.mutPick
	tk := a.tk
	w := min(132, a.w-2)
	inner := max(w-2, 20)
	x, y := (a.w-w)/2, a.headRows()+1
	h := a.h - y - 2
	if h < 12 {
		y, h = 0, a.h
	}
	h = max(h, 8)
	rows := h - 2
	// Rows: heading 1 + body + rule 1 + preview head 1 + preview + rule 1
	// + options 1 + buttons 1.
	prevRows := min(max((rows-6)/4, 1), 8)
	body := max(rows-6-prevRows, 1)
	leftW := min(max(inner*2/5, 24), inner-24)
	rightW := inner - leftW - 1
	p.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	p.hits = p.hits[:0]
	p.edX, p.edY = x+1, y+2
	p.listX, p.listY, p.listH = x+1+leftW+1, y+2, body
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }

	type seg struct {
		role theme.Role
		text string
		act  string
	}
	row := 0
	// put draws segs in a cell range of the current row.
	put := func(b *strings.Builder, x0, width int, segs ...seg) {
		col := 0
		for _, s := range segs {
			txt := ansi.Truncate(s.text, max(width-col, 0), "")
			if txt == "" {
				continue
			}
			if s.act != "" {
				p.hits = append(p.hits, mutHit{y: y + 1 + row, x0: x0 + col, x1: x0 + col + ansi.StringWidth(txt), act: s.act})
			}
			b.WriteString(tk.Render(s.role, txt))
			col += ansi.StringWidth(txt)
		}
		b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", max(width-col, 0))))
	}
	var out []string
	full := func(segs ...seg) {
		var b strings.Builder
		put(&b, x+1, inner, segs...)
		out = append(out, border("│")+b.String()+border("│"))
		row++
	}
	split := func(left string, right ...seg) {
		var b strings.Builder
		b.WriteString(left)
		b.WriteString(border("│"))
		put(&b, p.listX, rightW, right...)
		out = append(out, border("│")+b.String()+border("│"))
		row++
	}
	headRole := func(pane int) theme.Role {
		if p.pane == pane {
			return theme.TitleFocus
		}
		return theme.Title
	}

	inputs := p.lines()
	ids := p.ids()
	title := fmt.Sprintf(" Mutations · %s ", plural(len(inputs), "string"))
	top := border("┌─") + tk.Render(theme.TitleFocus, ansi.Truncate(title, inner-1, "…")) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐")

	// The headings.
	{
		var b strings.Builder
		put(&b, x+1, leftW, seg{role: headRole(mutPaneInput), text: " STRINGS"}, seg{role: theme.Dim, text: " · one a line"})
		split(b.String(), seg{role: headRole(mutPaneList), text: " MUTATIONS"},
			seg{role: theme.Dim, text: fmt.Sprintf(" · %d of %d picked  ", len(ids), len(mutate.All()))},
			seg{role: theme.Button, text: "[all]", act: "all"}, seg{role: theme.Text, text: " "},
			seg{role: theme.Button, text: "[none]", act: "none"})
	}
	// The strings and the list, side by side.
	edLines := p.ed.Render(tk, ruletext.Opts{W: leftW, H: body, Editing: p.pane == mutPaneInput})
	if len(inputs) == 0 && p.pane != mutPaneInput {
		edLines = []string{tk.Render(theme.Dim, ansi.Truncate("  (none: Tab here and type)", leftW, ""))}
	}
	if p.cur < p.top {
		p.top = p.cur
	}
	if p.cur >= p.top+body {
		p.top = p.cur - body + 1
	}
	p.top = min(max(p.top, 0), max(len(p.rows)-body, 0))
	for r := range body {
		left := ""
		if r < len(edLines) {
			left = edLines[r]
		}
		left += tk.Render(theme.Text, strings.Repeat(" ", max(leftW-ansi.StringWidth(left), 0)))
		i := p.top + r
		if i >= len(p.rows) {
			split(left)
			continue
		}
		mr := p.rows[i]
		role := theme.Text
		if i == p.cur && p.pane == mutPaneList {
			role = theme.Cursor
		} else if i == p.cur {
			role = theme.Selection
		}
		boxRole := theme.Dim
		if b := p.box(mr); b != "[ ]" {
			boxRole = theme.Tag
		}
		if mr.m == nil {
			gr := theme.Title
			if role != theme.Text {
				gr = role
			}
			split(left, seg{role: theme.Text, text: " "}, seg{role: boxRole, text: p.box(mr)}, seg{role: theme.Text, text: " "},
				seg{role: gr, text: mr.group}, seg{role: theme.Dim, text: fmt.Sprintf(" (%d)", len(p.members(mr)))})
			continue
		}
		split(left, seg{role: theme.Text, text: "   "}, seg{role: boxRole, text: p.box(mr)}, seg{role: theme.Text, text: " "},
			seg{role: role, text: mr.m.Label})
	}
	out = append(out, border("├"+strings.Repeat("─", leftW)+"┴"+strings.Repeat("─", rightW)+"┤"))
	row++

	// The preview of the cursor's row.
	what := ""
	if p.cur < len(p.rows) {
		if r := p.rows[p.cur]; r.m != nil {
			what = r.m.Label
		} else {
			what = r.group
		}
	}
	full(seg{role: theme.Title, text: " PREVIEW"}, seg{role: theme.Dim, text: " · " + what})
	pl := p.preview()
	for r := range prevRows {
		if r >= len(pl) {
			if r == 0 {
				msg := "  (no pattern: the strings are too short for it, or it leaves them as they are)"
				if len(inputs) == 0 {
					msg = "  (type a string to see its mutations)"
				}
				full(seg{role: theme.Dim, text: msg})
			} else {
				full()
			}
			continue
		}
		l := pl[r]
		if r == prevRows-1 && len(pl) > prevRows {
			full(seg{role: theme.Dim, text: fmt.Sprintf("  … %d more", len(pl)-r)})
			continue
		}
		pat := l.Pattern
		weak := ""
		if l.Weak {
			weak = " ⚠"
		}
		full(seg{role: theme.SynVariable, text: "  " + l.Ident}, seg{role: theme.Text, text: " = "},
			seg{role: theme.SynLiteral, text: ansi.Truncate(pat, max(inner/2, 12), "…")},
			seg{role: theme.LintWarning, text: weak},
			seg{role: theme.SynComment, text: "  // " + l.Comment})
	}
	out = append(out, border("├"+strings.Repeat("─", inner)+"┤"))
	row++

	// The condition, the gate and the counts.
	mark := func(pane int) string {
		if p.pane == pane {
			return " ▸ "
		}
		return "   "
	}
	pe := "[ ]"
	if p.pe {
		pe = "[x]"
	}
	counts := []seg{{role: theme.Dim, text: "counting…"}}
	if r := p.res; r != nil && r.ver == p.ed.Ver() && r.pickVer == p.pickVer {
		st := r.st
		counts = []seg{{role: theme.Text, text: views.Commas(st.Patterns) + " patterns"}}
		if st.Weak > 0 {
			counts = append(counts, seg{role: theme.Dim, text: " · "}, seg{role: theme.LintWarning, text: fmt.Sprintf("%d weak", st.Weak)})
		}
		if st.Dupes > 0 {
			counts = append(counts, seg{role: theme.Dim, text: fmt.Sprintf(" · %d shared", st.Dupes)})
		}
		if st.OverCap {
			counts = append(counts, seg{role: theme.Dim, text: " · "}, seg{role: theme.LintError, text: "over the cap of " + views.Commas(mutate.MaxPatterns)})
		}
	} else if len(inputs) == 0 {
		counts = []seg{{role: theme.Dim, text: "0 patterns"}}
	}
	opts := []seg{{role: theme.Text, text: mark(mutPaneOpts)}, {role: theme.Dim, text: "condition "},
		{role: theme.Button, text: "[" + p.cond() + "]", act: "cond"}, {role: theme.Text, text: "  "},
		{role: theme.Button, text: pe, act: "pe"}, {role: theme.Text, text: " PE files only", act: "pe"}, {role: theme.Text, text: "    "}}
	full(append(opts, counts...)...)
	addRole := theme.Button
	if ok, _ := a.canAddMutations(); !ok {
		addRole = theme.ButtonOff
	}
	full(seg{role: theme.Text, text: "   "},
		seg{role: theme.Button, text: "[ctrl+s make rule]", act: "make"}, seg{role: theme.Text, text: "  "},
		seg{role: addRole, text: "[ctrl+r add to this rule]", act: "add"}, seg{role: theme.Text, text: "  "},
		seg{role: theme.Button, text: "[esc cancel]", act: "cancel"},
		seg{role: theme.Dim, text: "   tab: next pane · space picks · F1 explains"})

	if keep := max(a.h-y-2, 1); len(out) > keep {
		out = out[:keep]
		p.hits = slices.DeleteFunc(p.hits, func(h mutHit) bool { return h.y > y+keep })
	}
	p.rect.H = len(out) + 2
	s := top + "\n" + strings.Join(out, "\n") + "\n" + border("└"+strings.Repeat("─", inner)+"┘")
	return newLayer(tk.Paint(s, theme.FillBar)).X(x).Y(y).Z(30).ID("mutations")
}
