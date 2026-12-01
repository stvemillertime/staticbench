package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
)

// selection is the evidence the Inspector shows and Tab steps through.
type selection struct {
	key   string
	match int // current match, -1 before the first Tab or jump
	// row is the selected row's own text when it is no evidence (a
	// Structure part); key is "" then.
	row *views.RowText

	// The match list, cached until the entry changes shape (a merge adds
	// spans or children, or a reset replaces the entry).
	entry   *session.Entry
	nspans  int
	nkids   int
	matches []inspect.Match

	// str is the selected string's Entry, kept while the store has not
	// touched a string or reset since (a string's Entry is made for each
	// lookup, and every frame looks it up).
	str      *session.Entry
	strStore *session.Store
	strAt    int // the store's Touched length and resets when made
	strReset int
}

// Messages of the evidence UI.
type (
	// genTickMsg asks for an index generation poll.
	genTickMsg struct{}
	// generationMsg is DB.LatestGeneration's answer.
	generationMsg struct {
		Gen int64
		Err error
	}
)

// generationLookup is an optional index query the shell uses when
// Engines.Lookup has it (*index.DB does).
type generationLookup interface {
	LatestGeneration(ctx context.Context) (int64, error)
}

// GenerationPoll is how often the open sample checks whether index.db's
// generation moved (a CLI analyze or reindex in another process); when it
// does, every indexed key is re-resolved.
const GenerationPoll = 5 * time.Second

// queryTimeout bounds one index query made for the UI.
const queryTimeout = 5 * time.Second

// --- selection ---

// selEntry is the selected evidence, nil when nothing is selected or the
// store no longer has the key.
func (t *sampleTab) selEntry() *session.Entry {
	if t.ev == nil || t.sel.key == "" {
		return nil
	}
	if !strings.HasPrefix(t.sel.key, "string:") {
		e, _ := t.ev.Key(t.sel.key)
		return e
	}
	sl := &t.sel
	n, r := len(t.ev.Touched()), t.ev.Changes().Resets
	if sl.str != nil && sl.str.Key == sl.key && sl.strStore == t.ev && sl.strAt == n && sl.strReset == r {
		return sl.str
	}
	e, _ := t.ev.Key(sl.key)
	sl.str, sl.strStore, sl.strAt, sl.strReset = e, t.ev, n, r
	return e
}

// selMatches is the selected evidence's match list.
func (t *sampleTab) selMatches() []inspect.Match {
	e := t.selEntry()
	if e == nil {
		t.sel.entry, t.sel.matches = nil, nil
		return nil
	}
	if e != t.sel.entry || len(e.Spans) != t.sel.nspans || len(e.Children) != t.sel.nkids {
		t.sel.entry, t.sel.nspans, t.sel.nkids = e, len(e.Spans), len(e.Children)
		t.sel.matches = inspect.Matches(&e.Evidence, t.ev.Buffer(), t.ev.Size())
		if t.sel.match >= len(t.sel.matches) {
			t.sel.match = -1
		}
	}
	return t.sel.matches
}

// selectKey makes key the selected evidence (the Inspector shows it). It
// does not move the hex view.
func (t *sampleTab) selectKey(key string) {
	if key == t.sel.key {
		return
	}
	t.sel = selection{key: key, match: -1}
}

// followCursor selects the evidence under panel id's cursor, after a
// command moved it.
func (a *App) followCursor(id layout.ID) {
	p := a.panels[id]
	if p == nil {
		return
	}
	if v, ok := p.view().(views.Inspectable); ok {
		if k, ok := v.InspectKey(); ok {
			a.selectKey(k)
			return
		}
	}
	if v, ok := p.view().(views.RowInspector); ok {
		if r, ok := v.InspectRow(); ok {
			a.selectRow(r)
		}
	}
}

// selectRow makes a row that is no evidence the Inspector's subject: its
// whole text. The same row again keeps the selection as it is.
func (t *sampleTab) selectRow(r views.RowText) {
	if o := t.sel.row; o != nil && o.Title == r.Title && slices.Equal(o.Fields, r.Fields) {
		return
	}
	t.sel = selection{match: -1, row: &r}
}

// jumpEvidence selects key and shows its first match in hex, with its
// spans highlighted in its kind's role.
func (a *App) jumpEvidence(key string) {
	a.selectKey(key)
	if len(a.selMatches()) == 0 {
		if e := a.selEntry(); e != nil {
			a.status = fmt.Sprintf("%s: file-level evidence, no bytes to show", e.Value)
		}
		return
	}
	// A string a deobfuscation built: the match over the instructions
	// that build it, not the first by offset.
	i, note := 0, ""
	if e := a.selEntry(); e != nil && e.Kind == evidence.KindString {
		if sp, known, ok := e.BuildSpan(); ok {
			if j := slices.IndexFunc(a.selMatches(), func(m inspect.Match) bool { return m.Span == sp }); j >= 0 {
				i = j
			}
			if !known {
				note = views.BuildUnknown
			}
		}
	}
	a.gotoMatch(i)
	if note != "" {
		a.status += " · " + note
	}
}

// gotoMatch moves to match i of the selected evidence: the hex cursor goes
// to its first byte (no byte selection: the evidence role highlights it).
func (a *App) gotoMatch(i int) {
	ms := a.selMatches()
	if i < 0 || i >= len(ms) {
		return
	}
	a.sel.match = i
	m := ms[i]
	a.jumpHex(m.Span.Offset, 1)
	a.status = fmt.Sprintf("match %s/%s @%#x %s", views.Commas(i+1), views.Commas(len(ms)), m.Span.Offset, m.Label)
}

// cmdMatch steps through the selected evidence's matches (Tab,
// Shift-Tab), or goes to the clicked Inspector match.
func (a *App) cmdMatch(args Args) tea.Cmd {
	if onRules(a, a.target(args)) && !args.Cursor && !args.Point {
		return a.cmdRulesFocus(args) // Tab on the Rules page: its next part
	}
	if args.Point || args.Cursor {
		if v, ok := viewOf[views.MatchPicker](a, args); ok {
			var i int
			var hit bool
			if args.Point {
				i, hit = v.MatchAt(views.Point{X: args.X, Y: args.Y})
			} else {
				i, hit = v.CursorMatch()
			}
			if hit {
				a.gotoMatch(i)
			}
		}
		return nil
	}
	e := a.selEntry()
	if e == nil {
		a.status = "no evidence selected (n / N)"
		return nil
	}
	ms := a.selMatches()
	if len(ms) == 0 {
		a.status = fmt.Sprintf("%s: file-level evidence, no bytes to show", e.Value)
		return nil
	}
	step := args.Step
	if step == 0 {
		step = 1
	}
	i := a.sel.match
	if i < 0 && step < 0 {
		i = 0
	}
	a.gotoMatch(((i+step)%len(ms) + len(ms)) % len(ms))
	return nil
}

// cmdEvidenceSection puts the Evidence panel's cursor on the next or
// previous section's heading (] h, [ h).
func (a *App) cmdEvidenceSection(args Args) tea.Cmd {
	if a.evPanel == nil {
		a.status = "no sample open"
		return nil
	}
	title, ok := a.evPanel.SectionStep(args.Step)
	if !ok {
		a.status = "no evidence yet"
		return nil
	}
	a.status = title + " · space folds it"
	return nil
}

// cmdEvidenceFoldAll folds every Evidence section, or unfolds them all
// when they are folded (g -).
func (a *App) cmdEvidenceFoldAll(Args) tea.Cmd {
	if a.evPanel == nil {
		a.status = "no sample open"
		return nil
	}
	if a.evPanel.FoldAll() {
		a.status = "every section folded · g - unfolds them"
	} else {
		a.status = "every section unfolded"
	}
	return nil
}

// cmdEvidenceStep selects the next or previous evidence in the Evidence
// panel's order and jumps to its first match (n, N).
func (a *App) cmdEvidenceStep(args Args) tea.Cmd {
	if a.evPanel == nil {
		a.status = "no sample open"
		return nil
	}
	key, ok := a.evPanel.Step(args.Step)
	if !ok {
		a.status = "no evidence yet"
		return nil
	}
	a.jumpEvidence(key)
	return nil
}

// inspectState is what the Inspector shows.
func (t *sampleTab) inspectState() inspect.State {
	s := inspect.State{Cur: -1, Prevalence: t.prevOn, Chaff: t.chaffOn}
	e := t.selEntry()
	if e == nil {
		s.Row = t.sel.row
		return s
	}
	s.Entry, s.Matches, s.Cur = e, t.selMatches(), t.sel.match
	return s
}

// markHex paints the visible bytes: other rules' pattern matches
// underlined, then the selected evidence's spans in its kind's role.
func (t *sampleTab) markHex(start, end int64, paint func(off, end int64, role theme.Role)) {
	// A diff's changed ranges are painted last: while they are shown (d
	// hides them) they are what the analyst is reading, over a section
	// or a match that happens to be selected.
	defer t.markDiff(start, end, paint)
	if t.ev == nil {
		return
	}
	hits := t.ev.Overlapping(start, end)
	sel := t.sel.key
	for _, h := range hits {
		k := h.Entry.Kind
		if h.Entry.Key != sel && (k == evidence.KindYaraRule || k == evidence.KindCapaRule) {
			paint(h.Span.Offset, h.Span.End(), theme.Mark)
		}
	}
	// Carted spans in this sample ("carted span"),
	// under the selected evidence.
	if c := t.cs.kase; c != nil {
		for i := range c.Items {
			if sp := c.Items[i].Span; sp != nil && sp.BufferID == t.buf.ID && sp.Length > 0 && sp.Offset < end && sp.End() > start {
				paint(sp.Offset, sp.End(), theme.Flag)
			}
		}
	}
	if sel == "" {
		return
	}
	for _, h := range hits {
		if h.Entry.Key == sel {
			paint(h.Span.Offset, h.Span.End(), views.KindRole(h.Entry.Kind))
		}
	}
}

// --- generation poll ---

// genTick schedules the next generation poll, when the index can be
// asked.
func (a *App) genTick() tea.Cmd {
	if a.eng == nil || a.eng.generations == nil {
		return nil
	}
	return tea.Tick(GenerationPoll, func(time.Time) tea.Msg { return genTickMsg{} })
}

// pollGeneration asks the index for its latest generation off the UI
// goroutine, and schedules the next tick.
func (a *App) pollGeneration() tea.Cmd {
	rt := a.eng
	if rt == nil || rt.generations == nil {
		return nil
	}
	db, ctx := rt.generations, rt.ctx
	return tea.Batch(func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		g, err := db.LatestGeneration(ctx)
		return generationMsg{Gen: g, Err: err}
	}, a.genTick())
}

// applyGeneration re-resolves every indexed key in the store when the
// index generation moved since the sample's prevalence was resolved
// ("Resolver and memo").
func (a *App) applyGeneration(m generationMsg) {
	if m.Err != nil || m.Gen == a.gen {
		return
	}
	a.gen = m.Gen
	a.refreshPivots()
	rt := a.eng
	for _, t := range a.allTabs() {
		if rt == nil || rt.resolver == nil || t.ev == nil {
			continue
		}
		if keys := t.ev.Reask(); len(keys) > 0 {
			rt.resolver.Request(keys)
			a.status = fmt.Sprintf("index generation %d: refreshing prevalence", m.Gen)
		}
	}
}
