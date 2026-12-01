package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/boiler"
	"staticbench/internal/code/hood"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
	hoodview "staticbench/internal/tui/views/hoods"
)

// String neighborhoods.
//
// The xrefs job builds every function's neighborhood right after the
// scan (hood.Build: the strings, imports, tables and data each function
// references, a strings table's entries included) and turns the data
// tables into region:table:<sha256> Evidence. The ranking reads
// the store's chaff verdicts and YARA-X/capa hits, so it runs on the UI
// goroutine, from lookups only, and is cached until one of them changes.
// g i opens the ranked list (the Fns view); Enter opens a function; g n
// puts a function's strings, imports and constants in the cart as one
// candidate set, whose constants a small job decodes; and the
// wizard says whether a draft's items come from one function.

// hoodState is a tab's neighborhoods.
type hoodState struct {
	// shown is set once the Fns view has been made the active view.
	shown  bool
	set    *hood.Set
	slices []*hood.Set
	// tables is the table Evidence from the xrefs job, applied to the
	// store when it exists (again after an engine restart resets it).
	tables  []evidence.Evidence
	applied *session.Store
	view    *hoodview.View
	rank    hoodRank
	busy    map[hoodRef]bool // cart jobs running
	// il is a .NET assembly's method list (ilState), made once.
	il *hoodview.State
}

type hoodRef struct {
	slice int
	start uint64
}

// hoodRank is the cached ranking.
type hoodRank struct {
	key    hoodRankKey
	ver    uint64
	rows   []hoodview.Row
	scores map[hoodRef]hood.Score
	total  int
	scored int // those with a score
	// groups are the ranked boilerplate functions by group and slice;
	// boiler counts those collapsed out of rows.
	groups map[string][]hoodview.Row
	boiler int
}

type hoodRankKey struct {
	set     *hood.Set
	nslices int
	evLen   int
	changes session.Changes
	built   bool
	boiler  bool // boilerplate is collapsed
	det     *boiler.Result
}

// applyHoods installs the job's neighborhoods and table evidence on t.
func (a *App) applyHoods(t *sampleTab, m xrefMsg) {
	t.hood.set, t.hood.slices = m.Hoods, m.HoodSlices
	t.hood.tables = m.Tables
	t.hood.applied = nil
	t.hood.rank = hoodRank{ver: t.hood.rank.ver}
	a.applyHoodTables(t)
	a.refreshUses(t) // a function opened before its neighborhood was built
}

// applyHoodTables feeds the table Evidence to t's store once per store
// (the region Evidence; never indexed).
func (a *App) applyHoodTables(t *sampleTab) {
	if t.ev == nil || len(t.hood.tables) == 0 || t.hood.applied == t.ev {
		return
	}
	id := t.ev.Buffer()
	t.ev.Apply(triage.CodeBatch(id, triage.SlotXrefs, triage.Rebuffer(t.hood.tables, id)))
	t.hood.applied = t.ev
}

// hoodsOf is slice's neighborhoods (-1: the thin file).
func (t *sampleTab) hoodsOf(slice int) *hood.Set {
	if slice < 0 {
		return t.hood.set
	}
	if slice < len(t.hood.slices) {
		return t.hood.slices[slice]
	}
	return nil
}

// verdict is a string object's chaff verdict from t's store: its key,
// else a string Evidence starting at its offset (strx may cut a string
// differently).
func (t *sampleTab) verdict(o *hood.Obj) hood.Verdict {
	if t.ev == nil {
		return hood.Unscored
	}
	e, ok := t.ev.Key(o.Key)
	if !ok && o.Off >= 0 {
		for _, h := range t.ev.Overlapping(o.Off, o.Off+1) {
			if h.Entry.Kind == evidence.KindString && h.Span.Offset == o.Off {
				e, ok = h.Entry, true
				break
			}
		}
	}
	switch {
	case !ok || e.Chaff == nil:
		return hood.Unscored
	case e.Noise():
		return hood.Chaff
	}
	return hood.Unseen
}

// maxRankHits bounds the rule hits the ranking places.
const maxRankHits = 1 << 16

// rankHits are the store's YARA-X and capa matches as VAs in f.
func (t *sampleTab) rankHits(f *obj.File) []hood.Hit {
	if t.ev == nil || f == nil {
		return nil
	}
	sp := f.Space()
	var out []hood.Hit
	for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindCapaRule} {
		for _, e := range t.ev.Kind(k) {
			for _, s := range e.Spans {
				if len(out) == maxRankHits {
					return out
				}
				if va, ok := sp.OffsetToVA(s.Offset); ok {
					out = append(out, hood.Hit{Key: e.Key, Name: e.Value, Capa: k == evidence.KindCapaRule, VA: va})
				}
			}
		}
	}
	// Crypto and hashing constants rank like rule hits.
	for _, e := range t.ev.Kind(evidence.KindRegion) {
		if !strings.HasPrefix(e.Key, "region:const:") {
			continue
		}
		for _, s := range e.Spans {
			if len(out) == maxRankHits {
				return out
			}
			if va, ok := sp.OffsetToVA(s.Offset); ok {
				out = append(out, hood.Hit{Key: e.Key, Name: e.Value, Const: true, VA: va})
			}
		}
	}
	return out
}

// hoodRanking is the ranked list, rebuilt only when the neighborhoods,
// the store's size or its chaff and merge counters change.
func (a *App) hoodRanking(t *sampleTab) *hoodRank {
	r := &t.hood.rank
	k := hoodRankKey{set: t.hood.set, nslices: len(t.hood.slices), built: true}
	if t.ev != nil {
		k.evLen, k.changes = t.ev.Len(), t.ev.Changes()
		k.changes.Prevalence = 0 // prevalence does not move the ranking
	}
	k.boiler = !t.det.showBoiler && t.boilerLen() > 0
	k.det = t.det.boiler
	if r.key == k {
		return r
	}
	ver := r.ver + 1
	*r = hoodRank{key: k, ver: ver, scores: map[hoodRef]hood.Score{}, groups: map[string][]hoodview.Row{}}
	collapse := !t.det.showBoiler
	type gkey struct {
		slice int
		g     string
	}
	var order []gkey
	add := func(slice int, s *hood.Set, f *obj.File) {
		if s == nil {
			return
		}
		r.total += s.Len()
		put := func(h *hood.Hood, sc hood.Score, why string) {
			src := h.Func.Source.Boundary()
			if h.Approx {
				src = "seed~"
			}
			row := hoodview.Row{
				Func:     views.FuncRef{Slice: slice, VA: h.Func.Start, Off: h.Func.Offset, Label: h.Label()},
				Boundary: src, Score: sc.Score, Rare: sc.Unseen, Plain: sc.Unscored, Chaff: sc.Chaff,
				Imports: h.Imports, Tables: h.Tables, Why: why, Hot: len(sc.APIs) > 0 || len(sc.Capa)+len(sc.Yara)+len(sc.Consts) > 0,
			}
			if slice >= 0 { // a fat Mach-O's slices list together: say whose function it is
				row.Why = strings.TrimSuffix(f.Arch+": "+row.Why, ": ")
			}
			if g := t.boilerOf(slice, h.Func.Start); g != boiler.None {
				name := g.String()
				gk := gkey{slice, name}
				if _, seen := r.groups[name+"\x00"+fmt.Sprint(slice)]; !seen {
					order = append(order, gk)
				}
				r.groups[name+"\x00"+fmt.Sprint(slice)] = append(r.groups[name+"\x00"+fmt.Sprint(slice)], row)
				if collapse {
					r.boiler++
					return
				}
				row.Why = "[" + name + "] " + row.Why
			}
			r.rows = append(r.rows, row)
		}
		ranked := make([]bool, s.Len())
		for _, sc := range s.Rank(hood.Inputs{Verdict: t.verdict, Hits: t.rankHits(f)}) {
			h := &s.Hoods[sc.Hood]
			r.scores[hoodRef{slice, h.Func.Start}] = sc
			ranked[sc.Hood] = true
			r.scored++
			put(h, sc, sc.Why())
		}
		// The list is every function: the ones nothing scored follow, by
		// address. A packed or import-less sample has only these.
		for i := range s.Hoods {
			if ranked[i] {
				continue
			}
			why := ""
			if s.Hoods[i].Thunk {
				why = hoodview.Thunk
			}
			put(&s.Hoods[i], hood.Score{Hood: i}, why)
		}
	}
	if t.file != nil && t.file.Slices != nil {
		for i, s := range t.hood.slices {
			if i < len(t.file.Slices) {
				add(i, s, t.file.Slices[i])
			}
		}
	} else {
		add(-1, t.hood.set, t.file)
	}
	if collapse {
		for _, gk := range order {
			ms := r.groups[gk.g+"\x00"+fmt.Sprint(gk.slice)]
			first := ms[0].Func
			r.rows = append(r.rows, hoodview.Row{
				Func:    views.FuncRef{Slice: gk.slice, VA: first.VA, Off: first.Off, Label: gk.g, Group: gk.g},
				Members: len(ms),
			})
		}
	}
	return r
}

// hoodViewState is the Fns view's state.
func (a *App) hoodViewState(t *sampleTab) hoodview.State {
	switch {
	case t.file != nil && t.file.Managed != nil:
		return t.ilState()
	case t.file == nil:
		return hoodview.State{Note: "no native parse: neighborhoods need the function map and xrefs"}
	case !t.xrefsDone:
		return hoodview.State{Note: "scanning… (the list fills when the xref scan lands)"}
	case t.hood.set == nil && t.hood.slices == nil:
		return hoodview.State{Note: "no neighborhoods: no function map or xrefs for this sample"}
	}
	r := a.hoodRanking(t)
	return hoodview.State{Ver: r.ver, Rows: r.rows, Total: r.total, Scored: r.scored, Chaff: a.chaffOn, Boiler: r.boiler}
}

// hoodDetail is a function's neighborhood as the Fns view lists it; for
// a collapsed boilerplate row, the functions it stands for.
func (a *App) hoodDetail(t *sampleTab, f views.FuncRef) []hoodview.Member {
	if f.Group != "" {
		var out []hoodview.Member
		for _, r := range t.hood.rank.groups[f.Group+"\x00"+fmt.Sprint(f.Slice)] {
			out = append(out, hoodview.Member{Kind: "fn", Text: fmt.Sprintf("%s  %.1f  %s", r.Func.Label, r.Score, r.Why), Role: theme.Dim})
		}
		return out
	}
	s := t.hoodsOf(f.Slice)
	h, ok := s.At(f.VA)
	if !ok {
		return nil
	}
	sc := t.hood.rank.scores[hoodRef{f.Slice, f.VA}]
	var out []hoodview.Member
	for _, n := range sc.Capa {
		out = append(out, hoodview.Member{Kind: "capa", Text: n, Tag: "hit", Role: theme.Capa})
	}
	for _, n := range sc.Yara {
		out = append(out, hoodview.Member{Kind: "yara", Text: n, Tag: "hit", Role: theme.Yara})
	}
	for _, n := range sc.Consts {
		out = append(out, hoodview.Member{Kind: "cnst", Text: n, Tag: "crypto", Role: theme.Region})
	}
	for _, u := range h.Members {
		o := &s.Objs[u.Obj]
		m := hoodview.Member{Text: o.Text, VA: o.VA, Direct: !u.Via}
		switch o.Kind {
		case hood.KString:
			m.Kind = "str"
			switch t.verdict(o) {
			case hood.Unseen:
				m.Tag, m.Role = "rare", theme.Rare
			case hood.Chaff:
				m.Tag, m.Role = "chaff", theme.Common
			default:
				m.Tag, m.Role = "unscored", theme.Dim
			}
			if u.Via {
				m.Tag += " (via table)"
			}
		case hood.KImport:
			m.Kind, m.Text = "imp", strings.TrimPrefix(o.Lib+"!"+o.Name, "!")
			if cat, ok := hood.Interesting(o.Name); ok {
				m.Tag, m.Role = cat, theme.Uncommon
			}
		case hood.KTable:
			m.Kind, m.Tag, m.Role = "tab", "region", theme.Region
		case hood.KCode:
			m.Kind, m.Role = "code", theme.Dim
		default:
			m.Kind, m.Role = "data", theme.Dim
		}
		out = append(out, m)
	}
	// Most telling first: rule hits, imports of interest, rare strings,
	// other strings, other imports, tables, chaff, code and data.
	order := func(m hoodview.Member) int {
		switch {
		case m.Kind == "capa" || m.Kind == "yara" || m.Kind == "cnst":
			return 0
		case m.Kind == "imp" && m.Tag != "":
			return 1
		case m.Kind == "str" && strings.HasPrefix(m.Tag, "rare"):
			return 2
		case m.Kind == "str" && strings.HasPrefix(m.Tag, "unscored"):
			return 3
		case m.Kind == "imp":
			return 4
		case m.Kind == "tab":
			return 5
		case m.Kind == "str":
			return 6
		}
		return 7
	}
	slices.SortStableFunc(out, func(a, b hoodview.Member) int { return order(a) - order(b) })
	return out
}

// hoodsView is the tab's Fns view, made on first use. A sample's tab has
// it among the center panel's own views from the start (newTab), so the
// function list is a tab of the Analysis page; the list is
// read when the view is drawn.
func (a *App) hoodsView(t *sampleTab) *hoodview.View {
	if t.hood.view == nil {
		t.hood.view = hoodview.New(func() hoodview.State { return a.hoodViewState(t) },
			func(f views.FuncRef) []hoodview.Member { return a.hoodDetail(t, f) })
	}
	return t.hood.view
}

// showHoods makes the Fns view the center panel's active one (adding it
// to the stack of a tab that has none of its own: a rule tab).
func (a *App) showHoods(t *sampleTab) *hoodview.View {
	p := t.panels[PanelCenter]
	if p == nil {
		return nil
	}
	p.show(a.hoodsView(t))
	t.hood.shown = true
	return t.hood.view
}

// cmdHoodList is hood.list (g i): the Functions list.
func (a *App) cmdHoodList(Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	cur, curOK := a.hoodHere(t, Args{})
	v := a.showHoods(t)
	a.focus = PanelCenter
	st := a.hoodViewState(t)
	if st.Note != "" {
		a.status = "functions: " + st.Note
		return nil
	}
	if curOK {
		v.SelectFunc(cur.slice, cur.start)
	}
	a.status = fmt.Sprintf("functions: %d, %d score · ↵ opens one · g n adds its neighborhood to the cart · s sorts",
		st.Total, st.Scored)
	return nil
}

// hoodHere is the function the neighborhood commands act on: the Fns
// row under the cursor (or the pointer), the function view's function,
// or the function holding the target view's cursor.
func (a *App) hoodHere(t *sampleTab, args Args) (hoodRef, bool) {
	if t.file == nil {
		return hoodRef{}, false
	}
	v := a.panels[a.target(args)].view()
	if fp, ok := v.(views.FuncPicker); ok {
		var f views.FuncRef
		if args.Point {
			f, ok = fp.FuncAt(views.Point{X: args.X, Y: args.Y})
		} else {
			f, ok = fp.CursorFunc()
		}
		return hoodRef{f.Slice, f.VA}, ok && f.Group == ""
	}
	if dv, ok := v.(*dis.View); ok {
		if g := dv.Function(); g != nil {
			if _, have := t.hoodsOf(t.dis.want.slice).At(g.Func.Start); have {
				return hoodRef{t.dis.want.slice, g.Func.Start}, true
			}
			if s := t.hoodsOf(t.dis.want.slice); s != nil {
				if i, in := s.Containing(g.Func.Start); in {
					return hoodRef{t.dis.want.slice, s.Hoods[i].Func.Start}, true
				}
			}
		}
	}
	loc, ok := v.(views.Locator)
	if !ok {
		return hoodRef{}, false
	}
	off, _, ok := loc.CursorSpan()
	if args.Point {
		off, _, ok = loc.SpanAt(views.Point{X: args.X, Y: args.Y})
	}
	if !ok {
		return hoodRef{}, false
	}
	_, f, slice := t.modelFor(off)
	if f == nil {
		return hoodRef{}, false
	}
	va, ok := f.Space().OffsetToVA(off)
	if !ok {
		return hoodRef{}, false
	}
	s := t.hoodsOf(slice)
	if i, in := s.Containing(va); in {
		return hoodRef{slice, s.Hoods[i].Func.Start}, true
	}
	return hoodRef{}, false
}

// hoodCartMsg carries the constants the cart job decoded.
type hoodCartMsg struct {
	ID     evidence.BufferID
	Ref    hoodRef
	Consts []hood.Const
	Err    string
}

// cmdHoodCart is hood.cart (g n): add a function's neighborhood to the
// cart as one candidate set. Its constants are decoded in a job; the
// strings and imports are lookups, added with them when it lands.
func (a *App) cmdHoodCart(args Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	if !t.xrefsDone {
		a.status = "the xref scan is still running: neighborhoods come with it"
		return nil
	}
	ref, ok := a.hoodHere(t, args)
	if !ok {
		a.status = "g n adds a function's neighborhood: open one (g F), pick one in Functions (g i), or put the cursor in its code"
		return nil
	}
	if !a.caseReady() {
		return nil
	}
	s := t.hoodsOf(ref.slice)
	h, _ := s.At(ref.start)
	if t.hood.busy == nil {
		t.hood.busy = map[hoodRef]bool{}
	}
	if t.hood.busy[ref] {
		a.status = "already adding " + h.Label() + "'s neighborhood"
		return nil
	}
	t.hood.busy[ref] = true
	f := t.file
	if ref.slice >= 0 && ref.slice < len(f.Slices) {
		f = f.Slices[ref.slice]
	}
	data, id := t.buf.Data, t.buf.ID
	fn := h.Func
	dec, sp, err := disasm.ForFile(t.file, fn.Offset)
	job := func(ctx context.Context) tea.Msg {
		msg := hoodCartMsg{ID: id, Ref: ref}
		if err != nil {
			msg.Err = err.Error()
			return msg
		}
		var cs []hood.Const
		gerr := buffer.Guard(func() {
			isAddr := func(v uint64) bool { _, st := sp.Resolve(v); return st != addr.Unmapped }
			for _, r := range append([]code.Chunk{{Start: fn.Start, End: fn.End}}, fn.Chunks...) {
				if ctx.Err() != nil { // the tab closed (ADR 0001)
					return
				}
				off, ok := f.Space().VAToOffset(r.Start)
				n := int64(min(r.End-r.Start, hood.MaxConstScan)) //nolint:gosec // capped
				if !ok || off < 0 || off+n > int64(len(data)) {
					continue
				}
				for _, c := range hood.Constants(dec, data[off:off+n], r.Start, isAddr) {
					c.Off += int(off)
					cs = append(cs, c)
				}
				if len(cs) >= hood.MaxConsts {
					cs = cs[:hood.MaxConsts]
					break
				}
			}
		})
		if gerr != nil {
			msg.Err = gerr.Error()
		}
		msg.Consts = cs
		return msg
	}
	a.status = "adding " + h.Label() + "'s neighborhood to the cart…"
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "hood-cart", func(jctx context.Context, publish func(tea.Msg)) error {
			if m := job(jctx); jctx.Err() == nil {
				publish(m)
			}
			return jctx.Err()
		})
		return nil
	}
	ctx := ctxOf(t)
	return func() tea.Msg { return job(ctx) }
}

// Neighborhood → cart caps: the strings and imports a set takes.
const (
	maxHoodStrings = 16
	maxHoodImports = 8
)

// applyHoodCart puts the neighborhood in the cart: a cart item per string
// (rare first; goodware chaff left out), per import (as a module
// condition) and per constant (as hex), all with the same Hood, reusing
// cart items that already name the same key or bytes.
func (a *App) applyHoodCart(m hoodCartMsg) {
	t := a.tabOf(m.ID)
	if t == nil {
		return
	}
	delete(t.hood.busy, m.Ref)
	s := t.hoodsOf(m.Ref.slice)
	h, ok := s.At(m.Ref.start)
	if !ok || t.cs.kase == nil {
		return
	}
	tag := fmt.Sprintf("fn %s @%#x", h.Label(), h.Func.Start)
	type cand struct {
		key  string
		span *evidence.Span
		rank int
	}
	var strs, imps []cand
	chaff, noKey := 0, 0
	for _, u := range h.Members {
		o := &s.Objs[u.Obj]
		switch o.Kind {
		case hood.KString:
			v := t.verdict(o)
			if v == hood.Chaff {
				chaff++
				continue
			}
			c := cand{rank: 1}
			if v == hood.Unseen {
				c.rank = 0
			}
			if o.Off >= 0 && o.Len > 0 {
				c.span = &evidence.Span{BufferID: t.buf.ID, Offset: o.Off, Length: int64(o.Len), Label: "str"} //nolint:gosec // in the file
			}
			if t.hasKey(o.Key) {
				c.key = o.Key
			} else if e := t.stringAtOff(o.Off); e != "" {
				c.key = e
			}
			if c.key == "" && c.span == nil {
				continue
			}
			strs = append(strs, c)
		case hood.KImport:
			if o.Key == "" {
				noKey++
				continue
			}
			c := cand{key: o.Key, rank: 1}
			if _, ok := hood.Interesting(o.Name); ok {
				c.rank = 0
			}
			imps = append(imps, c)
		}
	}
	byRank := func(a, b cand) int { return a.rank - b.rank }
	slices.SortStableFunc(strs, byRank)
	slices.SortStableFunc(imps, byRank)
	cutS, cutI := max(len(strs)-maxHoodStrings, 0), max(len(imps)-maxHoodImports, 0)
	strs, imps = strs[:min(len(strs), maxHoodStrings)], imps[:min(len(imps), maxHoodImports)]
	var consts []cand
	for _, c := range m.Consts {
		consts = append(consts, cand{span: &evidence.Span{BufferID: t.buf.ID, Offset: int64(c.Off), Length: int64(c.Size), Label: fmt.Sprintf("const %#x", c.Value)}})
	}
	added, reused := 0, 0
	var ids []evidence.CartID
	for _, c := range slices.Concat(strs, imps, consts) {
		id, isNew := a.hoodItem(t, c.key, c.span, tag)
		if isNew {
			added++
		} else {
			reused++
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		a.status = h.Label() + "'s neighborhood has nothing to add: no strings, imports or constants"
		if chaff > 0 {
			a.status += fmt.Sprintf(" (%s left out as goodware chaff)", plural(chaff, "string"))
		}
		return
	}
	a.caseChanged(t)
	var left []string
	if chaff > 0 {
		left = append(left, plural(chaff, "goodware string"))
	}
	if cutS+cutI > 0 {
		left = append(left, fmt.Sprintf("%d over the cap", cutS+cutI))
	}
	if noKey > 0 {
		left = append(left, plural(noKey, "import")+" with no module field")
	}
	if m.Err != "" {
		left = append(left, "constants: "+m.Err)
	}
	what := fmt.Sprintf("%s, %s, %s", plural(len(strs), "string"), plural(len(imps), "import"), plural(len(consts), "constant"))
	a.status = fmt.Sprintf("%s's neighborhood is in the cart as one set (%s; %d new, %d already in it)", h.Label(), what, added, reused)
	if len(left) > 0 {
		a.status += "; left out: " + strings.Join(left, ", ")
	}
	a.status += " · C lists it · W opens the wizard"
	if t == a.sampleTab && t.hood.view != nil {
		t.hood.view.SelectFunc(m.Ref.slice, m.Ref.start)
	}
}

// hasKey: t's store holds key.
func (t *sampleTab) hasKey(key string) bool {
	if t.ev == nil {
		return false
	}
	_, ok := t.ev.Key(key)
	return ok
}

// stringAtOff is the key of a string Evidence starting at off.
func (t *sampleTab) stringAtOff(off int64) string {
	if t.ev == nil || off < 0 {
		return ""
	}
	for _, h := range t.ev.Overlapping(off, off+1) {
		if h.Entry.Kind == evidence.KindString && h.Span.Offset == off {
			return h.Entry.Key
		}
	}
	return ""
}

// hoodItem is the cart item for key (or span) in neighborhood tag: an
// existing cart item with the same key, or the same plain bytes, joins the
// set; otherwise a new cart item.
func (a *App) hoodItem(t *sampleTab, key string, span *evidence.Span, tag string) (evidence.CartID, bool) {
	c := t.cs.kase
	for i := range c.Items {
		f := &c.Items[i]
		same := key != "" && f.Key == key
		plainBytes := f.Key == "" || evidence.IsSelectionKey(f.Key) // the cart hashes a span item's region:sel key
		if key == "" && plainBytes && f.Mask == "" && f.Span != nil && span != nil && f.Span.Offset == span.Offset && f.Span.Length == span.Length {
			same = true
		}
		if !same {
			continue
		}
		if f.Hood == "" {
			f.Hood = tag
		}
		return f.ID, false
	}
	nf := evidence.CartItem{Key: key, Span: span, Hood: tag}
	if key != "" && !strings.HasPrefix(key, "string:") {
		nf.Span = nil // an import is a module condition: no bytes
	}
	f := c.Add(nf, a.now())
	return f.ID, true
}

// --- the wizard hint ---

// hoodHint is the wizard's one-function line for the draft's items in
// use, and whether it warns. Cached by the rendering it reads.
func (a *App) hoodHint(t *sampleTab) (string, bool) {
	w := &t.wiz
	if w.draft == nil || w.rver == 0 {
		return "", false
	}
	s := t.hood.set
	if s == nil || t.file == nil || t.file.Slices != nil {
		return "", false // fat files: items can come from any slice
	}
	if w.hoodFor.rver == w.rver && w.hoodFor.set == s {
		return w.hoodHint, w.hoodWeak
	}
	sp := t.file.Space()
	var locs []hood.Loc
	for _, e := range w.r.Entries {
		if !e.Used() {
			continue
		}
		l := hood.Loc{Key: e.Item.Key}
		if e.Item.Span != nil {
			if va, ok := sp.OffsetToVA(e.Item.Span.Offset); ok {
				l.VA, l.HasVA = va, true
			}
		}
		locs = append(locs, l)
	}
	c := s.Cohesion(locs)
	w.hoodFor = hoodHintKey{rver: w.rver, set: s}
	w.hoodHint, w.hoodWeak = c.Text(s), c.Weak()
	return w.hoodHint, w.hoodWeak
}

type hoodHintKey struct {
	rver uint64
	set  *hood.Set
}

// --- commands and menus ---

// hasHoods: the tab has neighborhoods (menus).
func hasHoods(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && (a.hood.set != nil || a.hood.slices != nil)
}

// hoodHereApplies: the target names a function with a neighborhood
// (menus).
func hoodHereApplies(a *App, id layout.ID) bool {
	if !hasHoods(a, id) {
		return false
	}
	_, ok := a.hoodHere(a.sampleTab, Args{Panel: id})
	return ok
}

func hoodCommands() []Command {
	return []Command{
		{
			ID: "hood.list", Title: "Interesting functions",
			Bindings: []Binding{{Keys: []string{"g i"}, Title: "Interesting functions: rank every function's neighborhood (rare strings, imports of interest, rule hits)"}},
			Run:      (*App).cmdHoodList,
		},
		{
			ID: "hood.cart", Title: "Add neighborhood to cart",
			Bindings: []Binding{{Keys: []string{"g n"}, Short: "Add neighborhood to cart", Title: "Add the function's neighborhood (strings, imports, constants) to the cart as one set"}},
			Run:      (*App).cmdHoodCart,
		},
	}
}
