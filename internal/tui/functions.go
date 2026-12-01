package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/addr"
	"staticbench/internal/code"
	"staticbench/internal/code/descent"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
	"staticbench/internal/deadline"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
	"staticbench/internal/tui/views/inspect"
)

// The function view.
//
// g F, "Disassemble function" (bytes, evidence, string, match, Structure
// node and instruction menus) or the palette takes the hit under the
// target view's cursor (a YARA-X match in the Inspector, the selected
// evidence's current match, a string occurrence, the hex selection, the
// instruction under the Dis cursor), finds the function that holds it and
// shows only that function in the Dis tab, with the hit drawn in its
// evidence role. fn: in the palette's goto opens a function by name or
// sub_<va>. Recursive descent is a bus job at interactive priority; the
// view only draws the result, and the tab caches each function's graph,
// so a second hit in the same function needs no job.
//
// Every function view is a history entry: the function, the instruction
// under the cursor and the hit. Following a branch (g b, a click on its
// target) is a jump too, so Ctrl-O comes back from a callee.

// fnMsg carries one function after recursive descent.
type fnMsg struct {
	ID     evidence.BufferID
	Seq    int
	Slice  int // the fat slice the code is in, or -1
	Result *descent.Result
	Model  *code.Model // a map the job built because the tab had none yet
	Xrefs  *xrefMsg    // and the xrefs job's result over it (thin files)
	Cur    uint64      // the VA to put the cursor on
	Hit    dis.Hit
	Err    error
}

// disLoc is the Dis view's part of a history location: the function
// shown (its start), the instruction under the cursor and the hit. A
// linear listing records nothing.
type disLoc struct {
	fn    uint64
	slice int
	cur   uint64
	hit   dis.Hit
}

// fnRequest is a function the view should show.
type fnRequest struct {
	off   int64  // a file offset in the code (picks the fat slice)
	va    uint64 // the address asked about
	start bool   // va is the function's start (fn:, a call target): no walk-back
	cur   uint64 // where the cursor goes
	hit   dis.Hit
}

// modelFor is the function map and parse for the code at file offset off:
// a fat Mach-O's slice has its own.
func (t *sampleTab) modelFor(off int64) (*code.Model, *obj.File, int) {
	if t.file == nil {
		return nil, nil, -1
	}
	if t.file.Slices == nil {
		return t.code, t.file, -1
	}
	for i, sl := range t.file.Slices {
		if _, ok := sl.SectionAt(off); ok {
			var m *code.Model
			if i < len(t.codeSlices) {
				m = t.codeSlices[i]
			}
			return m, sl, i
		}
	}
	return nil, nil, -1
}

// graphs is the graph cache for slice (or the thin file, -1): the
// function map's own when there is one, so blocks and edges live in the
// code model.
func (t *sampleTab) graphs(slice int) *code.Graphs {
	if m := t.modelOf(slice); m != nil {
		return &m.Graphs
	}
	if t.dis.graphs == nil {
		t.dis.graphs = map[int]*code.Graphs{}
	}
	g := t.dis.graphs[slice]
	if g == nil {
		g = &code.Graphs{}
		t.dis.graphs[slice] = g
	}
	return g
}

// modelOf is the function map of slice (-1: the thin file).
func (t *sampleTab) modelOf(slice int) *code.Model {
	if slice < 0 {
		return t.code
	}
	if slice < len(t.codeSlices) {
		return t.codeSlices[slice]
	}
	return nil
}

// cmdDisFunc is dis.func: disassemble the function holding the hit under
// the target view's cursor (or the pointer).
func (a *App) cmdDisFunc(args Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "open a file to disassemble"
		return nil
	}
	if t.file == nil {
		a.status = "no architecture: the native parse is not in yet, or there is none"
		if !t.structView.Ready() {
			a.status = "still parsing; try again in a moment"
		}
		return nil
	}
	off, n, key, ok := a.hitUnder(args)
	if !ok {
		a.status = "no hit under the cursor: select a match, a string or bytes"
		return nil
	}
	req, err := a.hitRequest(t, off, n, key)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	if _, f, _ := t.modelFor(off); f != nil && t.xrefsDone {
		if _, isCode := funcmap.ExecSpan(f, off); !isCode {
			return a.dataHit(t, off, n, req.va, f) // a string in .rdata: its referencing functions
		}
	}
	return a.openFunction(t, req)
}

// hitUnder is the span dis.func works on, and the evidence key it
// belongs to ("" for plain bytes).
func (a *App) hitUnder(args Args) (off, n int64, key string, ok bool) {
	p := a.panels[a.target(args)]
	v := p.view()
	pt := views.Point{X: args.X, Y: args.Y}
	if mp, isMP := v.(views.MatchPicker); isMP { // an Inspector match row
		var i int
		var hit bool
		if args.Point {
			i, hit = mp.MatchAt(pt)
		} else {
			i, hit = mp.CursorMatch()
		}
		if ms := a.selMatches(); hit && i < len(ms) {
			a.sel.match = i
			return ms[i].Span.Offset, ms[i].Span.Length, a.sel.key, true
		}
	}
	if loc, isLoc := v.(views.Locator); isLoc { // hex, strings, Structure, Dis
		if args.Point {
			off, n, ok = loc.SpanAt(pt)
		} else {
			off, n, ok = loc.CursorSpan()
		}
		if ok {
			if ik, isIns := v.(views.Inspectable); isIns {
				key, _ = ik.InspectKey()
			}
			if _, isDis := v.(*dis.View); !isDis && key == "" {
				key = a.selKeyCovering(off)
			}
			return off, max(n, 1), key, true
		}
	}
	if ec, isEC := v.(views.EvidenceCursor); isEC { // the Evidence panel: its current or first match
		if nav, isNav := v.(views.Navigator); isNav && args.Point && !nav.MoveTo(pt) {
			return 0, 0, "", false
		}
		if k, has := ec.CursorKey(); has {
			a.selectKey(k)
		}
	}
	ms := a.selMatches()
	if len(ms) == 0 {
		return 0, 0, "", false
	}
	i := max(a.sel.match, 0)
	a.sel.match = i
	return ms[i].Span.Offset, ms[i].Span.Length, a.sel.key, true
}

// selKeyCovering is the selected evidence's key when one of its matches
// covers off.
func (a *App) selKeyCovering(off int64) string {
	for _, m := range a.selMatches() {
		if off >= m.Span.Offset && off < m.Span.Offset+max(m.Span.Length, 1) {
			return a.sel.key
		}
	}
	return ""
}

// hitRequest resolves a hit span to the function request: its VA, and
// the role and label it is drawn with.
func (a *App) hitRequest(t *sampleTab, off, n int64, key string) (fnRequest, error) {
	if off < 0 || off >= t.buf.Size {
		return fnRequest{}, fmt.Errorf("offset %#x is past the end of the file", off)
	}
	_, sp, err := disasm.ForFile(t.file, off)
	if err != nil {
		return fnRequest{}, err
	}
	va, ok := sp.OffsetToVA(off)
	if !ok {
		return fnRequest{}, fmt.Errorf("@%#x is not loaded (a header or an overlay): no function holds it", off)
	}
	h := dis.Hit{Off: off, Len: max(n, 1), Role: theme.Selection, Label: fmt.Sprintf("@%#x", off)}
	if key != "" && t.ev != nil {
		if e, ok := t.ev.Key(key); ok {
			h.Role = views.KindRole(e.Kind)
			h.Label = key
			if e.Kind == evidence.KindString {
				h.Label = evidenceCrumb(e)
			}
			for _, m := range t.selMatchesFor(key) {
				if m.Span.Offset == off && m.Label != "" && m.Label != e.Value {
					h.Label += " " + m.Label
					break
				}
			}
		}
	}
	return fnRequest{off: off, va: va, cur: va, hit: h}, nil
}

// selMatchesFor is key's match list when key is the selected evidence.
func (t *sampleTab) selMatchesFor(key string) []inspect.Match {
	if key != t.sel.key {
		return nil
	}
	return t.selMatches()
}

// openFunction shows the function req asks for: from the cache when a
// graph there holds the address, else through a descent job.
func (a *App) openFunction(t *sampleTab, req fnRequest) tea.Cmd {
	m, f, slice := t.modelFor(req.off)
	if f == nil {
		a.status = fmt.Sprintf("@%#x is not in a fat slice", req.off)
		return nil
	}
	d, sp, err := disasm.ForFile(t.file, req.off)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	gs := t.graphs(slice)
	t.dis.seq++
	seq := t.dis.seq
	t.dis.want = disLoc{fn: req.va, slice: slice, cur: req.cur, hit: req.hit}
	t.dis.landed = false
	v := a.showDis(t)
	a.focus = PanelCenter
	if g, ok := gs.At(req.va); ok && (!req.start || g.Func.Start == req.va) {
		if c, ok := t.dis.cached[cacheKey{slice, g.Func.Start}]; ok {
			a.applyFunc(fnMsg{ID: t.buf.ID, Seq: seq, Slice: slice, Result: c, Cur: req.cur, Hit: req.hit})
			return nil
		}
	}
	v.SetPending(fmt.Sprintf("descending %s from %#x…", d.Arch(), req.va))
	a.status = fmt.Sprintf("finding the function at %#x", req.va)
	data := t.buf.Data // captured here: the job never touches the tab
	in := descent.Input{Data: data, File: f, Space: sp, Dec: d, Model: m}
	id, start := t.buf.ID, req.start
	needMap := m == nil && t.codeErr == nil
	job := func(ctx context.Context) fnMsg {
		// The sample's deadline ends a descent a hostile file made long in
		// an error the view shows.
		sctx, cancel := deadline.Sample(ctx, 0)
		defer cancel()
		msg := fnMsg{ID: id, Seq: seq, Slice: slice, Cur: req.cur, Hit: req.hit}
		if needMap { // no bus (tests), or the funcmap job has not landed: build it here
			if bm, err := funcmap.Build(sctx, data, f); err == nil {
				in.Model, msg.Model = bm, bm
				if slice < 0 {
					x := scanXrefs(sctx, funcMapMsg{ID: id, FuncMaps: triage.FuncMaps{Model: bm}}, data, f)
					msg.Xrefs = &x
				}
			}
		}
		if msg.Err = ctx.Err(); msg.Err != nil { // the tab closed (ADR 0001)
			return msg
		}
		if start {
			msg.Result, msg.Err = descent.At(sctx, in, req.va)
		} else {
			msg.Result, msg.Err = descent.Containing(sctx, in, req.va)
		}
		msg.Err = deadline.Over(ctx, sctx, msg.Err)
		return msg
	}
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "descent", func(jctx context.Context, publish func(tea.Msg)) error {
			if m := job(jctx); jctx.Err() == nil {
				publish(m)
			}
			return nil
		})
		return nil
	}
	ctx := ctxOf(t)
	return func() tea.Msg { return job(ctx) }
}

// cacheKey names a cached descent result.
type cacheKey struct {
	slice int
	start uint64
}

// applyFunc installs a function in its tab's Dis view.
func (a *App) applyFunc(m fnMsg) {
	t := a.tabOf(m.ID)
	if t == nil || t.dis.view == nil || m.Seq != t.dis.seq {
		return
	}
	if m.Model != nil {
		if m.Slice < 0 && t.code == nil {
			t.code = m.Model
		} else if m.Slice >= 0 {
			for len(t.codeSlices) <= m.Slice {
				t.codeSlices = append(t.codeSlices, nil)
			}
			if t.codeSlices[m.Slice] == nil {
				t.codeSlices[m.Slice] = m.Model
			}
		}
	}
	if m.Xrefs != nil && m.Xrefs.Index != nil && m.Slice < 0 && !t.xrefsDone {
		a.applyXrefs(*m.Xrefs)
	}
	if m.Err != nil {
		msg := "no function: " + m.Err.Error()
		if errors.Is(m.Err, descent.ErrNotCode) {
			msg += " (its referencing functions are listed once the xref scan lands)"
		}
		t.dis.view.SetError(msg)
		if t == a.sampleTab {
			a.status = msg
		}
		return
	}
	r := m.Result
	g := r.Graph
	t.graphs(m.Slice).Add(g)
	if t.dis.cached == nil {
		t.dis.cached = map[cacheKey]*descent.Result{}
	}
	t.dis.cached[cacheKey{m.Slice, g.Func.Start}] = r
	t.dis.view.SetFunction(&r.Listing, g, m.Cur, m.Hit, r.Note)
	t.dis.view.SetUses(a.funcUses(t, m.Slice, g.Func.Start, &r.Listing))
	t.dis.landed = true
	t.dis.want = disLoc{fn: g.Func.Start, slice: m.Slice, cur: m.Cur, hit: m.Hit}
	if t == a.sampleTab {
		s := fmt.Sprintf("fn %s (%s): %d blocks, %d instructions", g.Func.Label(), g.Func.Source.Boundary(), len(g.Blocks), g.Insts)
		if r.Note != "" {
			s += " · " + r.Note
		}
		a.status = s + stringsLine(t.dis.view)
	}
}

// disLocOf is the Dis view's history location when it is t's active
// center view and shows a function (or is about to).
func (t *sampleTab) disLocOf() disLoc {
	v := t.dis.view
	if v == nil {
		return disLoc{}
	}
	if p := t.panels[PanelCenter]; p == nil || p.view() != views.View(v) {
		return disLoc{}
	}
	if !t.dis.landed {
		return t.dis.want
	}
	g := v.Function()
	if g == nil {
		return disLoc{}
	}
	l := disLoc{fn: g.Func.Start, slice: t.dis.want.slice, hit: v.HitSpan()}
	if ln, ok := v.Cursor(); ok {
		l.cur = ln.Addr
	}
	return l
}

// restoreDis puts the Dis view back at l: the cursor when the function is
// already shown, else the function again (from the cache, or a job).
func (a *App) restoreDis(l disLoc) tea.Cmd {
	t := a.sampleTab
	if l.fn == 0 || t.buf == nil {
		return nil
	}
	v := a.showDis(t)
	if g := v.Function(); g != nil && g.Func.Start == l.fn && t.dis.landed {
		v.SeekWithin(l.cur)
		return nil
	}
	off := l.hit.Off
	if l.hit.Len == 0 {
		off = -1
	}
	// Find the file offset of the function start in its slice.
	f := t.file
	if l.slice >= 0 && f != nil && l.slice < len(f.Slices) {
		f = f.Slices[l.slice]
	}
	if f != nil {
		if o, ok := f.Space().VAToOffset(l.fn); ok {
			off = o
		}
	}
	if off < 0 {
		return nil
	}
	return a.openFunction(t, fnRequest{off: off, va: l.fn, start: true, cur: l.cur, hit: l.hit})
}

// followInFunction is dis.follow in a function view: a target inside the
// function moves the cursor; anything else opens the function there.
func (a *App) followInFunction(v *dis.View, target uint64) tea.Cmd {
	if v.Seek(target) {
		a.status = fmt.Sprintf("→ %#x", target)
		return nil
	}
	t := a.sampleTab
	ln, ok := v.Cursor()
	if !ok {
		return nil
	}
	_, sp, err := disasm.ForFile(t.file, ln.Off)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	off, ok := sp.VAToOffset(target)
	if !ok {
		a.status = fmt.Sprintf("target %#x is not in the file", target)
		return nil
	}
	return a.openFunction(t, fnRequest{off: off, va: target, start: true, cur: target})
}

// funcCommands are the function view's commands.
func funcCommands() []Command {
	return []Command{{
		ID: "dis.func", Title: "Disassemble function",
		Bindings: []Binding{{Keys: []string{"g F"}, Title: "Disassemble function: the one holding the match, string, bytes or instruction under the cursor (Dis tab)"}},
		Run:      (*App).cmdDisFunc, Jump: true,
	}}
}

// fnItem is a palette entry that opens the function at va (file offset
// off) in the function view.
func fnItem(title string, va uint64, off int64) paletteItem {
	return paletteItem{PaletteEntry: PaletteEntry{Command: "jump.to", Title: title,
		Args: Args{Func: va, HasFunc: true, Offset: off}}, runnable: true}
}

// gotoFunc lists the functions whose name contains q (case-insensitive):
// function map entries by Label (export, symbol and PLT names, else
// sub_<va>) and named seeds, exact names first, then prefixes, then the
// rest. sub_<va> or a hex VA opens the function starting there even when
// the map has none (a heuristic function).
func (a *App) gotoFunc(q string) []paletteItem {
	t := a.sampleTab
	if q == "" {
		return []paletteItem{hintItem("fn: type part of a function name, or sub_<va> (fn:DllRegisterServer, fn:sub_401000)")}
	}
	type src struct {
		m *code.Model
		f *obj.File
	}
	var srcs []src
	if t.file.Slices == nil {
		srcs = append(srcs, src{t.code, t.file})
	} else {
		for i, sl := range t.file.Slices {
			srcs = append(srcs, src{t.modelOf(i), sl})
		}
	}
	lq := strings.ToLower(q)
	var exact, prefix, rest []paletteItem
	more := 0
	seen := map[uint64]bool{}
	add := func(name string, va uint64, f *obj.File, how string) {
		ln := strings.ToLower(name)
		if !strings.Contains(ln, lq) || seen[va] {
			return
		}
		seen[va] = true
		off, ok := f.Space().VAToOffset(va)
		if !ok {
			return
		}
		if len(exact)+len(prefix)+len(rest) >= gotoCap && ln != lq {
			more++
			return
		}
		it := fnItem(fmt.Sprintf("fn %s → %#x (%s)", name, va, how), va, off)
		switch {
		case ln == lq:
			exact = append(exact, it)
		case strings.HasPrefix(ln, lq):
			prefix = append(prefix, it)
		default:
			rest = append(rest, it)
		}
	}
	mapped := false
	for _, s := range srcs {
		if s.m == nil {
			continue
		}
		mapped = true
		for _, fn := range s.m.Funcs {
			add(fn.Label(), fn.Start, s.f, fn.Source.Boundary())
		}
		for _, sd := range s.m.Seeds {
			if sd.Name != "" && !sd.NotExec {
				add(sd.Name, sd.VA, s.f, sd.Source.String())
			}
		}
	}
	// sub_<va> or a bare hex VA: the function starting there.
	if hexPart, ok := strings.CutPrefix(lq, "sub_"); ok || len(exact)+len(prefix)+len(rest) == 0 {
		if !ok {
			hexPart = lq
		}
		if va, err := parseHexAddr(hexPart); err == nil {
			for _, s := range srcs {
				off, st := s.f.Space().Resolve(va)
				if st != addr.InFile {
					continue
				}
				if _, isCode := funcmap.ExecSpan(s.f, off); !isCode {
					continue
				}
				how := "heuristic: no map entry starts here"
				if s.m != nil {
					if fn, ok := s.m.FuncAt(va); ok && fn.Start == va {
						how = fn.Source.Boundary()
					}
				}
				if !seen[va] {
					exact = append([]paletteItem{fnItem(fmt.Sprintf("fn sub_%x → @%#x (%s)", va, off, how), va, off)}, exact...)
				}
				break
			}
		}
	}
	out := slices.Concat(exact, prefix, rest)
	if len(out) == 0 {
		switch {
		case !mapped && t.codeErr == nil:
			return []paletteItem{hintItem("fn: the function map is still building; sub_<va> works now")}
		default:
			return []paletteItem{hintItem(fmt.Sprintf("fn: no function matches %q (try sub_<va>)", q))}
		}
	}
	if more > 0 {
		out = append(out, hintItem(fmt.Sprintf("… %d more: type more of the name", more)))
	}
	return out
}

// funcUses is the function view's uses list: the function's neighborhood
// as the Functions list ranks it (rule hits, imports of interest and rare
// strings first), each with the first instruction of l that references it
// (the list said a function had rare strings and the
// function view did not say where). Code and plain data are left out.
func (a *App) funcUses(t *sampleTab, slice int, start uint64, l *disasm.Listing) []dis.Use {
	if t.hoodsOf(slice) == nil {
		return nil
	}
	a.hoodRanking(t) // the scores hoodDetail reads (cached)
	hs := t.hoodsOf(slice)
	// A member is listed at its start, and a pointer into a string is a
	// use of the string.
	obj := func(va uint64) uint64 {
		if o, ok := hs.ObjContaining(va); ok && hs.Objs[o].Kind == hood.KString {
			return hs.Objs[o].VA
		}
		return va
	}
	// The first instruction referencing each object.
	first := map[uint64]uint64{}
	note := func(to, from uint64) {
		if _, seen := first[to]; !seen {
			first[to] = from
		}
	}
	x, _, _ := t.xrefsAt(l.Off)
	for _, ln := range l.Lines {
		if !ln.Mapped {
			continue
		}
		if x != nil {
			for _, r := range x.From(ln.Addr, ln.Addr+uint64(max(ln.Len, 1))) { //nolint:gosec // Len >= 1
				note(obj(r.To), ln.Addr)
			}
		}
		for _, o := range ln.Operands {
			if o.Kind == disasm.OpMem && o.HasRef {
				note(obj(o.Ref), ln.Addr)
			}
		}
	}
	// The function's range can run past the instructions listed: with no
	// stated end it goes on to the next start the map knows, and what lies
	// between may be a function nothing names. A member only those bytes
	// reference is listed with where.
	past := map[uint64]uint64{}
	if h, ok := hs.At(start); ok && x != nil {
		rs := [][2]uint64{{h.Func.Start, h.Func.End}}
		for _, c := range h.Func.Chunks {
			rs = append(rs, [2]uint64{c.Start, c.End})
		}
		for _, r := range x.FromRanges(rs...) {
			to := obj(r.To)
			if _, in := first[to]; in || !r.InCode {
				continue
			}
			if _, seen := past[to]; !seen {
				past[to] = r.From
			}
		}
	}
	members := a.hoodDetail(t, views.FuncRef{VA: start, Slice: slice})
	// A string reached through a strings table has no instruction of its
	// own: it goes to the instruction that references the table, when the
	// function references one table only (with several, which table holds
	// the string is not recorded).
	var tableAt uint64
	tables := 0
	for _, m := range members {
		if m.Kind == "tab" {
			if va, ok := first[m.VA]; ok {
				tableAt = va
			}
			tables++
		}
	}
	var out []dis.Use
	for _, m := range members {
		if m.Kind == "code" || m.Kind == "data" || m.Kind == "fn" {
			continue
		}
		u := dis.Use{Kind: m.Kind, Text: m.Text, Tag: m.Tag, Role: m.Role, Rare: m.Kind == "str" && strings.HasPrefix(m.Tag, "rare")}
		switch {
		case m.Direct:
			if u.VA, u.Has = first[m.VA]; !u.Has {
				u.Past = past[m.VA]
			}
		case m.Kind == "str" && tables == 1 && tableAt != 0:
			u.VA, u.Has = tableAt, true
		}
		out = append(out, u)
	}
	// The rare strings first: they are what the Functions list counted,
	// and what the analyst came into the function to find.
	slices.SortStableFunc(out, func(x, y dis.Use) int {
		switch {
		case x.Rare && !y.Rare:
			return -1
		case y.Rare && !x.Rare:
			return 1
		}
		return 0
	})
	return out
}

// refreshUses lists the uses of the function t's Dis view shows again:
// the neighborhoods or the chaff verdicts they are read from arrived
// after the function was opened.
func (a *App) refreshUses(t *sampleTab) {
	v := t.dis.view
	if v == nil || v.Function() == nil || v.Listing() == nil {
		return
	}
	v.SetUses(a.funcUses(t, t.dis.want.slice, v.Function().Func.Start, v.Listing()))
}

// stringsLine is ": 17 strings, 5 rare · ] u steps through them" for the
// function shown, or "" when it uses none.
func stringsLine(v *dis.View) string {
	strs, rare := v.StringCounts()
	if strs == 0 {
		return ""
	}
	s := " · " + plural(strs, "string")
	if rare > 0 {
		s += fmt.Sprintf(", %d rare (★)", rare)
	}
	return s + " · ] u steps through them"
}

// useJump is Enter (or a double-click) on a row of the function view's
// uses list: the cursor goes to the instruction that references it, the
// function around an instruction past the listing's end is opened, and
// the row that folds the list folds or unfolds it.
func (a *App) useJump(args Args) (tea.Cmd, bool) {
	p := a.panels[a.target(args)]
	if p == nil {
		return nil, false
	}
	v, ok := p.view().(*dis.View)
	if !ok {
		return nil, false
	}
	if args.Point && !v.MoveTo(views.Point{X: args.X, Y: args.Y}) {
		return nil, false
	}
	u, more, onUse := v.CursorUse()
	switch {
	case !onUse:
		return nil, false
	case more:
		v.Fold(nil)
	case v.GoUse():
		a.status = fmt.Sprintf("%s %s is used at %#x", u.Kind, ansi.Truncate(u.Text, 48, "…"), u.VA)
	case u.Past != 0:
		t := a.sampleTab
		l := v.Listing()
		if l == nil {
			break
		}
		_, f, _ := t.modelFor(l.Off)
		if f == nil {
			break
		}
		off, ok := f.Space().VAToOffset(u.Past)
		if !ok {
			a.status = fmt.Sprintf("%#x is not in the file", u.Past)
			break
		}
		return a.openFunction(t, fnRequest{off: off, va: u.Past, cur: u.Past}), true
	case strings.Contains(u.Tag, "via table"):
		a.status = "no instruction names it: this function references a table of strings, and it is one of the table's"
	default:
		a.status = "no instruction of this function names it"
	}
	return nil, true
}

// cmdDisUse is dis.use (] u, [ u; ] U, [ U for the rare ones): the next
// or previous instruction of the listing that uses a string.
func (a *App) cmdDisUse(args Args) tea.Cmd {
	v, ok := viewOf[*dis.View](a, args)
	if !ok {
		return nil
	}
	rare := args.Name == "rare"
	nt, ok := v.StepUse(cmp.Or(args.Step, 1), rare)
	switch {
	case ok && nt.Rare:
		a.status = "rare string " + ansi.Truncate(nt.Text, 60, "…")
	case ok:
		a.status = "string " + ansi.Truncate(nt.Text, 60, "…")
	case rare:
		a.status = "no instruction here uses a rare string (] u steps through every string)"
	default:
		a.status = "no instruction here uses a string"
	}
	return nil
}

func canDisUse(a *App, args Args) (bool, string) {
	if p := a.panels[a.target(args)]; p != nil {
		if v, ok := p.view().(*dis.View); ok && v.Listing() != nil {
			return true, ""
		}
	}
	return false, "only a disassembly listing has strings to step through"
}
