package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/session"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/sidepane"
	wizview "staticbench/internal/tui/views/wizard"
)

// Pivots: the pivot
// list is the second part of the Inspector pane, under what the selected
// evidence is. It lists every corpus sample sharing the selected key and
// follows the selection, so the bytes stay in the center. p on the
// evidence (a click on its prevalence badge, the context menu, the
// palette) pins the list on that key and gives it the keys: it then
// stays while other evidence is selected, which is what a composed, time
// or code pivot needs. g N (or the head's chip) lets it follow again. The
// rows come from one index query per key and generation, run as a
// tea.Cmd. Enter on a row
// opens that sample in place, O (or a middle click) in a new sample tab.
// Opening maps, hashes and sniffs the store file in a tea.Cmd; the
// message that lands adds the tab and starts its jobs. Samples come from
// the store read-only and are never executed.
//
// An in-place open parks the sample it replaces in the tab (its views,
// store, jobs and mapping stay), so Ctrl-O walks back to it: the history
// entry carries the buffer, and restoring it swaps the parked sample in.

// pivotLookup is the index query behind a pivot (*index.DB has it).
type pivotLookup interface {
	Pivot(ctx context.Context, key string, opts index.PivotOptions) (index.PivotResult, error)
}

// pivotState is one key's pivot at one index generation.
type pivotState struct {
	gen  int64
	res  index.PivotResult
	err  error
	done bool
}

// pivotMsg is a pivot query's answer.
type pivotMsg struct {
	Key string
	Gen int64
	Res index.PivotResult
	Err error
}

// sampleOpenedMsg is an async open's result: a mapped, hashed and
// sniffed corpus file (or the reason it is not).
type sampleOpenedMsg struct {
	want        evidence.BufferID
	buf         *evidence.Buffer
	provisional bool
	path        string
	newTab      bool
	from        *sampleTab // the tab an in-place open replaces the sample of
	err         error
	// file marks a file opened by path from the Open… picker (openpick.go):
	// want is unset, and recents is the recent-files list with it added.
	file    bool
	recents []RecentFile
	// The sample's case, read in the same tea.Cmd (not for a provisional
	// ID: that waits for the sha256).
	kase    *cases.Case
	caseErr error
	// anyway: the analyst chose Open anyway, past the memory gate
	// (opengate.go).
	anyway bool
}

// allTabs is every sample state: the tabs and the samples parked in them
// by in-place opens, and the hosts of the rules with no sample. Job
// messages route to all of them.
func (a *App) allTabs() []*sampleTab {
	out := make([]*sampleTab, 0, len(a.samples))
	for _, t := range a.samples {
		out = append(out, t)
		out = append(out, t.parked...)
	}
	return append(out, a.wip.hosts...) // the rules with no sample (rules.go)
}

// --- the query ---

// requestPivot queues key's pivot query unless the current generation's
// answer is in or on its way.
func (a *App) requestPivot(key string) {
	if a.pivotDB == nil || key == "" {
		return
	}
	if st, ok := a.pivots[key]; ok && st.gen == a.gen {
		return
	}
	gen, db, ctx := a.gen, a.pivotDB, a.ctx
	a.pivots[key] = &pivotState{gen: gen}
	// A composed pivot ("a ∩ b ∪ c") is one query over the keys' postings.
	terms := index.ParsePivotExpr(key)
	set, composed := db.(pivotSetLookup)
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		if len(terms) > 1 && composed {
			res, err := set.PivotSet(ctx, terms, index.PivotOptions{})
			return pivotMsg{Key: key, Gen: gen, Res: res, Err: err}
		}
		// A time pivot ("time:<unix>±<secs>") is the stamp table's.
		if at, window, ok := index.ParseTimeTerm(key); ok {
			if tl, ok := db.(timeLookup); ok {
				res, err := tl.PivotTime(ctx, at, window, index.PivotOptions{})
				return pivotMsg{Key: key, Gen: gen, Res: res, Err: err}
			}
		}
		res, err := db.Pivot(ctx, key, index.PivotOptions{})
		return pivotMsg{Key: key, Gen: gen, Res: res, Err: err}
	})
}

func (a *App) applyPivot(m pivotMsg) {
	if st, ok := a.pivots[m.Key]; ok && st.gen == m.Gen && !st.done {
		a.pivots[m.Key] = &pivotState{gen: m.Gen, res: m.Res, err: m.Err, done: true}
	}
}

// wantPivot queues the selected key's pivot for the Inspector's list once
// its prevalence says some corpus sample has it.
func (a *App) wantPivot() {
	if a.pivotDB == nil {
		return
	}
	if e := a.selEntry(); e != nil && pivots(e) {
		a.requestPivot(e.Key)
	}
}

// pivots reports whether e is resolved, indexed evidence some corpus
// sample carries.
func pivots(e *session.Entry) bool {
	return session.Indexed(e.Kind) && e.Resolved && e.Prevalence != nil && e.Prevalence.MalFiles+e.Prevalence.GoodFiles > 0
}

// refreshPivots drops every cached pivot after a generation change and
// asks again for the keys the pivot lists are pinned on.
func (a *App) refreshPivots() {
	clear(a.pivots)
	clear(a.timeCounts)
	for _, t := range a.allTabs() {
		if t.pivotKey != "" {
			a.requestPivot(t.pivotKey)
		}
	}
}

// --- what the views read ---

// pinned reports whether t's pivot list stays on a key of its own (p, a
// composed, time or code pivot) instead of following the selection.
func (t *sampleTab) pinned() bool { return t.pivotKey != "" || t.pivotCode }

// listKey is the key t's pivot list shows: the pinned one, or the
// selected evidence's when some corpus sample has it ("" for a code
// pivot, and when there is nothing to list).
func (a *App) listKey(t *sampleTab) string {
	if t.pinned() {
		return t.pivotKey
	}
	if a.pivotDB == nil {
		return ""
	}
	if e := t.selEntry(); e != nil && pivots(e) {
		return e.Key
	}
	return ""
}

// noList is the pivot list's one line when it has nothing to list: why.
func (a *App) noList(t *sampleTab) string {
	e := t.selEntry()
	switch {
	case a.pivotDB == nil:
		return "pivot: no index (staticbench corpus analyze)"
	case e == nil:
		return pivot.EmptyPivot
	case e.Kind == evidence.KindString:
		return "pivot: strings are not indexed"
	case !session.Indexed(e.Kind):
		return "pivot: " + e.Kind.String() + " evidence is not indexed"
	case !e.Resolved:
		return "pivot: resolving…"
	}
	return "pivot: no corpus sample has this"
}

// pivotResult is the pivot list's content for tab t.
func (a *App) pivotResult(t *sampleTab) pivot.Result {
	if t.pivotCode && t.csig.scan != nil {
		r := codePivotResult(t.csig.scan)
		r.Picked, r.Pinned = t.pickedSet(), true
		return r
	}
	key := a.listKey(t)
	r := pivot.Result{Key: key, Picked: t.pickedSet(), Pinned: t.pinned()}
	if key == "" {
		r.Empty = a.noList(t)
		return r
	}
	// The shared-evidence column: how many of the open sample's indexed
	// keys each row carries (wantPivotShared). A pinned list has it; one
	// that follows the selection does not ask for it.
	if s := &t.fnd.shared; t.pinned() && s.key == key && s.m != nil {
		r.Shared, r.SharedPending = s.m, s.asking
	} else if _, ok := a.pivotDB.(sharedLookup); ok && t.pinned() {
		r.Shared, r.SharedPending = map[evidence.BufferID]int{}, true
	}
	if t.ev != nil {
		if e, ok := t.ev.Key(key); ok && e.Resolved {
			r.Prevalence = e.Prevalence
		}
	}
	st := a.pivots[key]
	switch {
	case a.pivotDB == nil:
		r.Err = fmt.Errorf("no index")
	case st == nil || !st.done:
		r.Loading = true
	default:
		r.Res, r.Err = st.res, st.err
		r.Note = pivot.SkippedNote(st.res.Skipped)
	}
	return r
}

// pivotSelf is the open sample, for the "(this)" row and TLSH distances.
func (t *sampleTab) pivotSelf() pivot.Self {
	s := pivot.Self{}
	if t.buf != nil && !t.provisional {
		s.ID = t.buf.ID
	}
	if t.digests != nil {
		s.TLSH = t.digests.TLSH
	}
	return s
}

// --- commands ---

// cmdPivot pins the pivot list on evidence: Args.Key (the palette), the
// evidence under the clicked badge (Point), or the selection, following
// the target view's cursor first (p).
func (a *App) cmdPivot(args Args) tea.Cmd {
	if a.buf == nil {
		a.status = "no sample open"
		return nil
	}
	key := args.Key
	if _, _, ok := index.ParseTimeTerm(key); ok {
		return a.cmdPivotTime(args) // a time term from the palette
	}
	if k, isDiff := a.diffKeyAt(args); isDiff && key == "" {
		// A Diff line pivots on its key whichever sample has it.
		if key = k; key == "" {
			a.status = "no evidence key on this line (strings and resource bytes are not indexed)"
			return nil
		}
	}
	if key == "" {
		id := a.target(args)
		if args.Point {
			if nav, ok := a.panels[id].view().(views.Navigator); ok && !nav.MoveTo(views.Point{X: args.X, Y: args.Y}) {
				return nil
			}
		}
		a.followCursor(id)
		key = a.sel.key
		// p on a timestamp: the pick of its three pivots. A click on its
		// badge, and the pick's own third row, are the month's pivot.
		if at, ok := entryTime(a.selEntry()); ok && !args.Point && args.Name != "month" && a.pivotDB != nil {
			a.openTimePick(id, at)
			return nil
		}
	}
	if key == "" {
		a.status = "no evidence selected (n / N)"
		return nil
	}
	k, err := evidence.ParseKey(key)
	switch {
	case err != nil:
		a.status = "not an evidence key: " + key
		return nil
	case k.Kind == evidence.KindString:
		a.status = "strings do not pivot: they are not indexed (put one in the cart for a background probe)"
		return nil
	case !session.Indexed(k.Kind):
		a.status = k.Kind.String() + " evidence is not indexed, so it does not pivot"
		return nil
	case a.pivotDB == nil:
		a.status = "no index: pivots need staticbench corpus analyze"
		return nil
	}
	a.selectKey(key)
	a.showPivot(key)
	a.status = "pivot on " + key + " · pinned (g N lets the list follow the selection again)"
	return nil
}

// pinPivot pins the active tab's pivot list on key.
func (a *App) pinPivot(key string) {
	t := a.sampleTab
	t.pivotKey, t.pivotCode = key, false
	a.requestPivot(key)
}

// showPivot pins the active tab's pivot list on key and gives it the
// keys.
func (a *App) showPivot(key string) {
	a.pinPivot(key)
	a.focusPivot()
}

// focusPivot gives the pivot list the keys: the Inspector pane's second
// part.
func (a *App) focusPivot() {
	t := a.sampleTab
	if t == nil || t.buf == nil || t.side == nil {
		return
	}
	t.side.SetFocus(sidepane.List)
	if z := a.layout.Zoomed(); z != "" && z != PanelInspector {
		a.layout.Zoom(z) // the pane is not on a zoomed screen: the zoom ends
	}
	a.focus = PanelInspector
}

// cmdPivotFocus is pivot.focus (ctrl+w p, the compare bar's Pivot, the
// palette): the pivot list gets the keys.
func (a *App) cmdPivotFocus(Args) tea.Cmd {
	if a.buf == nil {
		a.status = noSample
		return nil
	}
	a.focusPivot()
	return nil
}

// cmdPivotPin is pivot.pin (g N, a click on the list's chip, the menus):
// a pinned list follows the selection again, and a following one is
// pinned on the key it shows.
func (a *App) cmdPivotPin(Args) tea.Cmd {
	t := a.sampleTab
	if ok, why := canPivotPin(a, Args{}); !ok {
		a.status = why
		return nil
	}
	if t.pinned() {
		t.pivotKey, t.pivotCode = "", false
		a.status = "the pivot list follows the selected evidence"
		return nil
	}
	key := a.listKey(t)
	a.pinPivot(key)
	a.status = "pivot list pinned on " + key + ": it stays while other evidence is selected (g N lets it follow again)"
	return nil
}

func canPivotPin(a *App, _ Args) (bool, string) {
	t := a.sampleTab
	switch {
	case t == nil || t.buf == nil:
		return false, noSample
	case t.pinned():
		return true, ""
	case a.listKey(t) == "":
		return false, "no pivot list to pin: select evidence some corpus sample has"
	}
	return true, ""
}

// pivotViewOf is t's pivot list, made on first use (newTab makes it).
func (a *App) pivotViewOf(t *sampleTab) *pivot.View {
	if t.pivotView == nil {
		t.pivotView = pivot.New(func() pivot.Result { return a.pivotResult(t) }, t.pivotSelf)
		t.pivotView.SetPick(t.setPick) // a drag over its rows picks them
	}
	return t.pivotView
}

// pickSample is the sample under the target view's cursor, or under the
// pointer.
func (a *App) pickSample(args Args) (evidence.BufferID, bool, bool) {
	sp, ok := a.panels[a.target(args)].view().(views.SamplePicker)
	if !ok {
		return evidence.BufferID{}, false, false
	}
	if args.Point {
		id, hit := sp.SampleAt(views.Point{X: args.X, Y: args.Y})
		return id, hit, true
	}
	id, hit := sp.CursorSample()
	return id, hit, true
}

// cmdOpenSample opens the pivot sample under the cursor (or the pointer)
// in a new sample tab (O, middle click, the context menu); Enter opens
// in place through jump.to.
func (a *App) cmdOpenSample(args Args) tea.Cmd {
	if _, isDiff := a.panels[a.target(args)].view().(*diffview.View); isDiff {
		// The Diff view: the sample of the pair that is not open here.
		if id, ok := a.diffOther(); ok {
			return a.openSample(id, true)
		}
		return nil
	}
	id, hit, ok := a.pickSample(args)
	if !ok {
		a.status = "not available in " + a.title(a.target(args))
		return nil
	}
	if !hit {
		return nil
	}
	// The wizard's [open] chip opens test samples beside the draft, the
	// library's [open] chip a reference binary.
	v := a.panels[a.target(args)].view()
	_, wiz := v.(*wizview.View)
	_, lib := v.(views.SampleKeyer)
	return a.openSampleKey(id, args.NewTab || (wiz || lib) && args.Point, a.sampleKeyAt(args))
}

// sampleKeyAt is the key a SampleKeyer view selects when its sample
// opens ("" for other views).
func (a *App) sampleKeyAt(args Args) string {
	if sk, ok := a.panels[a.target(args)].view().(views.SampleKeyer); ok {
		return sk.SampleKey()
	}
	return ""
}

// parkedIndex is where id is parked in t, or -1.
func parkedIndex(t *sampleTab, id evidence.BufferID) int {
	return slices.IndexFunc(t.parked, func(p *sampleTab) bool { return p.buf != nil && p.buf.ID == id })
}

// openSample opens corpus sample id from the store: in place (replacing
// the active tab's sample, which is parked for Ctrl-O) or in a new tab;
// always in a new tab from a rule tab.
// A sample already open is switched to; one parked is brought back
// without mapping it again. Otherwise the store file is mapped in a
// tea.Cmd.
func (a *App) openSample(id evidence.BufferID, newTab bool) tea.Cmd {
	short := pivot.ShortHash(id)
	if a.scratch {
		// A rule tab is never parked under a sample: the rule would be
		// lost from the strip, and the Wizard button would show the
		// sample's wizard.
		newTab = true
	}
	if a.buf != nil && !a.provisional && a.buf.ID == id {
		a.status = short + " is the open sample"
		return nil
	}
	for i, t := range a.samples {
		if i != a.cur && t.buf != nil && t.buf.ID == id {
			before := a.here()
			a.switchTab(i)
			a.tabJump(before)
			a.status = fmt.Sprintf("%s is already open in tab %d", short, i+1)
			return nil
		}
	}
	if !newTab {
		if k := parkedIndex(a.sampleTab, id); k >= 0 {
			before := a.here()
			a.unpark(k)
			a.hist.push(before, a.here())
			a.trailPush(before, a.here())
			a.status = "back to " + short + " (Ctrl-O returns)"
			return nil
		}
	}
	for _, t := range a.samples {
		if k := parkedIndex(t, id); k >= 0 {
			p := t.parked[k]
			own := a.caseHistory(p) // its entries in t's stack, and those its case brought
			t.parked = slices.Delete(t.parked, k, k+1)
			p.parked, p.hist, p.cs.savedHist = nil, history{}, nil
			for _, l := range own.Entries {
				p.hist.locs = append(p.hist.locs, p.fromCaseLoc(l))
			}
			p.hist.at = max(len(p.hist.locs)-1, 0)
			before := a.here()
			a.samples = append(a.samples, p)
			a.switchTab(len(a.samples) - 1)
			a.tabJump(before)
			a.status = fmt.Sprintf("%s in tab %d", short, len(a.samples))
			return nil
		}
	}
	if a.samplePath == nil {
		a.status = "no corpus store to open samples from"
		return nil
	}
	if a.opening[id] {
		a.status = "already opening " + short
		return nil
	}
	a.opening[id] = true
	path, from, store := a.samplePath(id), a.sampleTab, a.cases
	a.status = "opening " + short + "…"
	return func() tea.Msg {
		buf, prov, err := buffer.OpenView(path)
		if err == nil && !prov && buf.ID != id {
			_ = buf.Close()
			buf, err = nil, fmt.Errorf("store file %s does not hash to its name", path)
		}
		m := sampleOpenedMsg{want: id, buf: buf, provisional: prov, path: path, newTab: newTab, from: from, err: err}
		if err == nil && !prov {
			m.kase, m.caseErr = loadCase(store, buf.ID)
		}
		return m
	}
}

// applyOpened adds an opened sample: a new tab, or in place of the
// sample of the tab the open came from (parking it and recording the
// switch in that tab's history). The tab's digests, structure and
// engines start here, as OpenSamples starts them.
func (a *App) applyOpened(m sampleOpenedMsg) tea.Cmd {
	short := pivot.ShortHash(m.want)
	if m.file { // a file from the Open… picker, named by its path
		delete(a.openingPath, m.path)
		short = filepath.Base(m.path)
		if m.recents != nil {
			a.recents = m.recents
		}
	} else {
		delete(a.opening, m.want)
	}
	if m.err != nil {
		a.status = fmt.Sprintf("open %s: %v", short, m.err)
		return nil
	}
	before := a.here()
	if !m.provisional && slices.ContainsFunc(a.allTabs(), func(t *sampleTab) bool { return t.buf != nil && t.buf.ID == m.buf.ID }) {
		a.status = short + " is already open"
		if i := a.tabHolding(m.buf.ID); m.file && i >= 0 && i != a.cur {
			a.switchTab(i)
			a.tabJump(before)
			a.status = fmt.Sprintf("%s is already open in tab %d", short, i+1)
		}
		buf := m.buf
		return func() tea.Msg { _ = buf.Close(); return nil }
	}
	if cmd, held := a.gateOpen(m, heldName(m, short)); held {
		return cmd
	} else if cmd != nil {
		a.queued = append(a.queued, cmd)
	}
	a.opened = append(a.opened, m.buf)
	i := slices.Index(a.samples, m.from)
	if m.newTab || i < 0 {
		t := a.addTab(m.buf, m.provisional, m.path)
		a.applyCase(t, m.kase, m.caseErr, false)
		a.startTab(t)
		a.applyOpenKey(t) // after startTab: starting the engines clears the selection
		a.tabJump(before) // Back returns to the tab it was opened from
		a.status = fmt.Sprintf("opened %s in tab %d", short, len(a.samples))
		return nil
	}
	old := a.samples[i]
	before = old.loc(a.listHasKeys(old))
	nt := a.newTab(m.buf, m.provisional, m.path)
	a.applyCase(nt, m.kase, m.caseErr, true)
	nt.hist = old.hist
	nt.parked = append(slices.Clip(old.parked), old)
	old.parked = nil
	a.samples[i] = nt
	if i == a.cur {
		a.switchTab(i)
	}
	nt.hist.push(before, nt.loc(false))
	if i == a.cur {
		a.trailPush(before, nt.loc(false))
	}
	a.startTab(nt)
	a.applyOpenKey(nt)
	a.status = "opened " + short + " in place (Ctrl-O goes back)"
	return nil
}

// unpark swaps the active tab's parked sample k in, parking the current
// one; the history moves with it.
func (a *App) unpark(k int) {
	cur := a.sampleTab
	p := cur.parked[k]
	p.parked = slices.Delete(slices.Clone(cur.parked), k, k+1)
	p.parked = append(p.parked, cur)
	p.hist = cur.hist
	cur.parked = nil
	a.samples[a.cur] = p
	a.switchTab(a.cur)
}

// startTab starts a tab's jobs, as OpenSamples does for the files it
// opens: digests (with sha256 for a provisional ID), the structure parse
// and the engines. None of them runs on the UI goroutine.
func (a *App) startTab(t *sampleTab) {
	if a.bus != nil {
		a.bus.Digests(ctxOf(t), t.buf, t.provisional)
		startStructure(ctxOf(t), a.bus, t.buf, a.carveDeps())
	}
	a.loadDerived(t)
	a.analyze(t)
	a.queued = append(a.queued, a.indexOpened(t)) // a file no corpus holds joins the index
}

// canPivot gates the context menu's Pivot item.
func canPivot(a *App, id layout.ID) bool {
	if a.pivotDB == nil {
		return false
	}
	a.followCursor(id)
	e := a.selEntry()
	return e != nil && session.Indexed(e.Kind)
}

func isSorter(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.Sorter)
	return ok
}

// builtSeen is a sample's build time as the About facts draw it.
func builtSeen(unix int64) string {
	if unix <= 0 {
		return "—"
	}
	return index.BuiltText(unix)
}
