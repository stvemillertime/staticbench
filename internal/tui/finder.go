package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/buffer"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/code/codesig"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/session"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	cartview "staticbench/internal/tui/views/cart"
	"staticbench/internal/tui/views/common"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/wizard"
)

// Row selection, pivot composition and the commonality finder.
//
// Space (or a click on a row's checkbox) picks a sample in the Pivot and
// view and a picks every row shown; the picked samples are one
// selection per sample tab, whichever view they were picked in, and the
// open sample is part of it unless its own row is unpicked. g M opens the
// Common view on them: the finder's rows, run again whenever the
// selection or the index generation changes.
//
// A run happens in a tea.Cmd: the picked samples are mapped read-only
// from the store and parsed, each one's strings and masked n-grams are
// extracted once and kept (extractCache), their evidence keys come from
// the index, and finder.Run ranks what they share. Strings and n-grams
// are not indexed, so the rows are then confirmed by one YARA-X scan of
// the goodware corpora through the wizard's tester (a rule per row, the
// background probes held), which runs as a bus job and drops the rows
// goodware has. Nothing here runs on the UI goroutine, and no sample is
// executed.
//
// c on the Common view puts the marked rows (or the row under the cursor)
// in the open sample's detection cart: a key as an item on that key, a string as
// its string evidence, an n-gram as disasm-masked hex over the
// instructions it was cut from. The samples the rows came from are
// pinned as true positives: recorded in the case and added to the rule
// wizard's test as match references.

// finderMax is the most samples a selection takes.
const finderMax = finder.MaxMembers

// finderTimeout bounds one run: mapping and reading up to finderMax
// samples and three index queries.
const finderTimeout = 2 * time.Minute

// finderIndex is what the finder reads of the index (*index.DB has it).
type finderIndex interface {
	SamplesEvidence(ctx context.Context, shas []evidence.BufferID, also []string) (map[evidence.BufferID]index.SampleEvidence, error)
	Prevalence(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error)
	Corpora(ctx context.Context) ([]index.Corpus, error)
}

// pivotSetLookup answers a composed pivot; sharedLookup counts shared
// evidence for the pivot's rows (*index.DB has both).
type (
	pivotSetLookup interface {
		PivotSet(ctx context.Context, terms []index.PivotTerm, opts index.PivotOptions) (index.PivotResult, error)
	}
	sharedLookup interface {
		SharedEvidence(ctx context.Context, keys []string, ids []int64) (map[int64]int, error)
	}
)

// finderKey is what a run answers for: when any of it changes, the rows
// are stale.
type finderKey struct {
	rev   int   // the selection's revision
	gen   int64 // index generation
	nkeys int   // the open sample's indexed keys, when it is a member
}

// finderState is a tab's selection and its finder.
type finderState struct {
	view *common.View
	// on is set when the finder was first asked for (g M, or the Common
	// tab shown): the view is always in the stack, but runs only from
	// then on.
	on bool

	// The selection: the picked samples in pick order, and whether the
	// open sample was taken out of it. shown is what the sample lists
	// draw (picked, and the open sample while it is in).
	picked map[evidence.BufferID]bool
	order  []evidence.BufferID
	noSelf bool
	shown  map[evidence.BufferID]bool
	// shownSelf: shown was built with the open sample's ID known.
	shownSelf bool
	rev       int

	running bool
	runKey  finderKey
	cancel  context.CancelFunc
	done    bool
	doneKey finderKey
	res     *finder.Result
	rows    []finder.Item
	rowsRev int
	self    int                   // the open sample's member index in res; -1 when it is not one
	meta    []cases.ClusterMember // per member of res
	err     error
	took    time.Duration
	missing int // picked samples the store could not give
	note    string

	scan     *finderScan
	scanNote string

	// shared is the pivot list's shared-evidence column.
	shared pivotShared
}

// finderScan is one confirming scan of the goodware corpora.
type finderScan struct {
	id      uint64
	cancel  context.CancelFunc
	release func()
	rules   map[string]string // rule name → item ID
	total   int               // goodware files planned
	seen    int
}

// pivotShared is how many of the open sample's indexed keys each row of
// the tab's pivot carries.
type pivotShared struct {
	key    string
	gen    int64
	nkeys  int
	rows   int
	asking bool
	done   bool
	m      map[evidence.BufferID]int
}

type (
	finderMsg struct {
		tab     evidence.BufferID
		key     finderKey
		res     *finder.Result
		self    int
		missing int
		took    time.Duration
		err     error
		// meta is each member's format and size, in res.Members
		// order (what the cluster template reads).
		meta []cases.ClusterMember
	}
	finderScanMsg struct {
		ID          uint64
		Seen, Total int
	}
	finderScanDone struct {
		ID   uint64
		Good map[string]int // by item ID
		Err  error
	}
	finderBatch    struct{ msgs []tea.Msg }
	pivotSharedMsg struct {
		tab   evidence.BufferID
		key   string
		gen   int64
		nkeys int
		rows  int
		m     map[evidence.BufferID]int
		err   error
	}
)

// --- the extract cache ---

// extractCap is how many samples' extracts are kept: a megabyte of code
// is a few megabytes of hashes, and a selection is at most finderMax.
const extractCap = finderMax + 16

// extractCache keeps each sample's extraction for the session, so a
// changed selection reads only the samples that are new to it. It is
// used from the finder's tea.Cmd, not the UI goroutine.
type extractCache struct {
	mu   sync.Mutex
	m    map[evidence.BufferID]*extractEntry
	tick int64
}

type extractEntry struct {
	x    *finder.Extract
	used int64
}

func (c *extractCache) get(id evidence.BufferID) *finder.Extract {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.m[id]; e != nil {
		c.tick++
		e.used = c.tick
		return e.x
	}
	return nil
}

func (c *extractCache) put(id evidence.BufferID, x *finder.Extract) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[evidence.BufferID]*extractEntry{}
	}
	c.tick++
	c.m[id] = &extractEntry{x: x, used: c.tick}
	for len(c.m) > extractCap {
		var old evidence.BufferID
		least := int64(-1)
		for k, e := range c.m {
			if least < 0 || e.used < least {
				old, least = k, e.used
			}
		}
		delete(c.m, old)
	}
}

// Len is how many extracts are kept (tests).
func (c *extractCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// --- the selection ---

// selfID is the open sample's ID once it has one.
func (t *sampleTab) selfID() (evidence.BufferID, bool) {
	if t.buf == nil || t.provisional {
		return evidence.BufferID{}, false
	}
	return t.buf.ID, true
}

// pickedSet is what the sample lists draw as picked. It is never nil, so
// the lists always have their checkbox column.
func (t *sampleTab) pickedSet() map[evidence.BufferID]bool {
	f := &t.fnd
	self, known := t.selfID()
	if f.shown == nil || f.shownSelf != known {
		// Built again when the selection changes, and once more when a
		// large file's sha256 lands and the open sample has its ID.
		f.shown, f.shownSelf = make(map[evidence.BufferID]bool, len(f.order)+1), known
		for _, id := range f.order {
			f.shown[id] = true
		}
		if known && !f.noSelf {
			f.shown[self] = true
		}
	}
	return f.shown
}

func (t *sampleTab) pickChanged() {
	t.fnd.shown = nil
	t.fnd.rev++
}

// isPicked reports whether id is in the selection.
func (t *sampleTab) isPicked(id evidence.BufferID) bool { return t.pickedSet()[id] }

// setPick puts id in the selection or takes it out.
func (t *sampleTab) setPick(id evidence.BufferID, on bool) {
	f := &t.fnd
	if self, ok := t.selfID(); ok && id == self {
		if f.noSelf == !on {
			return
		}
		f.noSelf = !on
		t.pickChanged()
		return
	}
	if f.picked[id] == on {
		return
	}
	if f.picked == nil {
		f.picked = map[evidence.BufferID]bool{}
	}
	if on {
		f.picked[id] = true
		f.order = append(f.order, id)
	} else {
		delete(f.picked, id)
		f.order = slices.DeleteFunc(f.order, func(x evidence.BufferID) bool { return x == id })
	}
	t.pickChanged()
}

// members are the finder's samples: the open one first while it is in,
// then the picked ones in pick order, at most finderMax.
func (t *sampleTab) members() []evidence.BufferID {
	var out []evidence.BufferID
	if id, ok := t.selfID(); ok && !t.fnd.noSelf {
		out = append(out, id)
	}
	for _, id := range t.fnd.order {
		if len(out) == finderMax {
			break
		}
		if !slices.Contains(out[:min(len(out), 1)], id) {
			out = append(out, id)
		}
	}
	return out
}

// selectionText is the selection in words: "3 selected + this sample".
func (t *sampleTab) selectionText() string {
	n := len(t.fnd.order)
	self := false
	if id, ok := t.selfID(); ok && !t.fnd.noSelf {
		self = true
		if t.fnd.picked[id] {
			n--
		}
	}
	switch {
	case self && n == 0:
		return "this sample alone"
	case self:
		return fmt.Sprintf("%d selected + this sample", n)
	}
	return fmt.Sprintf("%d selected, without this sample", n)
}

func (a *App) pickHint(t *sampleTab) string {
	s := t.selectionText()
	switch n := len(t.members()); {
	case n < 2:
		return s + " · pick another (space, or a for every row)"
	case !t.fnd.on:
		return s + " · g M lists what they share"
	}
	return s
}

// cmdFold is Space: fold a section, pick a sample row for the
// commonality finder, or mark a row of the Common view.
func (a *App) cmdFold(args Args) tea.Cmd {
	v := a.panels[a.target(args)].view()
	var p *views.Point
	if args.Point {
		p = &views.Point{X: args.X, Y: args.Y}
	}
	switch v := v.(type) {
	case views.RowPicker:
		var id evidence.BufferID
		var ok bool
		if p != nil {
			id, ok = v.SampleAt(*p)
		} else {
			id, ok = v.CursorSample()
		}
		if !ok {
			return nil
		}
		t := a.sampleTab
		t.setPick(id, !t.isPicked(id))
		a.status = a.pickHint(t)
	case views.Marker:
		if !v.ToggleMark(p) {
			// A row that is not marked folds, if it does (a section's
			// heading in Evidence).
			if f, ok := v.(views.Folder); !ok || !f.Fold(p) {
				a.status = "no row to mark here"
			}
			return nil
		}
		if cv, ok := v.(*cartview.View); ok {
			a.status = cartMarkHint(len(cv.Marked()))
		}
		if cv, ok := v.(*common.View); ok {
			a.status = fmt.Sprintf("%s marked · c adds them to the cart", plural(len(cv.Marked()), "row"))
		}
		if km, ok := v.(views.KeyMarker); ok {
			a.status = markHint(len(km.MarkedKeys()))
		}
	case views.Folder:
		if !v.Fold(p) {
			a.status = "nothing to fold here"
		}
	default:
		viewOf[views.Folder](a, args) // says it is not available here
	}
	return nil
}

// cmdSelectAll is a: every row shown (again: none).
func (a *App) cmdSelectAll(args Args) tea.Cmd {
	switch v := a.panels[a.target(args)].view().(type) {
	case views.RowPicker:
		t := a.sampleTab
		ids := v.Samples()
		all := len(ids) > 0
		for _, id := range ids {
			all = all && t.isPicked(id)
		}
		for _, id := range ids {
			t.setPick(id, !all)
		}
		if len(ids) == 0 {
			a.status = "no rows to select"
			return nil
		}
		a.status = a.pickHint(t)
	case views.Marker:
		if n := v.MarkAll(); n > 0 {
			a.status = fmt.Sprintf("%s marked · c adds them to the cart", plural(n, "row"))
			if _, ok := v.(views.KeyMarker); ok {
				a.status = markHint(n)
			}
			if _, ok := v.(*cartview.View); ok {
				a.status = cartMarkHint(n)
			}
		} else {
			a.status = "no row marked"
		}
	default:
		a.status = "no rows to select in " + a.title(a.target(args))
	}
	return nil
}

// canPickRows: Space has something to do in the view.
func canPickRows(a *App, args Args) (bool, string) {
	switch a.panels[a.target(args)].view().(type) {
	case views.RowPicker, views.Marker, views.Folder:
		return true, ""
	}
	return false, "nothing to fold or select in this view"
}

func canSelectAll(a *App, args Args) (bool, string) {
	switch a.panels[a.target(args)].view().(type) {
	case views.RowPicker, views.Marker:
		return true, ""
	}
	return false, "no rows to select in this view (p pivots on evidence)"
}

// isRowPicker: the panel's view lists samples that can be picked (menus).
func isRowPicker(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.RowPicker)
	return ok
}

// pickedHere and unpickedHere: the sample under the list's cursor is, or
// is not, in the selection (the menu's pair).
func pickedHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(views.RowPicker)
	if !ok {
		return false
	}
	s, hit := v.CursorSample()
	return hit && a.isPicked(s)
}

func unpickedHere(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(views.RowPicker)
	if !ok {
		return false
	}
	s, hit := v.CursorSample()
	return hit && !a.isPicked(s)
}

// cmdSelectTabs is g A: the samples of the other open tabs join the
// selection (again: they leave it).
func (a *App) cmdSelectTabs(Args) tea.Cmd {
	t := a.sampleTab
	if t == nil || t.buf == nil {
		a.status = noSample
		return nil
	}
	var ids []evidence.BufferID
	for _, o := range a.samples {
		if id, ok := o.selfID(); ok && o != t {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		a.status = "no other sample tab is open (O on a pivot row opens one)"
		return nil
	}
	all := true
	for _, id := range ids {
		all = all && t.isPicked(id)
	}
	for _, id := range ids {
		t.setPick(id, !all)
	}
	if all {
		a.status = fmt.Sprintf("the %s of the other tabs left the selection: %s", plural(len(ids), "sample"), t.selectionText())
	} else {
		a.status = fmt.Sprintf("the %s of the other tabs joined the selection: %s", plural(len(ids), "sample"), a.pickHint(t))
	}
	return nil
}

// cmdPivotSplit is t: the sample list shows every row, the malware or
// the goodware (a click on a chip picks that side).
func (a *App) cmdPivotSplit(args Args) tea.Cmd {
	if dv, isDiff := a.panels[a.target(args)].view().(*diffview.View); isDiff {
		// The Diff view's chips: every line, or one side.
		if args.Point {
			s, hit := dv.SideAt(views.Point{X: args.X, Y: args.Y})
			if !hit {
				return nil
			}
			dv.SetSide(s)
		} else {
			dv.CycleSide(cmpStep(args.Step))
		}
		a.status = fmt.Sprintf("diff showing %s: %s", dv.Side(), plural(dv.Lines(), "line"))
		return nil
	}
	v, ok := a.panels[a.target(args)].view().(*pivot.View)
	if !ok {
		a.status = "no sample list in " + a.title(a.target(args))
		return nil
	}
	if args.Point {
		s, hit := v.SplitAt(views.Point{X: args.X, Y: args.Y})
		if !hit {
			return nil
		}
		v.SetSplit(s)
	} else {
		v.CycleSplit(cmpStep(args.Step))
	}
	all, mal, good := v.SplitCounts()
	a.status = fmt.Sprintf("showing %s: %d of %d rows (%d malware, %d goodware)", map[pivot.Split]string{pivot.SplitAll: "every row",
		pivot.SplitMal: "the malware", pivot.SplitGood: "the goodware"}[v.Split()], v.Rows(), all, mal, good)
	return nil
}

// --- pivot composition ---

// pivotTerms is the tab's pivot as terms.
func (t *sampleTab) pivotTerms() []index.PivotTerm { return index.ParsePivotExpr(t.pivotKey) }

// cmdPivotCompose is & and |: the selected evidence's samples
// intersected with, or added to, the pivot that is showing.
func (a *App) cmdPivotCompose(args Args) tea.Cmd {
	op, word := index.And, "∩"
	if args.Name == "or" {
		op, word = index.Or, "∪"
	}
	if ok, why := canPivotCompose(a, args); !ok {
		a.status = why
		return nil
	}
	key := args.Key
	if key == "" {
		id := a.target(args)
		if args.Point {
			if nav, ok := a.panels[id].view().(views.Navigator); ok && !nav.MoveTo(views.Point{X: args.X, Y: args.Y}) {
				return nil
			}
		}
		a.followCursor(id)
		key = a.sel.key
	}
	k, err := evidence.ParseKey(key)
	_, _, timeTerm := index.ParseTimeTerm(key) // a pivot term, not an evidence key
	switch {
	case key == "":
		a.status = "no evidence selected: put the cursor on the second key in the Evidence panel (n / N)"
		return nil
	case timeTerm:
	case err != nil:
		a.status = "not an evidence key: " + key
		return nil
	case !session.Indexed(k.Kind):
		a.status = k.Kind.String() + " evidence is not indexed, so it does not pivot"
		return nil
	}
	t := a.sampleTab
	terms := t.pivotTerms()
	if len(terms) >= index.MaxPivotTerms {
		a.status = fmt.Sprintf("a pivot takes at most %d keys (p starts a new one)", index.MaxPivotTerms)
		return nil
	}
	if last := terms[len(terms)-1]; last.Key == key && (len(terms) == 1 || last.Op == op) {
		a.status = "the pivot already ends with " + key
		return nil
	}
	expr := index.PivotExpr(append(terms, index.PivotTerm{Op: op, Key: key}))
	a.selectKey(key)
	a.showPivot(expr)
	a.status = "pivot " + word + " " + key
	return nil
}

func canPivotCompose(a *App, _ Args) (bool, string) {
	t := a.sampleTab
	switch {
	case t == nil || t.buf == nil:
		return false, noSample
	case a.pivotDB == nil:
		return false, "no index: pivots need staticbench corpus analyze"
	case t.pivotView == nil || t.pivotKey == "" || t.pivotCode:
		return false, "no pivot to combine with: p pivots on evidence first"
	}
	if _, ok := a.pivotDB.(pivotSetLookup); !ok {
		return false, "this index cannot combine pivots"
	}
	return true, ""
}

// sharedTimeout bounds one shared-evidence query.
const sharedTimeout = 30 * time.Second

// indexedKeys are the tab's evidence keys the corpus index can hold.
func (t *sampleTab) indexedKeys() []string {
	if t.ev == nil {
		return nil
	}
	var keys []string
	for _, e := range t.ev.All() {
		if session.Indexed(e.Kind) {
			keys = append(keys, e.Key)
		}
	}
	return keys
}

// hasPivot: a key pivot is showing in the tab (menus).
func hasPivot(a *App, _ layout.ID) bool {
	t := a.sampleTab
	return t != nil && t.pivotView != nil && t.pivotKey != "" && !t.pivotCode
}

// wantPivotShared keeps the pivot list's shared-evidence column
// answered: how many of the open sample's indexed keys each row carries,
// asked again when the rows, the generation or the sample's evidence
// change.
func (a *App) wantPivotShared() {
	t := a.sampleTab
	if t == nil || t.pivotView == nil || t.pivotCode || t.buf == nil {
		return
	}
	// Only for a pinned list (p, a composed or time pivot): a list that
	// follows the selection would ask for every key the cursor passes.
	key := t.pivotKey
	if key == "" {
		return
	}
	db, ok := a.pivotDB.(sharedLookup)
	st := a.pivots[key]
	if !ok || st == nil || !st.done || st.err != nil {
		return
	}
	nkeys := 0
	if t.ev != nil {
		for _, e := range t.ev.All() {
			if session.Indexed(e.Kind) {
				nkeys++
			}
		}
	}
	s := &t.fnd.shared
	if s.asking || s.done && s.key == key && s.gen == a.gen && s.nkeys == nkeys && s.rows == len(st.res.Rows) {
		return
	}
	s.asking = true
	ids := make([]int64, 0, len(st.res.Rows))
	by := make(map[int64]evidence.BufferID, len(st.res.Rows))
	for i := range st.res.Rows {
		r := &st.res.Rows[i]
		if r.ID != 0 {
			ids = append(ids, r.ID)
			by[r.ID] = r.SHA256
		}
	}
	m := pivotSharedMsg{tab: t.buf.ID, key: key, gen: a.gen, nkeys: nkeys, rows: len(st.res.Rows)}
	keys, ctx := t.indexedKeys(), a.ctx
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, sharedTimeout)
		defer cancel()
		shared, err := db.SharedEvidence(ctx, keys, ids)
		if err != nil {
			m.err = err
			return m
		}
		m.m = make(map[evidence.BufferID]int, len(shared))
		for id, n := range shared {
			m.m[by[id]] = n
		}
		return m
	})
}

func (a *App) applyPivotShared(m pivotSharedMsg) {
	t := a.tabOf(m.tab)
	if t == nil {
		return
	}
	s := &t.fnd.shared
	s.asking = false
	s.done, s.key, s.gen, s.nkeys, s.rows = true, m.key, m.gen, m.nkeys, m.rows
	if m.err == nil {
		s.m = m.m
	}
}

// --- the finder ---

// finderIndexOf is the index the finder reads, when there is one.
func finderIndexOf(a *App) finderIndex {
	fx, _ := a.pivotDB.(finderIndex)
	return fx
}

// selfKeys counts the open sample's indexed keys when it is a member.
func (t *sampleTab) selfKeys() int {
	if t.fnd.noSelf || t.ev == nil {
		return 0
	}
	n := 0
	for _, e := range t.ev.All() {
		if session.Indexed(e.Kind) {
			n++
		}
	}
	return n
}

// wantFinder keeps the active tab's Common view answered: a run for the
// selection as it stands, started again when the selection, the mode,
// the generation or the open sample's evidence changes.
func (a *App) wantFinder() {
	t := a.sampleTab
	if t == nil || t.buf == nil || t.provisional || !finderOn(t) {
		return
	}
	f := &t.fnd
	key := finderKey{rev: f.rev, gen: a.gen, nkeys: t.selfKeys()}
	if f.running {
		if f.runKey != key && f.cancel != nil {
			f.cancel() // its answer would be stale: the next Update starts the new run
		}
		return
	}
	if f.done && f.doneKey == key {
		return
	}
	ids := t.members()
	if len(ids) < 2 {
		a.stopFinderScan(t)
		f.done, f.doneKey, f.res, f.rows, f.err, f.note, f.scanNote = true, key, nil, nil, nil, "", ""
		f.rowsRev++
		return
	}
	in := finderInput{tab: t.buf.ID, key: key, ids: ids, self: -1, db: finderIndexOf(a), path: a.samplePath,
		cache: &a.extracts, chaff: a.chaffFilter, open: map[evidence.BufferID]openMember{}}
	if id, ok := t.selfID(); ok && !f.noSelf {
		in.self = slices.Index(ids, id)
	}
	// A member that is open in a tab is read from that tab's mapping,
	// with the parse and the evidence the tab already has: it may be a
	// file no corpus holds. Mappings stay until the session ends.
	for _, o := range a.allTabs() {
		if id, ok := o.selfID(); ok && slices.Contains(ids, id) {
			in.open[id] = openMember{data: o.buf.Data, file: o.file, keys: o.indexedKeys(), format: o.buf.Format.Format}
		}
	}
	ctx, cancel := context.WithTimeout(ctxOf(t), finderTimeout)
	f.running, f.runKey, f.cancel = true, key, cancel
	a.queued = append(a.queued, tabCmd(ctx, "finder", func(ctx context.Context) tea.Msg {
		defer cancel()
		return runFinder(ctx, in)
	}, func(err error) tea.Msg {
		return finderMsg{tab: in.tab, key: in.key, self: -1, err: err}
	}))
}

// finderInput is what one run reads.
type finderInput struct {
	tab   evidence.BufferID
	key   finderKey
	ids   []evidence.BufferID
	db    finderIndex
	path  func(evidence.BufferID) string
	cache *extractCache
	chaff finder.Scorer

	self int // index of the open sample in ids; -1
	open map[evidence.BufferID]openMember
}

// openKeys are the open members' keys: the keys a corpus member that only
// it carries (a lone row, which the index holds without its text) is
// listed by, so a key an open sample shares with it still counts.
func openKeys(open map[evidence.BufferID]openMember) []string {
	var out []string
	for _, o := range open {
		out = append(out, o.keys...)
	}
	return out
}

// openMember is a member that is open in a sample tab.
type openMember struct {
	data []byte
	file *obj.File
	keys []string
	// format is the tab's sniffed format, for a file no corpus holds.
	format string
}

// runFinder is one run, off the UI goroutine: the members' rows and keys
// from the index, their bytes mapped read-only (and extracted when the
// cache has no extract for them), then finder.Run.
func runFinder(ctx context.Context, in finderInput) finderMsg {
	start := time.Now()
	m := finderMsg{tab: in.tab, key: in.key, self: -1}
	var known map[evidence.BufferID]index.SampleEvidence
	if in.db != nil {
		var err error
		if known, err = in.db.SamplesEvidence(ctx, in.ids, openKeys(in.open)); err != nil {
			m.err = err
			return m
		}
	}
	type slot struct {
		mem   finder.Member
		meta  cases.ClusterMember
		ok    bool
		close func() error
	}
	slots := make([]slot, len(in.ids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(runtime.GOMAXPROCS(0), 1))
	for i, id := range in.ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s := &slots[i]
			// A member whose bytes panic a parser is missing, not the
			// end of the process: this goroutine is not the program's,
			// so nothing would restore the terminal.
			defer func() {
				if recover() != nil {
					s.ok = false
				}
			}()
			s.mem.ID = id
			se := known[id]
			s.mem.Keys = se.Keys
			s.meta = cases.ClusterMember{ID: id, Format: se.Row.Format, Size: se.Row.Size}
			var file *obj.File
			parsed := false
			if o, isOpen := in.open[id]; isOpen {
				s.mem.Data, file, parsed = o.data, o.file, o.file != nil
				// The tab's evidence is the newer answer for an open
				// sample, and all there is when no corpus holds it.
				s.mem.Keys = union(s.mem.Keys, o.keys)
				if _, indexed := known[id]; !indexed {
					s.meta.Format, s.meta.Size = o.format, int64(len(o.data))
				}
			} else {
				if in.path == nil {
					return
				}
				data, closeFn, err := buffer.Map(in.path(id))
				if err != nil {
					return
				}
				s.mem.Data, s.close = data, closeFn
			}
			if s.mem.X = in.cache.get(id); s.mem.X == nil {
				if ctx.Err() != nil {
					return
				}
				if !parsed {
					file, _ = parsers.Parse(s.mem.Data) // nil for a buffer that is no object file
				}
				x, err := finder.Sample(ctx, s.mem.Data, file)
				if err != nil && x == nil {
					return
				}
				if err == nil {
					in.cache.put(id, x)
				}
				s.mem.X = x
			}
			s.ok = true
		}()
	}
	wg.Wait()
	defer func() {
		for _, s := range slots {
			if s.close != nil {
				_ = s.close()
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		m.err = err
		return m
	}
	var members []finder.Member
	for i, s := range slots {
		if !s.ok {
			m.missing++
			continue
		}
		if i == in.self {
			m.self = len(members)
		}
		members = append(members, s.mem)
		m.meta = append(m.meta, s.meta)
	}
	env := finder.Env{Chaff: in.chaff}
	if in.db != nil {
		env.Prevalence = in.db.Prevalence
	}
	res, err := finder.Run(ctx, members, finder.Options{}, env)
	m.res, m.err, m.took = res, err, time.Since(start)
	return m
}

// union is a's keys with b's added, sorted.
func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// finderStatus is the finder's state in words.
func (a *App) finderStatus(t *sampleTab) string {
	f := &t.fnd
	switch {
	case f.err != nil:
		return "commonality: " + f.err.Error()
	case len(t.members()) < 2:
		return "commonality needs two samples: " + a.pickHint(t)
	case f.res == nil:
		return fmt.Sprintf("reading %s…", plural(len(t.members()), "sample"))
	}
	r := f.res
	s := fmt.Sprintf("commonality: %s shared by %d or more of %d (%s strings, %s n-grams and %s keys in common",
		plural(len(f.rows), "row"), r.Need, r.N, views.Commas(r.Strings), views.Commas(r.Grams), views.Commas(r.Keys))
	if d := r.Dropped; d.Goodware+d.Chaff+d.Scanned > 0 {
		s += fmt.Sprintf("; goodware dropped %d by the index, %d by the chaff filter, %d by the scan", d.Goodware, d.Chaff, d.Scanned)
	}
	if d := r.Dropped.Junk; d > 0 {
		s += fmt.Sprintf("; %s not text (relocations, code bytes)", plural(d, "string"))
	}
	return s + fmt.Sprintf(") · %s", f.took.Round(time.Millisecond))
}

// --- the confirming scan ---

// finderRule is the item as a rule that matches where the item is.
func finderRule(name string, it *finder.Item) string {
	var body string
	switch it.Kind {
	case finder.KindString:
		body = cart.Quote([]byte(it.Text)) + " ascii wide"
	case finder.KindGram:
		body = "{ " + it.Pattern.Hex() + " }"
	default:
		return ""
	}
	return fmt.Sprintf("rule %s {\n  strings:\n    $a = %s\n  condition:\n    $a\n}\n", name, body)
}

// startFinderScan confirms the tab's unconfirmed rows against the
// goodware corpora: one rule per row, one pass.
func (a *App) startFinderScan(t *sampleTab) tea.Cmd {
	f := &t.fnd
	todo := f.res.Unconfirmed()
	db := finderIndexOf(a)
	switch {
	case len(todo) == 0:
		return nil
	case a.wizTester == nil || db == nil:
		f.scanNote = "strings and n-grams not scanned for in goodware (no corpus scanner)"
		return nil
	}
	var src strings.Builder
	rules := make(map[string]string, len(todo))
	names := make([]string, 0, len(todo))
	for i := range todo {
		name := fmt.Sprintf("SBF_%04d", i)
		r := finderRule(name, &todo[i])
		if r == "" {
			continue
		}
		src.WriteString(r)
		rules[name] = todo[i].ID
		names = append(names, name)
	}
	id := ruletest.NewID()
	ctx, cancel := context.WithCancel(ctxOf(t))
	f.scan = &finderScan{id: id, cancel: cancel, release: a.HoldProbes(), rules: rules}
	f.scanNote = fmt.Sprintf("confirming %d in goodware…", len(names))
	var tester RuleTester = abdiff.NewTester(&ruletest.Tester{})
	if a.wizTester != nil {
		tester = a.wizTester
	}
	home, sha, source := a.wizHome, t.buf.ID, src.String()
	job := func(ctx context.Context, publish func(tea.Msg)) {
		done := finderScanDone{ID: id}
		defer func() { publish(done) }()
		qctx, qcancel := context.WithTimeout(ctx, queryTimeout)
		corpora, err := db.Corpora(qctx)
		qcancel()
		if err != nil {
			done.Err = err
			return
		}
		var good []string
		for _, c := range corpora {
			if c.Polarity == index.Good {
				good = append(good, c.Name)
			}
		}
		if len(good) == 0 {
			done.Err = errNoGoodware
			return
		}
		prelude := rulesets.DefaultPrelude
		if home != nil {
			if st, err := home.Setup(ctx, sha); err == nil && st.Prelude != "" {
				prelude = st.Prelude
			}
		}
		var mu sync.Mutex
		counts := make(map[string]int, len(names))
		for _, n := range names {
			counts[rules[n]] = 0
		}
		req := ruletest.Request{ID: id, Prelude: prelude, Source: source, Rules: names, Corpora: good,
			OnHit: func(h scan.FileHit) {
				if !h.Target.Good {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				for _, mt := range h.Matches {
					if item, ok := rules[mt.Rule]; ok {
						counts[item]++
					}
				}
			}}
		_, err = tester.Run(ctx, req, func(msg tea.Msg) {
			if p, ok := msg.(ruletest.Progress); ok && p.Report != nil {
				ph := p.Report.Phases[scan.PhaseGood]
				publish(finderScanMsg{ID: id, Seen: ph.Scanned + ph.Unscanned(), Total: ph.Planned})
			}
		})
		if err != nil {
			done.Err = err
			return
		}
		mu.Lock()
		done.Good = counts
		mu.Unlock()
	}
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "commonality", func(bctx context.Context, publish func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			job(jctx, publish)
			return nil
		})
		return nil
	}
	return func() tea.Msg {
		var b finderBatch
		job(ctx, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	}
}

var errNoGoodware = errors.New("no goodware corpus")

func (a *App) stopFinderScan(t *sampleTab) {
	if s := t.fnd.scan; s != nil {
		s.cancel()
		s.release()
		t.fnd.scan = nil
	}
}

// --- the Common view ---

func (a *App) commonState(t *sampleTab) common.State {
	f := &t.fnd
	s := common.State{Rows: f.rows, Rev: f.rowsRev, Picked: len(t.members()), Running: f.running, Err: f.err,
		Scan: f.scanNote, Scanning: f.scan != nil, Note: f.note}
	if f.res != nil {
		s.N = f.res.N
	}
	switch {
	case len(t.members()) < 2:
		s.Empty = "Nothing to compare yet: " + t.selectionText() + ".\n" +
			"This view lists what a group of samples has in common, so it needs at least two.\n" +
			"1. Select a piece of evidence: the Inspector pane lists who else has it (p gives that list the keys).\n" +
			"2. Tick samples there: Space or a click on [ ] ticks a row, a ticks every row.\n" +
			"3. Come back to this tab: what the ticked samples share is listed here."
	case f.running || !f.done:
		s.Empty = "reading the samples…"
	default:
		s.Empty = fmt.Sprintf("nothing that %d of the %d samples share is absent from goodware", max(needOf(f.res), 2), len(t.members()))
	}
	s.InCart = a.finderInCart(t)
	return s
}

func needOf(r *finder.Result) int {
	if r == nil {
		return 0
	}
	return r.Need
}

// cmdFinder is finder.open (g M): the Common view on the selection.
func (a *App) cmdFinder(Args) tea.Cmd {
	t := a.sampleTab
	if ok, why := canFinder(a, Args{}); !ok {
		a.status = why
		return nil
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return nil
	}
	t.fnd.on = true
	p.show(a.commonView(t))
	a.focus = PanelCenter
	a.status = a.finderStatus(t)
	return nil
}

// commonView is t's Common view, made on first use (newTab makes it).
func (a *App) commonView(t *sampleTab) *common.View {
	if t.fnd.view == nil {
		t.fnd.view = common.New(func() common.State { return a.commonState(t) })
	}
	return t.fnd.view
}

// finderOn reports whether t's Common view is to be answered: g M asked
// for it, or its tab is the one showing, which counts as asking from
// then on.
func finderOn(t *sampleTab) bool {
	if !t.fnd.on && t.fnd.view != nil {
		if p := t.panels[PanelCenter]; p != nil && p.view() == views.View(t.fnd.view) {
			t.fnd.on = true
		}
	}
	return t.fnd.on
}

func canFinder(a *App, _ Args) (bool, string) {
	switch {
	case a.sampleTab == nil || a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	}
	return true, ""
}

// finderLocate is where row it sits in the open sample: its evidence
// key (a key row the sample has, or a string it lists) and its bytes.
func (a *App) finderLocate(t *sampleTab, it *finder.Item) (key string, sp *evidence.Span, ok bool) {
	f := &t.fnd
	if f.res == nil || f.self < 0 || it.Members&(1<<f.self) == 0 {
		return "", nil, false
	}
	if !it.Kind.Scanned() {
		return it.Key, nil, true
	}
	l, found := f.res.Locate(it, f.self)
	if !found {
		return "", nil, false
	}
	sp = &evidence.Span{BufferID: t.buf.ID, Offset: l.Offset, Length: l.Length, Label: "common " + it.Kind.String()}
	if it.Kind == finder.KindString {
		enc := evidence.EncASCII
		if l.Wide {
			enc = evidence.EncUTF16LE
		}
		k := evidence.StringValueKey(enc, it.Text).String()
		if t.ev != nil {
			if _, has := t.ev.Key(k); has {
				key = k
			}
		}
	}
	return key, sp, true
}

// finderJump is Enter or a double-click on a Common row: the item in
// the open sample.
func (a *App) finderJump(args Args) bool {
	v, ok := a.panels[a.target(args)].view().(*common.View)
	if !ok {
		return false
	}
	var it *finder.Item
	if args.Point {
		it, ok = v.ItemAt(views.Point{X: args.X, Y: args.Y})
	} else {
		it, ok = v.CursorItem()
	}
	if !ok {
		return true
	}
	t := a.sampleTab
	key, sp, in := a.finderLocate(t, it)
	switch {
	case !in:
		a.status = "this sample does not have it: " + a.finderWho(t, it)
	case sp != nil:
		a.jumpHex(sp.Offset, sp.Length)
		a.status = fmt.Sprintf("%s at %#x in this sample", it.Kind, sp.Offset)
	case key != "":
		a.jumpEvidence(key)
	}
	return true
}

// finderWho names the samples that have row it.
func (a *App) finderWho(t *sampleTab, it *finder.Item) string {
	var names []string
	for i, id := range t.fnd.res.Members {
		if it.Members&(1<<i) != 0 {
			names = append(names, pivot.ShortHash(id))
		}
	}
	const show = 4
	if len(names) > show {
		names = append(names[:show], fmt.Sprintf("and %d more", len(names)-show))
	}
	return strings.Join(names, ", ") + " (O on a pivot row opens one)"
}

// finderItem is the cart item row it becomes in the open sample.
func (a *App) finderItem(t *sampleTab, it *finder.Item) (evidence.CartItem, bool) {
	key, sp, ok := a.finderLocate(t, it)
	if !ok {
		return evidence.CartItem{}, false
	}
	note := fmt.Sprintf("commonality: %d of %d selected, score %.2f", it.Cover, t.fnd.res.N, it.Score)
	fl := evidence.CartItem{Note: note}
	switch {
	case it.Kind == finder.KindGram:
		// The whole instructions the n-gram was cut from: the cart masks
		// them with the normalizer and trims to the same pattern.
		l, _ := t.fnd.res.Locate(it, t.fnd.self)
		w := l.Window
		w.BufferID, w.Label = t.buf.ID, "common code"
		fl.Span, fl.Mask = &w, codesig.MaskOperands.String()
	case key != "":
		fl.Key = key
	default:
		fl.Span = sp // a string the Strings engine has not listed: its bytes
	}
	return fl, true
}

// finderInCart reports the rows of the tab's finder that are in its
// cart, by item ID.
func (a *App) finderInCart(t *sampleTab) map[string]bool {
	if t.cs.kase == nil || len(t.fnd.rows) == 0 {
		return nil
	}
	out := map[string]bool{}
	for i := range t.fnd.rows {
		it := &t.fnd.rows[i]
		fl, ok := a.finderItem(t, it)
		if !ok {
			continue
		}
		if g := findItem(t.cs.kase.Items, &fl); g != nil {
			out[it.ID] = true
		}
	}
	return out
}

// findItem is the item of items over the same key, or the same span and
// masking (a span item's key is "" or the region:sel key the cart hashed
// for it).
func findItem(items []evidence.CartItem, fl *evidence.CartItem) *evidence.CartItem {
	for i := range items {
		g := &items[i]
		switch {
		case fl.Key != "" && g.Key == fl.Key && g.Span == nil:
			return g
		case fl.Key == "" && (g.Key == "" || evidence.IsSelectionKey(g.Key)) && fl.Span != nil && g.Span != nil && g.Mask == fl.Mask &&
			g.Span.BufferID == fl.Span.BufferID && g.Span.Offset == fl.Span.Offset && g.Span.Length == fl.Span.Length:
			return g
		}
	}
	return nil
}

// finderToCart is c on the Common view: the marked rows, or the row
// under the cursor, go to the open sample's cart, and the samples they
// came from are pinned as true positives.
func (a *App) finderToCart(v *common.View, args Args) tea.Cmd {
	if !a.caseReady() {
		return nil
	}
	t := a.sampleTab
	items := v.Marked()
	if args.Point || len(items) == 0 {
		var it *finder.Item
		var ok bool
		if args.Point {
			it, ok = v.ItemAt(views.Point{X: args.X, Y: args.Y})
		} else {
			it, ok = v.CursorItem()
		}
		if !ok {
			a.status = "no row here"
			return nil
		}
		items = []finder.Item{*it}
	}
	c := t.cs.kase
	added, had, absent, changed := 0, 0, 0, false
	var sources uint64
	var last evidence.CartID
	// What the finder knows of each row goes into the case with it: the
	// cluster template tunes the rule from it.
	self, _ := t.selfID()
	cluster := cmp.Or(c.Cluster.Clone(), &cases.Cluster{})
	record := func(id evidence.CartID, it *finder.Item) {
		row := cases.ClusterRow{Item: id, Of: t.fnd.res.N, Cover: it.Cover, BothWidths: it.Kind == finder.KindString && it.ASCII && it.Wide}
		for i, id := range t.fnd.res.Members {
			if it.Members&(1<<i) != 0 && id != self {
				row.Members = append(row.Members, id)
			}
		}
		cluster.Row(row)
	}
	rules := 0
	for i := range items {
		it := &items[i]
		if it.Kind == finder.KindRule { // a rule's match is not rule content
			rules++
			continue
		}
		fl, ok := a.finderItem(t, it)
		if !ok {
			absent++
			continue
		}
		sources |= it.Members
		if g := findItem(c.Items, &fl); g != nil {
			record(g.ID, it)
			had++
			continue
		}
		last = c.Add(fl, a.now()).ID
		record(last, it)
		added++
		changed = true
	}
	// The samples the rows came from: pinned true positives.
	pinned := 0
	for i, id := range t.fnd.res.Members {
		if sources&(1<<i) == 0 || id == self {
			continue
		}
		if i < len(t.fnd.meta) {
			cluster.Member(t.fnd.meta[i])
		}
		if c.Pin(id) {
			pinned++
			changed = true
		}
		if t.wiz.draft != nil && t.wiz.spec.AddRef(id, true, pinNote) {
			t.wiz.specVer++
			t.wiz.viewVer++
		}
	}
	if len(cluster.Rows) > 0 && !reflect.DeepEqual(c.Cluster, cluster) {
		c.Cluster, changed = cluster, true
		t.wiz.finderStale = true // the drafts take it with the next Update
	}
	if changed {
		a.caseChanged(t)
	}
	v.ClearMarks()
	var parts []string
	if added > 0 {
		parts = append(parts, fmt.Sprintf("%s added to the cart", plural(added, "row")))
		if added == 1 {
			parts[0] = fmt.Sprintf("%v added to the cart", last)
		}
	}
	if had > 0 {
		parts = append(parts, fmt.Sprintf("%d already there", had))
	}
	if absent > 0 {
		parts = append(parts, fmt.Sprintf("%d not in this sample (open a sample that has them to take them)", absent))
	}
	if rules > 0 {
		parts = append(parts, fmt.Sprintf("%s left out: a rule's match does not go in the cart", plural(rules, "rule")))
	}
	if pinned > 0 {
		parts = append(parts, fmt.Sprintf("%s pinned as true positives", plural(pinned, "sample")))
	}
	if len(parts) == 0 {
		parts = []string{"nothing to add"}
	}
	a.status = strings.Join(parts, " · ") + " (C lists the cart, W opens the wizard)"
	return nil
}

// pinNote is the note of a reference the finder pinned.
const pinNote = "pinned by the commonality finder"

// wizFinder is the case's finder cluster as the wizard reads it: the
// members with the rows each has. Nil when the finder has put nothing in the cart.
func wizFinder(c *cases.Case) *wizard.Finder {
	if c == nil || c.Cluster == nil || len(c.Cluster.Rows) == 0 {
		return nil
	}
	f := &wizard.Finder{Rows: map[evidence.CartID]wizard.FinderRow{}}
	has := map[evidence.BufferID][]evidence.CartID{}
	for _, r := range c.Cluster.Rows {
		f.Rows[r.Item] = wizard.FinderRow{Of: r.Of, Cover: r.Cover, BothWidths: r.BothWidths}
		for _, id := range r.Members {
			has[id] = append(has[id], r.Item)
		}
	}
	for _, m := range c.Cluster.Members {
		f.Members = append(f.Members, wizard.Member{SHA256: m.ID, Format: m.Format, Size: m.Size, Items: has[m.ID]})
	}
	return f
}

// applyPins adds the case's pinned true positives to a new draft's test.
func (t *sampleTab) applyPins() {
	if t.cs.kase == nil {
		return
	}
	for _, id := range t.cs.kase.Pins {
		t.wiz.spec.AddRef(id, true, pinNote)
	}
}

// finderCopy is y on the Common view: the row as YARA-X.
func (a *App) finderCopy(v *common.View, args Args) tea.Cmd {
	var it *finder.Item
	var ok bool
	if args.Point {
		it, ok = v.ItemAt(views.Point{X: args.X, Y: args.Y})
	} else {
		it, ok = v.CursorItem()
	}
	if !ok {
		a.status = "no row here"
		return nil
	}
	var s string
	switch it.Kind {
	case finder.KindString:
		mods := "ascii"
		switch {
		case it.Wide && it.ASCII:
			mods = "ascii wide"
		case it.Wide:
			mods = "wide"
		}
		s = "$s = " + cart.Quote([]byte(it.Text)) + " " + mods
	case finder.KindGram:
		s = "$h = { " + it.Pattern.Hex() + " }"
	default:
		s = it.Key
	}
	a.status = "copied " + s
	return a.clip(s)
}

func finderCommands() []Command {
	return []Command{
		{
			ID: "select.all", Title: "Tick every row (again: none)",
			Bindings: []Binding{{Keys: []string{"a"}, Short: "Select every row",
				Title: "Select every row: the samples of a pivot list for the commonality finder, or the finder's rows for the cart"}},
			Run: (*App).cmdSelectAll, Keep: true,
		},
		{
			ID: "select.tabs", Title: "Selection: add the samples of the other open tabs (again: take them out)",
			Bindings: []Binding{{Keys: []string{"g A"}, Short: "Select the open tabs' samples"}},
			Run:      (*App).cmdSelectTabs, Keep: true,
		},
		{
			ID: "pivot.split", Title: "Sample list: all, malware or goodware (diff: one side)",
			Bindings: []Binding{{Keys: []string{"t"}, Args: Args{Step: 1}, Short: "All / malware / goodware",
				Title: "Sample list: show every row, the malware or the goodware (in a diff: all, A only, B only, both, changed)"}},
			Run: (*App).cmdPivotSplit, Keep: true,
		},
		{
			ID: "pivot.time", Title: "Pivot on a timestamp",
			Bindings: []Binding{
				{Keys: []string{"="}, Args: Args{Name: "exact"}, Short: "Pivot: this exact second",
					Title: "Pivot on the timestamp: samples with this exact second in any timestamp field"},
				{Keys: []string{"~"}, Args: Args{Name: "day"}, Short: "Pivot: within 24 hours",
					Title: "Pivot on the timestamp: samples with any timestamp within 24 hours of it, nearest first"},
			},
			Run: (*App).cmdPivotTime, Jump: true,
		},
		{
			ID: "pivot.compose", Title: "Combine pivots",
			Bindings: []Binding{
				{Keys: []string{"&"}, Args: Args{Name: "and"}, Short: "Pivot ∩ this key",
					Title: "Pivot: intersect with the selected evidence (∩: samples that also carry it)"},
				{Keys: []string{"|"}, Args: Args{Name: "or"}, Short: "Pivot ∪ this key",
					Title: "Pivot: union with the selected evidence (∪: add the samples that carry it)"},
			},
			Run: (*App).cmdPivotCompose, Jump: true,
		},
		{
			ID: "finder.open", Title: "Commonality finder",
			Bindings: []Binding{{Keys: []string{"g M"}, Short: "Commonality finder",
				Title: "Commonality finder: what the selected samples share and goodware does not"}},
			Run: (*App).cmdFinder, Jump: true,
		},
	}
}

// ExtractCache keeps samples' extractions between FinderRun calls.
type ExtractCache = extractCache

// FinderRun is one run of the commonality finder over corpus samples, as
// the Common view's tea.Cmd makes it: the samples' rows and keys from db,
// their bytes mapped read-only from path and extracted unless cache has
// them, then the ranking. It returns the result and how many samples
// could not be read. The budget benchmark times it (bench:
// TestBudgetFinder20).
func FinderRun(ctx context.Context, db finderIndex, path func(evidence.BufferID) string, cache *ExtractCache,
	ids []evidence.BufferID, chaff finder.Scorer) (*finder.Result, int, error) {
	m := runFinder(ctx, finderInput{ids: ids, db: db, path: path, cache: cache, chaff: chaff, self: -1})
	return m.res, m.missing, m.err
}
