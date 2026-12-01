package tui

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/samplediff"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/tui/views/pivot"
)

// Diff mode.
//
// d diffs two samples: the open one and the one other sample of the
// selection, or the row under the cursor of a sample list when nothing
// else is picked. The Diff view lists what only A has, what only B has,
// what both have and what changed: the sections aligned by name and
// content with each changed pair's byte ranges, the feature values that
// changed, and rules, capa matches, imports, exports, resources, other
// features and strings as sets, each key with its corpus prevalence.
//
// The diff runs in a tea.Cmd: the other sample is mapped read-only from
// the store and parsed (a sample that is open in a tab is read from that
// tab), the keys come from the index and the open tab's evidence, and
// one index query answers the prevalence of every key listed. Nothing
// here runs on the UI goroutine, and no sample is executed.
//
// The changed ranges of the open sample are highlighted in its Hex view
// (theme.Changed, over the evidence highlights until d hides them), ] d
// and [ d step
// through them, and g = hands the two samples to the commonality finder:
// what both builds have is what survived the rebuild.

// diffTimeout bounds one run: two samples mapped, parsed and compared,
// and two index queries.
const diffTimeout = 2 * time.Minute

// diffIndex is what a diff reads of the index (*index.DB has it).
type diffIndex interface {
	SamplesEvidence(ctx context.Context, shas []evidence.BufferID, also []string) (map[evidence.BufferID]index.SampleEvidence, error)
	Prevalence(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error)
}

// diffKey is what a run answers for.
type diffKey struct {
	a, b   evidence.BufferID
	gen    int64
	nkeys  int  // the open sample's indexed keys, when it is A
	parsed bool // and whether its parse has landed
}

// diffSpan is one changed range of A, by file offset.
type diffSpan struct {
	off, n  int64
	sec, op int
}

// diffState is a tab's diff.
type diffState struct {
	view *diffview.View
	// a and b are the pair asked for; set is false until d names one.
	a, b evidence.BufferID
	set  bool

	running bool
	runKey  diffKey
	cancel  context.CancelFunc
	done    bool
	doneKey diffKey
	res     *samplediff.Result
	prev    map[string]evidence.Prevalence
	prevOK  bool
	rowB    index.PivotRow // B's corpus row, when the index has it
	err     error
	took    time.Duration
	rev     int

	// spans are A's changed ranges in file order; marks draws them in
	// the Hex view.
	spans []diffSpan
	marks bool
}

type diffMsg struct {
	tab  evidence.BufferID
	key  diffKey
	res  *samplediff.Result
	prev map[string]evidence.Prevalence
	// prevOK: the prevalence lookup ran (false with no index).
	prevOK bool
	rowB   index.PivotRow
	err    error
	took   time.Duration
}

func diffIndexOf(a *App) diffIndex {
	dx, _ := a.pivotDB.(diffIndex)
	return dx
}

// diffOpen reports whether the diff's A is the tab's own sample.
func (t *sampleTab) diffOpen() bool {
	id, ok := t.selfID()
	return ok && t.dif.set && t.dif.a == id
}

// diffPair is the pair d would diff now: the selection when it is two
// samples, else the open sample and the row under the cursor of a
// sample list. why says what is missing.
func (a *App) diffPair(args Args) (x, y evidence.BufferID, ok bool, why string) {
	t := a.sampleTab
	if t == nil || t.buf == nil {
		return x, y, false, noSample
	}
	if t.provisional {
		return x, y, false, "the sample is still being hashed"
	}
	ids := t.members()
	if len(ids) == 2 {
		return ids[0], ids[1], true, ""
	}
	self, _ := t.selfID()
	if rp, isList := a.panels[a.target(args)].view().(views.RowPicker); isList && len(ids) < 2 {
		if id, hit := rp.CursorSample(); hit && id != self {
			return self, id, true, ""
		}
	} else if !isList && len(ids) < 2 && t.pinned() && t.pivotView != nil {
		// From another view (the compare bar's [diff], d in Common): the
		// row under the cursor of the pivot list, when the analyst pinned
		// it. A list that only follows the selection is not asked.
		if id, hit := t.pivotView.CursorSample(); hit && id != self {
			return self, id, true, ""
		}
	}
	if t.dif.set {
		return t.dif.a, t.dif.b, true, "" // the pair that is showing
	}
	switch n := len(ids); {
	case n > 2:
		return x, y, false, fmt.Sprintf("a diff takes two samples and %d are selected (space unpicks a row)", n)
	default:
		return x, y, false, "a diff takes two samples: tick one row in the pivot list (space), or put the cursor on it"
	}
}

func canDiff(a *App, args Args) (bool, string) {
	_, _, ok, why := a.diffPair(args)
	return ok, why
}

func canDiffCommon(a *App, _ Args) (bool, string) {
	switch t := a.sampleTab; {
	case t == nil || t.buf == nil:
		return false, noSample
	case !t.dif.set:
		return false, "no diff yet: d diffs this sample with a selected one"
	}
	return true, ""
}

func canDiffStep(a *App, args Args) (bool, string) {
	if ok, why := canDiffCommon(a, args); !ok {
		return false, why
	}
	switch t := a.sampleTab; {
	case !t.diffOpen():
		return false, "neither sample of the diff is the open one (O opens one)"
	case t.dif.res == nil:
		return false, "the diff is still being read"
	case len(t.dif.spans) == 0:
		return false, "no aligned section of the two samples has changed bytes"
	}
	return true, ""
}

// hasDiff: the tab has a diff with changed ranges to step through
// (menus).
func hasDiff(a *App, _ layout.ID) bool {
	ok, _ := canDiffStep(a, Args{})
	return ok
}

// inDiffOrSamples: the view is a sample list or the Diff view (t).
func inDiffOrSamples(a *App, args Args) (bool, string) {
	switch a.panels[a.target(args)].view().(type) {
	case *pivot.View, *diffview.View:
		return true, ""
	}
	return false, "no sample list or diff in this view (p pivots on evidence, d diffs two samples)"
}

// canOpenSample: O opens a sample of a sample list, or the diff's other
// sample.
func canOpenSample(a *App, args Args) (bool, string) {
	switch a.panels[a.target(args)].view().(type) {
	case views.SamplePicker, *diffview.View:
		return true, ""
	}
	return false, "no sample list in this view (p pivots on evidence)"
}

// cmdDiff is d: diff two samples. On the Diff view, with no other pair
// selected, it shows or hides the changed ranges in Hex.
func (a *App) cmdDiff(args Args) tea.Cmd {
	t := a.sampleTab
	x, y, ok, why := a.diffPair(args)
	if !ok {
		a.status = why
		return nil
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return nil
	}
	d := &t.dif
	_, onDiff := a.panels[a.target(args)].view().(*diffview.View)
	if onDiff && d.set && d.a == x && d.b == y {
		d.marks = !d.marks
		if d.marks {
			a.status = fmt.Sprintf("%s highlighted in Hex (] d steps through them)", plural(len(d.spans), "changed range"))
		} else {
			a.status = "changed ranges no longer highlighted in Hex (d shows them again)"
		}
		return nil
	}
	if !d.set || d.a != x || d.b != y {
		if d.cancel != nil {
			d.cancel()
		}
		d.a, d.b, d.set = x, y, true
		d.done, d.res, d.prev, d.prevOK, d.err, d.spans, d.rowB = false, nil, nil, false, nil, nil, index.PivotRow{}
		d.marks = true
		d.rev++
	}
	p.show(a.diffView(t))
	a.focus = PanelCenter
	a.status = a.diffStatus(t)
	return nil
}

// diffView is t's Diff view, made on first use (newTab makes it).
func (a *App) diffView(t *sampleTab) *diffview.View {
	if t.dif.view == nil {
		t.dif.view = diffview.New(func() diffview.State { return a.diffViewState(t) })
	}
	return t.dif.view
}

// diffName is a sample of the diff in words: its short hash, and that it
// is the open one or what the index calls it.
func (a *App) diffName(t *sampleTab, id evidence.BufferID, row *index.PivotRow) string {
	s := pivot.ShortHash(id)
	if self, ok := t.selfID(); ok && self == id {
		return s + " (this)"
	}
	if row != nil && row.ID != 0 {
		if row.Good && !row.Mal {
			s += " good"
		}
	}
	return s
}

func (a *App) diffViewState(t *sampleTab) diffview.State {
	d := &t.dif
	s := diffview.State{Res: d.res, Rev: d.rev, Prev: d.prev, PrevDone: d.prevOK, Running: d.running || !d.done, Err: d.err, Open: t.diffOpen()}
	if !d.set {
		s.Empty = "nothing diffed yet · press d on a row of the pivot list, or right-click → Diff with this sample"
		return s
	}
	s.A, s.B = a.diffName(t, d.a, nil), a.diffName(t, d.b, &d.rowB)
	switch {
	case d.err != nil:
		s.Empty = "no diff: " + d.err.Error()
	case d.res == nil:
		s.Empty = "reading the two samples…"
	default:
		s.Empty = "nothing on this side (t shows the next)"
	}
	if s.Open {
		s.StringKey = func(r *samplediff.Row) string { return t.diffStringKey(r) }
	}
	return s
}

// diffStringKey is the open sample's string evidence for a string row,
// when its Strings list has it.
func (t *sampleTab) diffStringKey(r *samplediff.Row) string {
	if t.ev == nil || r.AOff < 0 {
		return ""
	}
	for _, enc := range []string{evidence.EncASCII, evidence.EncUTF16LE} {
		k := evidence.StringValueKey(enc, r.Text).String()
		if _, has := t.ev.Key(k); has {
			return k
		}
	}
	return ""
}

// wantDiff keeps the active tab's diff answered: a run for the pair as
// asked, started again when the index generation moves or the open
// sample's parse or evidence lands.
func (a *App) wantDiff() {
	t := a.sampleTab
	if t == nil || !t.dif.set || t.buf == nil || t.provisional {
		return
	}
	d := &t.dif
	key := diffKey{a: d.a, b: d.b, gen: a.gen}
	if t.diffOpen() {
		key.parsed = t.file != nil || t.doc != nil
		key.nkeys = len(t.indexedKeys())
	}
	if d.running {
		if d.runKey != key && d.cancel != nil {
			d.cancel() // its answer would be stale: the next Update starts the new run
		}
		return
	}
	if d.done && d.doneKey == key {
		return
	}
	in := diffInput{tab: t.buf.ID, key: key, db: diffIndexOf(a), path: a.samplePath, open: map[evidence.BufferID]openMember{}, tlsh: map[evidence.BufferID]string{}, features: a.featureKeys()}
	for _, o := range a.allTabs() {
		if id, ok := o.selfID(); ok && (id == d.a || id == d.b) {
			in.open[id] = openMember{data: o.buf.Data, file: o.file, keys: o.indexedKeys(), format: o.buf.Format.Format}
			if o.digests != nil {
				in.tlsh[id] = o.digests.TLSH
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctxOf(t), diffTimeout)
	d.running, d.runKey, d.cancel = true, key, cancel
	a.queued = append(a.queued, tabCmd(ctx, "sample diff", func(ctx context.Context) tea.Msg {
		defer cancel()
		return runDiff(ctx, in)
	}, func(err error) tea.Msg {
		return diffMsg{tab: in.tab, key: in.key, err: err}
	}))
}

// diffInput is what one run reads.
type diffInput struct {
	tab  evidence.BufferID
	key  diffKey
	db   diffIndex
	path func(evidence.BufferID) string
	// open are the samples of the pair that a tab has open, and tlsh
	// their whole-file digests.
	open map[evidence.BufferID]openMember
	tlsh map[evidence.BufferID]string
	// features runs the features slot over a side no tab has open and
	// gives its feature keys: the index keeps a key only that sample
	// carries as a hash (a lone row), so its own features would be missing
	// from "B only". Nil: the index's keys alone.
	features func(ctx context.Context, data []byte) []string
}

// featureKeys is diffInput.features over the session's router.
func (a *App) featureKeys() func(context.Context, []byte) []string {
	if a.eng == nil {
		return nil
	}
	rt := a.eng
	return func(ctx context.Context, data []byte) []string {
		fi := format.Sniff(data)
		r, ok := rt.pipe.Router.Route(adapters.SlotFeatures, fi)
		if !ok || r.Engine == nil {
			return nil
		}
		buf := evidence.NewBuffer(sha256.Sum256(data), data, nil)
		buf.Format = fi
		var keys []string
		_ = r.Engine.Run(ctx, buf, engine.Hints{Format: fi}, func(b engine.Batch) error { // a failed run leaves the index's keys
			for i := range b.Evidence {
				if session.Indexed(b.Evidence[i].Kind) {
					keys = append(keys, b.Evidence[i].Key)
				}
			}
			return nil
		})
		return keys
	}
}

var errDiffSample = errors.New("not open in a tab and not in the corpus store")

// runDiff is one run, off the UI goroutine: the two samples' keys from
// the index, their bytes (a tab's mapping, or mapped read-only from the
// store and parsed), the diff, and the prevalence of every key it lists.
func runDiff(ctx context.Context, in diffInput) diffMsg {
	start := time.Now()
	m := diffMsg{tab: in.tab, key: in.key}
	ids := []evidence.BufferID{in.key.a, in.key.b}
	var known map[evidence.BufferID]index.SampleEvidence
	if in.db != nil {
		var err error
		if known, err = in.db.SamplesEvidence(ctx, ids, openKeys(in.open)); err != nil {
			m.err = err
			return m
		}
	}
	m.rowB = known[in.key.b].Row
	var sides [2]samplediff.Input
	for i, id := range ids {
		s := &sides[i]
		s.ID, s.Keys, s.TLSH = id, known[id].Keys, known[id].Row.TLSH
		if o, isOpen := in.open[id]; isOpen {
			// The tab's evidence is the newer answer for an open sample,
			// and all there is when no corpus holds it.
			s.Data, s.File, s.Keys = o.data, o.file, union(s.Keys, o.keys)
			if d := in.tlsh[id]; d != "" {
				s.TLSH = d
			}
			if s.File == nil {
				s.File = parseObject(o.data)
			}
			continue
		}
		if in.path == nil {
			m.err = fmt.Errorf("%s is %w", pivot.ShortHash(id), errDiffSample)
			return m
		}
		data, closeFn, err := buffer.Map(in.path(id))
		if err != nil {
			m.err = fmt.Errorf("%s is %w", pivot.ShortHash(id), errDiffSample)
			return m
		}
		defer func() { _ = closeFn() }()
		s.Data, s.File = data, parseObject(data)
		if in.features != nil {
			s.Keys = union(s.Keys, in.features(ctx, data))
		}
	}
	if err := ctx.Err(); err != nil {
		m.err = err
		return m
	}
	res, err := samplediff.Run(ctx, sides[0], sides[1])
	if err != nil {
		m.err = err
		return m
	}
	m.res = res
	if in.db != nil {
		// The diff stands without its badges: a failed lookup leaves them
		// unanswered.
		if prev, err := in.db.Prevalence(ctx, res.AllKeys()); err == nil {
			m.prev, m.prevOK = prev, true
		}
	}
	m.took = time.Since(start)
	return m
}

// parseObject is data's object-file parse, nil for anything else.
func parseObject(data []byte) *obj.File {
	f, _ := parsers.Parse(data)
	return f
}

func (a *App) applyDiff(m diffMsg) {
	t := a.tabOf(m.tab)
	if t == nil {
		return
	}
	d := &t.dif
	d.running, d.cancel = false, nil
	if m.key != d.runKey || m.key.a != d.a || m.key.b != d.b {
		return
	}
	if errors.Is(m.err, context.Canceled) {
		return // another pair, or newer evidence: the next Update runs it
	}
	d.done, d.doneKey, d.err, d.took = true, m.key, m.err, m.took
	d.rev++
	if m.err != nil {
		if t == a.sampleTab && a.panels[PanelCenter].view() == views.View(d.view) {
			a.status = a.diffStatus(t)
		}
		return
	}
	d.res, d.prev, d.prevOK, d.rowB = m.res, m.prev, m.prevOK, m.rowB
	d.spans = d.spans[:0]
	for i := range m.res.Sections {
		for k, o := range m.res.Sections[i].Ops {
			d.spans = append(d.spans, diffSpan{off: o.AOff, n: o.ALen, sec: i, op: k})
		}
	}
	sort.SliceStable(d.spans, func(i, j int) bool { return d.spans[i].off < d.spans[j].off })
	if t == a.sampleTab && a.panels[PanelCenter].view() == views.View(d.view) {
		a.status = a.diffStatus(t)
	}
}

// diffStatus is the diff's state in words.
func (a *App) diffStatus(t *sampleTab) string {
	d := &t.dif
	switch {
	case !d.set:
		return "no diff yet: d diffs this sample with a selected one"
	case d.err != nil:
		return "diff: " + d.err.Error()
	case d.res == nil:
		return fmt.Sprintf("diffing %s and %s…", pivot.ShortHash(d.a), pivot.ShortHash(d.b))
	}
	c := d.res.Count
	changed := 0
	for i := range d.res.Sections {
		if d.res.Sections[i].Where == samplediff.Changed {
			changed++
		}
	}
	s := fmt.Sprintf("diff %s ↔ %s: %d A only, %d B only, %d both, %d changed (%s with %s)", pivot.ShortHash(d.a), pivot.ShortHash(d.b),
		c[samplediff.OnlyA], c[samplediff.OnlyB], c[samplediff.Both], c[samplediff.Changed], plural(changed, "section"), plural(len(d.spans), "changed range"))
	return s + fmt.Sprintf(" · g = sends both to the finder · %s", d.took.Round(time.Millisecond))
}

// markDiff paints the diff's changed ranges of the open sample onto the
// visible bytes, over every other highlight but the cursor and the
// selection.
func (t *sampleTab) markDiff(start, end int64, paint func(off, end int64, role theme.Role)) {
	d := &t.dif
	if !d.marks || len(d.spans) == 0 || !t.diffOpen() {
		return
	}
	// The first range that ends past start; ranges do not overlap.
	i := sort.Search(len(d.spans), func(i int) bool { return d.spans[i].off+d.spans[i].n > start })
	for ; i < len(d.spans) && d.spans[i].off < end; i++ {
		if s := d.spans[i]; s.n > 0 {
			paint(s.off, s.off+s.n, theme.Changed)
		}
	}
}

// diffGoto shows changed range i in Hex, with the cursor on its first
// byte, and puts the Diff view's cursor on its line.
func (a *App) diffGoto(t *sampleTab, i int) {
	d := &t.dif
	sp := d.spans[i]
	sec := &d.res.Sections[sp.sec]
	o := &sec.Ops[sp.op]
	d.marks = true
	d.view.Unfold(sp.sec, sp.op)
	a.jumpHex(sp.off, 1)
	a.status = fmt.Sprintf("change %d/%d · %s %s", i+1, len(d.spans), sec.Name, diffview.OpText(o))
}

// cmdDiffStep is ] d and [ d: the next or previous changed range from
// the Hex cursor.
func (a *App) cmdDiffStep(args Args) tea.Cmd {
	if ok, why := canDiffStep(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	d := &t.dif
	cur := int64(t.hexView.Cursor())
	n := len(d.spans)
	var i int
	dir := 1
	if args.Step >= 0 {
		i = sort.Search(n, func(i int) bool { return d.spans[i].off > cur })
		if i == n {
			i = 0
		}
	} else {
		dir = -1
		i = sort.Search(n, func(i int) bool { return d.spans[i].off >= cur }) - 1
		if i < 0 {
			i = n - 1
		}
	}
	// A split section's small changes (addresses that moved) are stepped
	// over while they are folded in the Diff view:
	// thousands of them sit between the changes of the code itself.
	skipped := 0
	for ; skipped < n && d.stepsOver(d.spans[i]); skipped++ {
		i = (i + dir + n) % n
	}
	if skipped == n {
		a.status = "every changed range here is an address or a stack offset that moved: Space on its line of the Diff view lists them, and ] d then steps through them"
		return nil
	}
	a.diffGoto(t, i)
	if skipped > 0 {
		a.status += fmt.Sprintf(" · %d moved address%s stepped over", skipped, map[bool]string{true: "", false: "es"}[skipped == 1])
		// (the count takes in the stack offsets folded under a function)
	}
	return nil
}

// stepsOver reports whether ] d passes span by: a small change of a
// split section whose small changes are folded.
func (d *diffState) stepsOver(sp diffSpan) bool {
	sec := &d.res.Sections[sp.sec]
	o := &sec.Ops[sp.op]
	if diffview.Split(sec) && o.Small() && !d.view.SmallOpen(sp.sec) {
		return true
	}
	// A stack offset that shifted, folded under its function.
	if o.Frame && diffview.ByFunc(sec) {
		if fn := sec.FuncOf(sp.op); fn >= 0 {
			return !d.view.FrameOpen(sp.sec, fn)
		}
	}
	return false
}

// diffJump is Enter or a double-click on a Diff line: the section, the
// changed range or the item in the open sample.
func (a *App) diffJump(args Args) bool {
	v, ok := a.panels[a.target(args)].view().(*diffview.View)
	if !ok {
		return false
	}
	var c diffview.Cursor
	if args.Point {
		c, ok = v.AtPoint(views.Point{X: args.X, Y: args.Y})
	} else {
		c, ok = v.At()
	}
	t := a.sampleTab
	d := &t.dif
	other := "O opens " + pivot.ShortHash(d.b)
	switch {
	case !ok:
		v.Fold(nil) // a group's title
	case !t.diffOpen():
		a.status = "neither sample of the diff is the open one: " + other
	case c.Section != nil:
		sec := c.Section
		switch {
		case sec.Where == samplediff.OnlyB:
			a.status = fmt.Sprintf("only B has %s (at %#x+%#x): %s", sec.Name, sec.B.Offset, sec.B.Length, other)
		case c.Fn != nil && c.Fn.A.Length == 0:
			a.status = fmt.Sprintf("only B has %s (at %#x+%#x): %s", c.Fn.Name, c.Fn.B.Offset, c.Fn.B.Length, other)
		case c.Hunk != nil:
			d.marks = true
			a.jumpHex(c.Hunk.AOff, 1)
			a.status = fmt.Sprintf("%s %s: %s", sec.Name, c.Fn.Name, diffview.OpText(c.Hunk))
		case c.Fn != nil:
			// The function, in Hex and in the listing's reach.
			d.marks = true
			a.jumpHex(c.Fn.A.Offset, 1)
			a.status = fmt.Sprintf("%s %s at %#x+%#x: %s", sec.Name, c.Fn.Name, c.Fn.A.Offset, c.Fn.A.Length, diffview.FuncText(c.Fn))
		case c.Op >= 0 || len(sec.Ops) > 0:
			// The range, or the section's first.
			k := max(c.Op, 0)
			if i := slices.IndexFunc(d.spans, func(s diffSpan) bool { return s.sec == c.Index && s.op == k }); i >= 0 {
				a.diffGoto(t, i)
			}
		default:
			a.jumpHex(sec.A.Offset, sec.A.Length)
			a.status = fmt.Sprintf("section %s at %#x+%#x: %s", sec.Name, sec.A.Offset, sec.A.Length, sec.Where)
		}
	case c.Row.Where == samplediff.OnlyB:
		a.status = "only B has it: " + other
	default:
		r := c.Row
		key := r.Key
		if r.Group == samplediff.GroupString {
			key = t.diffStringKey(r)
		}
		has := false
		if key != "" && t.ev != nil {
			_, has = t.ev.Key(key)
		}
		switch {
		case has:
			a.jumpEvidence(key)
		case r.AOff >= 0 && r.ALen > 0:
			a.jumpHex(r.AOff, r.ALen)
			a.status = fmt.Sprintf("%s at %#x in this sample", r.Group, r.AOff)
		default:
			a.status = "this sample's evidence does not list it yet (its engines may still be running)"
		}
	}
	return true
}

// cmdDiffCommon is g =: the diff's two samples become the selection and
// the commonality finder lists what both have and goodware does not.
func (a *App) cmdDiffCommon(args Args) tea.Cmd {
	if ok, why := canDiffCommon(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	d := &t.dif
	self, _ := t.selfID()
	for _, id := range slices.Clone(t.fnd.order) {
		if id != d.a && id != d.b {
			t.setPick(id, false)
		}
	}
	for _, id := range []evidence.BufferID{d.a, d.b} {
		t.setPick(id, true)
	}
	if self != d.a && self != d.b {
		t.setPick(self, false)
	}
	cmd := a.cmdFinder(Args{})
	both := 0
	if d.res != nil {
		both = d.res.Count[samplediff.Both]
	}
	a.status = fmt.Sprintf("the diff's two samples are the selection: the finder ranks what both have (%d rows here) and goodware does not", both)
	return cmd
}

// diffOther is the diff's sample that is not open in this tab.
func (t *sampleTab) diffOther() (evidence.BufferID, bool) {
	if !t.dif.set {
		return evidence.BufferID{}, false
	}
	if self, ok := t.selfID(); ok && self == t.dif.b {
		return t.dif.a, true
	}
	return t.dif.b, true
}

// diffKeyAt is the evidence key of the Diff line under the cursor,
// whichever sample has it (a pivot takes either).
func (a *App) diffKeyAt(args Args) (string, bool) {
	v, ok := a.panels[a.target(args)].view().(*diffview.View)
	if !ok {
		return "", false
	}
	if args.Point && !v.MoveTo(views.Point{X: args.X, Y: args.Y}) {
		return "", true
	}
	k, _ := v.Key()
	return k, true
}

func canDiffPivot(a *App, id layout.ID) (bool, string) {
	if a.pivotDB == nil {
		return false, "no corpus index to pivot in"
	}
	key, _ := a.diffKeyAt(Args{Panel: id})
	if k, err := evidence.ParseKey(key); key == "" || err != nil || !session.Indexed(k.Kind) {
		return false, "this is not in the corpus index (strings and resource bytes are not indexed)"
	}
	return true, ""
}

func diffCommands() []Command {
	return []Command{
		{
			ID: "diff.open", Title: "Diff two samples",
			Bindings: []Binding{{Keys: []string{"d"}, Short: "Diff two samples",
				Title: "Diff two samples: this one and the selected one, or the row under the cursor (on the Diff view: show or hide the changed ranges in Hex)"}},
			Run: (*App).cmdDiff, Jump: true,
		},
		{
			ID: "diff.step", Title: "Diff: changed range",
			Bindings: []Binding{
				{Keys: []string{"] d"}, Args: Args{Step: 1}, Title: "Diff: next changed range in Hex"},
				{Keys: []string{"[ d"}, Args: Args{Step: -1}, Title: "Diff: previous changed range in Hex"},
			},
			Run: (*App).cmdDiffStep, Jump: true,
		},
		{
			ID: "diff.common", Title: "Diff: send both to the commonality finder",
			Bindings: []Binding{{Keys: []string{"g ="}, Short: "Diff: both → finder",
				Title: "Diff: send what both samples have to the commonality finder"}},
			Run: (*App).cmdDiffCommon, Jump: true,
		},
	}
}
