package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/addr"
	"staticbench/internal/cases"
	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/structure"
)

// Derived buffers.
//
// X, "Open as derived buffer" in the bytes and Structure menus, or the
// palette opens the bytes under the target view's cursor (the hex
// selection, a Structure section, a match) as a derived buffer in a new
// sample tab: its ID is the sha256 of its bytes, its parent the source
// span, its recipe "slice(off,len)". The tab is a sample tab like any
// other, so it has its own hex, strings, structure, engines, case and
// history; buffers over derive.AutoScanMin bytes are scanned at once.
//
// The parent's Evidence panel lists each of its derived buffers as a
// group after its own sections, with the rules and capabilities found in
// it ("+" marks the ones the parent does not have). Enter on a group row
// goes to that evidence in the derived tab; g p goes the other way, from
// the derived tab's cursor to the exact source bytes in the parent.
//
// A derived buffer's case records its lineage, so a cart item in it can be
// cited back to the source span and the recipe. The parent's list of
// derived buffers is kept in a sidecar under cache/ (derive.Store), from
// which a closed one is made again; no sample bytes are written.
//
// A reads a buffer with no native parse as x86, x86-64 or ARM64, so
// flat shellcode can be disassembled (linear only: there is no function
// map without a parse).

// derState is a tab's derived-buffer state.
type derState struct {
	// lineage is how this tab's buffer was made, root sample first; nil
	// for a raw file.
	lineage []cases.Derivation
	// known are this buffer's derived buffers: the sidecar's and this
	// session's, oldest first.
	known []derive.Node
	ver   uint64 // moves when known does
	// corpus says whether a complete derived file is in the corpus index
	// ("" = not looked up).
	corpus string
	// rawArch is the architecture A chose for a buffer with no native
	// parse ("" = none).
	rawArch string
	// unscanned marks a derived buffer the engines were not run over when
	// it was made: 64 bytes or fewer, or a recipe with autoscan off. g S
	// scans it.
	unscanned bool

	// wantKey is evidence to select once the engines bring it (Enter on a
	// group row in the parent).
	wantKey string

	groups    []evlist.Group // the Evidence panel's, cached at groupsVer
	groupsVer uint64
	built     bool
}

// sampleLookup is the index query that says whether a derived buffer
// that is a complete file is a known corpus sample (*index.DB has it).
type sampleLookup interface {
	SampleBySHA256(ctx context.Context, sha evidence.BufferID) (index.Sample, error)
}

// derivedOpenedMsg is a derived buffer made off the UI goroutine.
type derivedOpenedMsg struct {
	which   deriveKey
	noScan  bool // the recipe asked for no auto-scan
	parent  evidence.BufferID
	buf     *evidence.Buffer
	err     error
	kase    *cases.Case
	caseErr error
	nodes   []derive.Node // the parent's list, with this one (nil without a store)
	corpus  string
	key     string // evidence to select in the new tab ("" = none)
}

// deriveKey names a derived buffer being made: a recipe over a parent.
type deriveKey struct {
	parent evidence.BufferID
	recipe string
}

// derivedListMsg is a buffer's recorded derived buffers, read from its
// sidecar when it opens.
type derivedListMsg struct {
	ID    evidence.BufferID
	Nodes []derive.Node
}

// rawArchs are the architectures A steps through.
var rawArchs = []string{"", "x86", "x86_64", "arm64"}

// isDerived reports whether t shows a derived buffer.
func (t *sampleTab) isDerived() bool { return t != nil && t.buf != nil && t.buf.Parent != nil }

// lineageLabel is the header's lineage, one part per step:
// "3f9a…c21e › slice(0x13600,0x400) › rc4(key=@0x8f00+16) › zlib".
func (t *sampleTab) lineageLabel() string {
	if !t.isDerived() || len(t.der.lineage) == 0 {
		return ""
	}
	parts := []string{pivot.ShortHash(t.der.lineage[0].Parent.BufferID)}
	for _, d := range t.der.lineage {
		if r, err := derive.Parse(d.Recipe); err == nil {
			for i := range r.Steps {
				parts = append(parts, r.Steps[i].String())
			}
			continue
		}
		parts = append(parts, d.Recipe)
	}
	return strings.Join(parts, " › ")
}

// loadDerived reads t's sidecar as a job, so the Evidence panel can list
// the derived buffers made in earlier sessions.
func (a *App) loadDerived(t *sampleTab) {
	if a.derived == nil || a.bus == nil || t.buf == nil || t.provisional {
		return
	}
	store, id := a.derived, t.buf.ID
	a.bus.Go(ctxOf(t), "derived", func(jctx context.Context, publish func(tea.Msg)) error {
		nodes, err := store.Load(id)
		if jctx.Err() != nil {
			return jctx.Err()
		}
		if err != nil || len(nodes) == 0 {
			return nil //nolint:nilerr // the sidecar is a cache: without it the list starts empty
		}
		publish(derivedListMsg{ID: id, Nodes: nodes})
		return nil
	})
}

func (a *App) applyDerivedList(m derivedListMsg) {
	t := a.tabWith(m.ID)
	if t == nil {
		return
	}
	for _, n := range m.Nodes {
		t.addKnown(n)
	}
}

// addKnown records n as one of t's derived buffers, once, and only when
// its span lies inside t's buffer.
func (t *sampleTab) addKnown(n derive.Node) {
	if t.buf == nil || n.Parent.BufferID != t.buf.ID || !n.Parent.Valid(t.buf.Size) ||
		slices.ContainsFunc(t.der.known, func(o derive.Node) bool { return o.ID == n.ID }) {
		return
	}
	t.der.known = append(t.der.known, n)
	t.der.ver++
}

// --- opening ---

// cmdDerive is derive.open: the target view's span as a derived buffer.
func (a *App) cmdDerive(args Args) tea.Cmd {
	t := a.sampleTab
	if ok, why := canDerive(a, args); !ok {
		a.status = why
		return nil
	}
	if _, _, carved := canCarvedRow(a, args); carved { // a carved row opens by its own recipe
		r, _ := a.carvedTarget(args)
		return a.openCarved(t, r)
	}
	if recipe, ok := a.rowRecipe(args); ok { // a row whose bytes are encoded opens decoded
		return a.deriveRecipe(t, recipe, "", false)
	}
	off, n, _ := a.targetSpan(args)
	return a.deriveSlice(t, off, n, "")
}

// rowRecipe is the recipe of the Structure row under the target's cursor
// or pointer, when the parser gave it one (a PDF stream
// opens inflated, an RTF object's hex decoded, an archive entry
// extracted, a VBA module as its source).
func (a *App) rowRecipe(args Args) (string, bool) {
	p := a.panels[a.target(args)]
	if p == nil || args.HasOffset {
		return "", false
	}
	sv, ok := p.view().(*structure.View)
	if !ok {
		return "", false
	}
	if args.Point {
		return sv.RecipeAt(views.Point{X: args.X, Y: args.Y})
	}
	return sv.CursorRecipe()
}

// targetSpan is the span under the target view's cursor or pointer.
func (a *App) targetSpan(args Args) (off, n int64, ok bool) {
	p := a.panels[a.target(args)]
	if p == nil {
		return 0, 0, false
	}
	loc, isLoc := p.view().(views.Locator)
	if !isLoc {
		return 0, 0, false
	}
	if args.Point {
		if off, n, ok = loc.SpanAt(views.Point{X: args.X, Y: args.Y}); ok && n > 1 {
			return off, n, true
		}
	}
	return loc.CursorSpan()
}

// canDerive: the target has more than one byte to open.
func canDerive(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	}
	if can, why, carved := canCarvedRow(a, args); carved {
		return can, why
	}
	if _, ok := a.rowRecipe(args); ok {
		return true, ""
	}
	off, n, ok := a.targetSpan(args)
	switch {
	case !ok:
		return false, "nothing with bytes under the cursor"
	case n < 2:
		return false, "select bytes first (v), or put the cursor on a section or a match"
	case off == 0 && n == a.buf.Size:
		return false, "that is the whole buffer, which is already open"
	}
	return true, ""
}

// deriveSlice makes [off, off+n) of t's buffer a derived buffer in a
// tea.Cmd and opens it in a new tab; key is evidence to select there.
func (a *App) deriveSlice(t *sampleTab, off, n int64, key string) tea.Cmd {
	return a.deriveRecipe(t, derive.SliceRecipe(off, n), key, false)
}

// deriveRecipe runs recipe over t's buffer in a tea.Cmd and opens the
// output as a derived buffer in a new tab. key is evidence to select
// there; noScan leaves the engines off until g S (a recipe saved with
// autoscan off).
func (a *App) deriveRecipe(t *sampleTab, recipe, key string, noScan bool) tea.Cmd {
	which := deriveKey{parent: t.buf.ID, recipe: recipe}
	if i := slices.IndexFunc(a.samples, func(s *sampleTab) bool {
		return s.isDerived() && s.buf.Parent.BufferID == which.parent && s.buf.Lineage != nil && s.buf.Lineage.Recipe == recipe
	}); i >= 0 {
		return a.showDerivedTab(i, key)
	}
	if a.deriving[which] {
		a.status = "already making that buffer"
		return nil
	}
	a.deriving[which] = true
	parent, store, kases, now := t.buf, a.derived, a.cases, a.now()
	lookup, _ := a.pivotDB.(sampleLookup)
	a.status = "deriving " + truncKey(recipe) + "…"
	return tabCmd(ctxOf(t), "derive", func(ctx context.Context) tea.Msg {
		m := derivedOpenedMsg{which: which, noScan: noScan, parent: parent.ID, key: key}
		m.buf, m.err = derive.Run(ctx, parent, recipe)
		if m.err != nil {
			m.err = deadline.Name(m.err)
			return m
		}
		m.kase, m.caseErr = loadCase(kases, m.buf.ID)
		if store != nil {
			m.nodes, _ = store.Add(derive.NodeOf(m.buf, now)) // a sidecar that cannot be written only costs the list next session
		}
		if lookup != nil && derive.Complete(m.buf.Format) {
			m.corpus = corpusNote(lookup, m.buf.ID)
		}
		return m
	}, func(err error) tea.Msg {
		return derivedOpenedMsg{which: which, noScan: noScan, parent: parent.ID, key: key, err: err}
	})
}

// corpusNote says whether id is a corpus sample (a derived
// buffer that is a complete file is looked up by hash).
func corpusNote(lookup sampleLookup, id evidence.BufferID) string {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	_, err := lookup.SampleBySHA256(ctx, id)
	switch {
	case errors.Is(err, index.ErrNotFound):
		return "not in the corpus"
	case err != nil:
		return ""
	}
	return "in the corpus"
}

// applyDerived opens a made derived buffer in a new tab and starts its
// jobs, as applyOpened does for a file.
func (a *App) applyDerived(m derivedOpenedMsg) tea.Cmd {
	delete(a.deriving, m.which)
	if m.err != nil {
		a.status = "derive: " + m.err.Error()
		return nil
	}
	parent := a.tabWith(m.parent)
	if parent == nil {
		a.status = "derive: the parent sample was closed"
		return nil
	}
	before := a.here()
	if i := a.tabHolding(m.buf.ID); i >= 0 { // the same bytes, made another way
		return a.showDerivedTab(i, m.key)
	}
	for _, n := range m.nodes {
		parent.addKnown(n)
	}
	t := a.addDerivedTab(parent, m.buf, m.kase, m.caseErr, m.corpus, m.noScan)
	a.tabJump(before)
	if m.key != "" {
		a.selectEvidenceWhenReady(t, m.key)
	}
	a.status = fmt.Sprintf("derived %s: %s, %s from %s @%#x", shortID(t), formatName(m.buf.Format), humanSize(m.buf.Size),
		shortID(parent), m.buf.Parent.Offset)
	switch {
	case m.buf.Size <= derive.AutoScanMin:
		a.status += fmt.Sprintf(" · not scanned (%d bytes or fewer; g S scans)", derive.AutoScanMin)
	case m.noScan:
		a.status += " · not scanned (the recipe has scan off; g S scans)"
	}
	if m.corpus != "" {
		a.status += " · " + m.corpus
	}
	return nil
}

// addDerivedTab opens derived buffer b of parent in a new tab, makes it
// the active one and starts its jobs: its lineage follows
// the parent's, its case records the lineage, and the parent lists it.
func (a *App) addDerivedTab(parent *sampleTab, b *evidence.Buffer, kase *cases.Case, caseErr error, corpus string, noScan bool) *sampleTab {
	t := a.addTab(b, false, "")
	t.der.lineage = append(slices.Clone(parent.der.lineage), cases.Derivation{
		Buffer: b.ID, Parent: *b.Parent, Recipe: b.Lineage.Recipe,
	})
	t.der.corpus = corpus
	t.der.unscanned = noScan || b.Size <= derive.AutoScanMin
	a.applyCase(t, kase, caseErr, false)
	if t.cs.kase != nil {
		t.cs.kase.Lineage = slices.Clone(t.der.lineage) // written with the case's first change
	}
	parent.addKnown(derive.NodeOf(b, a.now()))
	a.startDerived(t)
	return t
}

// startDerived starts a derived tab's jobs. A buffer of AutoScanMin
// bytes or fewer, or one whose recipe has scan off, is shown but not
// scanned until g S.
func (a *App) startDerived(t *sampleTab) {
	if !t.der.unscanned {
		a.startTab(t)
		return
	}
	if a.bus != nil {
		a.bus.Digests(ctxOf(t), t.buf, false)
		startStructure(ctxOf(t), a.bus, t.buf, a.carveDeps())
	}
}

// showDerivedTab switches to tab i and selects key there.
func (a *App) showDerivedTab(i int, key string) tea.Cmd {
	before := a.here()
	if i != a.cur {
		a.switchTab(i)
		a.tabJump(before)
	}
	a.status = fmt.Sprintf("derived buffer %s (tab %d)", shortID(a.sampleTab), i+1)
	if key != "" {
		a.selectEvidenceWhenReady(a.sampleTab, key)
	}
	return nil
}

// selectEvidenceWhenReady selects key in t now when its store has it,
// and otherwise once the engines bring it (applyOpenKey's mechanism).
func (a *App) selectEvidenceWhenReady(t *sampleTab, key string) {
	if t.ev != nil {
		if _, ok := t.ev.Key(key); ok && t == a.sampleTab {
			a.selectEvidence(key)
			return
		}
	}
	t.der.wantKey = key
}

// derivedEvidence runs after an evidence batch lands in t: a key the
// analyst asked for from the parent's group is selected once it exists.
func (a *App) derivedEvidence(t *sampleTab) {
	if t.der.wantKey == "" || t.ev == nil || t != a.sampleTab {
		return
	}
	if _, ok := t.ev.Key(t.der.wantKey); ok {
		key := t.der.wantKey
		t.der.wantKey = ""
		a.selectEvidence(key)
	}
}

// --- the parent's Evidence groups ---

// derivedGroups are t's derived buffers for its Evidence panel, and a
// version that moves when they or their evidence change.
func (a *App) derivedGroups(t *sampleTab) ([]evlist.Group, uint64) {
	if t.buf == nil || len(t.der.known) == 0 {
		return nil, 0
	}
	ver := t.der.ver << 32
	tabs := make([]*sampleTab, len(t.der.known))
	for i, n := range t.der.known {
		if j := a.tabHolding(n.ID); j >= 0 && a.samples[j].buf.ID == n.ID {
			tabs[i] = a.samples[j]
			ver += 1 << 20
			if tabs[i].der.unscanned {
				ver += 1 << 24
			}
			if st := tabs[i].ev; st != nil {
				ver += uint64(st.Len()) //nolint:gosec // a count
				for _, es := range st.Statuses() {
					ver += uint64(es.Batches) //nolint:gosec // a count
					if es.Done {
						ver += 1 << 16
					}
				}
			}
		}
	}
	if t.ev != nil {
		ver += uint64(t.ev.Len()) << 8 //nolint:gosec // a count
	}
	if t.der.built && ver == t.der.groupsVer {
		return t.der.groups, ver
	}
	groups := make([]evlist.Group, 0, len(t.der.known))
	for i, n := range t.der.known {
		g := evlist.Group{Buffer: n.ID, Title: "DERIVED " + pivot.ShortHash(n.ID) + " · " + n.Recipe}
		c := tabs[i]
		switch {
		case c == nil:
			g.Note = "closed · enter reopens"
		case c.der.unscanned && c.buf.Size <= derive.AutoScanMin:
			g.Note = fmt.Sprintf("not scanned (%d bytes or fewer)", derive.AutoScanMin)
		case c.der.unscanned:
			g.Note = "not scanned (the recipe has scan off; g S in its tab scans)"
		case c.ev == nil:
			g.Note = "scanning…"
		default:
			g.New = map[string]bool{}
			for _, k := range []evidence.Kind{evidence.KindYaraRule, evidence.KindCapaRule} {
				for _, e := range c.ev.Kind(k) {
					g.Entries = append(g.Entries, e)
					if t.ev != nil {
						if _, has := t.ev.Key(e.Key); !has {
							g.New[e.Key] = true
						}
					}
				}
			}
			switch {
			case !a.tabScanned(c):
				g.Note = "scanning…"
			case len(g.Entries) == 0:
				g.Note = "no rule or capability matches"
			default:
				g.Note = fmt.Sprintf("%d found · %d new here", len(g.Entries), len(g.New))
			}
		}
		groups = append(groups, g)
	}
	t.der.groups, t.der.groupsVer, t.der.built = groups, ver, true
	return groups, ver
}

// tabScanned: every routed engine slot of t has finished.
func (a *App) tabScanned(t *sampleTab) bool {
	if t.ev == nil || t.deferred {
		return false
	}
	for _, slot := range t.slots {
		if es, ok := t.ev.Status(slot); !ok || !es.Ended() {
			return false
		}
	}
	return true
}

// derivedRow is the derived-buffer row under the Evidence panel's cursor
// (or the pointer).
func (a *App) derivedRow(args Args) (derive.Node, string, bool) {
	p := a.panels[a.target(args)]
	if p == nil {
		return derive.Node{}, "", false
	}
	ev, ok := p.view().(*evlist.View)
	if !ok {
		return derive.Node{}, "", false
	}
	if args.Point && !ev.MoveTo(views.Point{X: args.X, Y: args.Y}) {
		return derive.Node{}, "", false
	}
	id, key, ok := ev.CursorDerived()
	if !ok {
		return derive.Node{}, "", false
	}
	i := slices.IndexFunc(a.der.known, func(n derive.Node) bool { return n.ID == id })
	if i < 0 {
		return derive.Node{}, "", false
	}
	return a.der.known[i], key, true
}

// openDerivedRow is Enter on a group row: the derived tab (made again
// from its recipe when it was closed), at key.
func (a *App) openDerivedRow(n derive.Node, key string) tea.Cmd {
	if i := a.tabHolding(n.ID); i >= 0 {
		return a.showDerivedTab(i, key)
	}
	if _, err := derive.Parse(n.Recipe); err != nil {
		a.status = "cannot make it again: " + err.Error()
		return nil
	}
	return a.deriveRecipe(a.sampleTab, n.Recipe, key, false)
}

// --- back to the source ---

// cmdDeriveSource is derive.source: from a derived buffer's cursor to
// the source bytes in its parent, or from a group row in the parent's
// Evidence panel to that buffer's source span.
func (a *App) cmdDeriveSource(args Args) tea.Cmd {
	if n, _, ok := a.derivedRow(args); ok {
		a.jumpHex(n.Parent.Offset, n.Parent.Length)
		a.status = fmt.Sprintf("source of %s: @%#x+%#x", pivot.ShortHash(n.ID), n.Parent.Offset, n.Parent.Length)
		return nil
	}
	t := a.sampleTab
	if ok, why := canDeriveSource(a, args); !ok {
		a.status = why
		return nil
	}
	off, n, ok := a.targetSpan(args)
	if !ok {
		off, n = int64(t.hexView.Cursor()), 1
	}
	src, _ := derive.SourceSpan(t.buf, off, n)
	i := a.tabHolding(src.BufferID)
	before := a.here()
	a.switchTab(i)
	if a.buf.ID != src.BufferID { // the parent is parked in that tab
		if k := parkedIndex(a.sampleTab, src.BufferID); k >= 0 {
			a.unpark(k)
		}
	}
	a.tabJump(before)
	a.jumpHex(src.Offset, src.Length)
	a.status = fmt.Sprintf("source in %s: @%#x+%#x", shortID(a.sampleTab), src.Offset, src.Length)
	return nil
}

func canDeriveSource(a *App, args Args) (bool, string) {
	if a.buf == nil {
		return false, noSample
	}
	if _, _, ok := a.derivedRow(args); ok {
		return true, ""
	}
	switch {
	case !a.isDerived():
		return false, "this sample is not a derived buffer"
	case a.tabHolding(a.buf.Parent.BufferID) < 0:
		return false, "its parent " + pivot.ShortHash(a.buf.Parent.BufferID) + " is not open"
	}
	return true, ""
}

func isDerivedTab(a *App, _ layout.ID) bool { return a.isDerived() }

// --- reading raw bytes as code ---

// cmdRawArch is dis.arch: step the architecture a buffer with no native
// parse is read as.
func (a *App) cmdRawArch(args Args) tea.Cmd {
	if ok, why := canRawArch(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	i := slices.Index(rawArchs, t.der.rawArch)
	step := args.Step
	if step == 0 {
		step = 1
	}
	t.der.rawArch = rawArchs[((i+step)%len(rawArchs)+len(rawArchs))%len(rawArchs)]
	if t.der.rawArch == "" {
		a.status = "read as: no architecture"
		return nil
	}
	a.status = "read as " + strings.ReplaceAll(t.der.rawArch, "_", "-") + ": g d disassembles from the cursor (linear)"
	return nil
}

func canRawArch(a *App, _ Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.structView == nil || !a.structView.Ready():
		return false, "still parsing; try again in a moment"
	case a.file != nil:
		return false, "this file has a native parse: its architecture is " + cmpOr(a.file.Arch, "its own")
	}
	return true, ""
}

func noNativeParse(a *App, _ layout.ID) bool {
	return a.buf != nil && a.file == nil && a.structView != nil && a.structView.Ready()
}

// decoderAt picks the decoder and address space for the bytes at off:
// the native parse's, or for a buffer without one the architecture A
// chose over a flat space based at 0.
func (t *sampleTab) decoderAt(off int64) (disasm.Decoder, *addr.Space, error) {
	if t.file != nil || t.der.rawArch == "" {
		return disasm.ForFile(t.file, off)
	}
	d, ok := disasm.For(t.der.rawArch)
	if !ok {
		return nil, nil, fmt.Errorf("%w for %s", disasm.ErrNoDecoder, t.der.rawArch)
	}
	return d, addr.Flat(0, t.buf.Size), nil
}

// canLinear: g d has a decoder, from the native parse or from A.
func canLinear(a *App, id layout.ID) bool {
	if a.sampleTab != nil && a.buf != nil && a.file == nil && a.der.rawArch != "" {
		return true
	}
	return canDisasm(a, id)
}

// derivedCommands are the derived-buffer commands.
func derivedCommands() []Command {
	return []Command{
		{
			ID: "derive.open", Title: "Open as derived buffer",
			Bindings: []Binding{{Keys: []string{"X"}, Short: "Open as derived buffer", Title: "Derive: open the selection, section or match as a derived buffer (new tab)"}},
			Run:      (*App).cmdDerive,
		},
		{
			ID: "derive.source", Title: "Go to source in parent",
			Bindings: []Binding{{Keys: []string{"g p"}, Short: "Go to source in parent", Title: "Derive: source bytes in the parent buffer (leaves this tab)"}},
			Run:      (*App).cmdDeriveSource, Keep: true,
		},
		{
			ID: "dis.arch", Title: "Read as next architecture",
			Bindings: []Binding{{Keys: []string{"A"}, Args: Args{Step: 1}, Short: "Read as x86 / x64 / arm64", Title: "Disassemble: read a buffer with no native parse as x86, x86-64 or ARM64"}},
			Run:      (*App).cmdRawArch,
		},
	}
}
