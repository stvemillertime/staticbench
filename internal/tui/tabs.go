package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/code"
	"staticbench/internal/code/xref"
	"staticbench/internal/deadline"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/guard"
	"staticbench/internal/jump"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/profile"
	"staticbench/internal/ruletest"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
	"staticbench/internal/tui/views/hex"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/placeholder"
	"staticbench/internal/tui/views/sidepane"
	"staticbench/internal/tui/views/strs"
	"staticbench/internal/tui/views/structure"
	"staticbench/internal/tui/views/welcome"
	xrefview "staticbench/internal/tui/views/xrefs"
)

// Multi-sample tabs: each open sample is a
// top-level tab with its own evidence store, views, selection, navigation
// history and scheduler group. The App embeds the active tab, so the rest
// of the shell reads a.buf, a.ev and a.panels as before; gt / gT, a click
// on a tab in the header, or the palette ("#") switch tabs. Messages from
// jobs carry their buffer ID and reach their tab whether it is active or
// not.

// sampleTab is one open sample and everything the shell keeps for it.
type sampleTab struct {
	buf         *evidence.Buffer
	openID      evidence.BufferID // the ID jobs were started with
	provisional bool
	path        string
	digests     *buffer.Digests
	// scratch marks a rule tab (newrule.go): a rule written with no
	// sample. Its buffer is empty and has a made-up ID, no engine, parser
	// or digest job runs on it, and no case is saved for it.
	scratch     bool
	scratchName string // the name the blank rule starts with
	scratchText string // the rule it starts with instead (opened from the Library's drawer)
	scratchNote string // the status line when the rule is ready, for a rule made for the tab (mutations)
	// scratchSpec is that rule's saved test, which the wizard's test
	// starts from; nil for a blank rule.
	scratchSpec *ruletest.Spec
	// scratchSpecErr is why that test was not read, or not all of it.
	scratchSpecErr string
	// scratchDraft: the library rule this copy was started from has a
	// draft in drafts, which the copy's save replaces.
	scratchDraft bool
	// ruleFrom is where that rule came from, as the Wizard's RULES row
	// names it: "blank", "library", "mutation", "agent".
	ruleFrom string

	// The views over the sample, and the panels that stack them.
	hexView *hex.View
	ev      *session.Store // nil while a provisional sample is hashed
	// rescan is the YARA-X rescan under way after a publish (rescan.go).
	rescan *rescanWant
	// flossGen is the App's flossGen when the FLOSS installs were run on
	// the tab, so a change in Settings marks the run stale; flossFor the
	// store they were started for (startFLOSS: once a store, after strx).
	flossGen   int
	flossFor   *session.Store
	evPanel    *evlist.View
	strView    *strs.View
	inspector  *inspect.View
	structView *structure.View
	panels     map[layout.ID]*Panel

	// file is the native parse the structure job made (nil before it lands,
	// or for a format without a native parser). Typed goto targets (rva:,
	// va:, sym:, sec:) and section breadcrumbs read it; nothing parses on
	// the UI goroutine.
	file *obj.File
	// doc is the document, container or raw-buffer parse
	// (OLE, PDF, RTF, ZIP, sb.raw) of a sample that is not an object file;
	// file is nil then, so nothing of the code model runs on it and A
	// still reads a raw buffer as code. The Structure view's tree was
	// built from it.
	doc *obj.File
	// code is the function map and seeds the funcmap job built from file
	// (nil before it lands, or when there is none); codeErr says why
	// there is none.
	code    *code.Model
	codeErr error
	// codeSlices are a fat Mach-O's maps, one per slice (nil entries until
	// built): each slice has its own address space.
	codeSlices []*code.Model
	// xrefs is the xref index the xrefs job built (xrefs.go); xrefSlices
	// a fat Mach-O's, one per slice. xrefsDone is set when the job has
	// landed (xrefErr says why there is no index). xsub is the "xrefs
	// to" subject g x picked; xc caches the Inspector's xref section.
	xrefs      *xref.Index
	xrefSlices []*xref.Index
	xrefErr    error
	xrefsDone  bool
	xsub       xrefSubject
	xc         xrefCache
	// xview is the Xrefs view, a view of the Analysis page
	// that g x opens.
	xview *xrefview.View

	// jumpIx is the jump prompt's index of this tab (jump.go), jumpSrc
	// what it was built from; jumpBuilding is set while a build runs.
	jumpIx       *jump.Index
	jumpSrc      jumpSrc
	jumpBuilding bool

	sel  selection
	undo []undoEntry // what ctrl+z puts back, newest last (undo.go)
	hist history

	// Engines: the tab's scheduler group and the slots routed for it.
	group *engine.Group
	slots []string
	// deferred: only the first-frame slots have started; the rest start
	// on firstPaintMsg (App.afterFirstPaint).
	deferred bool

	prevOn, chaffOn bool // copies of the App's, for the Inspector

	// Pivots: the pivot list (the Inspector pane's second part, side),
	// and the key it is pinned on ("" while it follows the selection).
	// cart is the detection cart's built items and its view (cart.go).
	cart cartCache
	wiz  wizState // the rule wizard (wizard.go)

	pivotView *pivot.View
	pivotKey  string
	// side is the Inspector panel's page: the inspector over the pivot
	// list (views/sidepane).
	side *sidepane.View
	// parked are the samples in-place opens replaced in this tab, kept
	// (mapped, with their store and jobs) so the history can return to
	// them.
	parked []*sampleTab

	// cs is the sample's case: cart items, saved history (casefile.go).
	cs caseState

	dis disState // the Dis tab (disasm.go)

	// ask is the tab's Agent page: its threads with the agent (ask.go).
	ask askState

	// csig is the code-signature state (codesig.go); pivotCode is set
	// while the pivot list shows its code scan instead of pivotKey.
	csig      codeState
	pivotCode bool

	// hood is the string neighborhoods and their ranked list (hoods.go).
	hood hoodState
	// det is the region classifier's map and the quick detectors'
	// results (detectors.go).
	det detState
	// hidden is the scan for hidden characters (hidden.go).
	hidden hiddenState
	// led is what the tab knows of its own steps, for the ledger, and the
	// Status page that draws it (status.go).
	led ledState

	// der is the derived-buffer state: this buffer's lineage and its own
	// derived buffers (derived.go).
	der derState
	// xs is the whole-file XOR scan's carving candidates (xorbrute.go).
	xs xorState
	// xa are the XOR-encoded addresses the carve job found (xorc2.go).
	xa xorC2State
	// cv is the carver's objects, archive passwords and Structure rows
	// (carve.go).
	cv carveState
	// fnd is the commonality selection, the Common view and its finder
	// (finder.go).
	fnd finderState
	// dif is the diff of two samples and the Diff view (samplediff.go).
	dif diffState

	env *profile.Env // what profile queries read (profiles.go)

	// pvs are the view plugins' tabs of this sample, by plugin
	// (pluginview.go).
	pvs map[string]*pvTab

	// tabCtx is the tab's context (ADR 0001): every job of the tab (its bus
	// jobs, the commands that read it, the agent's turns) runs under it,
	// and closing the tab cancels it. jobs counts the bus jobs started
	// under it until they return.
	tabCtx    context.Context
	tabCancel context.CancelFunc
	tabJobs   *bus.Tracker
	// jobsVer moves when one of the tab's jobs starts, reports, is
	// cancelled or ends: its Evidence panel's sections say which job they
	// wait on.
	jobsVer uint64
}

// initCtx gives t its context, under the session's (a tab made before
// the session's context is known is tied to it by OpenSample).
func (a *App) initCtx(t *sampleTab) {
	t.tabJobs = &bus.Tracker{}
	t.tabCtx, t.tabCancel = context.WithCancel(deadline.WithLimit(bus.WithOwner(bus.Track(a.jobCtx(), t.tabJobs), t), &a.limit))
}

// ctxOf is the context of t's jobs. A tab built without newTab (a
// test's) has the background's.
func ctxOf(t *sampleTab) context.Context {
	if t == nil || t.tabCtx == nil {
		return context.Background()
	}
	return t.tabCtx
}

// viewApply is a view's work done off the UI goroutine: apply runs in
// Update (views.Async).
type viewApply struct{ apply func() }

// viewAsync runs a view's work as a job of t's, and its result in Update.
// Without a bus (an App driven by a test without a Session) it runs both
// in place.
func (a *App) viewAsync(t *sampleTab) views.Async {
	return func(name string, work func() func()) {
		if a.bus == nil {
			work()()
			return
		}
		a.bus.Go(ctxOf(t), name, func(ctx context.Context, publish func(tea.Msg)) error {
			apply := work()
			if ctx.Err() == nil {
				publish(viewApply{apply})
			}
			return nil
		})
	}
}

// placeholderTab is the tab of an App with no sample: the Analysis
// page's eight views, empty (CLAUDE.md "Analysis's eight views … are
// always in its strip"), the first of them listing the first steps of a
// new home (firstrun.go).
func placeholderTab() *sampleTab {
	const none = "no file open · click Open… in the bar above, or press o"
	center := []views.View{welcome.New("Hex", none)}
	for _, name := range []string{"Strings", "Structures", "Functions", "Dis", "Xrefs", "Common", "Diff"} {
		center = append(center, placeholder.New(name, none))
	}
	return (&sampleTab{panels: map[layout.ID]*Panel{
		PanelEvidence: {ID: PanelEvidence, Title: "Evidence", Views: []views.View{
			placeholder.New("Evidence", none)}},
		PanelCenter: {ID: PanelCenter, Views: center},
		PanelInspector: {ID: PanelInspector, Title: "Inspector", Views: []views.View{
			placeholder.New("Inspector", "nothing selected: what you select in an open file is described here")}},
	}}).ownViews()
}

// ownViews marks the views each panel has now as its own: they do not
// close (Panel.Base).
func (t *sampleTab) ownViews() *sampleTab {
	for _, p := range t.panels {
		p.Base = len(p.Views)
	}
	return t
}

// newTab builds a tab over b: the Evidence panel, the Inspector pane
// (the inspector over the pivot list, views/sidepane), and the Analysis
// page's eight views in the center stack: Hex,
// Strings, Structures, Functions, Dis and Xrefs, then the COMPARE
// group (compare.go): Common and Diff. Each of the last four starts
// empty, saying how to fill it; its show function fills it in place. All
// eight are the panel's own (Panel.Base) and never close. A provisional sample
// gets its store when its sha256 lands.
func (a *App) newTab(b *evidence.Buffer, provisional bool, path string) *sampleTab {
	t := &sampleTab{
		buf: b, openID: b.ID, provisional: provisional, path: path,
		sel:    selection{match: -1},
		prevOn: a.prevOn, chaffOn: a.chaffOn,
	}
	a.initCtx(t)
	if !provisional {
		t.ev = session.NewStore(b.ID, b.Size)
	}
	store := func() *session.Store { return t.ev }
	t.hexView = hex.New(b.Data)
	t.hexView.SetMarker(t.markHex)
	t.hexView.SetMapper(mapper{t})
	t.hexView.SetAsync(a.viewAsync(t))
	env := t.profileEnv
	cartVer := func() uint64 { return t.cs.ver }
	t.evPanel = evlist.New(store, evlist.Options{Prevalence: a.prevOn, Chaff: a.chaffOn, Carted: t.carted,
		CartVer: cartVer, Lens: a.evLens, Env: env,
		Derived: func() ([]evlist.Group, uint64) { return a.derivedGroups(t) },
		Idle: func() string {
			if t.scratch {
				return scratchNote
			}
			return ""
		},
		Async: a.viewAsync(t), FrozenEnv: t.frozenEnv,
		Job:     func(slot string) string { return a.jobNote(t, slot) },
		JobsVer: func() uint64 { return t.jobsVer },
		Strings: func() views.StringFilters { return a.strFilt }})
	t.strView = strs.New(store, b.Size, a.chaffOn)
	t.strView.SetFilters(func() views.StringFilters { return a.strFilt })
	t.strView.SetWrap(func() bool { return a.set.ui.StringsWrap })
	t.strView.SetKept(func(key string) bool { return a.hasKept(t, key) })
	t.strView.SetCarted(t.carted)
	t.strView.SetDeob(func() string { return a.flossChip(t) })
	t.strView.SetAsync(a.viewAsync(t))
	t.structView = structure.New(store, a.prevOn)
	t.structView.SetThresholds(func() profile.Thresholds { return a.lens(featuresLens).Thresholds() })
	t.structView.SetSelections(t.cartSpans)               // card C-21: the carted byte ranges are found rows (region.go)
	t.structView.SetRegions(func(e *session.Entry) bool { // and the profile filters the found regions
		l := a.lens(featuresLens)
		return l == nil || l.Keep(e, a.profileEnv())
	}, func() int {
		if l := a.lens(featuresLens); l != nil {
			return l.Ver()
		}
		return 0
	})
	t.inspector = inspect.New(func() inspect.State {
		s := t.inspectState()
		s.Time = a.timeFacts(t.selEntry())
		s.About = a.aboutFile(t)
		s.GoodOS = a.goodOSInspect(s.Entry)
		if s.Entry != nil {
			s.Items, s.CartVer = t.keyItems(s.Entry.Key), t.cs.ver
			s.Agent, s.AgentVer = a.keptSummary(t, s.Entry.Key), a.agent.keptVer
			if s.Entry.Kind == evidence.KindString {
				s.FLOSS = a.flossRun(t)
			}
		}
		return s
	})
	t.side = sidepane.New(sidepane.Parts{Detail: t.inspector, List: a.pivotViewOf(t)})
	t.panels = map[layout.ID]*Panel{
		PanelEvidence: {ID: PanelEvidence, Title: "Evidence", Views: []views.View{t.evPanel}},
		PanelCenter: {ID: PanelCenter, Views: []views.View{t.hexView, t.strView, t.structView, a.hoodsView(t),
			t.disView(), a.xrefsView(t), a.commonView(t), a.diffView(t)}},
		PanelInspector: {ID: PanelInspector, Title: "Inspector", Views: []views.View{t.side}},
	}
	t.ownViews()
	a.pluginTabs(t) // the view plugins that are on, after the sample's own views
	return t
}

// addTab opens b in a new tab and makes it active. The first sample
// replaces the placeholder tab. It does no I/O; the caller starts the
// tab's jobs (OpenSamples).
func (a *App) addTab(b *evidence.Buffer, provisional bool, path string) *sampleTab {
	t := a.newTab(b, provisional, path)
	if len(a.samples) == 1 && a.samples[0].buf == nil {
		a.samples = a.samples[:0]
	}
	a.samples = append(a.samples, t)
	a.switchTab(len(a.samples) - 1)
	if a.cases == nil && !provisional {
		a.applyCase(t, nil, nil, false) // cart items work, unsaved
	}
	return t
}

// tabOf finds the tab a job's buffer ID belongs to: the ID it was opened
// with, or its sha256 once a provisional ID was replaced.
func (a *App) tabOf(id evidence.BufferID) *sampleTab {
	for _, t := range a.allTabs() {
		if t.buf != nil && (t.openID == id || t.buf.ID == id) {
			return t
		}
	}
	return nil
}

// tabWith finds the tab whose evidence store is for buffer id.
func (a *App) tabWith(id evidence.BufferID) *sampleTab {
	for _, t := range a.allTabs() {
		if t.ev != nil && t.ev.Buffer() == id {
			return t
		}
	}
	return nil
}

// Tabs is the number of open sample tabs.
func (a *App) Tabs() int { return len(a.samples) }

// ActiveTab is the index of the active tab.
func (a *App) ActiveTab() int { return a.cur }

// switchTab makes tab i active. Pending keys, the menu and the palette
// belong to the tab being left, so they are dropped.
func (a *App) switchTab(i int) {
	if i < 0 || i >= len(a.samples) {
		return
	}
	// Library and Settings are the app's pages, not the sample's: the tab
	// that is left goes back to its own page, and whoever keeps the app
	// page showing (cmdTab) shows it in the tab arrived at.
	if old := a.sampleTab; old != nil && old != a.samples[i] {
		old.panels[PanelCenter].leaveApp()
		if p := old.panels[PanelEvidence]; p != nil {
			p.over = nil // the Cart pane is the tab's on screen
		}
		if p := old.panels[PanelInspector]; p != nil {
			p.over = nil // the Detail pane too (statuspane.go)
		}
	}
	a.cur, a.sampleTab = i, a.samples[i]
	a.keys.Reset()
	a.menu, a.drag, a.selDrag, a.editor, a.wizEdit, a.recipeEd, a.mutPick = nil, nil, "", nil, nil, nil, nil
	a.drawerDrag = nil
	a.histList, a.picker, a.xor = nil, nil, nil
}

// cmdTab switches sample tabs: gt / gT step (wrapping), a click on a
// header tab or a palette entry names one (Args.View, 1-based).
func (a *App) cmdTab(args Args) tea.Cmd {
	n := len(a.samples)
	if n < 2 || a.buf == nil {
		a.status = "one sample open (staticbench open <file> <file>…)"
		return nil
	}
	i := a.cur
	switch {
	case args.View > 0:
		if args.View > n {
			a.status = plural(n, "sample") + " open"
			return nil
		}
		i = args.View - 1
	case args.Step != 0:
		i = ((a.cur+args.Step)%n + n) % n
	}
	before := a.here()
	app := a.panels[PanelCenter].appPage()
	a.switchTab(i)
	a.status = fmt.Sprintf("sample %d/%d %s", i+1, n, a.tabName(a.sampleTab))
	// Library and Settings are one page for every tab:
	// switching tab under one changes the sample around it, not the page.
	if p := a.panels[PanelCenter]; app != nil && p != nil {
		p.show(app)
		a.status += " · " + app.Name() + " is the same for every sample"
	}
	a.tabJump(before) // Back returns to the tab this one was reached from
	return nil
}

// cmdTabClose closes a sample tab (g q, the tab's × in the header, a
// middle click on the tab, the palette): the active one, or Args.View
// (1-based). Its case is written, its engine jobs are cancelled and its
// entries leave the trail; the tab the trail was last in becomes active.
// The last tab closes to the empty frame, where Open… (o) opens a file.
// The mapping stays until the session ends, as jobs may still read it.
func (a *App) cmdTabClose(args Args) tea.Cmd {
	if a.buf == nil {
		a.status = "no sample open"
		return nil
	}
	i := a.cur
	if args.View > 0 {
		if args.View > len(a.samples) {
			return nil
		}
		i = args.View - 1
	}
	t := a.samples[i]
	name := a.tabName(t)
	closed := append([]*sampleTab{t}, t.parked...)
	a.keepRule(t) // its rule in progress stays, with no sample (rules.go)
	for _, s := range closed {
		if s.cs.dirty {
			if c := a.saveCase(s); c != nil {
				a.queued = append(a.queued, c)
			}
		}
		if s.tabCancel != nil {
			s.tabCancel() // every job of the tab's, the agent's turn among them (ADR 0001)
		}
		if s.group != nil {
			s.group.Cancel()
		}
		a.stopFinderScan(s)
		releaseHolds(s)
		a.pluginTabClosed(s)
		if s.fnd.cancel != nil {
			s.fnd.cancel()
		}
		if s.dif.cancel != nil {
			s.dif.cancel()
		}
	}
	a.retire(closed)
	active := a.sampleTab
	a.samples = slices.Delete(a.samples, i, i+1)
	a.jumps.forget(func(id evidence.BufferID) bool {
		return slices.ContainsFunc(closed, func(s *sampleTab) bool { return s.buf != nil && s.buf.ID == id })
	})
	a.under = 0
	a.status = "closed " + name
	if len(a.samples) == 0 {
		a.samples = []*sampleTab{placeholderTab()}
		a.jumps = history{}
		a.switchTab(0)
		a.status += " (o opens a file)"
		return a.firstRunCmd() // the welcome view is back: its steps and notices
	}
	if j := slices.Index(a.samples, active); j >= 0 { // another tab was closed
		a.cur = j
		return nil
	}
	a.switchTab(min(i, len(a.samples)-1))
	if h := &a.jumps; len(h.locs) > 0 {
		if cmd, ok := a.goTrail(h.locs[h.at]); ok {
			return cmd
		}
	}
	return nil
}

// releaseHolds lets the probes go on for the runs of a closing tab that
// hold them (its rule test or A/B diff, its code scan, its publish):
// their done messages find no tab, so nothing else would. The test and
// the scan stop with the tab's context; a publish runs on (it is the
// App's) and commits.
func releaseHolds(t *sampleTab) {
	if r := t.wiz.test; r != nil {
		r.release()
		t.wiz.test, t.wiz.held = nil, false
	}
	if s := t.csig.scan; s != nil && !s.done {
		s.release()
	}
	if p := t.wiz.pub; p != nil {
		p.release()
	}
}

// shortID is a sample's hash as the mockups abbreviate it ("3f9a…c21e").
func shortID(t *sampleTab) string {
	if t.buf == nil {
		return ""
	}
	if t.provisional {
		return "hashing…"
	}
	if t.scratch {
		if d := t.wiz.draft; d != nil && d.Name != "" {
			return "rule " + ansi.Truncate(d.Name, 24, "…")
		}
		return "new rule"
	}
	h := t.buf.ID.String()
	return h[:4] + "…" + h[len(h)-4:]
}

// tabName is a tab's palette and status label: its short hash and file
// name.
func (a *App) tabName(t *sampleTab) string {
	if t.isDerived() {
		return shortID(t) + " derived"
	}
	if t.path == "" {
		return shortID(t)
	}
	return shortID(t) + " " + termsafe.Line(filepath.Base(t.path)) // its hidden characters shown
}

// tabEntries are the palette's sample entries ("#" narrows to them), one
// per tab when more than one sample is open.
func (a *App) tabEntries() []PaletteEntry {
	if len(a.samples) < 2 {
		return nil
	}
	out := make([]PaletteEntry, 0, len(a.samples))
	for i, t := range a.samples {
		out = append(out, PaletteEntry{
			Command: "tab.select", Title: fmt.Sprintf("Sample tab %d: %s", i+1, a.tabName(t)),
			Args: Args{View: i + 1}, Sample: true,
		})
	}
	return out
}

// headerTabs draws the sample tabs at the start of the header line and
// records their columns: with one sample, its file's name (up to
// tabSoleW columns; the short hash for a file with no name of its own;
// The hash was drawn here, in the breadcrumbs and in
// the Inspector, and only the Inspector's whole hashes are needed); with
// several, each tab
// is its number and its file's name, cut from the left ("2 …xe.txt"),
// the active one wider and highlighted. A file with no name
// of its own (a corpus sample stored by its sha256, a derived buffer, a
// rule tab) keeps its short hash. Hovering a tab says its whole hash.
//
// Every tab ends in " ×", its close button; the button's
// columns are recorded apart from the tab's.
func (a *App) headerTabs() (string, int) {
	a.sampleSpans, a.closeSpans = a.sampleSpans[:0], a.closeSpans[:0]
	var b strings.Builder
	x := 1
	b.WriteString(a.tk.Render(theme.Text, " "))
	for i, t := range a.samples {
		if i > 0 {
			b.WriteString(a.tk.Render(theme.Dim, "│"))
			x++
		}
		label, role := tabLabel(t, tabSoleW), theme.Text
		if len(a.samples) > 1 {
			label, role = fmt.Sprintf("%d %s", i+1, tabLabel(t, tabActiveW)), theme.TabActive
			if i != a.cur {
				role, label = theme.TabInactive, fmt.Sprintf("%d %s", i+1, tabLabel(t, tabInactiveW))
			}
		}
		w := ansi.StringWidth(label)
		b.WriteString(a.tk.Render(role, label) + a.tk.Render(theme.Dim, " ") + a.tk.Render(theme.Button, "×"))
		a.sampleSpans = append(a.sampleSpans, tabSpan{x, x + w})
		a.closeSpans = append(a.closeSpans, tabSpan{x + w, x + w + 2})
		x += w + 2
	}
	return b.String(), x
}

// The widths of a sample tab's name: the active tab's, the others'.
const (
	tabSoleW     = 48 // the only tab
	tabActiveW   = 20
	tabInactiveW = 12
)

// headerName is the open file's name for the header's parts, when the
// tab does not already show it whole: "" otherwise.
func (a *App) headerName(t *sampleTab) string {
	name := ownName(t)
	if name == "" {
		return "" // the tab shows the short hash; the store's name is the hash again
	}
	w := tabSoleW
	if len(a.samples) > 1 {
		w = tabActiveW
	}
	if ansi.StringWidth(termsafe.Line(name)) <= w {
		return ""
	}
	return name
}

// tabLabel is a sample tab's name at most w columns wide: its file's
// name (its hidden characters as escapes), cut from the left
// so the extension stays; or its short hash, cut to four digits in a
// narrow tab, when the file has no name of its own.
func tabLabel(t *sampleTab, w int) string {
	if name := ownName(t); name != "" {
		name = termsafe.Line(name)
		if ansi.StringWidth(name) > w {
			name = "…" + ansi.TruncateLeft(name, ansi.StringWidth(name)-w+1, "")
		}
		return name
	}
	id := shortID(t)
	if w < tabActiveW && !t.scratch && !t.provisional {
		return strings.TrimSuffix(id[:min(4, len(id))], "…")
	}
	return id
}

// ownName is the file name a tab is known by, or "" when it has none of
// its own: no path, a derived buffer, or a name that is the sample's
// sha256 (the corpus store's).
func ownName(t *sampleTab) string {
	if t.path == "" || t.isDerived() || t.scratch || t.buf == nil {
		return ""
	}
	name := filepath.Base(t.path)
	if strings.EqualFold(strings.TrimSuffix(name, filepath.Ext(name)), t.buf.ID.String()) {
		return ""
	}
	return name
}

// sampleTabTip is the hover box over sample tab i: its file and hash.
func (a *App) sampleTabTip(i int) (title, text string) {
	t := a.samples[i]
	title = fmt.Sprintf("sample tab %d", i+1)
	if t.buf != nil && !t.scratch {
		text = "sha256 " + t.buf.ID.String() + "."
	}
	if name := ownName(t); name != "" {
		text = termsafe.Line(name) + " · " + text
	}
	return title, text + " Click shows it (g t the next one, 1–9 with a count); × closes it."
}

// tabCmd is fn as a command counted by the tab whose context ctx is (or
// is under): one that reads the tab's buffer. The tab's mapping is not
// unmapped while it runs, and once the tab is closed it does not run
// (ADR 0001 step 5). fn works on the sample's bytes, so a
// panic in it is a guard.PanicMsg naming name on the status line, not
// the end of the app.
//
// fn's ctx is ctx under the sample's deadline (ui.toml's
// [limits] sample_timeout): the work it hands that ctx stops there, and
// fn's message says so (deadline.Name). fail, when not nil, is the
// message the view waiting on fn's gets when fn panics instead, so the
// view does not stay "running": it gets the panic as its error.
func tabCmd(ctx context.Context, name string, fn func(ctx context.Context) tea.Msg, fail func(error) tea.Msg) tea.Cmd {
	run := guard.Cmd(name, func() tea.Msg {
		done, ok := bus.Enter(ctx)
		if !ok {
			return nil
		}
		defer done()
		sctx, cancel := deadline.Sample(ctx, 0)
		defer cancel()
		return fn(sctx)
	})
	if fail == nil {
		return run
	}
	return func() tea.Msg {
		msg := run()
		if p, ok := msg.(guard.PanicMsg); ok {
			return tea.BatchMsg{
				func() tea.Msg { return p },
				func() tea.Msg { return fail(p.Err) },
			}
		}
		return msg
	}
}

// retireWait bounds how long a closed tab's unmap, or the exit's, waits
// for the tab's work to end. Work that runs on past it (it should have
// stopped with its context) keeps the mapping: a closed tab's stays mapped
// until the session ends, and at exit the process unmaps it.
const retireWait = 10 * time.Second

// largeTab is the size from which a closed tab's memory is given back to
// the system at once (debug.FreeOSMemory): the runtime otherwise keeps
// freed heap for minutes.
const largeTab = 64 << 20

// tabUnmappedMsg says a closed tab's buffers were let go (tests).
type tabUnmappedMsg struct {
	ids []evidence.BufferID
	ok  bool // false: its work did not end within retireWait
}

// retire lets go of closed tabs' buffers once their work is done (ADR
// 0001 step 5): the engines' jobs, then the bus jobs and
// commands their tracker counts. The mapping is unmapped when its last
// handle closes, so a derived buffer still open keeps its parent's. A
// large tab's memory goes back to the system after.
func (a *App) retire(closed []*sampleTab) {
	type gone struct {
		tr    *bus.Tracker
		wait  func()
		buf   *evidence.Buffer
		large bool
	}
	var gs []gone
	for _, s := range closed {
		if s.buf == nil {
			continue
		}
		g := gone{tr: s.tabJobs, buf: s.buf, large: s.buf.Size >= largeTab || s.ev != nil && s.ev.NumStrings() >= 100000}
		if grp := s.group; grp != nil {
			g.wait = grp.Wait
		}
		gs = append(gs, g)
	}
	if len(gs) == 0 {
		return
	}
	work := func(ctx context.Context) tabUnmappedMsg {
		m := tabUnmappedMsg{ok: true}
		large := false
		for _, g := range gs {
			done := make(chan struct{})
			go func() {
				if g.wait != nil {
					g.wait()
				}
				if g.tr != nil {
					g.tr.Close()
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(retireWait):
				m.ok = false
				continue // still read: mapped until the session ends
			case <-ctx.Done():
				m.ok = false
				return m // the session is ending: its unmap closes the rest
			}
			_ = g.buf.Close()
			m.ids = append(m.ids, g.buf.ID)
			large = large || g.large
		}
		if large {
			debug.FreeOSMemory()
		}
		return m
	}
	if a.bus == nil {
		ctx := a.jobCtx()
		a.queued = append(a.queued, func() tea.Msg { return work(ctx) })
		return
	}
	a.bus.Go(a.jobCtx(), "unmap", func(ctx context.Context, publish func(tea.Msg)) error {
		publish(work(ctx))
		return nil
	})
}
