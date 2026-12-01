package tui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	statusview "staticbench/internal/tui/views/status"
)

// The Status page: the ledger of the sample on screen
// (internal/runlog), one row for every processor and subsystem of its
// open, whatever happened to it, and the table of its strings by kind
// and source. It is the sample's page, as Agent is (each tab has its
// own), and it has the whole width: the Evidence and Inspector panels
// fold beside it (fold.go).
//
// The tab fills the same triage.Facts the headless run fills, from what
// its jobs left it, and triage.Steps makes the rows' steps: so the page
// and `staticbench triage`'s STATUS block say the same of one file
// (TestTriageParity). The view (views/status) only lays the rows out.
//
// Every count that lists somewhere is a link: Enter or a click on a
// string count shows Analysis → Strings with the kinds and source chips
// set so that exactly those strings are listed; a feature count shows
// the Evidence panel's FEATURES searched for that module's keys; the
// rules row shows YARA-X. The toolbar's Status button carries the worst
// state's mark, so a failure is seen from any page.

// ledState is what a tab knows of its own steps beside its store: what
// the structure, funcmap, xrefs and detectors jobs said, how long each
// job took, and the ledger made from it all, kept until something it
// reads changes.
type ledState struct {
	parsed   bool
	parseErr error
	fault    bool
	funcs    *triage.FuncMaps
	xrefs    *triage.Xrefs
	det      *triage.Detected
	// prevAsked are the keys the store asked a prevalence for, chaffAsked
	// the strings it asked a verdict for.
	prevAsked, chaffAsked int
	digestErr             error
	elapsed               map[string]time.Duration
	// ver moves with every batch applied to the store.
	ver uint64

	key   ledKey
	have  bool
	steps []runlog.Step
	// stats are the store's strings by source as counted for statsOf;
	// statsAsked is what the count under way (or the last one) is for.
	// A large store's are counted in a job (wantLedger): the ledger is
	// made in a frame, and reading a million strings is not a frame's
	// work.
	stats               *session.StringStats
	statsOf, statsAsked statsKey

	view *statusview.View
	// detail is the Detail pane (statuspane.go), and det2 its paragraphs
	// as last built.
	detail *statusview.Detail
	det2   *statusview.DetailState
	// rows are the page's rows as built for rowsVer.
	rows    []statusview.Row
	rowsVer uint64
}

// ledKey is everything the ledger is made from: the same key, the same
// ledger.
type ledKey struct {
	ev                   *session.Store
	ch                   session.Changes
	n                    int
	ver, jobs            uint64
	funcs                *triage.FuncMaps
	xrefs                *triage.Xrefs
	det                  *triage.Detected
	parsed, digests, cv  bool
	hidden, stack, xored *session.Store
	gen                  int
	// routes is how many slots the router plans for the sample: an engine
	// plugin switched on or off in Settings adds or takes a row.
	routes int
}

// statsKey is what a count of the strings by source was made from.
type statsKey struct {
	ev                   *session.Store
	n, strMerges, resets int
}

// statsNow is the key of t's strings as they are, and whether there is
// anything to count yet: the strings slot has ended.
func statsNow(t *sampleTab) (statsKey, bool) {
	if t == nil || t.ev == nil {
		return statsKey{}, false
	}
	es, ok := t.ev.Status("strings")
	if !ok || !es.Done {
		return statsKey{}, false
	}
	ch := t.ev.Changes()
	return statsKey{ev: t.ev, n: t.ev.NumStrings(), strMerges: ch.StrMerges, resets: ch.Resets}, true
}

// countJob names the job that counts a large store's strings by source.
const countJob = "string counts"

// ledgerInline is the most strings counted in place; over it the count
// is a job's.
const ledgerInline = 20000

// wantLedger counts each tab's strings by source when they have changed
// since the last count: in place for a small store, in a job over a
// snapshot for a large one (a reconciler).
func (a *App) wantLedger() {
	for _, t := range a.allTabs() {
		k, ok := statsNow(t)
		if !ok || k == t.led.statsAsked {
			continue
		}
		l := &t.led
		l.statsAsked = k
		if k.n <= ledgerInline || a.bus == nil {
			st := t.ev.StringStats()
			l.stats, l.statsOf = &st, k
			l.ver++
			continue
		}
		snap := t.ev.StringsSnapshot()
		a.viewAsync(t)(countJob, func() func() {
			st := snap.StringStats()
			return func() {
				if l.statsAsked == k {
					l.stats, l.statsOf = &st, k
					l.ver++
				}
			}
		})
	}
}

// countEnded is the end of t's "string counts" job: one that ended
// without its count (it was cancelled) is asked for again, so the page
// is never left waiting on a count nobody is making.
func (l *ledState) countEnded() {
	if l.statsOf != l.statsAsked {
		l.statsAsked = statsKey{}
	}
}

// ledgerSettled: t's strings by source are counted for the strings it
// has now (or there is nothing to count).
func (a *App) ledgerSettled(t *sampleTab) bool {
	k, ok := statsNow(t)
	return !ok || t.led.statsOf == k
}

// stepOfJob is the step a tab's job is, by the job's name.
var stepOfJob = map[string]string{
	"digests": triage.StepDigests, "structure": triage.StepParse, "funcmap": triage.StepFuncs,
	"xrefs": triage.StepXrefs, "detectors": triage.StepStack, "hidden": triage.StepHidden,
}

// took keeps how long step id took.
func (l *ledState) took(id string, d time.Duration) {
	if d <= 0 {
		return
	}
	if l.elapsed == nil {
		l.elapsed = map[string]time.Duration{}
	}
	l.elapsed[id] = d
}

// jobDone keeps what a job of the tab's said as it ended: how long it
// took (bus.JobDone.Elapsed, which was dropped before) and, for the
// digests, why there are none.
func (l *ledState) jobDone(name string, d time.Duration, err error) {
	if name == countJob {
		l.countEnded()
	}
	id, ok := stepOfJob[name]
	if !ok {
		return
	}
	l.took(id, d)
	if name == "digests" && err != nil {
		l.digestErr = err
	}
}

// tabFacts is t's triage.Facts: what triage.Run has in its locals, read
// from the tab. It does no I/O.
func (a *App) tabFacts(t *sampleTab) triage.Facts {
	f := triage.Facts{Format: t.buf.Format, Size: t.buf.Size, Store: t.ev, Elapsed: t.led.elapsed, Routes: []engine.Route{}, StringsLater: true}
	if k, ok := statsNow(t); ok && t.led.statsOf == k {
		f.Strings = t.led.stats
	}
	if rt := a.eng; rt != nil && rt.pipe != nil {
		// The router's plan as it is now, less the FLOSS installs that
		// were not run on this tab (switched on in Settings since): the
		// ledger is of what ran here, and waits for nothing that will not
		// come. The tab's stale chip says FLOSS changed.
		f.Routes = slices.DeleteFunc(rt.pipe.Router.Plan(t.buf.Format), func(r engine.Route) bool {
			_, floss := adapters.FLOSSSlotSource(r.Slot)
			return floss && !slices.Contains(t.slots, r.Slot)
		})
		if rt.cfg != nil {
			f.Modules = rt.cfg.Modules
		}
	}
	f.Startup = a.set.opts.Startup
	f.Digests = triage.Outcome{Done: t.digests != nil, Err: t.led.digestErr}
	c := triage.CodeFacts{Parsed: t.led.parsed, File: t.file, ParseErr: t.led.parseErr, Fault: t.led.fault}
	if t.file != nil {
		c.Funcs, c.Xrefs, c.Det = t.led.funcs, t.led.xrefs, t.led.det
	}
	f.Code = c
	if t.cv.done && (t.ev == nil || t.xa.applied == t.ev || t.xa.facts.Err != nil || t.xa.facts.TooLarge) {
		f.Xor = t.xa.facts
	}
	if t.ev == nil {
		return f
	}
	f.Hidden = triage.Counted{Done: t.hidden.done == t.ev, Count: t.hidden.found}
	f.Stack = triage.StackFacts{Done: t.det.stackApplied == t.ev, Kept: t.det.stackKept, Dup: t.det.stackDup}
	ended := true
	for _, slot := range t.slots {
		es, ok := t.ev.Status(slot)
		ended = ended && ok && es.Ended()
	}
	f.Prevalence = triage.LookupFacts{Have: a.prevOn, Asked: t.led.prevAsked, Done: a.prevOn && ended}
	// The indexed kinds alone: the ledger is made in a frame, and never
	// reads the strings there.
	for _, kind := range []evidence.Kind{evidence.KindYaraRule, evidence.KindCapaRule, evidence.KindFeature} {
		if !f.Prevalence.Done || !session.Indexed(kind) {
			continue
		}
		for _, e := range t.ev.Kind(kind) {
			if !e.Resolved {
				f.Prevalence.Done = false
				break
			}
		}
	}
	f.Chaff = triage.LookupFacts{Have: a.chaffOn, Asked: t.led.chaffAsked}
	if n, scored, _ := t.ev.StringCounts(); a.chaffOn && ended && scored >= n {
		f.Chaff.Done = true
	}
	return f
}

// ledger is t's ledger and its strings by source (nil until the strings
// slot has ended), made again only when something it reads has changed.
func (a *App) ledger(t *sampleTab) ([]runlog.Step, *session.StringStats) {
	if t == nil || t.buf == nil || t.scratch {
		return nil, nil
	}
	l := &t.led
	k := ledKey{ev: t.ev, ver: l.ver, jobs: t.jobsVer, funcs: l.funcs, xrefs: l.xrefs, det: l.det, parsed: l.parsed,
		digests: t.digests != nil || l.digestErr != nil, cv: t.cv.done, hidden: t.hidden.done, stack: t.det.stackApplied, xored: t.xa.applied, gen: a.flossGen}
	if t.ev != nil {
		k.ch, k.n = t.ev.Changes(), t.ev.Len()
	}
	if a.eng != nil && a.eng.pipe != nil {
		k.routes = len(a.eng.pipe.Router.Plan(t.buf.Format))
	}
	if l.have && k == l.key {
		if sk, ok := statsNow(t); ok && l.statsOf == sk {
			return l.steps, l.stats
		}
		return l.steps, nil
	}
	l.key, l.have = k, true
	f := a.tabFacts(t)
	l.steps = triage.Steps(f)
	return l.steps, f.Strings
}

// Ledger is the open sample's ledger (tests, the parity gate).
func (a *App) Ledger() ([]runlog.Step, *session.StringStats) { return a.ledger(a.sampleTab) }

// stateRole is the colour of a state; its mark says it without one.
func stateRole(s runlog.State) theme.Role {
	switch s {
	case runlog.OK:
		return theme.TestPass
	case runlog.Partial:
		return theme.LintWarning
	case runlog.Failed:
		return theme.LintError
	case runlog.Running:
		return theme.Uncommon
	}
	return theme.Dim
}

// --- the page ---

func statusCommands() []Command {
	return []Command{
		{
			ID: "status.page", Title: "Status page: what ran on this sample, what each step found and what it could not do",
			Bindings: []Binding{{Keys: []string{"u"}, Short: "Status page"}},
			Run:      (*App).cmdStatusPage, Keep: true,
		},
		{
			ID: "status.rerun", Title: "Status: run the step under the cursor again (that install on a FLOSS install's row, else the sample's engines)",
			Bindings: []Binding{{Keys: []string{"ctrl+w u"}, Short: "Run the step again"}},
			Run:      (*App).cmdStatusRerun, Keep: true,
		},
	}
}

const noStatus = "the Status page is not showing (u shows it)"

// statusView is t's Status view, made on first use.
func (a *App) statusView(t *sampleTab) *statusview.View {
	if t.led.view == nil {
		t.led.view = statusview.New(func() statusview.State { return a.statusState(t) })
	}
	return t.led.view
}

func (a *App) cmdStatusPage(Args) tea.Cmd {
	t := a.sampleTab
	if t == nil || t.buf == nil || t.scratch || t.panels[PanelCenter] == nil {
		a.status = noSample
		return nil
	}
	t.panels[PanelCenter].show(a.statusView(t))
	a.focus = PanelCenter
	steps, _ := a.ledger(t)
	a.status = "status: " + tallyLine(runlog.Count(steps)) + " · Enter on a count lists what it counted · space folds a group"
	return nil
}

// tallyLine is a tally in words.
func tallyLine(t runlog.Tally) string {
	parts := []string{fmt.Sprintf("%d ok", t.OK)}
	if t.Partial > 0 {
		parts = append(parts, fmt.Sprintf("%d partial", t.Partial))
	}
	if t.Failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", t.Failed))
	}
	if t.Running > 0 {
		parts = append(parts, fmt.Sprintf("%d running", t.Running))
	}
	if t.NA > 0 {
		parts = append(parts, fmt.Sprintf("%d n/a", t.NA))
	}
	return strings.Join(parts, ", ")
}

// statusMark is the toolbar button's mark and colour: the worst state of
// the sample on screen ("" with no sample).
func (a *App) statusMark() (string, theme.Role) {
	steps, _ := a.ledger(a.sampleTab)
	if len(steps) == 0 {
		return "", theme.Dim
	}
	w := runlog.Worst(steps)
	return w.Glyph(), stateRole(w)
}

// statusTitle names the sample in the page's heading: its file's name,
// or its short hash when it has none (a derived buffer). A store file is
// named by its hash, which the short hash says already.
func statusTitle(t *sampleTab) string {
	base := filepath.Base(t.path)
	if t.path == "" || t.isDerived() || t.buf != nil && base == t.buf.ID.String() {
		return shortID(t)
	}
	return base
}

// groupTitle is a group's heading.
func groupTitle(g string) string { return strings.ToUpper(g) }

// stepName is a step's label, with the version of a source of strings
// or of a program that was run (as the CLI's STATUS block names it); a
// part has its step's.
func stepName(s runlog.Step) string {
	name := s.Label
	if s.Version != "" && s.Parent == "" && (s.Group == runlog.GroupStrings || len(s.Cmd) > 0 || s.Exit != "") {
		if v, ok := strings.CutPrefix(s.Version, s.Label+" "); ok {
			name += " " + v
		} else {
			name += " " + s.Version
		}
	}
	return name
}

// ledText is what a step's row says after its name: its count, why,
// exit status and whether the result cache had it.
func ledText(s runlog.Step) (count, rest string) {
	if s.Counted {
		count = views.Commas(s.Count) + " " + s.Unit
	}
	var parts []string
	if s.Why != "" {
		parts = append(parts, s.Why)
	}
	if s.Exit != "" && s.Exit != "0" {
		parts = append(parts, "exit "+s.Exit)
	}
	if s.Cached {
		parts = append(parts, "from the result cache")
	}
	return count, strings.Join(parts, " · ")
}

// jumps reports whether a step's count lists somewhere: it has a link
// and counted something.
func jumps(s runlog.Step) bool {
	return s.Link != nil && (s.Link.View == "rules" || s.Counted && s.Count > 0)
}

// statusState builds the page's rows for t.
func (a *App) statusState(t *sampleTab) statusview.State {
	steps, stats := a.ledger(t)
	l := &t.led
	st := statusview.State{Ver: l.key.hash()}
	if stats != nil {
		st.Ver += 1 << 60 // the table is there
	}
	// The view asks at every frame: the rows are built once a ledger.
	if l.rows != nil && l.rowsVer == st.Ver {
		st.Rows = l.rows
		return st
	}
	defer func() { l.rows, l.rowsVer = st.Rows, st.Ver }()
	seg := func(text string, role theme.Role) statusview.Seg { return statusview.Seg{Text: text, Role: role} }
	own := func(text string, role theme.Role) statusview.Seg {
		return statusview.Seg{Text: text, Role: role, Sample: true}
	}

	// The heading: the sample, and how many steps are in each state.
	tl := runlog.Count(steps)
	head := []statusview.Seg{seg("STATUS", theme.Title), seg("  ", theme.Text), own(statusTitle(t), theme.Text),
		seg(" · "+engine.Describe(t.buf.Format), theme.Dim)}
	if n := tl.Partial + tl.Failed; n > 0 {
		head = append(head, seg(fmt.Sprintf(" · %d need a look", n), theme.LintWarning))
	}
	var right []statusview.Seg
	tally := func(s runlog.State, n int, word string) {
		if n == 0 && s != runlog.OK {
			return
		}
		if len(right) > 0 {
			right = append(right, seg("  ", theme.Text))
		}
		right = append(right, seg(s.Glyph(), stateRole(s)), seg(fmt.Sprintf(" %d %s", n, word), theme.Dim))
	}
	tally(runlog.OK, tl.OK, "ok")
	tally(runlog.Partial, tl.Partial, "partial")
	tally(runlog.Failed, tl.Failed, "failed")
	tally(runlog.Running, tl.Running, "running")
	tally(runlog.NA, tl.NA, "n/a")
	st.Rows = append(st.Rows, statusview.Row{Segs: head, Right: right})

	kids := map[string][]runlog.Step{}
	for _, s := range steps {
		if s.Parent != "" {
			kids[s.Parent] = append(kids[s.Parent], s)
		}
	}
	stepRow := func(s runlog.Step, indent int) statusview.Row {
		count, rest := ledText(s)
		name := stepName(s)
		segs := []statusview.Seg{seg(strings.Repeat(" ", indent), theme.Text), seg(s.State.Glyph(), stateRole(s.State)), seg(" ", theme.Text),
			own(pad(name, max(22-indent+2, len(name)+1)), theme.Text)}
		if count != "" {
			role := theme.Text
			if jumps(s) {
				role = theme.Link
			}
			segs = append(segs, seg(count, role))
		}
		if rest != "" {
			if count != "" {
				segs = append(segs, seg(" · ", theme.Dim))
			}
			role := theme.Dim
			if s.State == runlog.Failed || s.State == runlog.Partial {
				role = theme.Text
			}
			segs = append(segs, own(rest, role))
		}
		row := statusview.Row{ID: s.ID, Group: s.Group, Segs: segs, Act: "step:" + s.ID}
		if s.Elapsed >= time.Millisecond {
			row.Right = []statusview.Seg{seg(s.Elapsed.Round(time.Millisecond).String(), theme.Dim)}
		}
		row.What = stepWhat(s)
		row.Copy = strings.TrimSpace(s.State.Glyph() + " " + name + "  " + strings.TrimSpace(count+"  "+rest))
		return row
	}
	// partsRow packs the parts that ended with nothing to say (ok, or
	// not for this file) on one row: each is a cell the cursor can sit
	// on, and Enter lists its count or says why it has none.
	partsRow := func(parent runlog.Step, parts []runlog.Step) (statusview.Row, bool) {
		segs := []statusview.Seg{seg("      ", theme.Text)}
		n := 0
		for _, p := range parts {
			if n > 0 {
				segs = append(segs, seg("   ", theme.Text))
			}
			n++
			text := p.Label
			if p.Counted {
				text += " " + views.Commas(p.Count)
			}
			role := theme.Text
			switch {
			case jumps(p):
				role = theme.Link
			case p.State == runlog.NA:
				role = theme.Dim
			}
			segs = append(segs, seg(p.State.Glyph()+" ", stateRole(p.State)),
				statusview.Seg{Text: text, Role: role, Act: "step:" + p.ID, Sample: true})
		}
		return statusview.Row{ID: parent.ID + ".parts", Group: parent.Group, Segs: segs,
			What: "the parts of " + parent.Label + ": ←/→ move between them · Enter lists a part's count, or says why it has none"}, n > 0
	}

	group := ""
	for _, s := range steps {
		if s.Parent != "" {
			continue // under its step
		}
		if s.Group != group {
			group = s.Group
			var gt runlog.Tally
			for _, x := range steps {
				if x.Group == group {
					c := runlog.Count([]runlog.Step{x})
					gt.Partial, gt.Failed, gt.Running = gt.Partial+c.Partial, gt.Failed+c.Failed, gt.Running+c.Running
				}
			}
			hs := []statusview.Seg{seg(groupTitle(group), theme.Section)}
			for _, x := range []struct {
				s runlog.State
				n int
			}{{runlog.Failed, gt.Failed}, {runlog.Partial, gt.Partial}, {runlog.Running, gt.Running}} {
				if x.n > 0 {
					hs = append(hs, seg("  "+x.s.Glyph(), stateRole(x.s)), seg(fmt.Sprintf(" %d %s", x.n, x.s), theme.Dim))
				}
			}
			st.Rows = append(st.Rows, statusview.Row{ID: "group:" + group, Group: group, Head: true, Segs: hs, Act: "fold",
				What: groupTitle(group) + ": Enter or space folds the group, or unfolds it"})
		}
		st.Rows = append(st.Rows, stepRow(s, 2))
		if len(s.Cmd) > 0 {
			line := s.CmdLine()
			st.Rows = append(st.Rows, statusview.Row{ID: s.ID + ".cmd", Group: s.Group, Copy: line,
				Segs: []statusview.Seg{seg("      $ ", theme.Dim), own(line, theme.Text)},
				What: "the command line " + s.Label + " was run with, the sample's path as <sample> · K copies it"})
			if len(s.Env) > 0 {
				env := strings.Join(s.Env, ", ")
				st.Rows = append(st.Rows, statusview.Row{ID: s.ID + ".env", Group: s.Group, Copy: env,
					Segs: []statusview.Seg{seg("      env: ", theme.Dim), own(env, theme.Dim)},
					What: "what was set in, or taken out of, the program's environment"})
			}
		}
		var quiet, loud []runlog.Step
		for _, p := range kids[s.ID] {
			if (p.State == runlog.OK || p.State == runlog.NA) && len(p.Cmd) == 0 {
				quiet = append(quiet, p)
			} else {
				loud = append(loud, p)
			}
		}
		if row, ok := partsRow(s, quiet); ok {
			st.Rows = append(st.Rows, row)
		}
		for _, p := range loud {
			st.Rows = append(st.Rows, stepRow(p, 6))
		}
		if s.ID == triage.StepMerged && stats != nil && stats.Unique > 0 {
			st.Rows = append(st.Rows, stringTable(*stats)...)
		}
	}
	return st
}

// stepWhat is a step's row for the status bar.
func stepWhat(s runlog.Step) string {
	w := s.Label + ": " + s.State.String()
	switch {
	case jumps(s) && s.Link.View == "strings":
		w += " · Enter lists these strings in Strings"
	case jumps(s) && s.Link.View == "features":
		w += " · Enter lists these features in the Evidence panel"
	case jumps(s):
		w += " · Enter shows the YARA-X matches in the Evidence panel"
	case s.Why != "":
		w += " · Enter says the whole reason"
	}
	return w
}

// strAct is the action of a string count: the kind and the source choice
// that list exactly what it counted.
func strAct(kind, source string) string { return "str:" + kind + "|" + source }

// The strings table's cells: the first column, then one per source.
const strLabelW, strCellW = 14, 11

// stringTable is the strings by kind and source: each cell the strings
// of that kind the source found. A number is a link to those strings; a
// cell with none is "–" and is not one.
func stringTable(st session.StringStats) []statusview.Row {
	g := runlog.GroupStrings
	seg := func(text string, role theme.Role) statusview.Seg { return statusview.Seg{Text: text, Role: role} }
	cell := func(n int, kind, source string) []statusview.Seg {
		if n == 0 {
			return []statusview.Seg{seg(lpad("–", strCellW), theme.Dim)}
		}
		t := views.Commas(n)
		return []statusview.Seg{seg(strings.Repeat(" ", max(strCellW-len(t), 1)), theme.Text),
			{Text: t, Role: theme.Link, Act: strAct(kind, source)}}
	}
	label := func(s string) statusview.Seg { return seg("    "+pad(s, strLabelW-4), theme.Text) }
	head := []statusview.Seg{seg(strings.Repeat(" ", strLabelW), theme.Dim), seg(lpad("all", strCellW), theme.Dim)}
	for _, s := range st.Sources {
		head = append(head, statusview.Seg{Text: lpad(clipCell(s.Name, strCellW-1), strCellW), Role: theme.Dim, Sample: true})
	}
	rows := []statusview.Row{{Group: g, Segs: head}}
	for _, k := range st.Kinds {
		segs := append([]statusview.Seg{label(k.Kind)}, cell(k.Total, k.Kind, "")...)
		for i, n := range k.By {
			segs = append(segs, cell(n, k.Kind, st.Sources[i].Name)...)
		}
		rows = append(rows, statusview.Row{ID: "strtab:" + k.Kind, Group: g, Segs: segs, Grid: true,
			What: "the " + k.Kind + " strings, all of them and by the source that found them: ←/→ move between the counts · Enter lists a count's strings in Strings"})
	}
	found := append([]statusview.Seg{label("found")}, cell(st.Unique, "", "")...)
	only := []statusview.Seg{label("only"), seg(strings.Repeat(" ", strCellW), theme.Text)}
	for _, s := range st.Sources {
		found = append(found, cell(s.Found, "", s.Name)...)
		src := session.SourceOnly + s.Name
		if s.Only == s.Found {
			src = s.Name // every string of it: the source itself lists them
		}
		only = append(only, cell(s.Only, "", src)...)
	}
	rows = append(rows,
		statusview.Row{ID: "strtab:found", Group: g, Segs: found, Grid: true,
			What: "what each source found, of any kind; under all, every string listed once · Enter lists a count's strings in Strings"},
		statusview.Row{ID: "strtab:only", Group: g, Segs: only, Grid: true,
			What: "the strings a source found that no other source did · Enter lists them in Strings"})
	by := []statusview.Seg{label("by 2+")}
	by = append(by, cell(st.Many, "", session.SourceMany)...)
	by = append(by, seg("  found by two or more sources, each listed once", theme.Dim))
	rows = append(rows, statusview.Row{ID: "strtab:many", Group: g, Segs: by, Grid: true,
		What: "the strings two or more sources found: each is one row in Strings · Enter lists them"})
	one := []statusview.Seg{label("by 1")}
	one = append(one, cell(st.Unique-st.Many, "", session.SourceOne)...)
	one = append(one, seg("  found by one source alone", theme.Dim))
	rows = append(rows, statusview.Row{ID: "strtab:one", Group: g, Segs: one, Grid: true,
		What: "the strings one source alone found · Enter lists them"})
	// Each pair's count lists the strings both found, whoever else did.
	for _, p := range st.Pairs {
		rows = append(rows, statusview.Row{ID: "strtab:pair:" + p.A + "+" + p.B, Group: g, Segs: []statusview.Seg{seg("    ", theme.Text),
			{Text: p.A + " and " + p.B, Role: theme.Dim, Sample: true}, seg(" both found ", theme.Dim),
			{Text: views.Commas(p.N), Role: theme.Link, Act: strAct("", p.A+session.SourceBoth+p.B)}},
			What: "the strings " + p.A + " and " + p.B + " both found, whichever other source found them too · Enter lists them in Strings"})
	}
	return rows
}

func lpad(s string, w int) string {
	return strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)) + s
}

// hash folds the key into the view's version: a different key, a
// different version.
func (k ledKey) hash() uint64 {
	h := k.ver*1_000_003 + k.jobs*1_009 + uint64(k.n)*31 + uint64(k.ch.Resets)*7 + uint64(k.ch.Merges)*13 + //nolint:gosec // a change counter
		uint64(k.ch.Chaff)*17 + uint64(k.ch.Prevalence)*19 + uint64(k.ch.StrMerges)*23 + uint64(k.gen)*29 + uint64(k.routes)*37 //nolint:gosec // a change counter
	for i, b := range []bool{k.parsed, k.digests, k.cv, k.funcs != nil, k.xrefs != nil, k.det != nil, k.hidden != nil, k.stack != nil, k.xored != nil, k.ev != nil} {
		if b {
			h += 1 << (40 + i)
		}
	}
	return h + 1
}

// --- actions ---

// statusJump is Enter or a click on the Status page.
func (a *App) statusJump(args Args) (tea.Cmd, bool) {
	v, ok := a.panels[a.target(args)].view().(*statusview.View)
	if !ok {
		return nil, false
	}
	act := v.CursorAct()
	if args.Point {
		act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
	}
	return a.statusAct(v, act), true
}

func (a *App) statusAct(v *statusview.View, act string) tea.Cmd {
	t := a.sampleTab
	switch {
	case act == "":
		return nil
	case act == "fold":
		v.Fold(nil)
		return nil
	case strings.HasPrefix(act, "str:"):
		kind, source, _ := strings.Cut(strings.TrimPrefix(act, "str:"), "|")
		return a.showStrings(t, kind, source)
	case strings.HasPrefix(act, "step:"):
		steps, _ := a.ledger(t)
		s, ok := runlog.Find(steps, strings.TrimPrefix(act, "step:"))
		if !ok {
			return nil
		}
		if jumps(s) {
			return a.followLink(t, s)
		}
		return a.sayStep(s)
	}
	return nil
}

// sayStep puts a step's whole reason in the status line: a row cut at
// the panel's edge, or a part with no room for its own.
func (a *App) sayStep(s runlog.Step) tea.Cmd {
	count, rest := ledText(s)
	line := stepName(s) + ": " + s.State.String()
	if count != "" {
		line += " · " + count
	}
	if rest != "" {
		line += " · " + rest
	}
	a.status = termsafe.Line(line)
	return nil
}

// followLink shows what a step's count lists.
func (a *App) followLink(t *sampleTab, s runlog.Step) tea.Cmd {
	switch s.Link.View {
	case "strings":
		return a.showStrings(t, s.Link.Kind, s.Link.Source)
	case "features":
		return a.showEvidence(t, "FEATURES", "feature:"+s.Link.Prefix,
			fmt.Sprintf("FEATURES searched for %s (%s counted) · \\ s clears the search", "feature:"+s.Link.Prefix, views.Commas(s.Count)))
	case "rules":
		return a.showEvidence(t, "YARA-X", "", "YARA-X: the prod rules that match this sample")
	}
	return nil
}

// showStrings shows Analysis → Strings listing exactly the strings of
// kind from source: the kinds and source chips are set, every other
// filter of the strings is put back on all and the search is emptied, so
// the rows listed are the number that was counted.
func (a *App) showStrings(t *sampleTab, kind, source string) tea.Cmd {
	p := t.panels[PanelCenter]
	if p == nil || t.strView == nil {
		return nil
	}
	if !t.strView.ShowOnly(kind, source) {
		a.status = "Strings has no kind " + kind
		return nil
	}
	set := []string{"kinds: " + cmpOr(kind, "all"), "source: " + cmpOr(source, "all")}
	if a.strFilt.Hide != views.ShowAll {
		a.strFilt = views.StringFilters{} // one setting for the panel's STRINGS too
		set = append(set, "filter: all")
	}
	p.analysis()
	if i := slices.Index(p.Views, views.View(t.strView)); i >= 0 {
		p.Active = i
	}
	a.focus = PanelCenter
	listed := views.Commas(t.strView.Rows()) + " listed"
	if t.strView.SearchCount().Busy {
		listed = "listing them…" // a large table is filtered in a job
	}
	a.status = fmt.Sprintf("Strings: %s set, the other chips on all and the search cleared · %s", strings.Join(set, ", "), listed)
	return nil
}

// showEvidence shows the Analysis page with the Evidence panel on the
// section titled title, searched for search ("" clears the search).
func (a *App) showEvidence(t *sampleTab, title, search, say string) tea.Cmd {
	p := t.panels[PanelCenter]
	if p == nil || t.evPanel == nil {
		return nil
	}
	p.analysis()
	t.evPanel.SetFilter(search, false)
	t.evPanel.Top() // from the top, round every heading: none is given up on
	for range 64 {
		got, ok := t.evPanel.SectionStep(1)
		if ok && strings.HasPrefix(got, title) {
			t.evPanel.OpenSection() // a folded section would list none of what was counted
		}
		if !ok || strings.HasPrefix(got, title) {
			break
		}
	}
	a.focus = PanelEvidence
	a.status = say
	return nil
}

// cmdStatusRerun is status.rerun: on a FLOSS install's row that install
// again (the strings.floss command, for its slot), the sample's engines
// again on any other.
func (a *App) cmdStatusRerun(args Args) tea.Cmd {
	v, ok := a.panels[a.target(args)].view().(*statusview.View)
	t := a.sampleTab
	if !ok || t == nil || t.buf == nil {
		a.status = noStatus
		return nil
	}
	if r, ok := v.CursorRow(); ok {
		// An install's row, one of its parts or its command line: that
		// install alone. The table and the other rows: the engines.
		if src, ok := adapters.FLOSSStepSource(r.ID); ok {
			return a.Run("strings.floss", Args{Name: adapters.FLOSSSlot(src)})
		}
	}
	if a.eng == nil || t.provisional {
		a.status = "no engines to run again on this sample"
		return nil
	}
	a.analyze(t)
	a.status = "the engines run again on this sample, every FLOSS install that is on among them (a result in the cache is replayed)"
	return nil
}

// statusCopy is what copy.line copies on the Status page: the cursor's
// row whole, however wide the panel is, and for a program's row its
// command line.
func (a *App) statusCopy(v *statusview.View) (string, bool) {
	r, ok := v.CursorRow()
	if !ok {
		return "", false
	}
	if r.Copy != "" {
		return r.Copy, true
	}
	var b strings.Builder
	for _, s := range r.Segs {
		b.WriteString(s.Text)
	}
	return strings.TrimSpace(b.String()), true
}

// canStatus: the Status page is the sample's.
func canStatus(a *App, args Args) (bool, string) {
	if a.sampleTab == nil || a.buf == nil || a.scratch {
		return false, noSample
	}
	return true, ""
}
