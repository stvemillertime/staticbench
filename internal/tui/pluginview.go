package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/evidence"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/profile"
	"staticbench/internal/rpc"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/pluginview"
)

// View plugins. A
// view plugin that is switched on is a tab of Analysis in every sample
// tab, after the sample's own views: its label is the manifest's [view]
// title, and it is drawn by views/pluginview from the last grid the
// plugin answered view.render with.
//
// Nothing here waits for a plugin. The view draws what it holds; when
// the tab is showing and what it holds is not for the size, the
// selection or the evidence there is now, wantPluginView asks the
// plugin in a job (viewhost.Set.Render) and the grid arrives as a
// message. A region with an action is run here, by the shell; a region
// with an id is sent to the plugin in a job (view.event) and what it
// answers arrives as a message too. A plugin that hangs, crashes or
// draws what cannot be drawn is a sentence over its rows, and it is
// asked again only when the analyst says so ([draw again], g H).

// pvApp is what the App holds for the view plugins.
type pvApp struct {
	set *viewhost.Set // nil: no view plugin runs
	// on are the view plugins that are switched on; titles their tabs'
	// labels, by plugin; gloss their glossary entries, and what each tab
	// is, for the hover box and Explain.
	on     []*plugin.Manifest
	titles map[string]string
	gloss  []gloss
	// sel is the selection the plugins were last told.
	sel *evidence.Span
}

// pvTab is one view plugin's tab in one sample tab.
type pvTab struct {
	m     *plugin.Manifest
	view  *pluginview.View
	state pluginview.State

	rendering bool // a view.render is on its way
	asked     bool // a grid was asked for at w by h, for sel and ev
	w, h      int
	sel       evidence.Span
	ev        evSig
	grids     int  // grids of the plugin's that were kept
	stale     bool // ask again, whatever was asked before
	failed    bool // the last answer could not be used: wait for the analyst

	ctx    context.Context
	cancel context.CancelFunc
}

// evSig says cheaply whether a store's evidence moved.
type evSig struct {
	n   int
	chg [4]int
}

type (
	pluginGridMsg struct {
		st   *pvTab
		grid *plugin.Grid
		err  error
	}
	pluginEventMsg struct {
		tab *sampleTab
		st  *pvTab
		out viewhost.Outcome
		err error
	}
	// pluginListMsg is a plugin's evidence.list, answered on the UI
	// goroutine, where the store is read.
	pluginListMsg struct {
		id     evidence.BufferID
		filter string
		reply  chan<- pluginListed
	}
	pluginListed struct {
		evs  []evidence.Evidence
		more bool
		err  error
	}
)

func pluginViewCommands() []Command {
	return []Command{
		{
			ID: "plugin.view", Title: "Plugin views: next view a plugin draws for this sample",
			Bindings: []Binding{{Keys: []string{"g Y"}, Args: Args{Step: 1}, Short: "Next plugin view"}},
			Run:      (*App).cmdPluginView, Keep: true,
		},
		{
			ID: "plugin.refresh", Title: "Plugin view: ask the plugin to draw this view again",
			Bindings: []Binding{{Keys: []string{"g H"}, Short: "Plugin: draw again"}},
			Run:      (*App).cmdPluginRefresh, Keep: true,
		},
	}
}

// reservedTitle reports one of the tabs' names a plugin's tab cannot take: a
// view's name is how the history and the glossary find it.
func reservedTitle(title string) bool {
	if _, ok := viewAbout[title]; ok {
		return true
	}
	return slices.Contains([]string{"Str", "Struct", "Fns", pluginview.Scope}, title)
}

// syncViews tells the view host which plugins are on and keeps every
// sample tab's views in step. It does not wait: a plugin that was
// switched off is stopped in the background.
func (a *App) syncViews() {
	s := &a.set
	a.pv.set = s.opts.Views
	var on []*plugin.Manifest
	if a.pv.set != nil {
		for _, e := range s.plugins {
			if e.Err == nil && s.pluginOn(e.Name) && e.Manifest.Kind == plugin.View {
				on = append(on, e.Manifest)
			}
		}
		a.pv.set.Use(on)
		a.pv.set.SetEvidence(a.pluginEvidence())
	}
	a.usePluginViews(on)
}

// usePluginViews makes on the view plugins that are on: their tabs'
// titles and glossary entries, and a tab for each in every sample tab.
func (a *App) usePluginViews(on []*plugin.Manifest) {
	a.pv.on, a.pv.titles, a.pv.gloss = on, map[string]string{}, nil
	taken := map[string]bool{}
	for _, m := range on {
		title := termsafe.Line(m.TabTitle()) // a title may hold C1 and bidi controls: drawn as escapes
		if reservedTitle(title) || taken[title] {
			title = m.Name
		}
		if taken[title] {
			title = "plugin." + m.Name
		}
		taken[title] = true
		a.pv.titles[m.Name] = title
		a.pv.gloss = append(a.pv.gloss, gloss{"tabs", []string{title}, a.pluginAbout(m.Name)})
		for _, g := range m.Glossary {
			a.pv.gloss = append(a.pv.gloss, gloss{pluginview.GlossScope(m.Name), []string{g.Term}, g.Text})
		}
	}
	for _, t := range a.allTabs() {
		a.pluginTabs(t)
	}
}

// pluginAbout says what the tab of the view plugin name is, for Explain
// and for the hover box on its label.
func (a *App) pluginAbout(name string) string {
	i := slices.IndexFunc(a.pv.on, func(m *plugin.Manifest) bool { return m.Name == name })
	if i < 0 {
		return ""
	}
	m := a.pv.on[i]
	about := strings.TrimSpace(m.About)
	if about != "" && !strings.HasSuffix(about, ".") {
		about += "."
	}
	return strings.TrimSpace(about + " This tab is drawn by the plugin " + m.Name + " " + m.Version +
		", a program you switched on in Settings: the rows and what they say are the plugin's. The line over them is staticbench's.")
}

// pluginTabs keeps sample tab t's center panel in step with the view
// plugins that are on: a tab for each, after the sample's own views, and
// none for a plugin that was switched off or changed.
func (a *App) pluginTabs(t *sampleTab) {
	if t == nil || t.buf == nil || t.scratch {
		return
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return
	}
	for name, st := range t.pvs {
		if i := slices.IndexFunc(a.pv.on, func(m *plugin.Manifest) bool { return m == st.m }); i >= 0 && a.pv.titles[name] == st.view.Name() {
			continue
		}
		st.cancel()
		if i := slices.Index(p.Views, views.View(st.view)); i >= 0 {
			p.close(i)
		}
		delete(t.pvs, name)
	}
	for _, m := range a.pv.on {
		if t.pvs[m.Name] != nil {
			continue
		}
		if t.pvs == nil {
			t.pvs = map[string]*pvTab{}
		}
		st := &pvTab{m: m}
		st.ctx, st.cancel = context.WithCancel(ctxOf(t))
		st.view = pluginview.New(a.pv.titles[m.Name], m.Name, m.Version, func() pluginview.State { return st.state })
		t.pvs[m.Name] = st
		p.Views = append(p.Views, st.view)
	}
	if a.pv.set != nil && !t.provisional && len(a.pv.on) > 0 {
		a.pv.set.Open(t.buf)
	}
}

// pluginTabClosed is a sample tab closing: its plugin views' calls are
// given up on and its buffer is no longer the plugins' to read.
func (a *App) pluginTabClosed(t *sampleTab) {
	for _, st := range t.pvs {
		st.cancel()
	}
	if a.pv.set != nil && t.buf != nil {
		a.pv.set.Forget(t.buf.ID)
	}
}

// pluginShown is the plugin view the center panel of the active tab
// shows, with its state.
func (a *App) pluginShown(id layout.ID) (*pluginview.View, *pvTab, bool) {
	if a.sampleTab == nil {
		return nil, nil, false
	}
	p := a.panels[id]
	if p == nil {
		return nil, nil, false
	}
	v, ok := p.view().(*pluginview.View)
	if !ok {
		return nil, nil, false
	}
	st := a.pv4(a.sampleTab, v)
	return v, st, st != nil
}

func (a *App) pv4(t *sampleTab, v *pluginview.View) *pvTab {
	if st := t.pvs[v.Plugin()]; st != nil && st.view == v {
		return st
	}
	return nil
}

// pluginSelection is what is selected in t: the hex view's cursor or
// selection.
func pluginSelection(t *sampleTab) *evidence.Span {
	if t.hexView == nil || t.buf == nil {
		return nil
	}
	off, n, ok := t.hexView.CursorSpan()
	if !ok {
		return nil
	}
	return &evidence.Span{BufferID: t.buf.ID, Offset: off, Length: max(n, 1)}
}

func sigOf(t *sampleTab) evSig {
	if t.ev == nil {
		return evSig{}
	}
	c := t.ev.Changes()
	return evSig{n: t.ev.Len(), chg: [4]int{c.Resets, c.Merges, c.Chaff, c.Prevalence}}
}

// pluginRequest is what st's plugin is asked to draw now, or false when
// the center panel has no room.
func (a *App) pluginRequest(t *sampleTab, st *pvTab) (viewhost.Request, bool) {
	w, h, ok := st.view.Size()
	if r, has := a.layout.Rect(PanelCenter); has && a.sampleTab == t {
		w, h = pluginview.Room(r.W-2, r.H-1-a.bodyTop(PanelCenter))
		ok = w > 0 && h > 0
	}
	if !ok {
		return viewhost.Request{}, false
	}
	return viewhost.Request{Buffer: t.buf, Width: w, Height: h, Focused: a.focus == PanelCenter, Selection: pluginSelection(t)}, true
}

// wantPluginView asks the plugin whose view the center panel shows for a
// grid, in a job, when the one the view holds is not for what is there
// now: it was never drawn, the panel's size changed, or the view follows
// the selection or the evidence and that moved. One call is on its way
// at a time, and a view whose plugin failed waits for the analyst.
func (a *App) wantPluginView() {
	if a.pv.set == nil || a.sampleTab == nil || a.buf == nil {
		return
	}
	t := a.sampleTab
	// The selection, for selection.get: told when it moved.
	if len(a.pv.on) > 0 {
		sel := pluginSelection(t)
		if (sel == nil) != (a.pv.sel == nil) || sel != nil && *sel != *a.pv.sel {
			a.pv.sel = sel
			a.pv.set.Select(sel)
		}
	}
	_, st, ok := a.pluginShown(PanelCenter)
	if !ok || st.rendering || t.provisional {
		return
	}
	req, ok := a.pluginRequest(t, st)
	if !ok {
		return
	}
	var sel evidence.Span
	if req.Selection != nil && st.m.View.FollowsSelection() {
		sel = *req.Selection
	}
	var ev evSig
	if st.m.View.FollowsEvidence() {
		ev = sigOf(t)
	}
	switch {
	case st.stale:
	case st.failed:
		return
	case !st.asked, st.w != req.Width, st.h != req.Height, st.sel != sel, st.ev != ev:
	default:
		return
	}
	st.rendering, st.asked, st.stale, st.failed = true, true, false, false
	st.w, st.h, st.sel, st.ev = req.Width, req.Height, sel, ev
	st.state.Asking = true
	st.state.Ver++
	set, name, ctx := a.pv.set, st.m.Name, st.ctx
	set.Open(t.buf)
	a.queued = append(a.queued, tabCmd(ctx, "plugin view", func(ctx context.Context) tea.Msg {
		g, err := set.Render(ctx, name, req)
		return pluginGridMsg{st: st, grid: g, err: deadline.Name(err)}
	}, func(err error) tea.Msg {
		return pluginGridMsg{st: st, err: err}
	}))
}

// pluginFailed is a call to st's plugin that ended in an error: the
// sentence is over the view's rows and in the status line, and under the
// plugin's row in Settings when the plugin was stopped.
func (a *App) pluginFailed(st *pvTab, err error) {
	text := err.Error()
	if !strings.HasPrefix(text, "plugin ") {
		text = "plugin " + st.m.Name + ": " + text
	}
	st.failed = true
	st.state.Err = text
	st.state.Ver++
	a.status = text + " · g H asks it again"
	var f *plugin.Fault
	if errors.As(err, &f) && a.set.pluginOn(st.m.Name) {
		a.set.plug[st.m.Name] = plugState{err: text}
		a.set.ver++
	}
}

func (a *App) applyPluginGrid(m pluginGridMsg) {
	st := m.st
	st.rendering = false
	st.state.Asking = false
	st.state.Ver++
	switch {
	case st.ctx.Err() != nil: // its tab was closed, or the plugin switched off
	case m.err != nil:
		a.pluginFailed(st, m.err)
	default:
		st.state.Grid, st.state.Err = m.grid, ""
		st.grids++
	}
}

func (a *App) applyPluginEvent(m pluginEventMsg) tea.Cmd {
	st := m.st
	switch {
	case st.ctx.Err() != nil:
		return nil
	case m.err != nil:
		a.pluginFailed(st, m.err)
		return nil
	}
	if !m.out.Same {
		st.stale = true
	}
	a.status = ""
	if m.out.Action == nil {
		return nil
	}
	if a.sampleTab != m.tab {
		a.status = "plugin " + st.m.Name + " answered after you left its sample: nothing was done"
		return nil
	}
	before := a.here()
	cmd := a.pluginDo(*m.out.Action)
	a.recordJump(before)
	return cmd
}

// pluginJump is Enter or a click in a plugin's view: the region under
// the cursor or the pointer does what it does. A region with an action
// is run here; one with an id is the plugin's to answer, in a job.
func (a *App) pluginJump(args Args) (tea.Cmd, bool) {
	v, st, ok := a.pluginShown(a.target(args))
	if !ok {
		return nil, false
	}
	var reg plugin.Region
	var hit bool
	if args.Point {
		reg, hit = v.RegionAt(views.Point{X: args.X, Y: args.Y})
	} else {
		reg, hit = v.CursorRegion()
	}
	switch {
	case !hit && args.Point:
		v.MoveTo(views.Point{X: args.X, Y: args.Y})
		return nil, true
	case !hit:
		a.status = "nothing on this row does anything: the plugin gave it no action"
		return nil, true
	case reg.Action != nil:
		return a.pluginDo(*reg.Action), true
	}
	t := a.sampleTab
	req, ok := a.pluginRequest(t, st)
	if !ok || a.pv.set == nil {
		return nil, true
	}
	a.status = "asking the plugin " + st.m.Name + "…"
	set, name, ctx := a.pv.set, st.m.Name, st.ctx
	ev := viewhost.Event{Region: reg.ID, Row: reg.Row, Col: reg.Col}
	return tabCmd(ctx, "plugin jump", func(ctx context.Context) tea.Msg {
		out, err := set.Event(ctx, name, req, ev)
		return pluginEventMsg{tab: t, st: st, out: out, err: deadline.Name(err)}
	}, func(err error) tea.Msg {
		return pluginEventMsg{tab: t, st: st, err: err}
	}), true
}

// pluginDo runs an action of st's plugin in the active tab: jump,
// select or open-buffer. The action was checked against the
// buffer when its grid, or its event's answer, was kept.
func (a *App) pluginDo(act plugin.Action) tea.Cmd {
	off, n, bytes := act.Span()
	switch act.Type {
	case plugin.ActJump:
		if !bytes {
			a.selectEvidence(act.Key)
			return nil
		}
		a.jumpHex(off, n)
	case plugin.ActSelect:
		if !bytes {
			if a.ev == nil {
				a.status = "no evidence yet"
				return nil
			}
			e, ok := a.ev.Key(act.Key)
			if !ok {
				a.status = "no evidence " + act.Key
				return nil
			}
			a.selectKey(act.Key)
			if a.evPanel != nil {
				a.evPanel.SelectKey(act.Key)
			}
			a.status = "selected " + e.Kind.String() + " " + e.Value + ": the Inspector has it"
			return nil
		}
		if a.hexView == nil || !a.hexView.Show(off, n) {
			a.status = fmt.Sprintf("offset %#x is past the end of the file", off)
			return nil
		}
		a.status = fmt.Sprintf("selected %#x+%d in Hex (Enter on a row that jumps shows it)", off, n)
		if n == 1 {
			a.status = fmt.Sprintf("the Hex cursor is at %#x", off)
		}
	case plugin.ActOpenBuffer:
		id, err := evidence.ParseBufferID(act.Buffer)
		if err != nil {
			return nil
		}
		if i := slices.IndexFunc(a.der.known, func(n derive.Node) bool { return n.ID == id }); i >= 0 {
			return a.openDerivedRow(a.der.known[i], "")
		}
		return a.openSample(id, true)
	}
	return nil
}

// cmdPluginView is plugin.view: the plugin view named (Args.Name, a
// palette or menu entry), or the next one after the one showing.
func (a *App) cmdPluginView(args Args) tea.Cmd {
	t := a.sampleTab
	p := a.panels[PanelCenter]
	if ok, why := canPluginView(a, args); !ok || p == nil {
		a.status = why
		return nil
	}
	a.pluginTabs(t)
	i := 0
	switch cur, _, showing := a.pluginShown(PanelCenter); {
	case args.Name != "":
		i = slices.IndexFunc(a.pv.on, func(m *plugin.Manifest) bool { return m.Name == args.Name })
	case showing:
		at := slices.IndexFunc(a.pv.on, func(m *plugin.Manifest) bool { return m.Name == cur.Plugin() })
		n := len(a.pv.on)
		i = ((at+cmpOrStep(args.Step))%n + n) % n
	}
	if i < 0 {
		a.status = "no view plugin " + args.Name + " is switched on"
		return nil
	}
	st := t.pvs[a.pv.on[i].Name]
	if st == nil {
		return nil
	}
	p.show(st.view)
	a.focus = PanelCenter
	a.status = st.view.Name() + ": drawn by the plugin " + st.m.Name
	return nil
}

func cmpOrStep(step int) int {
	if step == 0 {
		return 1
	}
	return step
}

func canPluginView(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil || a.scratch:
		return false, noSample
	case len(a.pv.on) == 0:
		return false, "no view plugin is switched on (Settings, PLUGINS: Enter on a view's row)"
	case args.Name != "" && !slices.ContainsFunc(a.pv.on, func(m *plugin.Manifest) bool { return m.Name == args.Name }):
		return false, "no view plugin " + args.Name + " is switched on"
	}
	return true, ""
}

// cmdPluginRefresh is plugin.refresh: the plugin whose view is showing
// is asked for its rows again, and started again if it was stopped.
func (a *App) cmdPluginRefresh(args Args) tea.Cmd {
	if ok, why := canPluginRefresh(a, args); !ok {
		a.status = why
		return nil
	}
	_, st, _ := a.pluginShown(PanelCenter)
	if st.rendering {
		a.status = "the plugin " + st.m.Name + " is being asked already"
		return nil
	}
	st.stale = true
	a.status = "asking the plugin " + st.m.Name + " to draw again…"
	return nil
}

func canPluginRefresh(a *App, _ Args) (bool, string) {
	if _, _, ok := a.pluginShown(PanelCenter); !ok {
		return false, "no plugin's view is showing (g Y shows one)"
	}
	if a.pv.set == nil {
		return false, "no view plugin runs here"
	}
	return true, ""
}

// pluginViewEntries are the palette's plugin views, one each.
func (a *App) pluginViewEntries() []PaletteEntry {
	if a.buf == nil || a.scratch {
		return nil
	}
	var out []PaletteEntry
	for _, m := range a.pv.on {
		title := "Plugin view: " + a.pv.titles[m.Name] + " (" + m.Name + ")"
		if m.About != "" {
			title += " · " + m.About
		}
		out = append(out, PaletteEntry{Command: "plugin.view", Title: title, Args: Args{Name: m.Name}})
	}
	return out
}

// pluginViewMenuMax caps the plugin views a menu lists; g Y steps
// through them all and the palette has each.
const pluginViewMenuMax = 4

// pluginViewMenu is the menus' plugin views.
func (a *App) pluginViewMenu() []menuSpec {
	if a.buf == nil || a.scratch {
		return nil
	}
	var out []menuSpec
	for i, m := range a.pv.on {
		if i == pluginViewMenuMax {
			break
		}
		out = append(out, menuSpec{Group: groupGo, Title: "Plugin view: " + a.pv.titles[m.Name], Command: "plugin.view", Args: Args{Name: m.Name}})
	}
	return out
}

// pluginRowBytes is the check of a plugin row's items that need bytes:
// the cursor's region names some.
func pluginRowBytes(a *App, id layout.ID) (bool, string) {
	if v, _, ok := a.pluginShown(id); ok {
		if _, _, has := v.CursorSpan(); has {
			return true, ""
		}
	}
	return false, "this row names no bytes of the file"
}

// pluginEvidence answers a view plugin's evidence.list. The store is
// the UI goroutine's, so the question goes there as a message and the
// plugin's request waits for the answer; without a bus there is nobody
// to ask.
func (a *App) pluginEvidence() viewhost.EvidenceFunc {
	return func(ctx context.Context, id evidence.BufferID, filter string) ([]evidence.Evidence, bool, error) {
		b := a.bus
		if b == nil {
			return nil, false, plugin.ErrNotAvailable
		}
		reply := make(chan pluginListed, 1)
		b.Publish(pluginListMsg{id: id, filter: filter, reply: reply})
		select {
		case r := <-reply:
			return r.evs, r.more, r.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-b.Stopped():
			return nil, false, plugin.ErrNotAvailable
		}
	}
}

// applyPluginList lists a buffer's evidence for a plugin: the entries
// the filter keeps, copied, so that the plugin's request can write them
// out while the store goes on changing.
func (a *App) applyPluginList(m pluginListMsg) {
	var out pluginListed
	defer func() { m.reply <- out }()
	t := a.tabWith(m.id)
	if t == nil {
		out.err = plugin.ErrNoBuffer
		return
	}
	f, err := profile.Compile(m.filter)
	if err != nil {
		out.err = rpc.Errorf(rpc.CodeInvalidParams, "evidence.list: filter: %v", err)
		return
	}
	env := t.profileEnv()
	var sc session.Scratch
	t.ev.Each(&sc, func(e *session.Entry) bool {
		if !f.Empty() && !f.Match(e, env) {
			return true
		}
		if len(out.evs) == viewhost.MaxList {
			out.more = true
			return false
		}
		ev := t.ev.Own(e, &sc).Evidence
		if ev.Prevalence != nil {
			p := *ev.Prevalence
			ev.Prevalence = &p
		}
		out.evs = append(out.evs, ev)
		return true
	})
}

// PluginView is the plugin view of the active sample tab for the plugin
// name, for tests and benchmarks: its view, and whether a grid is held.
func (a *App) PluginView(name string) (*pluginview.View, bool) {
	if a.sampleTab == nil {
		return nil, false
	}
	st := a.pvs[name]
	if st == nil {
		return nil, false
	}
	return st.view, st.state.Grid != nil
}

// PluginViewGrids is how many grids of the plugin name were kept for the
// active tab's view.
func (a *App) PluginViewGrids(name string) int {
	if st := a.pvs[name]; st != nil {
		return st.grids
	}
	return 0
}

// PluginViewAsking reports that the plugin name is being asked for the
// active tab's rows now.
func (a *App) PluginViewAsking(name string) bool {
	st := a.pvs[name]
	return st != nil && st.rendering
}

// PluginViewIdle reports that nothing is being asked of the plugin name
// for the active tab's view and nothing is wanted of it.
func (a *App) PluginViewIdle(name string) bool {
	st := a.pvs[name]
	return st != nil && !st.rendering && !st.stale && st.asked
}
