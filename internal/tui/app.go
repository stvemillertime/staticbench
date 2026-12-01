// Package tui is the Bubble Tea v2 shell: panels tiled by the layout
// engine, one command registry behind keys, mouse and palette, and the
// event bus feeding results in.
package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/abdiff"
	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/derive/carve"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/guard"
	"staticbench/internal/probe"
	"staticbench/internal/publish"
	"staticbench/internal/ruleprof"
	"staticbench/internal/ruletest"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	agentview "staticbench/internal/tui/views/agent"
	cartview "staticbench/internal/tui/views/cart"
	"staticbench/internal/tui/views/common"
	"staticbench/internal/tui/views/evlist"
	"staticbench/internal/tui/views/hex"
	libview "staticbench/internal/tui/views/library"
	"staticbench/internal/tui/views/pivot"
	qview "staticbench/internal/tui/views/queue"
	rulesview "staticbench/internal/tui/views/rules"
	setview "staticbench/internal/tui/views/settings"
	statusview "staticbench/internal/tui/views/status"
	"staticbench/internal/tui/views/strs"
	wizview "staticbench/internal/tui/views/wizard"
)

// Panel IDs of the default (triage) layout.
const (
	PanelEvidence  = layout.Evidence
	PanelCenter    = layout.Center
	PanelInspector = layout.Inspector
)

// Frame chrome: a header row on top, tray and status rows at the bottom.
const (
	headerRows = 1 // plus the toolbar row when it is shown (App.headRows)
	footerRows = 2
	minW, minH = 20, 6
)

// doubleClick is the longest gap between two presses on one cell that
// still counts as a double-click.
const doubleClick = 400 * time.Millisecond

// wheelRows is how far one wheel notch scrolls.
const wheelRows = 3

// Panel is a tiled panel: a stack of views with one active (the center's
// Hex │ Strings tabs).
type Panel struct {
	ID     layout.ID
	Title  string // used when the panel has a single view
	Views  []views.View
	Active int
	// Base is how many of Views are the panel's own (the Analysis page's
	// eight, Hex to Diff; Evidence; the Inspector pane): they are always
	// there. The views after them were opened (a derived buffer's, a
	// plugin's, the pages) and can be closed (view.close) unless they are
	// pages.
	Base int
	// back is the view that was active before the last one was opened:
	// closing the active view returns to it.
	back views.View
	// home is the analysis view that was active when a page (Rules,
	// Agent, Queue, Settings) was shown: the Analysis page returns to it.
	home views.View
	// under is the view that was active when an app page (Rules, Queue,
	// Settings) took the panel: the sample's own page, which the tab
	// shows again when it is left on an app page (leaveApp).
	under views.View
	// over is a view the panel shows in place of its own for now: the
	// cart in the Evidence panel while the Rules page shows
	// (App.fitCart). It is not one of Views: the
	// panel's own view is back when it is nil.
	over views.View
}

// isAppPage reports whether v is a page of the app, not of a sample:
// Rules (the cart, the rules in
// progress and the library on one page), Settings and Queue. There is
// one of each for every sample tab, and it stays when the tab is
// switched.
func isAppPage(v views.View) bool {
	switch v.(type) {
	case *rulesview.View, *setview.View, *qview.View:
		return true
	}
	return false
}

// appPage is the app page the panel shows, or nil.
func (p *Panel) appPage() views.View {
	if v := p.page(); v != nil && isAppPage(v) {
		return v
	}
	return nil
}

// leaveApp puts a panel that shows an app page back on the sample's own
// page: the one the app page was shown over (a view of Analysis, or the
// Agent page). A tab that is not the active one never shows an app page, so
// coming back to it is coming back to the sample.
func (p *Panel) leaveApp() {
	if p.appPage() == nil {
		return
	}
	if i := slices.Index(p.Views, p.under); p.under != nil && i >= 0 {
		p.Active = i
		return
	}
	p.analysis()
}

// isPage reports whether v is a page of the center panel:
// Rules, Agent, Status, Queue and Settings each take the whole panel, are
// picked with the toolbar's page buttons, and are neither drawn in the
// tab strip nor closed. Every other view is a view of the Analysis page.
func isPage(v views.View) bool {
	switch v.(type) {
	case *rulesview.View, *setview.View, *agentview.View, *qview.View, *statusview.View:
		return true
	}
	return false
}

// shown are the indexes of the views the tab strip lists: every view
// that is not a page. View numbers (1-9, a tab click) count over them.
func (p *Panel) shown() []int {
	if p == nil {
		return nil
	}
	out := make([]int, 0, len(p.Views))
	for i, v := range p.Views {
		if !isPage(v) {
			out = append(out, i)
		}
	}
	return out
}

// onPage reports whether the panel's active view is a page.
func (p *Panel) onPage() bool { return p != nil && isPage(p.page()) }

// analysis makes the Analysis page's view active again: the one that was
// showing when a page took the panel, the first view otherwise.
func (p *Panel) analysis() {
	if !p.onPage() {
		return
	}
	i := slices.Index(p.Views, p.home)
	if p.home == nil || i < 0 {
		i = 0
		if sh := p.shown(); len(sh) > 0 {
			i = sh[0]
		}
	}
	p.Active = i
}

// show makes v the panel's active view, putting it on the stack when it
// is not there (the first time, and after it was closed).
func (p *Panel) show(v views.View) {
	i := slices.Index(p.Views, v)
	if i < 0 {
		p.Views = append(p.Views, v)
		i = len(p.Views) - 1
	}
	if cur := p.page(); cur != v {
		p.back = cur
		if cur != nil && !isPage(cur) && isPage(v) {
			p.home = cur
		}
		if cur != nil && !isAppPage(cur) && isAppPage(v) {
			p.under = cur
		}
	}
	p.Active = i
}

// closable reports whether view i was opened and can be closed.
func (p *Panel) closable(i int) bool {
	return p != nil && i >= p.Base && i < len(p.Views) && p.Base > 0 && !isPage(p.Views[i])
}

// close takes view i off the stack. The active view stays the active
// one; when it is the one closed, the view it was opened from is.
func (p *Panel) close(i int) {
	cur := p.page()
	gone := p.Views[i]
	p.Views = slices.Delete(p.Views, i, i+1)
	if cur == gone {
		cur = p.back
	}
	if p.back == gone {
		p.back = nil
	}
	if p.home == gone {
		p.home = nil
	}
	if p.under == gone {
		p.under = nil
	}
	p.Active = max(slices.Index(p.Views, cur), 0)
	if cur == nil || slices.Index(p.Views, cur) < 0 {
		p.Active = min(max(i-1, 0), len(p.Views)-1)
	}
}

// page is the view the panel draws: the active one of its stack.
func (p *Panel) page() views.View {
	if p == nil || len(p.Views) == 0 {
		return nil
	}
	if p.over != nil {
		return p.over
	}
	return p.Views[min(max(p.Active, 0), len(p.Views)-1)]
}

// view is the view the keys and the commands act on: the panel's page,
// or on the Rules page the part of it that has the keys (the cart, the
// list or the rule in progress). Each part is the view
// it was when it was a page of its own, so a command asks for it by its
// type as before.
func (p *Panel) view() views.View {
	v := p.page()
	if cv, ok := v.(views.Composite); ok {
		return cv.Focused()
	}
	return v
}

// viewAt is the view a point of the panel's content is on, and the
// point in that view: on the Rules page, the part under it.
func (p *Panel) viewAt(pt views.Point) (views.View, views.Point) {
	v := p.page()
	if cv, ok := v.(views.Composite); ok {
		return cv.ViewAt(pt)
	}
	return v, pt
}

// Options configure New.
type Options struct {
	// WizardView is how a new rule wizard view opens (folded, the
	// default).
	WizardView wizview.Options

	Theme *theme.Theme // default mocha
	Now   func() time.Time

	// Buffer is the open sample; nil shows placeholders. The App only reads
	// visible rows from it on the UI goroutine; jobs do everything else.
	Buffer *evidence.Buffer
	// Provisional marks Buffer.ID as provisional (files over
	// buffer.ProvisionalThreshold) until a DigestsMsg brings the sha256.
	Provisional bool
	Path        string // shown in the header
	// Chaff is the goodware chaff filter; nil without a build. The App only
	// learns that one is loaded: scoring runs as bus jobs (Session).
	Chaff *chaff.Filter
	// Engines runs the M1 engine pool on the sample (OpenSample starts
	// it). OpenSample with nil runs native strings only (StringsOnly); an
	// App built with New and no Engines is fed by its caller.
	Engines *Engines
	// Cases is cases/ under the staticbench home: each sample's cart
	// and history. Nil: the cart works but is not saved.
	Cases *cases.Store
	// Profiles are the filter profiles and config.toml's per-view
	// defaults (LoadProfiles). Nil: the built-ins, default everywhere.
	Profiles *Profiles
	// Keys is config.toml's [keys] (config.File.Keys): the bindings to
	// change. An entry that cannot be applied is refused and listed on
	// the Settings screen (keys.go).
	Keys []config.KeyEntry
	// RuleSource reads an existing rule's text for the detection cart
	// (rulesets.FindRule over the home's rule sets). Nil: rule items say
	// their source is not available.
	RuleSource RuleSourceFunc
	// Probes measures the cart's strings, hex patterns and blobs over the
	// corpora in the background (*probe.Manager); OpenSamples starts it
	// and the Session closes it. Nil: no probe badges.
	Probes Prober
	// Wizard reads the rule wizard's setup and saves its drafts
	// (*wizhome.Home over the home's rule sets and index). Nil: the default
	// prelude and schema, and drafts cannot be saved.
	Wizard WizardHome
	// RuleTest runs the wizard's tests over the corpora and registers
	// reference binaries (*ruletest.Tester over the home's index and
	// store). Nil: only the current sample is tested.
	RuleTest RuleTester
	// Publish promotes drafts to prod, unpublishes, and reads and tests
	// the detection library (*publish.Home). Nil: P and the library say
	// there is no home.
	Publish Publisher
	// RefreshRules reloads the rule sets the YARA-X slot scans with (a
	// publish, or a rule switched on or off in the Library), before the
	// open tabs are scanned again. Nil: the sets the slot
	// holds are scanned as they are.
	RefreshRules func(context.Context) error
	// Settings is what the Settings screen and the upkeep it starts are
	// given (settings.go).
	Settings SettingsOptions
	// Splash plays the opening animation over the screen as the app
	// starts (intro.go; ui.toml's splash). Off in tests.
	Splash bool
	// Derived records each sample's derived buffers in a sidecar under
	// cache/ (derive.Open over the home's cache directory). Nil: they are
	// listed for the session only.
	Derived *derive.Store
	// Recipes are the saved transform recipes and where Ctrl-S in the
	// recipe editor writes them (LoadRecipes). Nil: none, and none can be
	// saved.
	Recipes *Recipes
	// Passwords are tried on password-protected archives the carver
	// finds (config.toml's [carve] passwords). Nil: carve.DefaultPasswords.
	Passwords []string
	// Recent is the list of files opened before, for the Open… picker
	// (*recent.Store over the home's recent.toml). Nil: the picker lists
	// only the open tabs and the files of a directory.
	Recent RecentStore
}

// App is the root Bubble Tea model. The open samples are tabs; the active
// one is embedded, so a.buf, a.ev, a.panels and the rest are the active
// tab's, and switching tabs swaps the pointer.
type App struct {
	// limit is the sample's deadline every tab's ctx carries (ui.toml's
	// [limits] sample_timeout).
	limit   deadline.Limit
	wizOpts wizview.Options // how a new wizard view opens (Options.WizardView)
	*sampleTab
	samples []*sampleTab // every open sample, in tab order
	cur     int          // index of the active tab in samples
	// libView (the Rules page's list and drawer) and setView (Settings):
	// one view each, shown in whichever tab is active, so the
	// cursor, the scroll and the open drawer do not change with the tab.
	libView *libview.View
	// rulesView is the Rules page: the cart of the
	// sample on screen over libView, whose drawer holds the rule wizard
	// (wip.view) for a rule in progress.
	rulesView *rulesview.View
	// cartPane: the borders on screen are the ones with the Cart pane on
	// (cartpane.go); noCart is what the pane shows with no sample.
	cartPane bool
	// statPane: the borders on screen are the ones with the Detail pane
	// on (the Status page shows; statuspane.go).
	statPane bool
	noCart   views.View
	setView  *setview.View
	// fq is the Queue page, the app's third (queue.go).
	fq *queueCtl

	reg  *Registry
	keys *Keymap
	// remaps are config.toml's [keys] entries, applied or refused (keys.go).
	remaps []KeyRemap
	theme  *theme.Theme
	// copied is the lines the last copy.line put on the clipboard; "add"
	// appends to them.
	copied []string
	// The hover box and the Explain overlay (explain.go); frame is the
	// last frame drawn, which a hover reads the word under the pointer
	// from, and frameLines its rows, split on first use.
	set settingsState // the Settings screen and the upkeep (settings.go)
	// flossGen moves each time Settings changes FLOSS: a tab whose run
	// was made before is stale (floss.go).
	flossGen int
	// thPrev is a theme previewed from Settings' cursor (themepreview.go).
	thPrev themePreview
	// agent is the agent's stores, the first-send confirm and the
	// session's cost (ask.go); askAt is Q's target while q q's question is
	// typed, askChal the hypothesis q c challenges while its reason is.
	agent      agentState
	askAt      *askWhere
	askChal    string
	pv         pvApp       // the view plugins that are on (pluginview.go)
	filter     *filterEdit // the Evidence filter being typed (filter.go)
	ruleSeq    int         // rules with no sample begun this session (newrule.go)
	wip        ruleList    // the rules in progress and the one Wizard page (rules.go)
	tip        *tip
	explain    *explainBox
	frame      string
	frameLines []string
	tk         *theme.Tokens
	layout     *layout.Layout
	// sizesDirty says the layout's borders moved since ui.toml was
	// written (layouts.go).
	sizesDirty bool
	focus      layout.ID
	w, h       int
	now        func() time.Time

	status string // transient message for the status bar
	jobs   map[bus.JobID]*jobRow

	prevOn  bool // an index is open, so rules and features get badges
	chaffOn bool // a chaff build is loaded
	// strFilt is the Evidence panel's STRINGS filters, every tab's:
	// the zero value is the default.
	strFilt views.StringFilters
	gen     int64 // index generation the stores' prevalence is from
	queued  []tea.Cmd
	gos     goodOSCtl // goodware by folder (goodos.go)
	// undoStatus is the status line an undoable action set, which
	// draws the [ctrl+z undo] button; undoBt its columns (undo.go).
	undoStatus string
	undoBt     tabSpan
	// heldOpen is the open the memory gate held back, heldStatus the
	// status line that says so, openBt its button's columns (opengate.go).
	heldOpen   *sampleOpenedMsg
	heldStatus string
	openBt     tabSpan

	palette *palette
	which   whichState // the chord popup as last drawn (whichkey.go)
	sheet   *keySheet  // the cheat sheet overlay (keysheet.go)
	// intro is the opening animation while it plays; introGen counts
	// its plays (intro.go).
	intro    *intro
	introGen int
	// The session's jump list across tabs and how far Back has gone under
	// it into the active tab's own stack (history.go); the history list
	// and the Open… picker overlays (histlist.go, openpick.go).
	jumps    history // the trail (App.trail is the breadcrumbs)
	under    int
	histList *histList
	jobList  *jobList // the jobs tray's list
	picker   *openPicker
	recent   RecentStore
	recents  []RecentFile
	// openingPath are the files the picker is opening, by path.
	openingPath map[string]bool
	menu        *contextMenu
	editor      *noteEditor // the note editor overlay
	cases       *cases.Store
	menuAt      [2]int // screen cell of the right-click that opened the menu

	// The detection cart (cart.go): rule sources by key (shared by every
	// tab), ruleVer bumping when one lands, and the selections being
	// hashed for their region:sel keys.
	ruleSource   RuleSourceFunc
	rules        map[string]*ruleLoad
	ruleVer      uint64
	hashing      map[hashReq]bool
	probes       probeState                  // background prevalence probes (probes.go)
	wizHome      WizardHome                  // the rule wizard's I/O (wizard.go)
	wizTester    RuleTester                  // the wizard's tests (ruletest.go)
	wizEdit      *wizEditor                  // the wizard's field editor overlay
	textEdit     *textEdit                   // rule text typed into where it is drawn (textedit.go)
	publisher    Publisher                   // promotion and the library (publish.go)
	refreshRules func(context.Context) error // Options.RefreshRules (rescan.go)
	lib          libState
	openKeys     map[evidence.BufferID]string // keys to select once a sample opens (publish.go)

	eng *engineRuntime // nil without Options.Engines
	// The first-paint phase (engines.go): painted once firstPaintMsg is
	// handled; paintAsked once it is published; paintQueue holds
	// whenPainted work until then.
	painted, paintAsked bool
	paintQueue          []func()

	prof profileState // filter profiles and the views' lenses (profiles.go)

	// Pivots and opening corpus samples (pivot.go).
	ctx     context.Context
	bus     *bus.Bus // nil for an App driven without a Session
	pivotDB pivotLookup
	// The commonality finder (finder.go): each sample's extraction, kept
	// for the session; the chaff filter its strings are checked with;
	// and what the confirming scans of this index generation found in
	// goodware, by item ID.
	extracts    extractCache
	chaffFilter finder.Scorer
	// features are the controllers that own their messages (ADR 0002);
	// hoverOnly is set by an Update that only moved the hover (quiet).
	features  map[featureID]feature
	hoverOnly bool
	// byHand is set by an Update of a key press, a click or the wheel:
	// what the analyst did, as against a message a job sent.
	byHand     bool
	reconciled int // Updates that ran the reconcilers, for tests
	samplePath func(evidence.BufferID) string
	pivots     map[string]*pivotState
	timeCounts map[int64]*timeCountState // the Inspector's time pivot counts (timepivot.go)
	opening    map[evidence.BufferID]bool
	opened     []*evidence.Buffer // mapped by async opens; the Session unmaps them
	// derived is the sidecar store of derived buffers (nil: the list is
	// kept for the session only); deriving are the spans being made.
	derived  *derive.Store
	deriving map[deriveKey]bool
	// passwords are tried on encrypted archives (the configured list,
	// then the ones typed this session); pending is what waits for a
	// typed password; expanding are the samples with an archive being
	// expanded (carve.go).
	passwords [][]byte
	pending   *carvePending
	expanding map[evidence.BufferID]bool
	// recipes are the saved recipes and the last one used; recipeEd is the
	// recipe editor overlay (recipe.go).
	recipes  recipeState
	recipeEd *recipeEditor
	// mutPick is the string-mutation picker while it is open (mutate.go).
	mutPick *mutPicker
	// jump is the jump prompt while it is open (jump.go).
	jump *jumpPrompt
	// xor is the XOR brute-force and scan list overlay (xorbrute.go).
	xor *xorList

	// kbdEnhanced is set when the terminal answered Bubble Tea's keyboard
	// enhancement request: Ctrl-I then arrives as "ctrl+i", not "tab".
	kbdEnhanced bool

	// Mouse state.
	lastPress struct {
		at   time.Time
		x, y int
	}
	drag *dragState
	// drawerDrag is a drag of the Library drawer's top line; drawerDirty
	// says its height is not yet written to ui.toml (on release).
	drawerDrag  *drawerDrag
	drawerDirty bool
	// Text selection (textsel.go): tsel is the one being made, selPress the
	// left press a drag may start one from, explainHold a press on the
	// Explain box, which closes it when let go unless it was dragged; front
	// is the overlay in front in the last frame.
	tsel        *textSel
	selPress    *selPoint
	explainHold bool
	front       layout.Rect
	selDrag     layout.ID   // panel whose content a press started in, for drag-select
	cartDrop    bool        // a drag of cart items is over the Rules page (cartadd.go)
	cartDrag    []cart.Item // the items a drag from the Cart pane carries
	dragScr     dragScroll  // its autoscroll past the panel's edge (dragsel.go)

	// The last frame, for hit-testing what the user is looking at: its
	// layers, kept with their cells from frame to frame (compose.go).
	// shown is false until a frame is composed, and while the terminal is
	// too small for one.
	scr         composer
	shown       bool
	view        tea.View // the last View, and whether no Update came since
	viewOK      bool
	tabs        map[layout.ID][]tabSpan
	tabClose    map[layout.ID]tabSpan // the active view's close button ("×"), where it has one
	tabMore     map[layout.ID]tabMore // the ›N chip of a strip that has no room for every tab
	thumbs      map[layout.ID]thumb
	paletteBt   tabSpan    // the tray's palette button columns
	jumpBt      tabSpan    // and its jump button's (jump.go)
	cartBt      tabSpan    // the tray's "Cart N" columns
	jobsBt      tabSpan    // the tray's "N jobs ▸" columns
	sampleSpans []tabSpan  // the header's sample tabs, by tab index
	closeSpans  []tabSpan  // their close buttons ("×")
	hint        hintState  // the hint line as last drawn (hints.go)
	toolSpans   []tabSpan  // the toolbar.s buttons, by toolButtons index (toolbar.go)
	toolEnd     int        // the column after the toolbar's last button
	toolMore    tabSpan    // the toolbar's ›N, when it left buttons out
	toolSpecs   []menuSpec // the ›N menu's items (the menu owns its specs)
	// The status line's last messages, whole (card C-16, uxcmds.go).
	statusHist []statusNote
	statusLast string
	crumbs     []crumb  // the center panel's breadcrumbs
	cmpBar     []cmpSeg // the compare bar's click targets (compare.go)
	// searchClear is the columns of the search row's [clear] in the
	// center panel's last frame (searchbar.go).
	searchClear [2]int
	// searchBtns are the view's own buttons at the row's end that were
	// drawn ([clear all], [wrap lines]; views.SearchButtoner).
	searchBtns []searchBtn
}

type drawerDrag struct {
	panel  layout.ID
	origin int // the pointer's row at the press
	startH int // the drawer's height then
}

type dragState struct {
	split  *layout.Node
	axis   layout.Axis
	origin int // pointer position at press, along the split's axis
	startA int
}

// tabSpan is a tab label's columns in a title row, relative to the panel.
type tabSpan struct{ x0, x1 int }

// thumb is a drawn scrollbar: the thumb's rows [y0, y1) within a track of
// n rows (the view's height) starting at panel row top.
type thumb struct{ y0, y1, n, top int }

// New builds the shell with the default triage layout. With a Buffer, the
// center stack holds the hex and strings views and Evidence shows the
// STRINGS section; without one, placeholders.
func New(opts Options) (*App, error) {
	if opts.Theme == nil {
		opts.Theme = theme.Mocha()
	}
	if err := opts.Theme.Validate(); err != nil {
		return nil, err
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	reg := NewRegistry()
	for _, c := range slices.Concat(builtinCommands(), viewCommands(), profileCommands(), disCommands(), funcCommands(),
		xrefCommands(), matchHereCommands(), codeCommands(), hoodCommands(), detectorCommands(), wizHandCommands(), cartAddCommands(), widenCommands(),
		derivedCommands(), recipeCommands(), xorCommands(), carveCommands(), finderCommands(),
		diffCommands(), copyCommands(), selectCommands(), explainCommands(), undoCommands(), openGateCommands(), filterCommands(), newRuleCommands(), ruleCommands(), rulesPageCommands(), mutateCommands(), settingsCommands(), storageCommands(), agentCommands(), statusCommands(), flossCommands(), llmCommands(), askCommands(), assistCommands(), ruleImportCommands(), pluginCommands(), pluginViewCommands(), markCommands(),
		layoutCommands(), introCommands(), uxCommands(), jobCommands(), jumpCommands(), queueCommands()) {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	// config.toml's [keys], before the keymap is built from the bindings.
	remaps := reg.Remap(opts.Keys)
	keys, err := NewKeymap(reg)
	if err != nil {
		return nil, err
	}
	a := &App{
		reg: reg, keys: keys, remaps: remaps, theme: opts.Theme, tk: theme.Resolve(opts.Theme), wizOpts: opts.WizardView,
		layout:     layout.New(DefaultLayout()),
		focus:      PanelCenter,
		now:        opts.Now,
		jobs:       map[bus.JobID]*jobRow{},
		tabs:       map[layout.ID][]tabSpan{},
		tabClose:   map[layout.ID]tabSpan{},
		tabMore:    map[layout.ID]tabMore{},
		thumbs:     map[layout.ID]thumb{},
		ctx:        context.Background(),
		pivots:     map[string]*pivotState{},
		timeCounts: map[int64]*timeCountState{},
		opening:    map[evidence.BufferID]bool{},
		recent:     opts.Recent, openingPath: map[string]bool{},
		derived: opts.Derived, deriving: map[deriveKey]bool{},
		expanding: map[evidence.BufferID]bool{},
	}
	list := opts.Passwords
	if list == nil {
		list = carve.DefaultPasswords
	}
	for _, p := range list {
		a.passwords = append(a.passwords, []byte(p))
	}
	if opts.Engines != nil {
		a.pivotDB, _ = opts.Engines.Lookup.(pivotLookup)
		a.samplePath = opts.Engines.SamplePath
	}
	a.cases = opts.Cases
	a.ruleSource = opts.RuleSource
	a.rules = map[string]*ruleLoad{}
	a.hashing = map[hashReq]bool{}
	a.probes.init(opts.Probes)
	a.wizHome = opts.Wizard
	a.wizTester = opts.RuleTest
	a.publisher = opts.Publish
	a.refreshRules = opts.RefreshRules
	a.fq = &queueCtl{sh: a}
	a.features = map[featureID]feature{featFinder: &finderCtl{sh: a, host: a}, featQueue: a.fq}
	a.initSettings(opts.Settings)
	a.startLayout()
	a.initProfiles(opts.Profiles)
	a.initRecipes(opts.Recipes)
	a.chaffOn = opts.Chaff != nil
	if opts.Chaff != nil {
		a.chaffFilter = opts.Chaff
	}
	a.prevOn = opts.Engines != nil && opts.Engines.Lookup != nil
	if b := opts.Buffer; b != nil {
		a.addTab(b, opts.Provisional, opts.Path)
	} else {
		a.samples = []*sampleTab{placeholderTab()}
		a.sampleTab = a.samples[0]
	}
	// A line of [keys] that was refused is said at start, where a key
	// that does not do what config.toml says would otherwise be a puzzle.
	if n := slices.IndexFunc(remaps, func(kr KeyRemap) bool { return kr.Err != "" }); n >= 0 && a.status == "" {
		bad := 0
		for _, kr := range remaps {
			if kr.Err != "" {
				bad++
			}
		}
		a.status = fmt.Sprintf("config.toml [keys]: %s: %s", remaps[n].Entry, remaps[n].Err)
		if bad > 1 {
			a.status = fmt.Sprintf("config.toml [keys]: %d lines were refused (Settings lists them, under KEYS); the first: %s: %s", bad, remaps[n].Entry, remaps[n].Err)
		}
	}
	a.agentStores()
	if opts.Splash {
		a.introGen = 1
		a.intro = &intro{start: a.now(), gen: 1}
	}
	return a, nil
}

// DefaultLayout is the layout, triage: Evidence | center tab stack |
// Inspector, side panels at fixed widths so extra space goes to the
// center. It is the only one.
func DefaultLayout() *layout.Node { return layout.Triage() }

// Registry exposes the command registry.
func (a *App) Registry() *Registry { return a.reg }

// Keymap exposes the keymap.
func (a *App) Keymap() *Keymap { return a.keys }

// Layout exposes the layout.
func (a *App) Layout() *layout.Layout { return a.layout }

// Focus is the focused panel.
func (a *App) Focus() layout.ID { return a.focus }

// Panel returns a panel by ID.
func (a *App) Panel(id layout.ID) *Panel { return a.panels[id] }

// Status is the transient status message.
func (a *App) Status() string { return a.status }

// Hex is the hex view, nil without a buffer.
func (a *App) Hex() *hex.View { return a.hexView }

// Digests are the open sample's md5, sha1 and TLSH once the job lands.
func (a *App) Digests() (buffer.Digests, bool) {
	if a.digests == nil {
		return buffer.Digests{}, false
	}
	return *a.digests, true
}

// DrawnRows reports how many hex rows and string rows the last frame drew
// (the open budget's "first paint": at least one of each). String rows
// count in the Strings view and in the Evidence panel's STRINGS section.
func (a *App) DrawnRows() (hexRows, stringRows int) {
	if a.hexView != nil {
		hexRows = a.hexView.Drawn()
	}
	for _, id := range a.layout.Visible() {
		switch v := a.panels[id].view().(type) {
		case *strs.View:
			stringRows = max(stringRows, v.Drawn())
		case *evlist.View:
			stringRows = max(stringRows, v.DrawnStrings())
		}
	}
	return hexRows, stringRows
}

// StringsStats counts the open sample's strings, how many have a chaff
// score, and how many of those are chaff.
type StringsStats struct{ Total, Scored, Chaff int }

// StringsStats reports the string evidence counts (zero without a sample).
func (a *App) StringsStats() StringsStats {
	if a.ev == nil {
		return StringsStats{}
	}
	var s StringsStats
	s.Total, s.Scored, s.Chaff = a.ev.StringCounts()
	return s
}

// StructureReady reports whether the Structure view has its tree (or the
// reason it has none).
func (a *App) StructureReady() bool { return a.structView != nil && a.structView.Ready() }

// PaletteOpen reports whether the command palette is showing.
func (a *App) PaletteOpen() bool { return a.palette != nil }

// maxFPS caps the frames written a second; 120 is the most Bubble Tea
// allows.
const maxFPS = 120

// Run runs the shell until it quits or ctx is cancelled, with b forwarding
// job results to it.
func Run(ctx context.Context, a *App, b *bus.Bus, opts ...tea.ProgramOption) error {
	// Frames are written as soon as View returns, at most maxFPS a second:
	// upstream Bubble Tea wrote one only on its renderer's ticker, so a
	// key's frame waited up to a whole tick and missed the 16 ms budget.
	// The patch is in third_party/bubbletea (PATCH.md).
	p := tea.NewProgram(a, append([]tea.ProgramOption{tea.WithContext(ctx), tea.WithFPS(maxFPS)}, opts...)...)
	b.Attach(p)
	_, err := p.Run()
	b.Close()
	if errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil //nolint:nilerr // a cancelled ctx is a normal way to stop
	}
	return err
}

// Init implements tea.Model: it starts the index generation poll.
func (a *App) Init() tea.Cmd {
	if a.intro != nil {
		return guard.Cmd("a command", tea.Batch(a.genTick(), a.introTick(), a.firstRunCmd()))
	}
	return guard.Cmd("a command", tea.Batch(a.genTick(), a.firstRunCmd()))
}

// Update implements tea.Model.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	a.viewOK = false // the next View draws again
	a.hoverOnly = false
	switch msg.(type) {
	case tea.KeyPressMsg, tea.MouseClickMsg, tea.MouseWheelMsg:
		a.byHand = true
	default:
		a.byHand = false
	}
	a.fitFolds() // a page shown outside Update (a test, a command run directly): the Cart pane is the page's
	cmd, routed := a.route(msg)
	if !routed {
		cmd = a.update(msg)
	}
	a.fitFolds() // the focus or the page moved: fold or open the side panels (fold.go)
	if a.editor != nil && (a.cs.kase == nil || !hasItem(a.cs.kase.Items, a.editor.id)) {
		a.editor = nil // its cart item went away under it (the tab's sample changed)
	}
	if a.recipeEd != nil && (a.buf == nil || a.buf.ID != a.recipeEd.parent) {
		a.recipeEd = nil // its sample went away under it
	}
	if a.xor != nil && (a.buf == nil || a.buf.ID != a.xor.parent) {
		a.xor = nil // and so did this one's
	}
	if !a.quiet() {
		a.reconciled++
		for _, r := range reconcilers {
			r.run(a)
		}
	}
	a.syncDrawer()
	a.jumpSync()   // the jump prompt's index (jump.go)
	a.noteStatus() // the status history
	if len(a.queued) > 0 {
		cmds := a.queued
		cmds = append(cmds, cmd)
		a.queued = nil
		cmd = tea.Batch(cmds...)
	}
	// Every command, and every one a batch or sequence of it starts, runs
	// under a recover: a panic is a status line, never Bubble Tea's own
	// recover, which ends the app. tabCmd names the
	// commands that read a sample; this net is under the rest.
	return a, guard.Cmd("a command", cmd)
}

// keyPress is a key for the overlay in front, the typing, or the keymap.
func (a *App) keyPress(m tea.KeyPressMsg) tea.Cmd {
	switch {
	case a.explain != nil:
		return a.explainKey(m)
	case a.filter != nil:
		return a.filterKey(m)
	case a.textEdit != nil:
		return a.textEditKey(m)
	case a.mutPick != nil:
		return a.mutKey(m)
	case a.recipeEd != nil:
		return a.recipeKey(m)
	case a.xor != nil:
		return a.xorKey(m)
	case a.editor != nil:
		return a.editorKey(m)
	case a.wizEdit != nil:
		return a.wizEditKey(m)
	case a.menu != nil:
		return a.menuKey(m)
	case a.jump != nil:
		return a.jumpKey(m)
	case a.palette != nil:
		return a.paletteKey(m)
	case a.sheet != nil:
		return a.sheetKey(m)
	case a.histList != nil:
		return a.histKey(m)
	case a.jobList != nil:
		return a.jobsKey(m)
	case a.picker != nil:
		return a.pickerKey(m)
	}
	return a.key(m.String())
}

func (a *App) update(msg tea.Msg) tea.Cmd {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
		if a.intro != nil && !a.introFits() {
			a.intro = nil // no room for it: the app at once
		}
		a.relayout()
	case introTickMsg:
		return a.introTicked(m)
	case dragScrollMsg:
		return a.dragScrolled(m)
	case tea.KeyPressMsg:
		if a.intro != nil { // any key ends the animation and does nothing else
			a.intro = nil
			return nil
		}
		a.tip = nil
		// ctrl+c and ctrl+q quit from wherever the keys are, over every
		// overlay and while text is typed: no text field
		// takes either as text.
		if k := m.String(); k == "ctrl+c" || k == "ctrl+q" {
			return a.Run("app.quit", Args{})
		}
		// Text selection comes before every other key handler, so it is
		// the same over an overlay and while text is typed (textsel.go).
		if a.tsel != nil && a.tsel.keys {
			return a.selKey(m)
		}
		if s := a.tsel; s != nil && s.held && a.menu == nil && a.palette == nil {
			if cmd, ok := a.heldKey(m); ok {
				return cmd
			}
			// Not the selection's key: it runs, and the selection is
			// dropped, unless the key opened the palette or a menu,
			// where it can still be copied.
			cmd := a.keyPress(m)
			if a.tsel == s && a.menu == nil && a.palette == nil {
				a.tsel = nil
			}
			return cmd
		}
		if a.isSelectKey(m.String()) {
			return a.Run("copy.select", Args{})
		}
		return a.keyPress(m)
	case tea.PasteMsg:
		return a.paste(m)
	case tea.MouseClickMsg:
		if a.intro != nil {
			a.intro = nil
			return nil
		}
		cmd := a.press(m.Mouse())
		a.textPressed(m.Mouse()) // a press on the text being typed: a drag selects in it
		return cmd
	case tea.MouseMotionMsg:
		return a.motion(m.Mouse())
	case tea.MouseReleaseMsg:
		if a.textEdit != nil {
			a.textEdit.drag = false
		}
		a.selRelease()                   // a dragged text selection is held
		cmd := a.cartDragDrop(m.Mouse()) // cart items let go on the rule
		a.drag, a.selDrag, a.drawerDrag = nil, "", nil
		a.dragEnd()
		a.flushSizes()  // a dragged border is written once, when it is let go
		a.flushDrawer() // and so is the Library drawer's height
		return cmd
	case clipErrMsg:
		a.status = "the system clipboard tool failed (" + m.err + "); the terminal's copy (OSC 52) was sent"
	case tea.MouseWheelMsg:
		return a.wheel(m.Mouse())
	case tea.KeyboardEnhancementsMsg:
		a.kbdEnhanced = m.SupportsKeyDisambiguation()
	case viewApply:
		m.apply()
	case bus.DigestsMsg:
		if t := a.tabOf(m.ID); t != nil && t.openID == m.ID {
			d := m.Digests
			t.digests = &d
			if t.provisional {
				a.jumps.rebuffer(t.buf.ID, d.SHA256)
				a.historyOwner(t).hist.rebuffer(t.buf.ID, d.SHA256)
				t.buf.ID, t.provisional = d.SHA256, false
				t.ev = session.NewStore(t.buf.ID, t.buf.Size)
				a.applyHoodTables(t) // when the xref scan landed while the sample was hashed
				a.applyDetectorEvidence(t)
				a.analyze(t)
				a.queued = append(a.queued, a.indexOpened(t)) // now that it has its sha256
				t.cs.ver++
				if c := a.loadCaseCmd(t.buf.ID); c != nil {
					return c
				}
				a.applyCase(t, nil, nil, false)
			}
		}
	case disMsg:
		a.applyDis(m)
	case fnMsg:
		a.applyFunc(m)
	case structureMsg:
		if t := a.tabOf(m.ID); t != nil && t.structView != nil {
			t.structView.SetTree(m.Root, m.Msg)
			t.file, t.doc = m.File, m.Doc
			t.led.parsed, t.led.parseErr, t.led.fault = true, m.Err, m.Fault
			if m.File != nil && m.File.Managed != nil && t.disView().Empty() {
				t.disView().SetError(managedDis) // IL, not machine code (managed.go)
			}
			a.startHidden(t)
		}
	case xrefMsg:
		a.applyXrefs(m)
	case regionsMsg:
		a.applyRegions(m)
	case rulesRefreshedMsg:
		a.applyRulesRefreshed(m)
	case firstRunMsg:
		a.applyFirstRun(m)
	case detectMsg:
		a.applyDetect(m)
	case hoodCartMsg:
		a.applyHoodCart(m)
	case funcMapMsg:
		if t := a.tabOf(m.ID); t != nil {
			t.code, t.codeErr, t.codeSlices = m.Model, m.Err, m.Slices
			fm := m.FuncMaps
			t.led.funcs = &fm
		}
	case genTickMsg:
		return a.pollGeneration()
	case generationMsg:
		a.applyGeneration(m)
	case goodOSMsg:
		a.applyGoodOS(m)
	case goodOSTotalsMsg:
		a.applyGoodOSTotals(m)
	case pivotMsg:
		a.applyPivot(m)
	case timeCountsMsg:
		a.applyTimeCounts(m)
	case pivotSharedMsg:
		a.applyPivotShared(m)
	case diffMsg:
		a.applyDiff(m)
	case sampleOpenedMsg:
		return a.applyOpened(m)
	case derivedOpenedMsg:
		return a.applyDerived(m)
	case derivedListMsg:
		a.applyDerivedList(m)
	case xorBruteMsg:
		a.applyXorBrute(m)
	case xorScanMsg:
		a.applyXorScan(m)
	case carveMsg:
		a.applyCarve(m)
	case carvePwMsg:
		return a.applyCarvePassword(m)
	case expandMsg:
		return a.applyExpand(m)
	case recipePreviewMsg:
		return a.applyRecipePreview(m)
	case mutStatsMsg:
		return a.applyMutStats(m)
	case mutRuleMsg:
		return a.applyMutRule(m)
	case mutAddMsg:
		return a.applyMutAdd(m)
	case recipeSavedMsg:
		a.applyRecipeSaved(m)
	case dirListMsg:
		a.applyDirList(m)
	case profileSavedMsg:
		a.applyProfileSaved(m)
	case caseLoadedMsg:
		a.applyCaseLoaded(m)
	case caseSavedMsg:
		a.caseSaved(m)
		if m.Err != nil {
			a.status = "case not saved: " + m.Err.Error()
		}
	case firstPaintMsg:
		a.afterFirstPaint()
	case selKeyMsg:
		a.applySelKey(m)
	case ruleSourceMsg:
		a.applyRuleSource(m)
	case probe.Update:
		a.applyProbe(m)
	case probe.PauseMsg:
		a.probes.paused = m.Paused
		a.probes.ver++
	case wizSetupMsg:
		a.applyWizSetup(m)
	case wizLintMsg:
		a.applyWizLint(m)
	case wizClusterMsg:
		a.applyWizCluster(m)
	case wizSavedMsg:
		a.applyWizSaved(m)
	case ruletest.Progress:
		if !a.applyLibRuleTest(m) && !a.libTestMsg(m) {
			a.applyTestProgress(m)
		}
	case ruletest.Done:
		if !a.applyLibRuleTest(m) && !a.libTestMsg(m) {
			a.applyTestDone(m)
		}
	case libRuleTestMsg:
		a.applyLibRuleTest(m)
	case ruleprof.Progress, ruleprof.Done:
		a.libProfMsg(m)
	case publish.Progress:
		a.applyPublishProgress(m)
	case publish.Done:
		a.applyPublishDone(m)
	case jumpIndexMsg:
		a.jumpLanded(m)
	case libLoadedMsg:
		a.applyLibLoaded(m)
	case libImportedMsg:
		a.applyLibImported(m)
	case askPreparedMsg:
		return a.applyAskPrepared(m)
	case askDeltaMsg:
		a.applyAskDelta(m)
	case askDoneMsg:
		return a.applyAskDone(m)
	case askKeptMsg:
		a.applyKept(m)
	case askSavedMsg:
		return a.applyAskSaved(m)
	case askRuleMsg:
		return a.applyAskRule(m)
	case askDraftsMsg:
		a.applyDrafts(m)
	case askInstalledMsg:
		return a.applyInstalled(m)
	case askBatch:
		var cmds []tea.Cmd
		for _, msg := range m.msgs {
			switch msg := msg.(type) {
			case askDeltaMsg:
				a.applyAskDelta(msg)
			case askDoneMsg:
				cmds = append(cmds, a.applyAskDone(msg))
			}
		}
		return tea.Batch(cmds...)
	case uiSavedMsg:
		a.applyUISaved(m)
	case settingsLoadedMsg:
		a.applySettingsLoaded(m)
	case agentsProbedMsg:
		if m.Agents != nil {
			a.set.agents = m.Agents
			a.agentGone()
		}
	case promptsMsg:
		a.applyPromptsMsg(m)
	case recipesLoadedMsg:
		if m.set != nil {
			a.recipes.set = m.set
		}
	case pluginGridMsg:
		a.applyPluginGrid(m)
	case pluginEventMsg:
		return a.applyPluginEvent(m)
	case pluginListMsg:
		a.applyPluginList(m)
	case pluginCheckedMsg:
		a.applyPluginChecked(m)
	case settingsHealthMsg:
		a.applyHealth(m)
	case storMeasuredMsg:
		a.applyStorMeasured(m)
	case storCompactedMsg:
		a.applyStorCompacted(m)
	case storRemovedMsg:
		a.applyStorRemoved(m)
	case storEvictedMsg:
		a.applyStorEvicted(m)
	case settingsSweptMsg:
		a.applySwept(m)
	case settingsProgressMsg:
		if a.set.busy[m.Corpus] != "" {
			a.set.busy[m.Corpus] = strings.TrimPrefix(m.Line, m.Corpus+": ")
			a.set.ver++
		}
	case settingsAddedMsg:
		return a.applySettingsAdded(m)
	case settingsReindexProgressMsg:
		a.applyReindexProgress(m)
	case settingsReindexedMsg:
		a.applyReindexed(m)
	case flossCheckedMsg:
		a.applyFLOSSChecked(m)
	case settingsTickMsg:
		return a.applySweepTick()
	case fileIndexedMsg:
		a.applyFileIndexed(m)
	case unpublishedMsg:
		a.applyUnpublished(m)
	case libActMsg:
		a.applyLibAct(m)
	case libLintMsg:
		a.applyLibLint(m)
	case libWizardMsg:
		return a.applyLibWizard(m)
	case pubBatch:
		for _, msg := range m.msgs {
			switch msg := msg.(type) {
			case publish.Progress:
				a.applyPublishProgress(msg)
			case publish.Done:
				a.applyPublishDone(msg)
			case ruletest.Progress, ruletest.Done:
				a.libTestMsg(msg)
			case ruleprof.Progress, ruleprof.Done:
				a.libProfMsg(msg)
			}
		}
	case abdiff.Done:
		a.applyDiffDone(m)
	case codeProgressMsg:
		a.applyCodeProgress(m)
	case codeDoneMsg:
		a.applyCodeDone(m)
	case codeBatch:
		for _, msg := range m.msgs {
			switch msg := msg.(type) {
			case codeProgressMsg:
				a.applyCodeProgress(msg)
			case codeDoneMsg:
				a.applyCodeDone(msg)
			}
		}
	case ruleTestBatch:
		for _, msg := range m.msgs {
			switch msg := msg.(type) {
			case ruletest.Progress:
				if !a.applyLibRuleTest(msg) {
					a.applyTestProgress(msg)
				}
			case ruletest.Done:
				if !a.applyLibRuleTest(msg) {
					a.applyTestDone(msg)
				}
			case libRuleTestMsg:
				a.applyLibRuleTest(msg)
			case abdiff.Done:
				a.applyDiffDone(msg)
			}
		}
	case probeBlobMsg:
		a.applyProbeBlob(m)
	case bus.EvidenceBatch:
		a.applyEvidence(m)
	case bus.PrevalenceBatch:
		a.applyPrevalence(m)
	case bus.ChaffVerdicts:
		a.applyChaff(m)
	case bus.JobStarted:
		a.applyJobStarted(m)
	case bus.JobProgress:
		a.applyJobProgress(m)
	case guard.PanicMsg:
		// A command's panic (a sample's bytes a view's code did not
		// expect): the work it was doing is lost, the app is not.
		a.status = termsafe.Line(m.Err.Error()) + ": its result is lost; the rest of the app goes on"
	case bus.JobDone:
		a.applyJobDone(m)
		if m.Err != nil && !errors.Is(m.Err, context.Canceled) {
			a.status = fmt.Sprintf("%s failed: %v", m.Name, m.Err)
			if strings.HasPrefix(m.Name, "engine plugin.") && strings.HasPrefix(m.Err.Error(), "plugin ") {
				a.status = m.Err.Error() // a plugin's fault is a sentence that names it
			}
		}
	}
	return nil
}

// Run executes a command by ID, as the palette and mouse do. Afterwards
// the Inspector follows the target view's cursor when it sits on
// evidence.
func (a *App) Run(id CommandID, args Args) tea.Cmd {
	c, ok := a.reg.Get(id)
	if !ok {
		a.status = "unknown command " + string(id)
		return nil
	}
	before := a.here()
	cmd := c.Run(a, args)
	if !c.Keep {
		a.followCursor(a.target(args))
	}
	if c.Jump {
		a.recordJump(before)
	}
	return cmd
}

func (a *App) key(k string) tea.Cmd {
	act, ok, consumed := a.keys.Feed(k)
	if !ok {
		if k == "esc" && !consumed && a.endThemePreview() {
			a.status = "theme " + a.tk.Name + " is back: the preview is not kept"
		}
		return nil
	}
	a.status = ""
	return a.Run(act.Command, act.Args)
}

// area is the cells the panels tile: the screen without the bars.
func (a *App) area() layout.Rect {
	return layout.Rect{X: 0, Y: a.headRows(), W: a.w, H: max(a.h-a.headRows()-a.footRows(), 0)}
}

func (a *App) relayout() {
	a.layout.Solve(a.area())
	a.fitFolds()
	if a.cartPane || a.statPane {
		a.paneSizes() // a side pane nobody dragged is as wide as this screen lets it be
	}
	if _, ok := a.layout.Rect(a.focus); !ok {
		if vis := a.layout.Visible(); len(vis) > 0 {
			a.focus = vis[0]
		}
	}
}

// --- shell commands ---

func (a *App) target(args Args) layout.ID {
	if args.Panel != "" {
		return args.Panel
	}
	return a.focus
}

func (a *App) cmdFocus(args Args) tea.Cmd {
	switch {
	case args.Panel != "":
		if r, ok := a.layout.Rect(args.Panel); ok && !r.Empty() {
			a.focus = args.Panel
		}
	case args.HasDir:
		if id, ok := a.layout.Neighbor(a.focus, args.Dir); ok {
			a.focus = id
		}
	default:
		vis := a.layout.Visible()
		for i, id := range vis {
			if id == a.focus {
				a.focus = vis[(i+1)%len(vis)]
				break
			}
		}
	}
	return nil
}

func (a *App) cmdResize(args Args) tea.Cmd {
	if args.Split != nil {
		a.layout.SetSplit(args.Split, args.Size)
		a.keepSizes(a.drag == nil) // a drag is written when the border is let go
		return nil
	}
	if !a.layout.Grow(a.target(args), args.Axis, args.Delta) {
		a.status = "nothing to resize in that direction"
		return nil
	}
	a.keepSizes(true)
	return nil
}

func (a *App) cmdZoom(args Args) tea.Cmd {
	id := a.target(args)
	a.focus = id
	if a.layout.Zoom(id) {
		a.status = "zoomed " + a.title(id) + " (z restores)"
	} else {
		a.status = ""
	}
	return nil
}

// cmdSelectView switches the target panel's tab. Number keys address the
// focused panel when it has tabs, otherwise the center stack
// ("1–9 switch center view").
func (a *App) cmdSelectView(args Args) tea.Cmd {
	p := a.panels[args.Panel]
	if p == nil {
		p = a.panels[a.focus]
		if p == nil || len(p.Views) < 2 {
			p = a.panels[PanelCenter]
		}
	}
	if p == nil || len(p.Views) == 0 {
		return nil
	}
	// A page has no views to step through: they are the Analysis page's.
	// A view's number still picks it, from any page: 1 is Hex wherever
	// the keys are.
	if p.onPage() && args.View == 0 {
		a.status = pageNoViews(p)
		return nil
	}
	sh := p.shown()
	switch {
	case args.View > 0:
		if args.View > len(sh) {
			a.status = fmt.Sprintf("%s has %d views", a.title(p.ID), len(sh))
			return nil
		}
		p.Active = sh[args.View-1]
	case args.Step != 0:
		n := len(sh)
		at := max(slices.Index(sh, p.Active), 0)
		p.Active = sh[((at+args.Step)%n+n)%n]
	}
	return nil
}

// pageNoViews is why view.select does nothing on a page.
func pageNoViews(p *Panel) string {
	return p.page().Name() + " is a page: Analysis (g a) has the views"
}

// cmdAnalysis is analysis.open (g a, the toolbar's Analysis, every menu,
// the palette): the center panel shows the sample's views again, on the
// one that was showing when a page took the panel.
func (a *App) cmdAnalysis(Args) tea.Cmd {
	p := a.panels[PanelCenter]
	if p == nil {
		return nil
	}
	p.analysis()
	a.focus = PanelCenter
	a.status = "analysis"
	if v := p.view(); v != nil {
		a.status = "analysis: " + v.Name()
	}
	return nil
}

// tabCloseMark is the close button after an opened view's name.
const tabCloseMark = "×"

// closeTarget is the panel and the view view.close acts on: the view
// named, else the target panel's active one, else the center's.
func (a *App) closeTarget(args Args) (*Panel, int) {
	p := a.panels[a.target(args)]
	if sh := p.shown(); args.View > 0 && p != nil {
		if args.View > len(sh) {
			return p, -1
		}
		return p, sh[args.View-1]
	}
	if p == nil || !p.closable(p.Active) {
		p = a.panels[PanelCenter]
	}
	if p == nil {
		return nil, 0
	}
	return p, p.Active
}

func canCloseView(a *App, args Args) (bool, string) {
	p, i := a.closeTarget(args)
	switch {
	case p == nil || i < 0 || i >= len(p.Views):
		return false, "no view to close"
	case isPage(p.Views[i]):
		return false, p.Views[i].Name() + " is a page: pick another in the bar (Analysis, Status, Rules, Agent, Queue, Settings)"
	case !p.closable(i):
		return false, p.Views[i].Name() + " is always here: the Analysis views never close (a view plugin's tab does)"
	}
	return true, ""
}

// cmdCloseView is view.close: the opened view leaves its panel and the
// view it was opened from is shown again. What the view showed is kept
// (the wizard's draft, the pivot's result): opening it again brings it
// back.
func (a *App) cmdCloseView(args Args) tea.Cmd {
	if ok, why := canCloseView(a, args); !ok {
		a.status = why
		return nil
	}
	p, i := a.closeTarget(args)
	name := p.Views[i].Name()
	if a.filter != nil && a.filter.v == any(p.Views[i]) {
		a.filter = nil
	}
	p.close(i)
	a.status = name + " closed"
	if v := p.view(); v != nil {
		a.status += " · back in " + v.Name()
	}
	return nil
}

// cmdTabMore is view.more (g >, a click on a strip's ›N chip): a menu of
// the views the panel's tab strip has no room for; picking one shows it.
// The center panel is the one asked about unless another is named.
func (a *App) cmdTabMore(args Args) tea.Cmd {
	id := args.Panel
	if id == "" {
		id = PanelCenter
	}
	p := a.panels[id]
	m, ok := a.tabMore[id]
	if p == nil || !ok || len(m.cut) == 0 {
		a.status = "every view of " + a.title(id) + " is in its tab strip"
		return nil
	}
	sh := p.shown()
	items := make([]menuItem, 0, len(m.cut))
	for _, i := range m.cut {
		if n := slices.Index(sh, i); n >= 0 && i < len(p.Views) {
			items = append(items, menuItem{title: p.Views[i].Name(), cmd: "view.select", args: Args{Panel: id, View: n + 1}, panel: id})
		}
	}
	x, y := 0, 0
	if r, ok := a.layout.Rect(id); ok {
		x, y = r.X+m.span.x0, r.Y+1
	}
	a.keys.Reset()
	a.menu = &contextMenu{title: plural(len(items), "hidden tab"), head: "TABS", items: items, x: x, y: y}
	return nil
}

func (a *App) cmdPalette(args Args) tea.Cmd {
	a.openPalette(args.Prefix)
	return nil
}

// --- view commands ---

// viewOf is the target panel's active view, if it has capability T.
func viewOf[T any](a *App, args Args) (T, bool) {
	v, ok := a.panels[a.target(args)].view().(T)
	if !ok {
		name := "this panel"
		if p := a.panels[a.target(args)]; p != nil {
			name = a.title(p.ID)
		}
		a.status = "not available in " + name
	}
	return v, ok
}

func (a *App) cmdCursor(args Args) tea.Cmd {
	v, ok := viewOf[views.Navigator](a, args)
	if !ok {
		return nil
	}
	if args.Point {
		if s, ok := v.(views.Selecter); ok && s.Selecting() {
			s.ToggleSelect() // a plain click drops the selection
		}
		v.MoveTo(views.Point{X: args.X, Y: args.Y})
		cmd, _ := a.useJump(Args{Panel: a.target(args)}) // a click on a use of the function view goes to its instruction
		return cmd
	}
	v.Move(args.DX, args.DY)
	return nil
}

func (a *App) cmdScroll(args Args) tea.Cmd {
	if v, ok := viewOf[views.Navigator](a, args); ok {
		if ps, parts := v.(views.PointScroller); parts && args.Point {
			ps.ScrollAt(views.Point{X: args.X, Y: args.Y}, args.Rows)
			return nil
		}
		v.Scroll(args.Rows)
		a.scrolledPastThemes() // the wheel through THEME previews none of them
	}
	return nil
}

func (a *App) cmdPage(args Args) tea.Cmd {
	if v, ok := viewOf[views.Navigator](a, args); ok {
		v.Page(args.Step)
	}
	return nil
}

func (a *App) cmdTop(args Args) tea.Cmd {
	if v, ok := viewOf[views.Navigator](a, args); ok {
		v.Top()
	}
	return nil
}

func (a *App) cmdBottom(args Args) tea.Cmd {
	if v, ok := viewOf[views.Navigator](a, args); ok {
		v.Bottom()
	}
	return nil
}

func (a *App) cmdSelect(args Args) tea.Cmd {
	v, ok := viewOf[views.Selecter](a, args)
	if !ok {
		return nil
	}
	switch {
	case args.Point:
		v.ExtendTo(views.Point{X: args.X, Y: args.Y})
	case args.DX != 0 || args.DY != 0:
		v.Extend(args.DX, args.DY)
	default:
		v.ToggleSelect()
	}
	switch v := v.(type) { // rows are marked, not bytes selected: say what can be done with them
	case views.KeyMarker:
		a.status = markHint(len(v.MarkedKeys()))
	case *cartview.View:
		a.status = cartMarkHint(len(v.Marked()))
	case views.RowPicker:
		a.status = a.pickHint(a.sampleTab)
	case *common.View:
		a.status = fmt.Sprintf("%s marked · c adds them to the cart", plural(len(v.Marked()), "row"))
	}
	return nil
}

// cmdJump resolves a jump target and shows it in the hex view: an offset
// from the palette, the item under the cursor (Enter) or under the pointer
// (double-click). An Inspector match goes to that match; an evidence row
// jumps to the evidence's first match with its spans highlighted; a fold
// row (section header, tree branch) folds. With no target it opens the
// palette in goto mode.
func (a *App) cmdJump(args Args) tea.Cmd {
	switch {
	case args.Item != 0:
		return a.jumpCartItem(args.Item)

	case args.HasFunc:
		return a.openFunction(a.sampleTab, fnRequest{off: args.Offset, va: args.Func, start: true, cur: args.Func})
	case args.Key != "" && args.Str:
		a.showString(args.Key)
	case args.Key != "":
		a.selectEvidence(args.Key)
	case args.HasOffset:
		a.jumpHex(args.Offset, max(args.Length, 1))
	case args.Cursor, args.Point:
		if cmd, ok := a.stripCarve(args); ok { // a double-click on a payload row of the Map strip
			return cmd
		}
		if n, key, ok := a.derivedRow(args); ok { // Enter or a double-click on a derived buffer's row
			return a.openDerivedRow(n, key)
		}
		if a.diffJump(args) { // Enter or a double-click on a Diff line
			return nil
		}
		if a.finderJump(args) { // Enter or a double-click on a Common row
			return nil
		}
		if cmd, ok := a.useJump(args); ok { // Enter or a double-click on a row of the function view's uses
			return cmd
		}
		if cmd, ok := a.settingsJump(args); ok { // Enter or a click on a Settings row or button
			return cmd
		}
		if cmd, ok := a.welcomeJump(args); ok { // Enter or a click on a first step (firstrun.go)
			return cmd
		}
		if cmd, ok := a.agentJump(args); ok { // Enter or a click on the Agent page
			return cmd
		}
		if cmd, ok := a.statusJump(args); ok { // Enter or a click on the Status page
			return cmd
		}
		if cmd, ok := a.queueJump(args); ok { // Enter or a double-click on a Queue row
			return cmd
		}
		if cmd, ok := a.pluginJump(args); ok { // Enter or a click on a region of a plugin's view
			return cmd
		}
		if lv, ok := a.panels[a.target(args)].view().(*libview.View); ok {
			// Enter or a double-click on a published rule shows its
			// text (it opened the reference binary, and
			// the rule itself could not be read anywhere); O opens the
			// reference.
			// (the text is in the drawer; Enter types
			// in it.)
			if args.Point && !lv.MoveTo(views.Point{X: args.X, Y: args.Y}) {
				return nil
			}
			a.syncDrawer()
			if a.lib.dr.prog != nil {
				// A rule in progress: the keys go to it, in the drawer.
				a.setPart(rulesview.Rule)
				a.status = "rule in progress: i types in it · T tests · S saves · P publishes · Tab back to the list"
				return nil
			}
			return a.cmdLibraryEdit(Args{Panel: a.target(args)})
		}
		if id, hit, ok := a.pickSample(args); ok && hit {
			// Enter or a double-click on a pivot row opens in place; on a
			// rule test's hit it opens a new tab, as O does, so the rule
			// stays a tab of its own.
			_, wiz := a.panels[a.target(args)].view().(*wizview.View)
			return a.openSampleKey(id, wiz, a.sampleKeyAt(args))
		}
		v := a.panels[a.target(args)].view()
		pt := views.Point{X: args.X, Y: args.Y}
		if fp, ok := v.(views.CartPicker); ok { // the Cart: an item's target
			var it views.CartRef
			var hit bool
			if args.Point {
				it, hit = fp.ItemAt(pt)
			} else {
				it, hit = fp.CursorItem()
			}
			switch {
			case !hit:
				if f, isFolder := v.(views.Folder); isFolder {
					f.Fold(nil)
				}
				return nil
			default:
				return a.jumpCartItem(it.ID)
			}
		}
		if mp, ok := v.(views.MatchPicker); ok {
			var i int
			var hit bool
			if args.Point {
				i, hit = mp.MatchAt(pt)
			} else {
				i, hit = mp.CursorMatch()
			}
			if hit {
				a.gotoMatch(i)
				return nil
			}
		}
		if fp, ok := v.(views.FuncPicker); ok { // an interesting-functions row: open it
			var f views.FuncRef
			var hit bool
			if args.Point {
				f, hit = fp.FuncAt(pt)
			} else {
				f, hit = fp.CursorFunc()
			}
			if hit && f.Group != "" { // a collapsed boilerplate row: list its functions
				return a.cmdBoilerToggle(Args{})
			}
			if hit {
				return a.openFunction(a.sampleTab, fnRequest{off: f.Off, va: f.VA, start: true, cur: f.VA})
			}
			if _, isLoc := v.(views.Locator); !isLoc {
				return nil
			}
			// A .NET method's row (Fns lists the IL methods): its bytes.
		}
		if xp, ok := v.(views.XrefPicker); ok { // an xref row: its referencing function
			var i int
			var hit bool
			if args.Point {
				i, hit = xp.XrefAt(pt)
			} else {
				i, hit = xp.CursorXref()
			}
			if hit {
				return a.openXref(i)
			}
		}
		if ec, ok := v.(views.EvidenceCursor); ok {
			if nav, ok := v.(views.Navigator); ok && args.Point && !nav.MoveTo(pt) {
				return nil
			}
			if key, ok := ec.CursorKey(); ok {
				a.jumpEvidence(key)
				return nil
			}
			if f, ok := v.(views.Folder); ok {
				f.Fold(nil)
			}
			return nil
		}
		loc, ok := viewOf[views.Locator](a, args)
		if !ok {
			return nil
		}
		var off, n int64
		if args.Point {
			off, n, ok = loc.SpanAt(pt)
		} else {
			off, n, ok = loc.CursorSpan()
		}
		if !ok {
			if f, isFolder := v.(views.Folder); isFolder {
				if args.Point {
					f.Fold(&pt)
				} else {
					f.Fold(nil)
				}
			}
			return nil
		}
		if _, isHex := loc.(views.Seeker); isHex {
			n = 1 // in hex, a jump moves the cursor; it does not reselect
			if !args.Point {
				return nil // Enter in hex: already there
			}
		}
		a.jumpHex(off, n)
		if sn, ok := loc.(views.SpanNoter); ok {
			var p *views.Point
			if args.Point {
				p = &pt
			}
			if note := sn.SpanNote(p); note != "" {
				a.status += " · " + note
			}
		}
	default:
		a.openPalette(":")
	}
	return nil
}

// jumpHex shows [off, off+n) in the hex view, switching the center stack to
// it. Focus stays where it was unless the jump came from the same panel.
func (a *App) jumpHex(off, n int64) {
	for _, id := range a.layout.Panels() {
		p := a.panels[id]
		if p == nil {
			continue
		}
		for i, v := range p.Views {
			s, ok := v.(views.Seeker)
			if !ok {
				continue
			}
			if !s.Show(off, n) {
				a.status = fmt.Sprintf("offset %#x is past the end of the file", off)
				return
			}
			p.Active = i
			a.status = fmt.Sprintf("jumped to %#x", off)
			return
		}
	}
	a.status = "no hex view to jump in"
}

func (a *App) cmdCopyOffset(args Args) tea.Cmd {
	if id, hit, ok := a.pickSample(args); ok && hit {
		s := id.String()
		a.status = "copied " + pivot.ShortHash(id)
		return a.clip(s)
	}
	v, ok := viewOf[views.Locator](a, args)
	if !ok {
		return nil
	}
	var off int64
	if args.Point {
		off, _, ok = v.SpanAt(views.Point{X: args.X, Y: args.Y})
	} else {
		off, _, ok = v.CursorSpan()
	}
	if !ok {
		return nil
	}
	s := fmt.Sprintf("%#x", off)
	a.status = "copied " + s
	return a.clip(s)
}

func (a *App) cmdSort(args Args) tea.Cmd {
	v, ok := viewOf[views.Sorter](a, args)
	if !ok {
		return nil
	}
	said := func() {
		if so, ok := v.(interface{ SortOrder() string }); ok {
			a.status = "sorted by " + so.SortOrder()
		}
	}
	if sc, isCol := v.(views.SortClicker); isCol && args.Point {
		if sc.SortAt(views.Point{X: args.X, Y: args.Y}) {
			said()
		}
		return nil
	}
	v.CycleSort()
	said()
	return nil
}

// cmdSortReverse reverses the order of a list sorted by a heading: what
// a second click on the heading does.
func (a *App) cmdSortReverse(args Args) tea.Cmd {
	if v, ok := viewOf[views.SortReverser](a, args); ok {
		v.ReverseSort()
		a.status = "sorted by " + v.SortOrder()
	}
	return nil
}

func (a *App) cmdKind(args Args) tea.Cmd {
	if v, ok := viewOf[views.Lister](a, args); ok {
		v.StepKind(max(min(args.Step, 1), -1))
	}
	return nil
}

func (a *App) cmdMinLen(args Args) tea.Cmd {
	if v, ok := viewOf[views.Lister](a, args); ok {
		v.StepMinLen(max(min(args.Step, 1), -1))
	}
	return nil
}

// cmdStrWrap is the Strings view's [wrap lines] switch, on its search row: long strings go on over
// the next rows, or are cut at the row's end. One value for every tab,
// kept in ui.toml.
func (a *App) cmdStrWrap(Args) tea.Cmd {
	s := &a.set
	s.ui.StringsWrap = !s.ui.StringsWrap
	if s.ui.StringsWrap {
		a.status = "Strings: long strings wrap onto the next rows"
	} else {
		a.status = "Strings: a string is one row, cut where the row ends"
	}
	a.saveUI()
	return nil
}

// cmdStrClear is the Strings view's [clear all], on its search row: the
// search emptied and every chip back on its default, the goodware filter
// with them. That one is the Evidence panel's STRINGS section's too (one
// setting, read by both), so the section lists every string again. The
// sort, the wrapping, the marks and the cursor's string stay.
func (a *App) cmdStrClear(args Args) tea.Cmd {
	if ok, why := canStrClear(a, args); !ok {
		a.status = why
		return nil
	}
	v := a.panels[a.target(args)].view().(*strs.View) //nolint:errcheck,forcetypeassert // canStrClear
	if a.filter != nil && a.filter.v == views.Filterer(v) {
		a.filter = nil // the search being typed
	}
	hid := a.strFilt.Hide != views.ShowAll
	a.strFilt = views.StringFilters{}
	v.ClearFilters() // the goodware filter is read again by the view's next sync
	a.status = "Strings: search and filters cleared"
	if hid {
		a.status += " · the Evidence panel's STRINGS is back on " + (views.StringFilters{}).Hide.Label() + " too"
	}
	return nil
}

// --- mouse ---

func (a *App) press(m tea.Mouse) tea.Cmd {
	a.tip = nil
	if !a.keepSelOnPress(m) {
		a.tsel = nil
	}
	a.selPress, a.explainHold = nil, false
	if m.Button == tea.MouseLeft {
		a.selPress = &selPoint{x: m.X, y: m.Y, alt: m.Mod.Contains(tea.ModAlt)}
	}
	if a.explain != nil { // any click closes the Explain overlay
		if a.selPress != nil && a.hitID(m.X, m.Y) == "explain" {
			a.explainHold = true // on the box: when it is let go, so its text can be dragged over
			return nil
		}
		a.explain = nil
		return nil
	}
	a.endFilter() // a click ends the typing and keeps the filter
	// A click ends the typing; one on the text starts it again there.
	a.endTextEdit()
	if a.mutPick != nil {
		return a.mutPress(m)
	}
	if a.recipeEd != nil {
		return a.recipePress(m)
	}
	if a.xor != nil {
		return a.xorPress(m)
	}
	if a.editor != nil {
		return a.editorPress(m)
	}
	if a.wizEdit != nil {
		return a.wizEditPress(m)
	}
	if a.jump != nil {
		return a.jumpPress(m)
	}
	if a.palette != nil {
		return a.palettePress(m)
	}
	if a.menu != nil {
		return a.menuPress(m)
	}
	if a.sheet != nil {
		return a.sheetPress(m)
	}
	if a.histList != nil {
		return a.histPress(m)
	}
	if a.jobList != nil {
		return a.jobsPress(m)
	}
	if a.picker != nil {
		return a.pickerPress(m)
	}
	if a.keys.Pending() != "" { // the chord popup is up
		if cmd, handled := a.whichPress(m); handled {
			return cmd
		}
	}
	switch m.Button {
	case tea.MouseRight:
		return a.rightPress(m)
	case tea.MouseBackward:
		return a.Run(mouseCommand(BackButton, TargetAnywhere), Args{Step: -1})
	case tea.MouseForward:
		return a.Run(mouseCommand(ForwardButton, TargetAnywhere), Args{Step: 1})
	case tea.MouseMiddle:
		return a.middlePress(m)
	case tea.MouseLeft:
	default:
		return nil
	}
	now := a.now()
	double := now.Sub(a.lastPress.at) <= doubleClick && a.lastPress.x == m.X && a.lastPress.y == m.Y
	a.lastPress.at, a.lastPress.x, a.lastPress.y = now, m.X, m.Y
	if double {
		a.lastPress.at = time.Time{} // a third click starts over
	}

	if m.Y == a.h-2 && m.X >= a.paletteBt.x0 && m.X < a.paletteBt.x1 {
		return a.Run(mouseCommand(Click, TargetPaletteButton), Args{})
	}
	if m.Y == a.h-2 && m.X >= a.jumpBt.x0 && m.X < a.jumpBt.x1 {
		return a.Run(mouseCommand(Click, TargetJumpButton), Args{})
	}
	if m.Y == a.h-2 && m.X >= a.cartBt.x0 && m.X < a.cartBt.x1 {
		return a.Run(mouseCommand(Click, TargetCartTray), Args{})
	}
	if m.Y == a.h-2 && m.X >= a.jobsBt.x0 && m.X < a.jobsBt.x1 {
		return a.Run(mouseCommand(Click, TargetJobsTray), Args{})
	}
	if a.toolbarOn() && m.Y == headerRows {
		return a.toolbarPress(m.X)
	}
	if m.Y == a.h-1 && a.h > 1 && a.undoBt.x1 > 0 && m.X >= a.undoBt.x0 && m.X < a.undoBt.x1 {
		return a.Run("undo", Args{}) // the status line's [ctrl+z undo] (undo.go)
	}
	if m.Y == a.h-1 && a.h > 1 && a.openBt.x1 > 0 && m.X >= a.openBt.x0 && m.X < a.openBt.x1 {
		return a.Run(mouseCommand(Click, TargetOpenButton), Args{}) // the status line's [ctrl+w O open anyway] (opengate.go)
	}
	if m.Y == a.h-1 && a.h > 1 {
		return a.Run(mouseCommand(Click, TargetStatusLine), Args{})
	}
	if a.hintOn() && m.Y == a.hintRow() {
		return a.hintPress(m.X)
	}
	if m.Y == 0 {
		for i, s := range a.closeSpans {
			if m.X >= s.x0 && m.X < s.x1 {
				return a.Run(mouseCommand(Click, TargetSampleClose), Args{View: i + 1})
			}
		}
		for i, s := range a.sampleSpans {
			if m.X >= s.x0 && m.X < s.x1 {
				return a.Run(mouseCommand(Click, TargetSampleTab), Args{View: i + 1})
			}
		}
	}
	id, local, ok := a.hitPanel(m.X, m.Y)
	if !ok {
		return nil
	}
	r, _ := a.layout.Rect(id)
	if a.layout.Folded(id) { // a folded strip: a click opens it (fold.go)
		return a.Run(mouseCommand(Click, TargetPanel), Args{Panel: id})
	}
	if a.hasCrumbs(id) && local.Y == 1 {
		cmds := []tea.Cmd{a.Run(mouseCommand(Click, TargetPanel), Args{Panel: id})}
		for i, c := range a.crumbs {
			if local.X >= c.x0 && local.X < c.x1 {
				cmds = append(cmds, a.Run(mouseCommand(Click, TargetCrumb), Args{View: i + 1}))
			}
		}
		return tea.Batch(cmds...)
	}
	if a.hasCompareBar(id) && local.Y == a.compareRow(id) {
		return tea.Batch(a.Run(mouseCommand(Click, TargetPanel), Args{Panel: id}), a.comparePress(local.X))
	}
	if a.hasSearchBar(id) && local.Y == a.searchRow(id) {
		return tea.Batch(a.Run(mouseCommand(Click, TargetPanel), Args{Panel: id}), a.searchPress(id, local.X))
	}
	target := TargetPanel
	args := Args{Panel: id}
	if local.Y == 0 {
		target = TargetTitle
		for i, s := range a.tabs[id] {
			if local.X >= s.x0 && local.X < s.x1 {
				target, args.View = TargetTab, i+1
			}
		}
		if s, ok := a.tabClose[id]; ok && local.X >= s.x0 && local.X < s.x1 && !double {
			return a.Run(mouseCommand(Click, TargetTabClose), args)
		}
		if m, ok := a.tabMore[id]; ok && local.X >= m.span.x0 && local.X < m.span.x1 && !double {
			return a.Run(mouseCommand(Click, TargetTabMore), args)
		}
	}
	if double && target == TargetTitle {
		return a.Run(mouseCommand(DoubleClick, TargetTitle), args)
	}
	// The scrollbar sits in the right border and wins over resizing there;
	// the split can still be dragged from the neighbour's left border.
	if th, ok := a.thumbs[id]; ok && local.X == r.W-1 && local.Y >= th.top && local.Y < th.top+th.n {
		t := local.Y - th.top
		switch {
		case t == 0:
			target = TargetScrollTop
		case t == th.n-1:
			target = TargetScrollBottom
		case t < th.y0:
			target, args.Step = TargetScrollUp, -2
		case t >= th.y1:
			target, args.Step = TargetScrollDown, 2
		default:
			return nil // on the thumb
		}
		return a.Run(mouseCommand(Click, target), args)
	}
	if split, ok := a.layout.HitBorder(m.X, m.Y); ok && target != TargetTab {
		if g, ok := a.layout.Geom(split); ok {
			pos := m.X
			if split.Axis == layout.Vertical {
				pos = m.Y
			}
			a.drag = &dragState{split: split, axis: split.Axis, origin: pos, startA: g.ASize}
		}
	}
	var cmds []tea.Cmd
	if target == TargetTab {
		cmds = append(cmds, a.Run(mouseCommand(Click, TargetPanel), Args{Panel: id}))
	}
	cmds = append(cmds, a.Run(mouseCommand(Click, target), args))
	if target == TargetPanel {
		cmds = append(cmds, a.contentPress(id, r, local, double, m.Mod.Contains(tea.ModShift)))
	}
	return tea.Batch(cmds...)
}

// contentPress routes a press inside a panel's border to its view.
func (a *App) contentPress(id layout.ID, r, local layout.Rect, double, shift bool) tea.Cmd {
	top := a.bodyTop(id)
	if local.X < 1 || local.X > r.W-2 || local.Y < top || local.Y > r.H-2 {
		return nil
	}
	// A press on a part of the Rules page gives that part the keys.
	a.focusPart(id, views.Point{X: local.X - 1, Y: local.Y - top})
	pv, p := a.panels[id].viewAt(views.Point{X: local.X - 1, Y: local.Y - top})
	nav, ok := pv.(views.Navigator)
	if !ok {
		return nil
	}
	zone := nav.Hit(p)
	args := Args{Panel: id, Point: true, X: p.X, Y: p.Y, Step: 1}
	g := Click
	switch {
	case double:
		g = DoubleClick
	case shift:
		g = ShiftClick
	}
	cmd := mouseCommandZone(g, TargetContent, zone)
	if cmd == "" && g != Click {
		cmd = mouseCommandZone(Click, TargetContent, zone)
	}
	if zone == views.ZoneData {
		a.selDrag = id
		a.cartDragFrom(pv, p) // a press on a cart item: what a drag of it carries
	}
	if lv, ok := nav.(*libview.View); ok && zone == views.ZoneLibHandle {
		a.drawerDrag = &drawerDrag{panel: id, origin: local.Y, startH: lv.DrawerHeight()}
		return nil
	}
	if cmd == "" {
		return nil
	}
	return a.Run(cmd, args)
}

// middlePress routes a middle click in a panel's content: on a pivot
// sample it opens the sample in a new tab.
func (a *App) middlePress(m tea.Mouse) tea.Cmd {
	if m.Y == 0 { // a middle click on a sample tab closes it
		for i, s := range a.sampleSpans {
			if m.X >= s.x0 && m.X < a.closeSpans[i].x1 {
				return a.Run(mouseCommand(MiddleClick, TargetSampleTab), Args{View: i + 1})
			}
		}
		return nil
	}
	id, local, ok := a.hitPanel(m.X, m.Y)
	if !ok {
		return nil
	}
	r, _ := a.layout.Rect(id)
	top := a.bodyTop(id)
	if local.X < 1 || local.X > r.W-2 || local.Y < top || local.Y > r.H-2 {
		return nil
	}
	a.focusPart(id, views.Point{X: local.X - 1, Y: local.Y - top})
	pv, p := a.panels[id].viewAt(views.Point{X: local.X - 1, Y: local.Y - top})
	nav, ok := pv.(views.Navigator)
	if !ok {
		return nil
	}
	cmd := mouseCommandZone(MiddleClick, TargetContent, nav.Hit(p))
	if cmd == "" {
		return nil
	}
	return a.Run(cmd, Args{Panel: id, Point: true, X: p.X, Y: p.Y, NewTab: true})
}

func (a *App) motion(m tea.Mouse) tea.Cmd {
	if a.textDrag(m) {
		return nil
	}
	if a.selMotion(m) {
		return nil
	}
	if a.selDrag != "" {
		return a.selDragMotion(m) // dragsel.go
	}
	if d := a.drawerDrag; d != nil {
		r, ok := a.layout.Rect(d.panel)
		if !ok {
			return nil
		}
		// Up makes the drawer taller: its top line follows the pointer.
		cmd := mouseCommandZone(Drag, TargetContent, views.ZoneLibHandle)
		return a.Run(cmd, Args{Panel: d.panel, Size: d.startH - (m.Y - r.Y - d.origin)})
	}
	if a.drag == nil {
		a.hover(m.X, m.Y) // the mouse at rest on a word: what it means
		a.hoverOnly = true
		return nil
	}
	pos := m.X
	if a.drag.axis == layout.Vertical {
		pos = m.Y
	}
	cmd := mouseCommand(Drag, TargetBorder)
	return a.Run(cmd, Args{Split: a.drag.split, Size: a.drag.startA + pos - a.drag.origin})
}

func (a *App) wheel(m tea.Mouse) tea.Cmd {
	a.tip = nil
	if a.explain != nil {
		switch m.Button {
		case tea.MouseWheelDown:
			a.explain.top += 3
		case tea.MouseWheelUp:
			a.explain.top -= 3
		}
		return nil
	}
	if a.mutPick != nil {
		a.mutWheel(m)
		return nil
	}
	if a.menu != nil {
		switch m.Button {
		case tea.MouseWheelDown:
			a.menu.move(1)
		case tea.MouseWheelUp:
			a.menu.move(-1)
		}
		return nil
	}
	// The wheel over the Library's drawer scrolls the rule's text.
	if id, local, ok := a.hitPanel(m.X, m.Y); ok {
		pv, p := a.panels[id].viewAt(views.Point{X: local.X - 1, Y: local.Y - a.bodyTop(id)})
		if lv, isLib := pv.(*libview.View); isLib && a.lib.dr.ed != nil {
			if lv.InDrawer(p) {
				d := 3
				if m.Button == tea.MouseWheelUp {
					d = -3
				}
				if a.lib.dr.ed.Scroll(d, lv.DrawerRows()) {
					a.lib.ver++
				}
				return nil
			}
		}
	}
	rows := 0
	switch m.Button {
	case tea.MouseWheelDown:
		rows = wheelRows
	case tea.MouseWheelUp:
		rows = -wheelRows
	default:
		return nil
	}
	if a.palette != nil {
		a.palette.move(rows / wheelRows)
		return nil
	}
	if a.jump != nil {
		a.jump.move(rows / wheelRows)
		return nil
	}
	if a.sheet != nil {
		a.sheet.scroll(rows)
		return nil
	}
	if l := a.histList; l != nil {
		l.move(rows/wheelRows, len(a.histStack(l).locs))
		return nil
	}
	if l := a.jobList; l != nil {
		l.sel = min(max(l.sel+rows/wheelRows, 0), max(len(a.jobs)-1, 0))
		return nil
	}
	if a.picker != nil {
		a.picker.move(rows / wheelRows)
		return nil
	}
	id, local, ok := a.hitPanel(m.X, m.Y)
	if !ok {
		return nil
	}
	pv, at := a.panels[id].viewAt(views.Point{X: local.X - 1, Y: local.Y - a.bodyTop(id)})
	if _, ok := pv.(views.Navigator); !ok {
		return nil
	}
	if pv != a.panels[id].view() {
		// The Rules page: the wheel scrolls the part it is over, and
		// the keys stay where they are.
		if ps, ok := pv.(views.PointScroller); ok {
			ps.ScrollAt(at, rows)
		} else {
			pv.(views.Navigator).Scroll(rows)
		}
		return nil
	}
	args := Args{Panel: id, Rows: rows}
	if _, parts := pv.(views.PointScroller); parts {
		// A view with parts that scroll: the one under the pointer.
		args.X, args.Y, args.Point = at.X, at.Y, true
	}
	return a.Run(mouseCommandZone(Wheel, TargetContent, 0), args)
}

// hitPanel routes (x, y) through the last frame's compositor to a panel
// layer and returns panel-local coordinates.
func (a *App) hitPanel(x, y int) (layout.ID, layout.Rect, bool) {
	if !a.shown {
		return "", layout.Rect{}, false
	}
	hid, b, hit := a.scr.hit(x, y)
	id, ok := strings.CutPrefix(hid, "panel:")
	if !hit || !ok {
		return "", layout.Rect{}, false
	}
	return layout.ID(id), layout.Rect{X: x - b.Min.X, Y: y - b.Min.Y}, true
}

// hitID is the ID of the top-most layer at (x, y) in the last frame, or
// "" for none.
func (a *App) hitID(x, y int) string {
	if !a.shown {
		return ""
	}
	id, _, _ := a.scr.hit(x, y)
	return id
}

// --- rendering ---

func (a *App) title(id layout.ID) string {
	p := a.panels[id]
	if p == nil {
		return string(id)
	}
	if p.over != nil {
		return p.over.Name() // the Cart pane of the Rules page
	}
	if p.Title != "" {
		return p.Title
	}
	if v := p.page(); v != nil {
		return v.Name() // a page's name, whichever of its parts has the keys
	}
	return string(id)
}

// tabSep is what stands between two tabs of the strip; tabSepTight is
// what is left of it in a panel too narrow for the space each side.
const (
	tabSep      = " │ "
	tabSepTight = "│"
)

// heavySep is sep before the COMPARE group's first tab (compare.go): the
// same room, a heavier line.
func heavySep(sep string) string { return strings.ReplaceAll(sep, "│", "┃") }

// tabStrip is how the Analysis page's tabs are written in room cells:
// the label of each of the shown views, what goes
// between two of them, and the first and last one drawn. The names are
// spelled out with space between them where that fits. A narrower panel
// steps down only as far as it has to: the short form (views.Shorter:
// "Str", "Struct", "Fns", "Piv") for the tabs that are not active, then
// the bare separator, then tabs leave the strip: those after the active
// one from the right first, so the strip's start stays put, then those
// before it from the left. The tabs that left are counted in the ›N chip at
// the strip's right end, whose room (tabMoreW) is kept for it. The active
// tab keeps its full name and is always drawn.
//
// group is the place in sh of the COMPARE group's first tab (-1: none):
// the separator before it is the heavier one, and lead is the dim word
// after that separator ("compare "), the first thing to go when the
// names do not all fit.
func tabStrip(p *Panel, sh []int, room int) (labels []string, sep string, first, last, group int, lead string) {
	group = compareStart(p, sh)
	at := 0 // the active view's place in sh
	full, short := make([]string, len(sh)), make([]string, len(sh))
	for n, i := range sh {
		full[n] = p.Views[i].Name()
		short[n] = full[n]
		if s, ok := p.Views[i].(views.Shorter); ok && i != p.Active {
			short[n] = s.Short()
		}
		if i == p.Active {
			at = n
		}
	}
	width := func(labels []string, sep string, from, to int) int {
		w := (to - from) * ansi.StringWidth(sep)
		for n := from; n <= to; n++ {
			w += ansi.StringWidth(labels[n])
		}
		if at >= from && at <= to && p.closable(sh[at]) {
			w += 2
		}
		return w + tabMoreW(from+len(sh)-1-to)
	}
	last = len(sh) - 1
	if group <= 0 {
		group = -1 // a strip that starts with the group has nothing to part it from
	}
	if lead = compareLabel + " "; group > 0 && width(full, tabSep, 0, last)+ansi.StringWidth(lead) <= room {
		return full, tabSep, 0, last, group, lead
	}
	switch {
	case width(full, tabSep, 0, last) <= room:
		return full, tabSep, 0, last, group, ""
	case width(short, tabSep, 0, last) <= room:
		return short, tabSep, 0, last, group, ""
	}
	for width(short, tabSepTight, first, last) > room {
		switch {
		case last > at:
			last--
		case first < at:
			first++
		default:
			return short, tabSepTight, first, last, group, ""
		}
	}
	return short, tabSepTight, first, last, group, ""
}

// tabMoreMark is the overflow chip's mark: ›N says N tabs are not in the
// strip, and a click (or g >) lists them.
const tabMoreMark = "›"

// tabMoreW is the room the ›N chip takes for n cut tabs, with the space
// before it: none when nothing is cut.
func tabMoreW(n int) int {
	if n <= 0 {
		return 0
	}
	return 1 + ansi.StringWidth(tabMoreMark) + len(strconv.Itoa(n))
}

// tabMore is a panel's ›N chip as last drawn: where it is, and the views
// (indexes into Views) the strip had no room for.
type tabMore struct {
	span tabSpan
	cut  []int
}

// cleaned, when a test sets it, hears of each layer Clean changed.
var cleaned func(id, before string)

// View implements tea.Model. Nothing changes the App but Update, so a
// View with no Update since the last is the last.
func (a *App) View() tea.View {
	if a.viewOK {
		return a.view
	}
	v := tea.NewView(a.Render())
	v.AltScreen = true
	v.MouseMode = tea.MouseModeAllMotion // motion with no button down: the hover box (explain.go)
	v.WindowTitle = "staticbench"
	if a.path != "" {
		// Bubble Tea writes the title raw inside OSC 2 … BEL: a file name
		// holding BEL would end it and run what follows.
		v.WindowTitle = "staticbench · " + termsafe.Line(filepath.Base(a.path))
	}
	a.view, a.viewOK = v, true
	return v
}

// Render draws the whole frame as a string (also what golden tests compare).
func (a *App) Render() string {
	if a.w < minW || a.h < minH {
		a.shown = false
		a.scr.invalidate()
		return a.tk.Render(theme.Dim, fmt.Sprintf("terminal too small (%d×%d, need %d×%d)", a.w, a.h, minW, minH))
	}
	a.fitFolds() // a focus set outside Update (tests, a command run directly) is drawn folded right
	// Each part of the screen is painted its own background (before,
	// the analyst could not tell the top bars, the bottom bars, the
	// Evidence panel and the Inspector apart): the top bars one, the
	// bottom bars another, the two side panels one each, the center the
	// theme's base. A mono theme paints nothing.
	tk := a.tk
	layers := []*layer{
		newLayer(tk.Paint(a.headerLine(), theme.FillBar)).X(0).Y(0),
		newLayer(tk.Paint(a.trayLine(), theme.FillBarLow)).X(0).Y(a.h - 2),
	}
	if a.toolbarOn() {
		layers = append(layers, newLayer(tk.Paint(a.toolbarLine(), theme.FillBar)).X(0).Y(headerRows))
	}
	hintAt := len(layers) // the hint line reads the views' cursors: drawn after them
	for _, id := range a.layout.Visible() {
		r, _ := a.layout.Rect(id)
		s, tabs, th := a.renderPanel(a.panels[id], r, id == a.focus)
		a.tabs[id] = tabs
		if th.n > 0 {
			a.thumbs[id] = th
		} else {
			delete(a.thumbs, id)
		}
		fill := theme.FillBase
		switch id {
		case PanelEvidence:
			fill = theme.FillSide
		case PanelInspector:
			fill = theme.FillInfo
		}
		layers = append(layers, newLayer(tk.Paint(s, fill)).X(r.X).Y(r.Y).ID("panel:"+string(id)))
	}
	// The status line reads view positions, so it is drawn after the views.
	layers = append(layers, newLayer(tk.Paint(a.statusLine(), theme.FillBarLow)).X(0).Y(a.h-1))
	if a.hintOn() {
		layers = slices.Insert(layers, hintAt, newLayer(tk.Paint(a.hintLine(), theme.FillBarLow)).X(0).Y(a.hintRow()))
	}
	base := len(layers) // the layers after it are overlays
	if l := a.whichLayer(); l != nil {
		layers = append(layers, l)
	}
	if a.palette != nil {
		layers = append(layers, a.paletteLayer())
	}
	if a.jump != nil {
		layers = append(layers, a.jumpLayer())
	}
	if a.sheet != nil {
		layers = append(layers, a.sheetLayer())
	}
	if a.histList != nil {
		layers = append(layers, a.histLayer())
	}
	if a.jobList != nil {
		layers = append(layers, a.jobsLayer())
	}
	if a.picker != nil {
		layers = append(layers, a.pickerLayer())
	}
	if a.menu != nil {
		layers = append(layers, a.menuLayer())
	}
	if a.editor != nil {
		layers = append(layers, a.editorLayer())
	}
	if a.recipeEd != nil {
		layers = append(layers, a.recipeLayer())
	}
	if a.mutPick != nil {
		layers = append(layers, a.mutLayer())
	}
	if a.xor != nil {
		layers = append(layers, a.xorLayer())
	}
	if a.wizEdit != nil && !a.wizInline() {
		layers = append(layers, a.wizEditLayer())
	}
	if a.explain != nil {
		layers = append(layers, a.explainLayer())
	}
	a.front = layout.Rect{}
	if n := len(layers); n > base { // the overlay in front, for text selection
		l := layers[n-1]
		a.front = layout.Rect{X: l.GetX(), Y: l.GetY(), W: l.Width(), H: l.Height()}
	}
	if a.intro != nil && a.introFits() { // over everything but the hover box
		layers = append(layers, a.introLayer())
	}
	if l := a.tipLayer(); l != nil {
		layers = append(layers, l)
	}
	// Nothing reaches the terminal but the theme's own escapes:
	// a view that drew a sample's text raw is caught here,
	// in each layer whose content changed.
	frame := a.scr.compose(layers, tk.Clean, cleaned)
	if frame != a.frame {
		a.frame, a.frameLines = frame, nil
	}
	a.shown = true
	return a.paintSel(a.frame)
}

func (a *App) line(role theme.Role, s string) string {
	s = ansi.Truncate(s, a.w, "…")
	return a.tk.Render(role, s+strings.Repeat(" ", max(a.w-ansi.StringWidth(s), 0)))
}

func (a *App) headerLine() string {
	if a.buf == nil {
		a.sampleSpans, a.closeSpans = a.sampleSpans[:0], a.closeSpans[:0]
		return a.line(theme.Dim, " no sample open │ staticbench │ o opens a file")
	}
	tabs, used := a.headerTabs()
	parts := []string{formatName(a.buf.Format)}
	if arch := a.buf.Format.Arch; arch != "" {
		parts = append(parts, strings.ReplaceAll(arch, "_", "-"))
	}
	parts = append(parts, humanSize(a.buf.Size))
	if t := a.sampleTab; t != nil {
		if name := a.headerName(t); name != "" {
			parts = append(parts, a.tk.Esc(name)) // its controls shown; the tab cut it
		}
	} else if a.path != "" {
		parts = append(parts, a.tk.Esc(filepath.Base(a.path)))
	}
	if l := a.lineageLabel(); l != "" {
		parts = append(parts, "from "+l)
		if a.der.corpus != "" {
			parts = append(parts, a.der.corpus)
		}
	}
	if a.file == nil && a.der.rawArch != "" {
		parts = append(parts, "as "+strings.ReplaceAll(a.der.rawArch, "_", "-"))
	}
	if used >= a.w {
		return ansi.Truncate(tabs, a.w, "…")
	}
	rest := ansi.Truncate(" │ "+strings.Join(parts, " │ "), a.w-used, "…")
	return tabs + a.tk.RenderEsc(theme.Text, rest+strings.Repeat(" ", max(a.w-used-ansi.StringWidth(rest), 0)))
}

// formatName labels a sniffed format the way the mockups do ("PE32+").
func formatName(f evidence.FormatInfo) string { return views.FormatName(f) }

func humanSize(n int64) string { return views.HumanSize(n) }

// paletteButton is the tray's palette button: the palette's key, as it
// is now ([keys]), and the word.
func (a *App) paletteButton() string {
	if k, ok := a.reg.KeyNow(":"); ok {
		return "[" + k + "] palette"
	}
	return "[palette]"
}

// trayLine is the tray: "Cart N" (a click lists it),
// the palette button and the jump prompt's (left out first when the row
// is short). After the first frame the cart's count is followed
// by its items' labels (mockup 1: "Cart 3: $s1 krnl32, capa RC4,
// imphash"); building them reads the evidence, so the first frame shows
// the count alone.
func (a *App) trayLine() string {
	bt, jb := a.paletteButton(), "  "+a.jumpButton()
	nc := a.cartCount()
	cartLabel := fmt.Sprintf("Cart %d", nc)
	summary := ""
	if nc > 0 && a.buf != nil && (a.painted || a.eng == nil) {
		summary = ": " + termsafe.Line(cart.Summary(a.cartItems(a.sampleTab))) // a string item's first runes are the sample's
	}
	left, sep := " ", " │ "
	// The jobs entry ("2 jobs ▸") is there while a job runs,
	// before the palette button.
	jobs, jobsSep := a.jobsButton(), ""
	if jobs != "" {
		jobsSep = sep
	}
	// The palette button stays at a fixed place right of the summary,
	// which is cut to fit.
	if ansi.StringWidth(left+cartLabel+sep+jobs+jobsSep+bt+jb) >= a.w {
		jb = ""
	}
	room := a.w - ansi.StringWidth(left+cartLabel+sep+jobs+jobsSep+bt+jb) - 1
	if ansi.StringWidth(summary) > room {
		summary = ansi.Truncate(summary, max(room, 0), "…")
	}
	x := ansi.StringWidth(left)
	a.cartBt = tabSpan{x, x + ansi.StringWidth(cartLabel)}
	xj := ansi.StringWidth(left + cartLabel + summary + sep)
	a.jobsBt = tabSpan{}
	if jobs != "" {
		a.jobsBt = tabSpan{xj, xj + ansi.StringWidth(jobs)}
	}
	x0 := ansi.StringWidth(left + cartLabel + summary + sep + jobs + jobsSep)
	a.paletteBt = tabSpan{x0, x0 + ansi.StringWidth(bt)}
	a.jumpBt = tabSpan{}
	if jb != "" {
		a.jumpBt = tabSpan{a.paletteBt.x1 + 2, a.paletteBt.x1 + ansi.StringWidth(jb)}
	}
	if a.paletteBt.x1 > a.w {
		a.paletteBt, a.cartBt, a.jobsBt, a.jumpBt = tabSpan{}, tabSpan{}, tabSpan{}, tabSpan{}
	}
	s := ansi.Truncate(left+cartLabel+summary+sep+jobs+jobsSep+bt+jb, a.w, "…")
	pad := strings.Repeat(" ", max(a.w-ansi.StringWidth(s), 0))
	if a.paletteBt.x1 == 0 {
		return a.tk.Render(theme.Status, s+pad)
	}
	// The tray's entries are buttons: they are drawn as the
	// toolbar's are.
	btRole := theme.ButtonOff
	if a.buf != nil {
		btRole = theme.Button
	}
	return a.tk.Render(theme.Status, left) + a.tk.Render(btRole, cartLabel) + a.tk.Render(theme.Status, summary+sep) +
		a.tk.Render(theme.Button, jobs) + a.tk.Render(theme.Status, jobsSep) +
		a.tk.Render(theme.Button, bt) + a.tk.Render(theme.Status, strings.TrimSuffix(jb, strings.TrimLeft(jb, " "))) +
		a.tk.Render(theme.Button, strings.TrimLeft(jb, " ")) + a.tk.Render(theme.Status, pad)
}

func (a *App) statusLine() string {
	mode := " NORMAL "
	if a.hexView != nil && a.hexView.Selecting() {
		mode = " VISUAL "
	}
	if a.textEdit != nil {
		mode = " EDIT "
	}
	parts := []string{a.title(a.focus)}
	if d, ok := a.panels[a.focus].view().(views.Describer); ok {
		parts = append(parts, a.tk.Esc(d.Where())) // a name's hidden characters shown
	}
	if z := a.layout.Zoomed(); z != "" {
		parts = append(parts, "zoom")
	}
	if p := a.keys.Pending(); p != "" {
		parts = append(parts, p+" …")
	}
	if a.status != "" {
		parts = append(parts, a.tk.Esc(a.status)) // it may name the sample's things
	}
	parts = append(parts, "theme "+a.tk.Name)
	rest := " " + strings.Join(parts, " │ ")
	restW := max(a.w-ansi.StringWidth(mode), 0)
	rest = ansi.Truncate(rest, restW, "…")
	rest += strings.Repeat(" ", max(restW-ansi.StringWidth(rest), 0))
	tag := ansi.Truncate(mode, a.w, "")
	return a.tk.Render(theme.Tag, tag) + a.statusRest(ansi.StringWidth(tag), rest)
}

// renderPanel draws p into an r.W×r.H box: a border with the title (or the
// view tabs) in its top edge, the active view inside, and a scrollbar in
// the right edge when the view scrolls. It returns the tabs' columns and
// the scrollbar for hit-testing.
func (a *App) renderPanel(p *Panel, r layout.Rect, focused bool) (string, []tabSpan, thumb) {
	if p != nil && a.layout.Folded(p.ID) && r.W == 1 {
		return a.foldedStrip(p, r), nil, thumb{}
	}
	if r.W < 3 || r.H < 2 {
		return strings.TrimSuffix(strings.Repeat(strings.Repeat(" ", r.W)+"\n", r.H), "\n"), nil, thumb{}
	}
	// The focused panel's title (its active tab, when it has several
	// views) is a filled tag: where the keys go is the first thing to
	// find on the screen.
	borderRole, titleRole, activeRole := theme.Border, theme.Title, theme.TabActive
	if focused {
		borderRole, titleRole, activeRole = theme.BorderFocus, theme.Tag, theme.Tag
	}
	inner := r.W - 2

	// Top edge: "┌─ " title " ───┐".
	var topEdge strings.Builder
	var tabs []tabSpan
	if p != nil {
		delete(a.tabClose, p.ID)
		delete(a.tabMore, p.ID)
	}
	room := inner - 3 // "─ " before the title, " " after it
	topEdge.WriteString(a.tk.Render(borderRole, "┌─"))
	used := 0
	if room > 0 {
		topEdge.WriteString(a.tk.Render(borderRole, " "))
		used = 1
		x := 3 // columns before the first title cell
		// A page (Rules, Agent, Queue, Settings) has the panel to
		// itself: the edge reads its name. The tabs are the Analysis
		// page's views; the pages are picked in the toolbar.
		if sh := p.shown(); p != nil && len(sh) > 1 && !p.onPage() {
			labels, sep, first, last, group, lead := tabStrip(p, sh, room-used)
			tabs = make([]tabSpan, first, len(sh)) // a tab scrolled off the strip has an empty span
			sepW := ansi.StringWidth(sep)
			var cut []int
			for n := range sh {
				if n < first || n > last {
					cut = append(cut, sh[n])
				}
			}
			moreW := tabMoreW(len(cut))
			for n := first; n <= last; n++ {
				i, label := sh[n], labels[n]
				lw, w := ansi.StringWidth(label), ansi.StringWidth(label)
				if n > first {
					w += sepW
				}
				if used+w+moreW > room {
					cut = append(cut, sh[n:last+1]...)
					moreW = tabMoreW(len(cut))
					break
				}
				if n > first {
					if n == group {
						// The COMPARE group starts here (compare.go).
						topEdge.WriteString(a.tk.Render(borderRole, heavySep(sep)) + a.tk.Render(theme.Dim, lead))
						x += ansi.StringWidth(lead)
						used += ansi.StringWidth(lead)
					} else {
						topEdge.WriteString(a.tk.Render(borderRole, sep))
					}
					x += sepW
				}
				role := theme.TabInactive
				if i == p.Active {
					role = activeRole
				}
				topEdge.WriteString(a.tk.Render(role, label))
				tabs = append(tabs, tabSpan{x, x + lw})
				x += lw
				used += w
				// The active view, when it was opened and is not one of
				// the panel's own, has its close button after its name.
				if i == p.Active && p.closable(i) && used+2 <= room {
					topEdge.WriteString(a.tk.Render(borderRole, " ") + a.tk.Render(theme.Button, tabCloseMark))
					a.tabClose[p.ID] = tabSpan{x + 1, x + 2}
					x += 2
					used += 2
				}
			}
			// The ›N chip: the tabs that are not in the strip.
			if len(cut) > 0 && used+moreW <= room {
				slices.Sort(cut)
				chip := tabMoreMark + strconv.Itoa(len(cut))
				topEdge.WriteString(a.tk.Render(borderRole, " ") + a.tk.Render(theme.Button, chip))
				a.tabMore[p.ID] = tabMore{span: tabSpan{x + 1, x + 1 + ansi.StringWidth(chip)}, cut: cut}
				used += moreW
			}
		} else {
			name := a.title(p.ID)
			if p.onPage() {
				name = p.page().Name()
			}
			t := ansi.Truncate(name, room-used, "…")
			topEdge.WriteString(a.tk.Render(titleRole, t))
			used += ansi.StringWidth(t)
		}
		if used < room+1 {
			topEdge.WriteString(a.tk.Render(borderRole, " "))
			used++
		}
	}
	topEdge.WriteString(a.tk.Render(borderRole, strings.Repeat("─", max(inner-1-used, 0))+"┐"))

	top := a.bodyTop(p.ID)
	n := r.H - 1 - top
	body := ""
	if pg := p.page(); pg != nil {
		body = pg.Render(views.Context{W: inner, H: n, Focused: focused, Tokens: a.tk})
	}
	// The scrollbar is the view's; on the Rules page it is the part's
	// that has the keys, beside that part's rows.
	v := p.view()
	th := thumb{top: top}
	track, off := n, 0
	if cv, ok := p.page().(views.Composite); ok {
		off, track = cv.FocusSpan()
	}
	if s, ok := v.(views.Scroller); ok && track >= 3 {
		if t, vis, total := s.ScrollPos(); total > vis && vis > 0 {
			size := max(track*vis/total, 1)
			y0 := min(track*t/total, track-size)
			if t+vis >= total {
				y0 = track - size // pin to the bottom at the end
			}
			th = thumb{y0: y0, y1: y0 + size, n: track, top: top + off}
		}
	}
	lines := strings.Split(body, "\n")
	side := a.tk.Render(borderRole, "│")
	bar := a.tk.Render(borderRole, "┃")
	var b strings.Builder
	b.Grow((r.W + 16) * r.H)
	b.WriteString(topEdge.String())
	head := func(l string) {
		b.WriteByte('\n')
		b.WriteString(side)
		b.WriteString(l)
		b.WriteString(strings.Repeat(" ", max(inner-ansi.StringWidth(l), 0)))
		b.WriteString(side)
	}
	if a.hasCrumbs(p.ID) {
		head(a.crumbLine(inner))
	}
	if a.hasCompareBar(p.ID) {
		head(a.compareLine(inner))
	}
	if a.hasSearchBar(p.ID) {
		head(a.searchLine(inner))
	}
	for i := range n {
		l := ""
		if i < len(lines) {
			l = ansi.Truncate(lines[i], inner, "")
		}
		b.WriteByte('\n')
		b.WriteString(side)
		b.WriteString(l)
		b.WriteString(strings.Repeat(" ", max(inner-ansi.StringWidth(l), 0)))
		if th.n > 0 && i-off >= th.y0 && i-off < th.y1 {
			b.WriteString(bar)
		} else {
			b.WriteString(side)
		}
	}
	b.WriteByte('\n')
	b.WriteString(a.tk.Render(borderRole, "└"+strings.Repeat("─", inner)+"┘"))
	return b.String(), tabs, th
}
