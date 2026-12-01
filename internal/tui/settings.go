package tui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/rulesets"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/upkeep"
	"staticbench/internal/usererr"
)

// Settings. The analyst: "I need a configuration menu that
// lets me see where my corpuses are located, the count/size of files in
// each. When they were last indexed, and the ability to select a folder
// where 'all new files' are ingested on the regular, whenever they're
// added. If I open a new file that has not been indexed, it must be
// indexed. I need the config menu to also be able to show me where my
// 'rulesets' are, to configure multiple rulesets for scanning, and an area
// where new ones get saved." And: "How do I switch visual themes? This
// should also be in the config/settings menu." (There is one rule set
// now: prod, on one line.)
//
// "settings.open" (the toolbar's Settings, ",", every menu, the palette)
// opens the Settings view in the center panel; it works with no file
// open. Enter on a row does the row's thing: a corpus is watched or not, a
// theme is put on. What it changes is kept
// in ui.toml (config.UI). The corpora's counts are read in a job.
//
// Upkeep runs while the app is open: every sweepEvery each watched
// corpus's folder is walked for new files, which are stored, registered
// and analyzed (upkeep.Keeper.Sweep); and a file that is opened and that
// no corpus holds is added to the corpus "opened" and analyzed
// (IndexFile). Both run as commands off the UI goroutine.

// Upkeep is the work behind the Settings screen (upkeep.Keeper).
type Upkeep interface {
	Corpora(ctx context.Context) ([]index.CorpusStat, error)
	AddFolder(ctx context.Context, dir string, pol index.Polarity) (string, error)
	Sweep(ctx context.Context, name string, progress func(string)) (upkeep.Swept, error)
	IndexFile(ctx context.Context, path string, sha evidence.BufferID) (bool, error)
	// Reindex indexes the rules' (prod's) matches over the analyzed
	// samples; RulesetsIndexed is when a rule set's last were, by name.
	Reindex(ctx context.Context, progress func(string)) (analyze.Stats, error)
	RulesetsIndexed(ctx context.Context) (map[string]time.Time, error)
	// Health counts each corpus's health: read-only,
	// seconds on a large home, so it runs in a job.
	Health(ctx context.Context) (corpus.HealthReport, error)
}

// SettingsOptions is what the Settings screen is given at start.
type SettingsOptions struct {
	// Startup is what the caller could not set up as it started: the
	// ledger's startup step and the welcome view list it, since stderr
	// is behind the screen.
	Startup []triage.Notice
	Upkeep  Upkeep // nil: no index, so no corpora and no upkeep
	// Storage measures the home's stores and compacts, removes a backup
	// and evicts the cache (storage.Home; nil: no home, no STORAGE).
	Storage Storage
	// UI is ui.toml as read, UIPath where it is written ("" keeps the
	// changes for the session only).
	UI     config.UI
	UIPath string
	Home   config.Paths // zero: no staticbench home
	// Agent makes the agent's provider from the CLI config (nil:
	// agentcli.New). Tests give a fake.
	Agent func(agentcli.Config) (llm.Provider, error)
	// Themes are the built-in themes and the theme files in themes/, as
	// read at start (theme.List); nil is the built-ins. The screen reads
	// them again each time it is opened.
	Themes []theme.Entry
	// Plugins are the folders in plugins/, as read at start (plugin.List).
	Plugins []plugin.Entry
	// PluginCheck starts a plugin, shakes hands and stops it (nil:
	// plugin.Check). It runs in a job.
	PluginCheck func(ctx context.Context, m *plugin.Manifest) (plugin.CheckResult, error)
	// SetTransforms is told the plugins that are switched on and can be
	// used, at start and each time that changes: the transforms among
	// them become the recipe steps plugin.<name> (xform.Set.Use). It is
	// called on the UI goroutine and must not wait. nil: no plugin
	// transform runs.
	SetTransforms func(on []*plugin.Manifest)
	// SetWASMMemory is told the wasm memory cap when Settings changes it
	// (xform.Set.SetWASMMemory). It must not wait. nil: the
	// cap is kept for the next start.
	SetWASMMemory func(mb int)
	// SetEngines is told the plugins that are switched on, as
	// SetTransforms is: the engines among them analyze the files opened
	// from then on, each in a slot of its own (plugin.<name>). It does
	// not wait. An error is an engine that is on and is not run, as a
	// sentence. nil: no engine plugin runs.
	SetEngines func(on []*plugin.Manifest) []error
	// Views runs the view plugins: the ones that are switched on are
	// tabs of Analysis, drawn from what the plugin answers (viewhost.Set;
	// the App tells it which are on, which buffers are open and what is
	// selected). nil: no view plugin runs, and a view's row says so.
	Views *viewhost.Set
	// SweepEvery is how often watched folders are walked (0: the
	// default, 5 minutes; negative: never).
	SweepEvery time.Duration
	// LLM is config.toml's [llm], as read at start.
	LLM config.LLMConfig
	// ProbeAgent looks for one agent CLI and asks its version
	// (agentcli.Probe). It runs in the Settings load job. nil: the CLIs
	// are not looked for.
	ProbeAgent func(ctx context.Context, kind, path string) agentcli.Found
	// ProbeFLOSS looks for one FLOSS install and asks its version and
	// dialect (adapters.ProbeFLOSS). It runs in the Settings load job.
	// nil: the installs are not looked for.
	ProbeFLOSS func(ctx context.Context, bin string, template bool) adapters.FLOSSProbe
	// SetFLOSS is told ui.toml's [floss] when Settings changes it: the
	// strings slot's FLOSS uses the install, timeout and -L from the next
	// run (adapters.FLOSS.Use). It must not wait. nil: kept for the next
	// start.
	SetFLOSS func(config.UIFLOSS)
	// FLOSSFlag is --floss when it was given: it runs this session,
	// whatever Settings picks ("" when not given).
	FLOSSFlag string
}

// sweepEvery is how often watched corpora are walked for new files.
const sweepEvery = 5 * time.Minute

// ruleSetInfo is prod, the rule set, as the screen's line says it.
type ruleSetInfo struct {
	Dir     string
	Files   int
	Rules   int
	Indexed time.Time // when its matches were last indexed; zero: never
}

type settingsState struct {
	opts SettingsOptions
	// homeMode is the home folder's mode when it is wider than 0700
	// (homeWide): Settings says so under its title.
	homeMode os.FileMode
	homeWide bool
	// approvedAt are the plugins switched on with no build to record:
	// their first check records the build that answers.
	approvedAt map[string]bool
	ui         config.UI
	ver        uint64
	corpora    []index.CorpusStat
	rules      ruleSetInfo // prod; hasRules: its folder is there
	hasRules   bool
	themes     []theme.Entry
	plugins    []plugin.Entry
	// diskOn is ui.toml's plugins as this App last read or wrote them. A
	// name in it that the file no longer has was switched off by another
	// program (staticbench plugin install-draft), and saveUI keeps it off
	// rather than switching it on again.
	diskOn []string
	// writer is ui.toml's writer (made at the first save); savedSeq the
	// newest version whose write has been applied here.
	writer   *uiWriter
	savedSeq uint64
	saveWhat map[uint64]string // a save's name for its failure (saveUIAs)
	// failNote is the last named save's failure, for a status line set
	// after it came back (a rule tab's, when its rule is read) to say
	// again; a later save that works clears it.
	failNote string
	plug     map[string]plugState // what each plugin's last check found
	notRun   []string             // the engine plugins that are on and refused, each as its sentence
	err      string
	loading  bool
	loaded   bool
	// busy is a corpus's sweep in flight and its last progress line;
	// last what its last sweep did.
	busy map[string]string
	last map[string]string
	// indexing are the opened files being added to the index.
	indexing map[evidence.BufferID]bool
	// rsBusy is the rules' re-index in flight (its last progress line);
	// rsLast what the last one did.
	rsBusy string
	rsLast string
	// goneSets and goneDrafts are what an older ui.toml said about other
	// rule sets, as the session started with it (config.UI.GoneRuleSets);
	// gone are RULES' lines about them and about the other folders of
	// rules under rulesets/, as the last load found them
	// (goneRuleSetLines).
	goneSets   []config.GoneRuleSet
	goneDrafts bool
	gone       []string
	ticking    bool
	// health is the last health count, by corpus
	// name; healthBusy a count in flight, healthAt when the last one
	// ended, healthErr what stopped it.
	health     map[string]index.CorpusHealth
	healthRep  corpus.HealthReport
	healthBusy bool
	healthAt   time.Time
	healthErr  string
	// stor is STORAGE's.
	stor storState
	// agents is what the last look found of each agent CLI (the start's
	// probe job, then each Settings load); agentsAsked is that the
	// start's job was sent.
	agents      []agentcli.Found
	agentsAsked bool
	// floss is what the last load found of floss on PATH and each FLOSS
	// install; flossPending a new install's path while its name is typed.
	floss        []flossFound
	flossPending string
	// The agent's prompts as last read, their editors
	// (made on first use; typed text that is not saved stays), whether
	// the fixed core's lines are shown, a save or reset in flight, and
	// what the last one did to which prompt.
	prompts       []llm.Prompt
	promptErrs    []string
	eds           map[string]*ruletext.Editor
	coreOpen      bool
	promptBusy    string
	promptNote    string
	promptNoteFor string
	promptNoteBad bool
}

type (
	settingsLoadedMsg struct {
		Corpora  []index.CorpusStat
		Rules    ruleSetInfo
		Gone     []string
		HasRules bool
		Themes   []theme.Entry
		Plugins  []plugin.Entry
		Agents   []agentcli.Found
		FLOSS    []flossFound
		Prompts  []llm.Prompt
		PErrs    []string
		// DiskPlugins is ui.toml's plugins as the job read them
		// (DiskRead): one another program switched off is off here too.
		DiskPlugins []string
		DiskRead    bool
		// HomeMode is the home folder's mode when it is wider than 0700
		// (HomeWide).
		HomeMode os.FileMode
		HomeWide bool
		Err      error
	}
	settingsSweptMsg struct {
		Corpus string
		Swept  upkeep.Swept
		Err    error
	}
	settingsProgressMsg struct{ Corpus, Line string }
	settingsAddedMsg    struct {
		Name string
		Dir  string
		Err  error
	}
	settingsTickMsg struct{}
	// settingsHealthMsg is a health count's end.
	settingsHealthMsg struct {
		Report corpus.HealthReport
		Err    error
	}
	fileIndexedMsg struct {
		ID    evidence.BufferID
		Path  string
		Added bool
		Err   error
	}
)

func settingsCommands() []Command {
	return []Command{
		{
			ID: "settings.open", Title: "Settings: corpora, watched folders, rule sets and the theme",
			Bindings: []Binding{{Keys: []string{","}, Short: "Settings"}},
			Run:      (*App).cmdSettingsOpen, Keep: true,
		},
		{
			ID: "settings.sweep", Title: "Settings: look for new files now and index them (the corpus under the cursor, or every watched one); on the rules' line, index their matches",
			Bindings: []Binding{{Keys: []string{"ctrl+r"}, Short: "Index new files now"}},
			Run:      (*App).cmdSettingsSweep, Keep: true,
		},
		{
			ID: "settings.add", Title: "Settings: add a folder of files as a corpus and watch it for new files",
			Bindings: []Binding{{Keys: []string{"ctrl+a"}, Short: "Add a folder to watch…"}},
			Run:      (*App).cmdSettingsAdd, Keep: true,
		},
		{
			ID: "settings.health", Title: "Settings: count each corpus's health again (duplicates, shared, not analyzed, missing from store, unparsed)",
			Bindings: []Binding{{Keys: []string{"ctrl+w H"}, Short: "Check corpus health"}},
			Run:      (*App).cmdSettingsHealth, Keep: true,
		},
		{
			ID: "theme.next", Title: "Theme: switch to the next color theme",
			Bindings: []Binding{
				{Keys: []string{"] T"}, Args: Args{Step: 1}, Title: "Theme: next color theme", Short: "Next theme"},
				{Keys: []string{"[ T"}, Args: Args{Step: -1}, Title: "Theme: previous color theme", Short: "Previous theme"},
			},
			Run: (*App).cmdThemeStep, Keep: true,
		},
	}
}

func (a *App) initSettings(o SettingsOptions) {
	if o.Themes == nil {
		o.Themes = theme.List("")
	}
	a.set = settingsState{opts: o, ui: o.UI, diskOn: slices.Clone(o.UI.Plugins), themes: o.Themes, plugins: o.Plugins, plug: map[string]plugState{}, busy: map[string]string{}, last: map[string]string{}, indexing: map[evidence.BufferID]bool{}}
	// What an older ui.toml said about other rule sets, said once: on the
	// status line now, and under RULES for this session. The keys are
	// left out of the next ui.toml written (config.WriteUI).
	a.set.goneSets, a.set.goneDrafts = o.UI.GoneRuleSets()
	if st := goneStatus(a.set.goneSets, a.set.goneDrafts); st != "" {
		a.status = st
	}
	a.set.ui = a.set.ui.WithoutOldRuleSets()
	a.limit.Set(o.UI.SampleTimeout()) // [limits] sample_timeout: every tab's jobs and commands read it
	if o.Home.Plugins != "" {
		a.set.prunePlugins() // written with the next change
	}
	a.syncTransforms()
	a.syncEngines()
	a.syncViews()
}

// --- the view ---

func (a *App) showSettings() bool {
	t := a.sampleTab
	if t == nil {
		return false
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return false
	}
	if a.setView == nil {
		a.setView = setview.New(a.settingsViewState)
	}
	p.show(a.setView)
	return true
}

func (a *App) cmdSettingsOpen(Args) tea.Cmd {
	if !a.showSettings() {
		a.status = "no panel to show the settings in"
		return nil
	}
	a.focus = PanelCenter
	a.loadSettings()
	if a.set.healthAt.IsZero() && a.set.healthErr == "" {
		a.checkHealth() // once a session by itself; ctrl+w H or [check health] again
	}
	if a.set.stor.at.IsZero() && a.set.stor.err == "" {
		a.measureStorage() // once a session by itself; [measure again] again
	}
	a.status = "settings: Enter changes the row under the cursor"
	return nil
}

// cmdSettingsHealth counts the corpora's health again, showing Settings
// when it is not the page shown.
func (a *App) cmdSettingsHealth(Args) tea.Cmd {
	if a.set.opts.Upkeep == nil {
		a.status = "no index is open, so there are no corpora to check"
		return nil
	}
	if !a.settingsShown() {
		a.showSettings()
		a.focus = PanelCenter
		a.loadSettings()
	}
	if !a.checkHealth() {
		a.status = "the corpora's health is being counted already"
		return nil
	}
	a.status = "counting the corpora's health in the background (the jobs tray can cancel it)…"
	return nil
}

// checkHealth starts a health count unless one is running; it reports
// whether it started one. The count is a job of the bus: it reads the
// index and stats the store, never on the UI goroutine.
func (a *App) checkHealth() bool {
	s := &a.set
	if s.opts.Upkeep == nil || s.healthBusy {
		return false
	}
	s.healthBusy = true
	s.ver++
	up, ctx := s.opts.Upkeep, a.jobCtx()
	if b := a.bus; b != nil {
		b.Go(ctx, "corpus health", func(ctx context.Context, publish func(tea.Msg)) error {
			r, err := up.Health(ctx)
			publish(settingsHealthMsg{Report: r, Err: err})
			return nil // the Settings rows say how it ended
		})
		return true
	}
	a.queued = append(a.queued, func() tea.Msg {
		r, err := up.Health(ctx)
		return settingsHealthMsg{Report: r, Err: err}
	})
	return true
}

func (a *App) applyHealth(m settingsHealthMsg) {
	s := &a.set
	s.healthBusy = false
	s.ver++
	switch {
	case errors.Is(m.Err, context.Canceled):
		a.status = "the health count was cancelled; the last one is kept"
		return
	case m.Err != nil:
		s.healthErr = usererr.Text(m.Err)
		a.status = "the corpora's health could not be counted: " + s.healthErr
		return
	}
	s.healthErr, s.healthAt, s.healthRep = "", a.now(), m.Report
	s.health = make(map[string]index.CorpusHealth, len(m.Report.Corpora))
	for _, h := range m.Report.Corpora {
		s.health[h.Name] = h
	}
	if a.settingsShown() {
		a.status = fmt.Sprintf("corpus health counted in %s: %s missing from the store; each corpus's line says the rest",
			healthTook(m.Report.Elapsed), pluralIrr(m.Report.Missing, "sample", "samples"))
	}
}

// healthTook is how long a health count took, as the page says it.
func healthTook(d time.Duration) string {
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

// canHealth: a health count needs an index.
func canHealth(a *App, _ Args) (bool, string) {
	if a.set.opts.Upkeep == nil {
		return false, "no index is open, so there are no corpora to check"
	}
	return true, ""
}

// settingsShown reports whether the center panel shows Settings.
func (a *App) settingsShown() bool {
	if a.sampleTab == nil {
		return false
	}
	_, ok := a.panels[PanelCenter].view().(*setview.View)
	return ok
}

func (a *App) loadSettings() {
	s := &a.set
	if s.loading {
		return
	}
	s.loading, s.err = true, ""
	s.ver++
	up, dir, themes, plugins, ctx := s.opts.Upkeep, s.opts.Home.Rulesets, s.opts.Home.Themes, s.opts.Home.Plugins, a.jobCtx()
	probe, probeFLOSS := s.probeAgents, s.probeFLOSS
	goneSets, goneDrafts := slices.Clone(s.goneSets), s.goneDrafts
	prompts, uiPath, home := s.opts.Home.Prompts, s.opts.UIPath, s.opts.Home
	a.queued = append(a.queued, func() tea.Msg {
		m := settingsLoadedMsg{Themes: theme.List(themes), Plugins: plugin.List(plugins), Agents: probe(ctx)}
		m.Rules, m.HasRules = rulesJob(ctx, dir, up)
		m.Gone = goneRuleSetLines(goneSets, goneDrafts, dir)
		m.FLOSS = probeFLOSS(ctx)
		m.Prompts, m.PErrs = loadPrompts(prompts)
		m.HomeMode, m.HomeWide = home.WideMode()
		if uiPath != "" {
			if cur, err := config.ReadUI(uiPath); err == nil {
				m.DiskPlugins, m.DiskRead = cur.Plugins, true
			}
		}
		if up != nil {
			m.Corpora, m.Err = up.Corpora(ctx)
		}
		return m
	})
}

func (a *App) jobCtx() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// countRules counts prod's .yar files and their rules under dir, the
// rule sets folder (not the ones in a folder starting with "_" or "."). ok
// is false when prod is not there. It reads files; call it off the UI
// goroutine.
func countRules(dir string) (si ruleSetInfo, ok bool) {
	if dir == "" {
		return si, false
	}
	si.Dir = filepath.Join(dir, rulesets.ProdName)
	if fi, err := os.Stat(si.Dir); err != nil || !fi.IsDir() {
		return si, false
	}
	fsys := os.DirFS(si.Dir) // rooted at prod: a walk cannot leave it
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an entry that cannot be read is not counted
		}
		if d.IsDir() {
			if n := d.Name(); p != "." && (strings.HasPrefix(n, "_") || strings.HasPrefix(n, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".yar") || strings.HasSuffix(d.Name(), ".yara") {
			si.Files++
			if b, err := fs.ReadFile(fsys, p); err == nil && len(b) < 8<<20 {
				if names, err := rulesets.RuleNames(string(b)); err == nil {
					si.Rules += len(names)
				}
			}
		}
		return nil
	})
	return si, true
}

func (a *App) applySettingsLoaded(m settingsLoadedMsg) {
	s := &a.set
	s.loading, s.loaded = false, true
	if a.welcomeView() != nil { // a step done in Settings drops from the empty workbench's list
		a.applyFirstRun(firstRunOf(m.Corpora, m.Rules.Rules))
	}
	s.rules, s.hasRules, s.gone, s.themes = m.Rules, m.HasRules, m.Gone, m.Themes
	s.homeMode, s.homeWide = m.HomeMode, m.HomeWide
	if m.Agents != nil {
		s.agents = m.Agents
		a.agentGone()
	}
	if m.FLOSS != nil {
		s.floss = m.FLOSS
	}
	if m.Prompts != nil {
		a.applyPrompts(m.Prompts, m.PErrs)
	}
	if s.opts.Home.Plugins != "" {
		// The folder as it is now. A plugin that is gone is switched off
		// for good: a folder that comes back under its name starts off.
		s.plugins = m.Plugins
		if m.DiskRead {
			if s.offOnDisk(m.DiskPlugins) {
				a.status = "a plugin switched off outside staticbench's screen is off here too"
			}
			s.diskOn = slices.Clone(m.DiskPlugins)
			if s.writer != nil {
				s.writer.seen(m.DiskPlugins)
			}
		}
		if s.prunePlugins() {
			a.saveUI()
		}
		a.syncTransforms()
		a.syncEngines()
		a.syncViews()
	}
	if m.Err != nil {
		s.err = m.Err.Error()
	} else {
		s.corpora = m.Corpora
	}
	s.ver++
}

func (s *settingsState) watched(name string) bool { return slices.Contains(s.ui.Watch, name) }

func polWord(p index.Polarity) string {
	switch p {
	case index.Mal:
		return "malware"
	case index.Good:
		return "goodware"
	}
	return "unknown"
}

func whenAt(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04")
}

// healthRows is corpus name's health line, under its
// folder: indent cells in, wrapped at width w (0: not wrapped). Enter or a
// click on it counts again.
func (s *settingsState) healthRows(name string, indent, w int) []setview.Row {
	const label = "health  "
	what := "corpus " + name + "'s health · Enter (or ctrl+w H) counts it again · F1 says what each count means"
	lead := setview.Seg{Text: strings.Repeat(" ", indent) + label, Role: theme.Dim}
	h, ok := s.health[name]
	switch {
	case s.healthErr != "":
		return []setview.Row{{Act: "health", What: what, Segs: []setview.Seg{lead, {Text: "could not be counted: " + s.healthErr, Role: theme.LintError}}}}
	case !ok && s.healthBusy:
		return []setview.Row{{Act: "health", What: what, Segs: []setview.Seg{lead, {Text: "counting…", Role: theme.Dim}}}}
	case !ok:
		return []setview.Row{{Act: "health", What: what, Segs: []setview.Seg{lead, {Text: "not counted yet", Role: theme.Dim}}}}
	}
	var rows []setview.Row
	cur := []setview.Seg{lead}
	at := indent + len(label)
	for i, p := range h.Parts() {
		role := theme.Dim
		switch {
		case p.N > 0 && p.Word == index.HealthMissing:
			role = theme.LintError
		case p.N > 0 && p.Bad:
			role = theme.LintWarning
		case p.N > 0:
			role = theme.Text
		}
		num, word := views.Commas(p.N), " "+p.Word
		sep := ""
		if i > 0 {
			sep = " · "
		}
		if wide := len(sep) + len(num) + len(word); w > 0 && i > 0 && at+wide > w {
			rows = append(rows, setview.Row{Act: "health", What: what, Segs: append(cur, setview.Seg{Text: " ·", Role: theme.Dim})})
			cur = []setview.Seg{{Text: strings.Repeat(" ", indent+len(label)), Role: theme.Dim}}
			at, sep = indent+len(label), ""
		}
		if sep != "" {
			cur = append(cur, setview.Seg{Text: sep, Role: theme.Dim})
		}
		cur = append(cur, setview.Seg{Text: num, Role: role}, setview.Seg{Text: word, Role: theme.Dim})
		at += len(sep) + len(num) + len(word)
	}
	return append(rows, setview.Row{Act: "health", What: what, Segs: cur})
}

// settingsViewState builds the page's rows.
func (a *App) settingsViewState() setview.State {
	s := &a.set
	var rows []setview.Row
	// The page's own sentences wrap at the panel's width, so none is cut
	// mid-word; a continuation is indented under its text.
	wrapW := 0
	if r, ok := a.layout.Rect(PanelCenter); ok {
		wrapW = r.W - 3 // the borders and the scrollbar
	}
	wrapped := func(text string, indent int) []string {
		if wrapW-indent < 20 || ansi.StringWidth(text) <= wrapW-indent {
			return []string{text}
		}
		return strings.Split(ansi.Wordwrap(text, wrapW-indent, ""), "\n")
	}
	head := func(title, about string) {
		if len(rows) > 0 {
			rows = append(rows, setview.Row{})
		}
		tw := ansi.StringWidth(title)
		for i, l := range wrapped(about, tw) {
			if i == 0 {
				rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: title, Role: theme.Title}, {Text: l, Role: theme.Dim}}})
				continue
			}
			rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: strings.Repeat(" ", tw+2) + strings.TrimLeft(l, " "), Role: theme.Dim}}})
		}
	}
	note := func(text string, role theme.Role) {
		for i, l := range wrapped(text, 3) {
			if i > 0 {
				l = "  " + l // under the text, not the indent
			}
			rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + l, Role: role}}})
		}
	}
	btn := func(label, act string) setview.Seg {
		return setview.Seg{Text: "[" + label + "]", Role: theme.Button, Act: act}
	}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(text, w) + " ", Role: role}
	}
	rcell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: strings.Repeat(" ", max(w-len([]rune(text)), 0)) + text + " ", Role: role}
	}

	rows = append(rows, setview.Row{
		Segs:  []setview.Seg{{Text: "SETTINGS", Role: theme.Title}, {Text: "  Enter changes the row under the cursor · changes are saved at once", Role: theme.Dim}},
		Right: []setview.Seg{btn("refresh", "refresh")},
	})
	if s.homeWide {
		note(fmt.Sprintf("%s is %#o: other users can read your index and samples (chmod 700 %s makes it private)", tilde(s.opts.Home.Home), s.homeMode, tilde(s.opts.Home.Home)), theme.LintError)
	}

	// --- corpora ---
	var files int
	var bytes int64
	for _, c := range s.corpora {
		files += c.Files
		bytes += c.Bytes
	}
	about := "  your collections of files; evidence is counted against them"
	if len(s.corpora) > 0 {
		about = fmt.Sprintf("  %s · %s · %s", pluralIrr(len(s.corpora), "corpus", "corpora"), pluralIrr(files, "file", "files"), humanSize(bytes))
	}
	head("CORPORA", about)
	switch {
	case s.opts.Upkeep == nil:
		note("no index is open, so there are no corpora (staticbench corpus add <name> <folder> makes one)", theme.Dim)
	case s.err != "":
		note("could not read the corpora: "+s.err, theme.LintError)
	case s.loading && !s.loaded:
		note("counting…", theme.Dim)
	case s.loaded && len(s.corpora) == 0:
		note("no corpora yet: add a folder of files below, and say whether they are malware or goodware", theme.Dim)
	}
	nameW := 8 // the name column, shared by the corpora and the rules' line
	for _, c := range s.corpora {
		nameW = min(max(nameW, len(c.Name)), 24)
	}
	if len(s.corpora) > 0 {
		rows = append(rows, setview.Row{Segs: []setview.Seg{
			cell("   name", nameW+3, theme.Dim), cell("kind", 8, theme.Dim), rcell("files", 9, theme.Dim), rcell("size", 8, theme.Dim),
			rcell("to index", 8, theme.Dim), cell(" indexed", 17, theme.Dim), cell("watched", 7, theme.Dim)},
			Right: []setview.Seg{btn("check health", "health")}})
	}
	for _, c := range s.corpora {
		// Two corpora are the app's own and have no folder to watch: the
		// files opened one at a time, and the rules' reference binaries.
		opened := c.Name == corpus.OpenedName || c.Name == index.ReferencesCorpus
		kindRole := theme.Dim
		switch c.Polarity {
		case index.Mal:
			kindRole = theme.CountMal
		case index.Good:
			kindRole = theme.CountGood
		}
		todoRole := theme.Dim
		if c.Unindexed > 0 {
			todoRole = theme.LintWarning
		}
		watch, watchRole := "no", theme.Dim
		switch {
		case opened:
			watch = "—"
		case s.watched(c.Name):
			watch, watchRole = "yes", theme.TestPass
		}
		folder := tilde(c.Root)
		switch c.Name {
		case corpus.OpenedName:
			folder = "files you opened that no corpus held, each where it was opened"
		case index.ReferencesCorpus:
			folder = "files added as a rule's reference (its unit test), kept in " + tilde(c.Root)
		}
		// The row's button is drawn at the right edge of the panel:
		// as the last cell of the table it was the first
		// thing a narrow panel cut off.
		var act []setview.Seg
		if !opened {
			act = []setview.Seg{btn("index now", "sweep:"+c.Name)}
		}
		r := setview.Row{What: "corpus " + c.Name + " in " + c.Root + " · Enter turns watching on or off · ctrl+r indexes its new files now", Segs: []setview.Seg{
			cell("   "+c.Name, nameW+3, theme.Text), cell(polWord(c.Polarity), 8, kindRole),
			rcell(views.Commas(c.Files), 9, theme.Text), rcell(humanSize(c.Bytes), 8, theme.Text),
			rcell(views.Commas(c.Unindexed), 8, todoRole), cell(" "+whenAt(c.Indexed), 17, theme.Text), cell(watch, 7, watchRole)},
			Right: act}
		if !opened {
			r.Act = "watch:" + c.Name
		}
		rows = append(rows, r)
		// Where it is, on a row of its own: a path is the widest thing
		// here and the first thing asked of this page.
		in := "in "
		if opened {
			in = ""
		}
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: strings.Repeat(" ", nameW+4) + in, Role: theme.Dim}, {Text: folder, Role: theme.Text}}})
		rows = append(rows, s.healthRows(c.Name, nameW+4, wrapW)...)
		switch b := s.busy[c.Name]; {
		case b != "":
			note("   now: "+b, theme.Uncommon)
		case s.last[c.Name] != "":
			note("   last look: "+s.last[c.Name], theme.Dim)
		}
	}
	if s.opts.Upkeep != nil && len(s.corpora) > 0 {
		switch {
		case s.healthBusy:
			note("counting each corpus's health in the background…", theme.Dim)
		case !s.healthAt.IsZero():
			r := s.healthRep
			note(fmt.Sprintf("health counted at %s in %s: %s in more than one corpus · [check health] or ctrl+w H counts again",
				s.healthAt.Local().Format("15:04"), healthTook(r.Elapsed), pluralIrr(r.Multi, "sample", "samples")), theme.Dim)
		}
	}
	if s.opts.Upkeep != nil {
		rows = append(rows, setview.Row{Act: "add", What: "add a folder as a corpus and watch it",
			Segs: []setview.Seg{{Text: "   "}, btn("+ add a folder to watch…", "add"), {Text: "  it becomes a corpus; files put in it are added and indexed", Role: theme.Dim}}})
		n := len(s.ui.Watch)
		every := s.every()
		switch {
		case every <= 0:
			note("watched folders are not walked on a timer in this session; [index now] walks one", theme.Dim)
		case n == 0:
			note("no corpus is watched: Enter on a corpus turns watching on, and its folder is then checked for new files every "+humanEvery(every), theme.Dim)
		default:
			note(fmt.Sprintf("%s checked for new files every %s while staticbench is open; new files are added and indexed", plural(n, "watched folder"), humanEvery(every)), theme.Dim)
		}
		note("a file you open that is in no corpus is added to the corpus \"opened\" and indexed", theme.Dim)
	}

	// --- rules ---
	about = ""
	if d := s.opts.Home.Rulesets; d != "" {
		about = "  in " + tilde(filepath.Join(d, rulesets.ProdName))
	}
	head("RULES", about)
	switch {
	case s.hasRules:
		rows = append(rows, a.rulesRows(s.rules, nameW, cell, btn)...)
	case !s.loaded:
		note("counting…", theme.Dim)
	default:
		note("no rules yet: publishing a rule from the wizard, or importing some on the Rules page, makes prod", theme.Dim)
	}
	for _, l := range s.gone {
		note(l, theme.Uncommon)
	}
	if s.opts.Home.Rulesets != "" {
		note("every rule is on the Rules page: write, test, switch off and remove them there · rules written elsewhere come in by its [+ import…]", theme.Dim)
	}

	// --- theme ---
	head("THEME", "  the colors staticbench draws with")
	for _, e := range s.themes {
		if e.Err != nil {
			// A theme file that cannot be used: listed, so it is not a
			// file that silently does nothing, with what is wrong.
			rows = append(rows, setview.Row{What: "theme file " + e.Name + ".toml cannot be used: " + e.Err.Error(),
				Segs: []setview.Seg{{Text: "   "}, cell(e.Name, 16, theme.Dim), {Text: "file  ", Role: theme.Dim}, {Text: e.Err.Error(), Role: theme.LintError}}})
			continue
		}
		mark, role := "   ", theme.Link // a click puts it on
		if e.Name == a.themeOn() {
			mark, role = " ● ", theme.TitleFocus
		}
		about := e.About
		if e.File {
			about = strings.TrimSpace("file  " + about)
		}
		// A click on the theme's text puts it on, as Enter does; the cursor
		// moved onto the row (keys, the wheel) previews it (themepreview.go).
		act := "theme:" + e.Name
		name := cell(e.Name, 16, role)
		name.Act = act
		segs := []setview.Seg{{Text: mark, Role: theme.TestPass}, name, {Text: about, Role: theme.Dim}}
		if a.thPrev.on && a.thPrev.name == e.Name { // drawn in it now; nothing saved yet
			segs = append(segs, setview.Seg{Text: "  previewing", Role: theme.Uncommon}, setview.Seg{Text: " · Enter keeps it · Esc goes back", Role: theme.Dim})
		}
		rows = append(rows, setview.Row{Act: "theme:" + e.Name, What: "theme " + e.Name + " · moving onto it previews it · Enter puts it on", Segs: segs})
	}
	if d := s.opts.Home.Themes; d != "" {
		note("to make a theme of your own, run: staticbench theme export mocha --as mine", theme.Dim)
		note("then edit the colors in "+tilde(filepath.Join(d, "mine.toml"))+" and pick it here", theme.Dim)
	}

	// --- the opening animation ---
	head("OPENING", "  what staticbench shows as it starts")
	{
		mark, state, role := "   ", "does not play", theme.Dim
		if s.ui.SplashOn() {
			mark, state, role = " ● ", "plays at start", theme.TitleFocus
		}
		rows = append(rows, setview.Row{Act: "splash", What: "the bench-press animation when staticbench starts · Enter turns it on or off",
			Segs: []setview.Seg{{Text: mark, Role: theme.TestPass}, cell("bench press", 16, role), {Text: pad(state, 16), Role: role},
				btn("play it now", "splashplay"), {Text: "  a lifter holds a heavy bar for a few seconds; any key or click skips it", Role: theme.Dim}}})
	}

	// --- keys ---
	rows = append(append(rows, setview.Row{}), a.keyRows()...)

	// --- plugins ---
	rows = append(append(rows, setview.Row{}), a.pluginRows()...)

	// --- FLOSS ---
	rows = append(append(rows, setview.Row{}), a.flossRows()...)

	// --- the agent's CLI ---
	rows = append(append(rows, setview.Row{}), a.agentRows()...)
	rows = append(append(rows, setview.Row{}), a.promptRows()...)

	// --- storage ---
	if s.opts.Storage != nil {
		rows = append(append(rows, setview.Row{}), a.storageRows(wrapW)...)
	}

	// --- files ---
	if h := s.opts.Home; h.Home != "" {
		head("WHERE THINGS ARE", "")
		for _, kv := range [][2]string{
			{"home", h.Home}, {"index", h.Index}, {"sample store", h.Store}, {"rule sets", h.Rulesets},
			{"cases (your carts)", h.Cases}, {"plugins", h.Plugins}, {"these settings", h.UIPath()}, {"other options", h.Config},
		} {
			rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   "+kv[0], 22, theme.Dim), {Text: tilde(kv[1]), Role: theme.Text}}})
		}
	}
	return setview.State{Ver: s.ver + uint64(len(a.tk.Name)) + uint64(max(wrapW, 0))<<32, Rows: rows, Drawer: a.promptDrawer} //nolint:gosec // a width, never negative
}

// tilde writes a path under the user's home with "~", so that it fits a
// row; any other path is as it is.
func tilde(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" {
		if p == home {
			return "~"
		}
		if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
			return "~" + string(filepath.Separator) + rest
		}
	}
	return p
}

func (s *settingsState) every() time.Duration {
	if s.opts.SweepEvery != 0 {
		return s.opts.SweepEvery
	}
	return sweepEvery
}

// --- actions ---

// saveUI hands ui.toml's new version to its writer (uiwriter.go, ADR
// 0004) and returns at once: the file is written off the UI goroutine,
// and what the write did comes back as uiSavedMsg. A
// failure is said in the status bar then; the change holds for the
// session.
func (a *App) saveUI() { a.saveUIAs("") }

// saveUIAs is saveUI with what to call a failure of this save in the
// status line ("the picks were not kept"); "" says only "not saved".
func (a *App) saveUIAs(what string) {
	s := &a.set
	s.ver++
	if s.opts.UIPath == "" {
		return
	}
	if s.writer == nil {
		s.writer = uiWriterFor(s.opts.UIPath, s.diskOn)
	}
	seq := s.writer.submit(s.ui)
	if what != "" {
		if s.saveWhat == nil {
			s.saveWhat = map[uint64]string{}
		}
		s.saveWhat[seq] = what
	}
	a.queued = append(a.queued, s.writer.saveCmd(seq))
}

// applyUISaved is what a ui.toml write did: a plugin it kept off because
// another program switched it off there is off here too, and
// a failure is said.
func (a *App) applyUISaved(m uiSavedMsg) {
	s := &a.set
	if m.Seq <= s.savedSeq {
		return // an earlier save's answer, or one already applied
	}
	s.savedSeq = m.Seq
	var what []string
	for seq, w := range s.saveWhat {
		if seq <= m.Seq {
			if !slices.Contains(what, w) {
				what = append(what, w)
			}
			delete(s.saveWhat, seq)
		}
	}
	if m.Err != nil {
		slices.Sort(what)
		note := " (not saved: " + m.Err.Error() + ")"
		if len(what) > 0 {
			note = " · " + strings.Join(what, ", ") + note
			s.failNote = note
		}
		a.status += note
		return
	}
	s.failNote = ""
	s.diskOn = slices.Clone(m.Wrote)
	if len(m.Dropped) == 0 {
		return
	}
	s.ui.Plugins = slices.DeleteFunc(slices.Clone(s.ui.Plugins), func(n string) bool { return slices.Contains(m.Dropped, n) })
	for _, n := range m.Dropped {
		delete(s.plug, n)
	}
	a.status += " (a plugin switched off outside staticbench's screen stays off)"
	a.syncTransforms()
	a.syncEngines()
	a.syncViews()
}

// offOnDisk drops the switched-on plugins that ui.toml no longer has but
// had when this App last read or wrote it: another program switched them
// off, and a write of the App's copy must not switch them on again.
// onDisk is the file's plugins now. A plugin switched on
// in the App since then is kept. It reports whether one was dropped.
func (s *settingsState) offOnDisk(onDisk []string) bool {
	kept := slices.DeleteFunc(slices.Clone(s.ui.Plugins), func(n string) bool {
		return slices.Contains(s.diskOn, n) && !slices.Contains(onDisk, n)
	})
	if len(kept) == len(s.ui.Plugins) {
		return false
	}
	for _, n := range s.ui.Plugins {
		if !slices.Contains(kept, n) {
			delete(s.plug, n)
		}
	}
	s.ui.Plugins = kept
	return true
}

// settingsAct runs a row's or a button's action.
func (a *App) settingsAct(act string) tea.Cmd {
	s := &a.set
	kind, name, _ := strings.Cut(act, ":")
	if cmd, ok := a.llmAct(kind, name, nil); ok {
		return cmd
	}
	if cmd, ok := a.storageAct(kind, name); ok {
		return cmd
	}
	if a.flossAct(kind, name) {
		return nil
	}
	switch kind {
	case "refresh":
		a.loadSettings()
		a.checkHealth()
		a.measureStorage()
		a.status = "settings: counting the corpora again…"
	case "health":
		return a.cmdSettingsHealth(Args{})
	case "add":
		return a.cmdSettingsAdd(Args{})
	case "watch":
		if i := slices.Index(s.ui.Watch, name); i >= 0 {
			s.ui.Watch = slices.Delete(slices.Clone(s.ui.Watch), i, i+1)
			a.status = name + " is no longer watched: new files in its folder wait for [index now]"
		} else {
			s.ui.Watch = append(slices.Clone(s.ui.Watch), name)
			a.status = fmt.Sprintf("%s is watched: its folder is checked for new files every %s while staticbench is open", name, humanEvery(s.every()))
			a.saveUI()
			return tea.Batch(a.sweep(name), a.sweepTick())
		}
		a.saveUI()
	case "sweep":
		return a.sweep(name)
	case "theme":
		a.setTheme(name)
	case "splash":
		return a.cmdSplashToggle(Args{})
	case "splashplay":
		return a.cmdSplashPlay(Args{})
	case "plugin", "plugcheck":
		return a.pluginAct(kind, name)
	case "wasmmem":
		a.stepWASMMemory()
	case "agent":
		a.agentAct(name)
	case "rules": // Enter on the rules' line: nothing to switch, so say what does something
		a.status = "your rules: ctrl+r (or [re-index]) indexes their matches · the Rules page lists, edits and imports them"
	case "reindex":
		return a.reindexRules()
	}
	return nil
}

// setTheme puts a theme on and remembers it: a built-in one, or a theme
// file as the Settings screen last read it (no file is read here).
func (a *App) setTheme(name string) {
	i := slices.IndexFunc(a.set.themes, func(e theme.Entry) bool { return e.Name == name })
	if i < 0 {
		a.status = "no theme " + name
		return
	}
	e := a.set.themes[i]
	if e.Err != nil {
		a.status = "theme file " + name + ".toml cannot be used: " + e.Err.Error()
		return
	}
	a.keepThemePreview()
	a.theme, a.tk = e.Theme, theme.Resolve(e.Theme)
	a.set.ui.Theme = name
	a.status = "theme " + name
	switch {
	case e.About != "":
		a.status += ": " + e.About
	case e.File:
		a.status += " (a file in themes/)"
	}
	a.saveUI()
}

// cmdThemeStep goes to the next or the previous theme that can be used.
func (a *App) cmdThemeStep(args Args) tea.Cmd {
	var names []string
	for _, e := range a.set.themes {
		if e.Err == nil {
			names = append(names, e.Name)
		}
	}
	i := slices.Index(names, a.themeOn())
	step := args.Step
	if step == 0 {
		step = 1
	}
	a.setTheme(names[((i+step)%len(names)+len(names))%len(names)])
	return nil
}

// settingsJump is Enter or a click in the Settings view.
func (a *App) settingsJump(args Args) (tea.Cmd, bool) {
	v, ok := a.panels[a.target(args)].view().(*setview.View)
	if !ok {
		return nil, false
	}
	act := v.CursorAct()
	if args.Point {
		p := views.Point{X: args.X, Y: args.Y}
		act, _ = v.ActAt(p)
		if name, ok := strings.CutPrefix(act, "promptedit:"); ok { // a click on the drawer's text places the cursor
			a.promptEdit(name, &p)
			return nil, true
		}
	}
	if act == "" {
		return nil, true
	}
	return a.settingsAct(act), true
}

func (a *App) cmdSettingsAdd(args Args) tea.Cmd {
	if a.set.opts.Upkeep == nil {
		a.status = "no index is open: there is nowhere to add a folder to"
		return nil
	}
	a.openWizEdit(settingsFolderField, "folder to watch, then mal, good or unknown (what its files are)", "")
	a.status = "type the folder's path, a space, and mal, good or unknown · Enter adds it · Esc cancels"
	return nil
}

// settingsFolderField is the one-line editor's field for a new watched
// folder (the editor is the wizard's; applyWizEdit hands it here).
const settingsFolderField = "settings:folder"

// addFolder registers the folder typed as "path [mal|good|unknown]".
func (a *App) addFolder(value string) tea.Cmd {
	dir, pol := strings.TrimSpace(value), index.Unknown
	if i := strings.LastIndexByte(dir, ' '); i > 0 {
		switch strings.ToLower(dir[i+1:]) {
		case "mal", "malware":
			dir, pol = strings.TrimSpace(dir[:i]), index.Mal
		case "good", "goodware":
			dir, pol = strings.TrimSpace(dir[:i]), index.Good
		case "unknown":
			dir = strings.TrimSpace(dir[:i])
		}
	}
	if dir == "" {
		a.status = "no folder typed"
		return nil
	}
	up, ctx := a.set.opts.Upkeep, a.jobCtx()
	a.status = "adding " + dir + "…"
	return func() tea.Msg {
		name, err := up.AddFolder(ctx, dir, pol)
		return settingsAddedMsg{Name: name, Dir: dir, Err: err}
	}
}

func (a *App) applySettingsAdded(m settingsAddedMsg) tea.Cmd {
	if m.Err != nil {
		a.status = "not added: " + usererr.Text(m.Err)
		return nil
	}
	s := &a.set
	if !s.watched(m.Name) {
		s.ui.Watch = append(slices.Clone(s.ui.Watch), m.Name)
	}
	a.status = fmt.Sprintf("added %s as the corpus %s, watched: looking for files in it now", m.Dir, m.Name)
	a.saveUI()
	a.loadSettings()
	return tea.Batch(a.sweep(m.Name), a.sweepTick())
}

func (a *App) cmdSettingsSweep(args Args) tea.Cmd {
	s := &a.set
	if s.opts.Upkeep == nil {
		a.status = "no index is open: there is nothing to index into"
		return nil
	}
	if v, ok := a.panels[a.target(args)].view().(*setview.View); ok {
		if name, isCorpus := strings.CutPrefix(v.CursorAct(), "watch:"); isCorpus {
			return a.sweep(name)
		}
	}
	if a.onRulesRow(args) { // on the rules' line: index their matches
		return a.reindexRules()
	}
	if len(s.ui.Watch) == 0 {
		a.status = "no corpus is watched: open Settings and press Enter on one (or put the cursor on a corpus there)"
		return nil
	}
	var cmds []tea.Cmd
	for _, name := range s.ui.Watch {
		cmds = append(cmds, a.sweep(name))
	}
	return tea.Batch(cmds...)
}

// sweep starts corpus name's sweep, unless one is running.
func (a *App) sweep(name string) tea.Cmd {
	s := &a.set
	if s.opts.Upkeep == nil || s.busy[name] != "" || a.compacting(name+"'s sweep") {
		return nil
	}
	s.busy[name] = "looking for new files…"
	s.ver++
	up, ctx, b := s.opts.Upkeep, a.jobCtx(), a.bus
	if b != nil {
		// A job of the bus: the jobs tray lists it and can cancel it.
		b.Go(ctx, "sweep "+name, func(ctx context.Context, publish func(tea.Msg)) error {
			sw, err := up.Sweep(ctx, name, func(line string) {
				publish(settingsProgressMsg{Corpus: name, Line: line})
			})
			publish(settingsSweptMsg{Corpus: name, Swept: sw, Err: err})
			return nil // the Settings row says how it ended
		})
		return nil
	}
	return func() tea.Msg {
		sw, err := up.Sweep(ctx, name, func(string) {})
		return settingsSweptMsg{Corpus: name, Swept: sw, Err: err}
	}
}

func (a *App) applySwept(m settingsSweptMsg) {
	s := &a.set
	delete(s.busy, m.Corpus)
	line := m.Swept.String()
	switch {
	case errors.Is(m.Err, context.Canceled):
		line = m.Corpus + ": sweep cancelled; " + strings.TrimPrefix(line, m.Corpus+": ")
	case m.Err != nil:
		line = m.Corpus + ": " + m.Err.Error()
	}
	s.last[m.Corpus] = a.now().Format("15:04") + " · " + strings.TrimPrefix(line, m.Corpus+": ")
	s.ver++
	if m.Err != nil || m.Swept.New > 0 || m.Swept.Analyzed > 0 {
		a.status = line
		a.loadSettings()
	}
}

// sweepTick arms the timer that walks the watched corpora, once.
func (a *App) sweepTick() tea.Cmd {
	s := &a.set
	if s.ticking || s.opts.Upkeep == nil || len(s.ui.Watch) == 0 || s.every() <= 0 {
		return nil
	}
	s.ticking = true
	return tea.Tick(s.every(), func(time.Time) tea.Msg { return settingsTickMsg{} })
}

func (a *App) applySweepTick() tea.Cmd {
	s := &a.set
	s.ticking = false
	cmds := []tea.Cmd{a.sweepTick()}
	for _, name := range s.ui.Watch {
		cmds = append(cmds, a.sweep(name))
	}
	return tea.Batch(cmds...)
}

// --- a file that is opened and not indexed ---

// indexOpened adds t's file to the index when no corpus holds it. A rule
// tab, a derived buffer and a file still being hashed are not files to
// add (the last is asked again when its sha256 lands).
func (a *App) indexOpened(t *sampleTab) tea.Cmd {
	s := &a.set
	if s.opts.Upkeep == nil || t == nil || t.buf == nil || t.scratch || t.provisional || t.path == "" || t.isDerived() || s.indexing[t.buf.ID] {
		return nil
	}
	s.indexing[t.buf.ID] = true
	up, ctx, path, id := s.opts.Upkeep, a.jobCtx(), t.path, t.buf.ID
	return func() tea.Msg {
		added, err := up.IndexFile(ctx, path, id)
		return fileIndexedMsg{ID: id, Path: path, Added: added, Err: err}
	}
}

func (a *App) applyFileIndexed(m fileIndexedMsg) {
	switch {
	case m.Err != nil:
		a.status = "not added to the index: " + filepath.Base(m.Path) + ": " + m.Err.Error()
	case m.Added:
		a.status = filepath.Base(m.Path) + " was not in any corpus: added to the corpus \"opened\" and indexed"
		if a.set.loaded {
			a.loadSettings()
		}
	}
}

// keyRows is the KEYS section: config.toml's [keys] entries,
// the ones that were applied with the key they replaced, and the ones
// that were refused with the reason, which keep the key they had.
func (a *App) keyRows() []setview.Row {
	cfg := "config.toml"
	if p := a.set.opts.Home.Config; p != "" {
		cfg = tilde(p)
	}
	rows := []setview.Row{{Segs: []setview.Seg{{Text: "KEYS", Role: theme.Title}, {Text: "  your own keys, from [keys] in " + cfg, Role: theme.Dim}}}}
	note := func(text string, role theme.Role) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + text, Role: role}}})
	}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(ansi.Truncate(text, w-1, "…"), w), Role: role}
	}
	entryW, labelW := 12, 14
	for _, kr := range a.remaps {
		entryW = min(max(entryW, ansi.StringWidth(kr.Entry)+2), 28)
		labelW = min(max(labelW, ansi.StringWidth(kr.Label)+2), 30)
	}
	if len(a.remaps) > 0 {
		rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   command", entryW+3, theme.Dim), cell("what it does", labelW, theme.Dim), {Text: "key", Role: theme.Dim}}})
	}
	keys := func(ks []string) string {
		if len(ks) == 0 {
			return "none"
		}
		return strings.Join(ks, ", ")
	}
	for _, kr := range a.remaps {
		if kr.Err != "" {
			// Refused: listed, so that a line of [keys] that did nothing
			// is not a puzzle, with the key the binding still has.
			what := "[keys] " + kr.Entry + " was refused: " + kr.Err
			segs := []setview.Seg{cell("   "+kr.Entry, entryW+3, theme.Dim), cell(kr.Label, labelW, theme.Dim)}
			if len(kr.Was) > 0 {
				segs = append(segs, setview.Seg{Text: keys(kr.Was) + "  ", Role: theme.Text})
				what += " · it keeps " + keys(kr.Was)
			}
			// The reason has a row of its own: after the key it was the
			// first thing a narrow panel cut off.
			segs = append(segs, setview.Seg{Text: "refused", Role: theme.LintError})
			rows = append(rows, setview.Row{What: what, Segs: segs},
				setview.Row{What: what, Segs: []setview.Seg{{Text: strings.Repeat(" ", entryW+3) + kr.Err, Role: theme.LintError}}})
			continue
		}
		rows = append(rows, setview.Row{What: fmt.Sprintf("[keys] %s: %s is now %s (it was %s)", kr.Entry, kr.Label, keys(kr.Now), keys(kr.Was)),
			Segs: []setview.Seg{cell("   "+kr.Entry, entryW+3, theme.Text), cell(kr.Label, labelW, theme.Text),
				{Text: keys(kr.Was), Role: theme.Dim}, {Text: " → ", Role: theme.Dim}, {Text: keys(kr.Now), Role: theme.StatusKey}}})
	}
	if len(a.remaps) == 0 {
		note("every key is the built-in one", theme.Dim)
	}
	note(`to change one, write the command and its key under [keys]:  "cart.toggle" = "f2"`, theme.Dim)
	note("staticbench keys list prints every command's name and keys; the file is read when the app starts", theme.Dim)
	return rows
}

// expandDir is dir with ~ expanded, made absolute and cleaned.
func expandDir(dir string) (string, error) {
	if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, rest)
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}
