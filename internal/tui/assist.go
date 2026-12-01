package tui

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/llm"
	"staticbench/internal/llm/assist"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/tui/views"
	agentview "staticbench/internal/tui/views/agent"
	libview "staticbench/internal/tui/views/library"
	wizview "staticbench/internal/tui/views/wizard"
	"staticbench/internal/wizard"
)

// Help writing rules, recipes and plugins. q h asks for help with the rule in
// the Wizard or the Library's drawer (or for rules for what is under the
// cursor elsewhere), q d for recipes that decode what is under the
// cursor, q n / q V / q X for a plugin (a parser, a view, a transform).
// Each is a thread of the Agent page whose task is the help prompt.
//
// What the agent drafts is checked by assist.Verifier in the turn's job:
// a drafted rule is compiled against the prelude and scanned over this
// sample and the other open ones, a recipe is run in memory, a plugin's
// files are written under plugins/_drafts/<name>/ and read back. The card
// shows what each check found. A drafted rule opens as a new rule tab
// (a draft: q w, [open as draft]); a recipe opens in the recipe editor
// unapplied; a plugin draft is installed (moved into plugins/, off) by
// q i or [install draft]. Nothing is built, started or switched on.

const askHelpField = "agent:help"

func assistCommands() []Command {
	return []Command{
		{
			ID: "agent.help", Title: "Ask the LLM for help writing a rule, a recipe or a plugin",
			Bindings: []Binding{
				{Keys: []string{"q h"}, Args: Args{Name: "rule"}, Short: "Rule help", Title: "Ask the LLM for help with this rule (Wizard, Library drawer), or for a rule for what is under the cursor"},
				{Keys: []string{"q d"}, Args: Args{Name: "recipe"}, Short: "Recipe help", Title: "Ask the LLM for a recipe that decodes what is under the cursor (opened unapplied)"},
				{Keys: []string{"q n"}, Args: Args{Name: "plugin:engine"}, Short: "Draft a parser", Title: "LLM help: draft an engine (a parser) for what is under the cursor…"},
				{Keys: []string{"q V"}, Args: Args{Name: "plugin:view"}, Short: "Draft a view plugin", Title: "LLM help: draft a view (a tab of Analysis) for what is under the cursor…"},
				{Keys: []string{"q X"}, Args: Args{Name: "plugin:transform"}, Short: "Draft a transform plugin", Title: "LLM help: draft a transform (a recipe step) for what is under the cursor…"},
			},
			Run: (*App).cmdAgentHelp,
		},
		{
			ID: "agent.install", Title: "Agent: install the plugin draft under the cursor (moved into plugins/, off)",
			Bindings: []Binding{{Keys: []string{"q i"}, Short: "Install plugin draft"}},
			Run:      (*App).cmdAgentInstall,
		},
	}
}

// helpWords are what the Agent page calls each help task.
var helpWords = map[string]string{llm.PromptRuleHelp: "rule help", llm.PromptRecipeHelp: "recipe help", llm.PromptPluginHelp: "plugin help"}

func (a *App) cmdAgentHelp(args Args) tea.Cmd {
	help, kind, _ := strings.Cut(args.Name, ":")
	task, ok := llm.HelpTasks[help]
	if !ok {
		return nil
	}
	if a.agentOff() != "" {
		a.status = a.agentOff()
		return nil
	}
	// The rule in the Wizard or the Library's drawer.
	if task == llm.PromptRuleHelp {
		if w, ok := a.ruleHere(args); ok {
			if a.buf == nil {
				// The agent's threads are a sample tab's (its Agent
				// page), and a rule opens no tab.
				a.status = "rule help is asked on a sample's Agent page: open a sample (o), then q h on the rule"
				return nil
			}
			return a.askHelp(w, "")
		}
	}
	t := a.sampleTab
	switch {
	case t.buf == nil || t.scratch:
		if task == llm.PromptRuleHelp {
			a.status = "q h asks about the rule in the Wizard or the Library's drawer, or about what is under the cursor of a sample"
		} else {
			a.status = "no sample open"
		}
		return nil
	case a.provisional || t.ev == nil:
		a.status = "hashing… the agent waits for the sha256"
		return nil
	}
	w, ok := a.askTarget(args)
	if !ok {
		return nil
	}
	w.task, w.pluginKind = task, kind
	w.label = helpWords[task] + ": " + w.label
	if task == llm.PromptPluginHelp {
		w.label = fmt.Sprintf("%s (%s): %s", helpWords[task], kind, strings.TrimPrefix(w.label, helpWords[task]+": "))
		a.askAt = &w
		a.openWizEdit(askHelpField, "what the "+kind+" plugin should do (Enter with nothing: the agent decides)", "")
		a.status = "say what the plugin is for · Enter asks · Esc cancels"
		return nil
	}
	return a.askHelp(w, "")
}

// askHelp asks a help thread's first turn on the active tab.
func (a *App) askHelp(w askWhere, question string) tea.Cmd {
	t := a.sampleTab
	if t.ask.run != nil || t.ask.prep {
		a.status = "a turn is running: q x stops it"
		return nil
	}
	return a.askNew(w, question)
}

// ruleHere is the rule of the Wizard or the Library's drawer, when the
// target panel shows one.
func (a *App) ruleHere(args Args) (askWhere, bool) {
	switch a.panels[a.target(args)].view().(type) {
	case *wizview.View:
		w := &a.wizTab().wiz
		if w.draft == nil {
			return askWhere{}, false
		}
		text := w.r.Text
		if w.ed != nil {
			text = w.ed.Value()
		}
		if strings.TrimSpace(text) == "" {
			return askWhere{}, false
		}
		return askWhere{kind: llm.SubjectRule, task: llm.PromptRuleHelp, rule: text, lint: lintText(w.lint), lastTest: testText(w.report),
			label: "rule help: " + cmpOr(w.r.Name, "the wizard's rule")}, true
	case *libview.View:
		dr := &a.lib.dr
		if dr.ed == nil || strings.TrimSpace(dr.ed.Value()) == "" {
			return askWhere{}, false
		}
		lint := ""
		if dr.lintKey == dr.ed.Value() {
			lint = lintText(dr.lint)
		}
		return askWhere{kind: llm.SubjectRule, task: llm.PromptRuleHelp, rule: dr.ed.Value(), lint: lint, label: "rule help: " + dr.rule}, true
	}
	return askWhere{}, false
}

// lintText is a lint as the packet carries it.
func lintText(l wizard.LintResult) string {
	var b strings.Builder
	if l.Compiles {
		b.WriteString("compiles\n")
	}
	for _, f := range l.Findings {
		sev := "warning"
		if f.Sev == wizard.SevError {
			sev = "error"
		}
		fmt.Fprintf(&b, "%s: %s\n", sev, f.String())
	}
	return b.String()
}

// testText is the wizard's last test as the packet carries it.
func testText(r *ruletest.Report) string {
	if r == nil {
		return ""
	}
	js, err := json.Marshal(struct {
		Stage ruletest.Stage         `json:"stage"`
		Pass  bool                   `json:"pass"`
		Rules []*ruletest.RuleReport `json:"rules"`
		Notes []string               `json:"notes,omitempty"`
	}{r.Stage, r.Pass(), r.Rules, r.Notes})
	if err != nil {
		return ""
	}
	if len(js) > 4096 {
		js = append(js[:4096], "…"...)
	}
	return string(js)
}

// verifierFor checks what a turn of t drafts: rules against the prelude
// (the wizard's, else the home's, read in the job), tested on t's sample
// and the other open samples; plugin drafts under plugins/_drafts.
func (a *App) verifierFor(t *sampleTab) *assist.Verifier {
	v := &assist.Verifier{}
	if t.wiz.setup != nil {
		v.Prelude = t.wiz.setup.Prelude
	}
	h := a.set.opts.Home
	if v.Prelude == "" && h.Rulesets != "" {
		v.PreludePath = filepath.Join(h.Rulesets, rulesets.ProdName, rulesets.PreludeRel)
	}
	if h.Plugins != "" {
		v.Drafts = filepath.Join(h.Plugins, assist.DraftsDir)
	}
	add := func(o *sampleTab, name string) {
		if o.buf != nil && !o.scratch && !o.provisional && len(v.Targets) < assist.MaxTargets {
			v.Targets = append(v.Targets, assist.Target{Name: name, Data: o.buf.Data})
		}
	}
	add(t, "this sample")
	for _, o := range a.samples {
		if o != t {
			add(o, tabFileName(o))
		}
	}
	return v
}

func tabFileName(t *sampleTab) string {
	if t.path != "" {
		return filepath.Base(t.path)
	}
	return shortSHA(t.buf.ID.String())
}

// --- plugin drafts ---

type (
	askDraftsMsg    struct{ list []assist.Draft }
	askInstalledMsg struct {
		name, dir string
		err       error
	}
)

func (a *App) draftsDir() string {
	if p := a.set.opts.Home.Plugins; p != "" {
		return filepath.Join(p, assist.DraftsDir)
	}
	return ""
}

// loadDrafts reads plugins/_drafts in a job.
func (a *App) loadDrafts() tea.Cmd {
	dir := a.draftsDir()
	if dir == "" {
		return nil
	}
	return func() tea.Msg { return askDraftsMsg{list: assist.Drafts(dir)} }
}

func (a *App) applyDrafts(m askDraftsMsg) {
	a.agent.drafts = m.list
	a.agent.keptVer++ // the page is drawn again
}

func (a *App) cmdAgentInstall(args Args) tea.Cmd {
	if v, ok := a.panels[a.target(args)].view().(*agentview.View); ok {
		act := v.CursorAct()
		if args.Point {
			act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
		}
		if name, ok := strings.CutPrefix(act, "install:"); ok {
			return a.installDraft(name)
		}
	}
	// Else the shown thread's latest plugin draft.
	if th := a.curThread(); th != nil {
		if ans := th.th.Latest(); ans != nil && len(ans.DraftedPlugins) > 0 {
			return a.installDraft(ans.DraftedPlugins[0].Name)
		}
	}
	a.status = "no plugin draft here: q n asks the agent to draft a parser"
	return nil
}

// draftWarning is said wherever a draft is installed: the agent wrote it
// with the sample's text in its context.
const draftWarning = "written by the agent from sample text, review before enabling"

// installDraft moves the draft into plugins/ in a job. It is listed in
// Settings, off: a name switched on in ui.toml is switched off first.
func (a *App) installDraft(name string) tea.Cmd {
	drafts, plugins := a.draftsDir(), a.set.opts.Home.Plugins
	if drafts == "" {
		a.status = "no staticbench home: there are no plugin drafts"
		return nil
	}
	if slices.Contains(a.set.ui.Plugins, name) {
		a.set.ui.Plugins = slices.DeleteFunc(a.set.ui.Plugins, func(n string) bool { return n == name })
		delete(a.set.plug, name)
		a.saveUI()
		// Off in the running plugin sets too, before the draft takes the
		// folder: a set would start the old manifest's entry, which the
		// draft's program becomes once it is built.
		a.syncTransforms()
		a.syncEngines()
		a.syncViews()
	}
	a.status = "installing " + name + "…"
	return func() tea.Msg {
		dir, err := assist.Install(drafts, plugins, name)
		return askInstalledMsg{name: name, dir: dir, err: err}
	}
}

func (a *App) applyInstalled(m askInstalledMsg) tea.Cmd {
	if m.err != nil {
		a.status = "install " + m.name + ": " + m.err.Error()
	} else {
		a.status = fmt.Sprintf("installed %s, off: %s; build it (go build in %s), then switch it on in Settings (,), PLUGINS", m.name, draftWarning, tilde(m.dir))
		a.loadSettings()
	}
	return a.loadDrafts()
}

// helpMenu is what follows "Ask the LLM a question…" in every menu that
// has it: the help tasks over the same thing. A view or transform plugin
// is drafted from the Agent page's menu, the keys and the palette, so the
// object menus stay short.
var helpMenu = []menuSpec{
	{Title: "Ask the LLM for a rule for this", Command: "agent.help", Args: Args{Name: "rule"}, Key: "q h"},
	{Title: "Ask the LLM for a recipe to decode this", Command: "agent.help", Args: Args{Name: "recipe"}, Key: "q d"},
	{Title: "Ask the LLM to draft a parser for this…", Command: "agent.help", Args: Args{Name: "plugin:engine"}, Key: "q n"},
}

// ruleHelpItem is rule help in the Wizard's and the Library's menus.
var ruleHelpItem = menuSpec{Title: "Ask the LLM for help with this rule", Command: "agent.help", Args: Args{Name: "rule"}, Key: "q h"}

func init() {
	for obj, items := range menuTable {
		for i, it := range items {
			if it.Command == "agent.ask" && it.Args.Name == "question" {
				menuTable[obj] = slices.Insert(slices.Clone(items), i+1, helpMenu...)
				break
			}
		}
	}
	for _, obj := range []views.Object{views.ObjWizRule, views.ObjWizMeta, views.ObjLibEntry} {
		menuTable[obj] = append(menuTable[obj], ruleHelpItem)
	}
	menuTable[views.ObjAgent] = append(menuTable[views.ObjAgent],
		menuSpec{Title: "Install the plugin draft (into plugins/, off)", Command: "agent.install", Key: "q i"},
		menuSpec{Title: "Ask the LLM to draft a view plugin…", Command: "agent.help", Args: Args{Name: "plugin:view"}, Key: "q V"},
		menuSpec{Title: "Ask the LLM to draft a transform plugin…", Command: "agent.help", Args: Args{Name: "plugin:transform"}, Key: "q X"},
	)
}

// assistGloss explains the words the help answers draw on the Agent page
// (TestAssistAgent draws each one; TestAgentGlossary leaves them to it).
var assistGloss = []gloss{
	{"Agent", []string{"rule help"}, "A thread asking the agent to write rules (q h): about the rule in the Wizard or the Library's drawer, or for what was under the cursor. Its answers carry drafted rules that staticbench compiles and tests."},
	{"Agent", []string{"recipe help"}, "A thread asking the agent for recipes that decode the bytes (q d). Staticbench runs each proposal in memory and says what it made; none is applied."},
	{"Agent", []string{"plugin help"}, "A thread asking the agent to write a plugin (q n a parser, q V a view, q X a transform). It is given the scaffold and docs/PLUGINS.md; its files are written under plugins/_drafts and never built or started by staticbench."},
	{"Agent", []string{"drafted rule"}, "A whole rule the agent wrote. Staticbench compiled it against your prelude and scanned this sample and the other open ones with it; the ✓ or ✗ lines under it say what it found. [open as draft] opens it in a rule tab, where T tests it over the corpora."},
	{"Agent", []string{"open as draft"}, "Opens the drafted rule in a new rule tab (q w): a draft, not published. S saves it, T tests it over the corpora, P publishes it."},
	{"Agent", []string{"✓ checked"}, "Staticbench checked this and it holds: a rule compiled (and the lines say what it matched), a recipe ran, a plugin draft was written and read back."},
	{"Agent", []string{"✗ checked"}, "Staticbench checked this and something is wrong: the lines say what. The agent was sent the problem once to correct; this is what it answered after that."},
	{"Agent", []string{"plugin draft"}, "A plugin the agent wrote, with the sample's text in its context, saved under plugins/_drafts/<name>/ in your staticbench home: review it before enabling. It is not listed in Settings and is never built or started by staticbench. Read it, build it, and [install draft] moves it into plugins/, off."},
	{"Agent", []string{"install draft"}, "Moves the draft's folder into plugins/ (q i). It was written by the agent from sample text: review it before enabling. It is then listed in Settings, switched off: build it (go build in its folder), check it (staticbench plugin check <name> --run), and switch it on yourself."},
	{"Agent", []string{"PLUGIN DRAFTS"}, "The plugins the agent drafted that are not installed yet: the folders in plugins/_drafts. Staticbench never builds or starts them."},
	{"Agent", []string{"engine", "view", "transform"}, "The plugin's kind: an engine reads a file and adds evidence (a parser), a view draws a tab of Analysis, a transform is a recipe step."},
	{"Agent", []string{homeMark}, "Your staticbench home (STATICBENCH_HOME, ~/.staticbench by default): a plugin draft is written in its plugins/_drafts folder."},
	{"Agent", []string{"files"}, "How many files the plugin draft has (plugin.toml, main.go, go.mod and any more)."},
}

func init() { glossary = append(glossary, assistGloss...) }

// isAssistGloss says whether g is one of assistGloss's.
func isAssistGloss(g gloss) bool {
	for _, x := range assistGloss {
		if x.scope == g.scope && slices.Equal(x.terms, g.terms) {
			return true
		}
	}
	return false
}
