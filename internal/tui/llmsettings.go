package tui

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/fsutil"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
	setview "staticbench/internal/tui/views/settings"
)

// Settings → LLM. Under AGENT's CLI rows: the model,
// the timeout, the budget and llm_confirm, each kept in ui.toml over
// config.toml's [llm] (which the app never writes); [reset] drops the
// ui.toml value. Then PROMPTS: the fixed core (read only; Enter shows its
// lines) and each prompt, built-in or changed. The prompt under the
// cursor is shown in a drawer at the bottom of the page, typed into where
// it is drawn (ruletext, as the Library's drawer); save writes
// prompts/<name>.md, reset to built-in removes it. Each ask loads the
// prompts again (startTurn), and a prompt's text is in the replay cache
// key, so an edited prompt is used by the next ask and never answered
// from an entry made with the old text. Files are written in jobs.

func llmCommands() []Command {
	return []Command{
		{
			ID: "settings.llm", Title: "Agent: set the model, the timeout or the budget, or when an ask waits for Send (kept in ui.toml)",
			Bindings: []Binding{
				{Keys: []string{"q m"}, Args: Args{Name: "model"}, Title: "Agent: set the model the CLI is asked for…", Short: "Agent model…"},
				{Keys: []string{"q t"}, Args: Args{Name: "timeout"}, Title: "Agent: set the timeout of one run…", Short: "Agent timeout…"},
				{Keys: []string{"q b"}, Args: Args{Name: "budget"}, Title: "Agent: set the budget of one turn, in dollars…", Short: "Agent budget…"},
				{Keys: []string{"q y"}, Args: Args{Name: "confirm"}, Title: "Agent: when an ask waits for Send (first, always, never)", Short: "When to confirm"},
			},
			Run: (*App).cmdSettingsLLM, Keep: true,
		},
		{
			ID: "settings.prompt", Title: "Agent prompts: type in, save or reset the prompt under the cursor in Settings",
			Bindings: []Binding{
				{Keys: []string{"q e"}, Args: Args{Name: "edit"}, Title: "Agent prompts: type in the prompt under the cursor", Short: "Type in the prompt"},
				{Keys: []string{"q v"}, Args: Args{Name: "save"}, Title: "Agent prompts: save the prompt (the next ask uses it)", Short: "Save the prompt"},
				{Keys: []string{"q z"}, Args: Args{Name: "reset"}, Title: "Agent prompts: reset the prompt to the built-in", Short: "Reset to built-in"},
				{Keys: []string{"q o"}, Args: Args{Name: "core"}, Title: "Agent prompts: show or hide the fixed core (read only)", Short: "Show the fixed core"},
			},
			Run: (*App).cmdSettingsPrompt, Keep: true,
		},
	}
}

// The one-line editor's fields for the agent's values.
const (
	llmModelField   = "settings:llm.model"
	llmTimeoutField = "settings:llm.timeout"
	llmBudgetField  = "settings:llm.budget"
)

// confirmModes are llm_confirm's values in the order Enter steps them.
var confirmModes = []string{"first", "always", "never"}

type (
	// promptsMsg is the prompts as read again after a save or a reset.
	promptsMsg struct {
		Prompts []llm.Prompt
		Errs    []string
		Name    string // the prompt saved or reset
		Note    string
		Err     error
		Reset   bool
	}
)

// loadPrompts reads the prompts, the built-ins with the analyst's copies
// over them. It reads files: call it in a job.
func loadPrompts(dir string) ([]llm.Prompt, []string) {
	ps, errs := llm.LoadPrompts(dir)
	var out []string
	for _, e := range errs {
		out = append(out, e.Error())
	}
	return ps.List(), out
}

func (a *App) applyPrompts(prompts []llm.Prompt, errs []string) {
	s := &a.set
	s.prompts, s.promptErrs = prompts, errs
	for _, p := range prompts {
		if ed := s.eds[p.Name]; ed != nil && !ed.Dirty() && ed.Value() != p.Text {
			ed.Set(p.Text)
		}
	}
	s.ver++
}

// llmValueRows are the model, timeout, budget and confirm rows of AGENT.
func (a *App) llmValueRows() []setview.Row {
	s := &a.set
	cur, _ := agentcli.FromSettings(s.opts.LLM, config.UI{Agent: "claude", LLMModel: s.ui.LLMModel, LLMTimeoutS: s.ui.LLMTimeoutS, LLMMaxCostUSD: s.ui.LLMMaxCostUSD})
	inUse := s.agentInUse()
	var rows []setview.Row
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(clipCell(text, w-1), w), Role: role}
	}
	from := func(set bool, unset string) setview.Seg {
		if set {
			return setview.Seg{Text: "ui.toml", Role: theme.Uncommon}
		}
		return setview.Seg{Text: unset, Role: theme.Dim}
	}
	reset := func(set bool, name string) []setview.Seg {
		if !set {
			return nil
		}
		return []setview.Seg{{Text: "[reset]", Role: theme.Button, Act: "llmreset:" + name}}
	}
	row := func(name, label, value, what string, set bool, extra ...setview.Seg) {
		unset := "config.toml"
		if name == "confirm" {
			unset = "the default"
		}
		segs := append([]setview.Seg{cell("   "+label, 11, theme.Text), cell(value, 30, theme.TitleFocus), from(set, unset)}, extra...)
		rows = append(rows, setview.Row{Act: "llm:" + name, What: what, Segs: segs, Right: reset(set, name)})
	}
	rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   value", 11, theme.Dim), cell("for the CLI in use", 30, theme.Dim), {Text: "from", Role: theme.Dim}}})

	model := cur.Model
	if model == "" {
		model = "the CLI's own"
	}
	row("model", "model", model, "the model the CLI is asked for · Enter types another (empty: config.toml's)", s.ui.LLMModel != nil)
	row("timeout", "timeout", cur.Timeout.String(), "how long one run may take before it is stopped · Enter types another (seconds, or 90s, 5m)", s.ui.LLMTimeoutS != nil,
		setview.Seg{Text: "  plugin help " + llm.TurnTimeout(llm.PromptPluginHelp, cur.Timeout).String(), Role: theme.Dim})
	budget, extra := fmt.Sprintf("$%.2f a turn", cur.MaxCostUSD), []setview.Seg(nil)
	if cur.MaxCostUSD == 0 {
		budget = "none"
	}
	if inUse == agentcli.Codex || inUse == agentcli.Antigravity {
		extra = append(extra, setview.Seg{Text: "  not held by " + inUse, Role: theme.LintWarning})
	} else if cur.MaxCostUSD > 0 {
		extra = append(extra, setview.Seg{Text: fmt.Sprintf("  plugin help $%.2f", llm.TurnBudget(llm.PromptPluginHelp, cur.MaxCostUSD)), Role: theme.Dim})
	}
	row("budget", "budget", budget, "the most one turn may cost, held by the CLI · Enter types another (dollars; 0 is none)", s.ui.LLMMaxCostUSD != nil, extra...)
	mode := cmpOr(s.ui.LLMConfirm, "first")
	confirm := map[string]string{"first": "first send of a session", "always": "every send", "never": "never"}[mode]
	if confirm == "" {
		confirm = mode
	}
	row("confirm", "confirm", confirm, "when an ask shows what goes out and waits for Send · Enter steps first, always, never", s.ui.LLMConfirm != "")
	return rows
}

// promptRows is the PROMPTS section.
func (a *App) promptRows() []setview.Row {
	s := &a.set
	dir := "prompts/ in the staticbench home"
	if d := s.opts.Home.Prompts; d != "" {
		dir = tilde(d)
	}
	rows := []setview.Row{{Segs: []setview.Seg{{Text: "PROMPTS", Role: theme.Title},
		{Text: "  what the agent is told before the question · a changed one is a file in " + dir, Role: theme.Dim}}}}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(clipCell(text, w-1), w), Role: role}
	}
	note := func(text string, role theme.Role) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + text, Role: role}}})
	}
	rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   prompt", 16, theme.Dim), cell("text", 10, theme.Dim), cell("lines", 7, theme.Dim), {Text: "used for", Role: theme.Dim}}})
	core := llm.CoreNoTools()
	coreLines := strings.Count(strings.TrimRight(core, "\n"), "\n") + 1
	show := "Enter shows it"
	if s.coreOpen {
		show = "Enter hides it"
	}
	rows = append(rows, setview.Row{Act: "core", What: "the fixed core: the fence rules, the no-tools contract and the answer schema · read only · " + show,
		Segs: []setview.Seg{cell("   fixed core", 16, theme.Text), cell("read only", 10, theme.LintWarning), cell(strconv.Itoa(coreLines), 7, theme.Text), {Text: "first, before every prompt: the fences, no tools, the answer · " + show, Role: theme.Dim}}})
	if s.coreOpen {
		for _, l := range strings.Split(strings.TrimRight(core, "\n"), "\n") {
			rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "      │ ", Role: theme.Dim}, {Text: l, Role: theme.Dim}}})
		}
	}
	if len(s.prompts) == 0 {
		note("reading the prompts…", theme.Dim)
	}
	for _, p := range s.prompts {
		state, role := "built-in", theme.Dim
		if p.Changed {
			state, role = "changed", theme.Uncommon
		}
		name := p.Name
		if ed := s.eds[p.Name]; ed != nil && ed.Dirty() {
			name += " *"
		}
		lines := strings.Count(strings.TrimRight(p.Text, "\n"), "\n") + 1
		what := "prompt " + p.Name + " (" + state + ") · shown in the drawer below · Enter types in it"
		var right []setview.Seg
		if p.Changed {
			right = []setview.Seg{{Text: "[reset]", Role: theme.Button, Act: "promptreset:" + p.Name}}
		}
		rows = append(rows, setview.Row{Act: "prompt:" + p.Name, What: what, Right: right,
			Segs: []setview.Seg{cell("   "+name, 16, theme.Text), cell(state, 10, role), cell(strconv.Itoa(lines), 7, theme.Text), {Text: promptUse[p.Name], Role: theme.Dim}}})
	}
	for _, e := range s.promptErrs {
		note(e, theme.LintWarning)
	}
	note("the core, then the persona, then the task's prompt; an edited prompt is used by the next ask and never answered from the replay cache", theme.Dim)
	return rows
}

// promptUse says what each prompt is for.
var promptUse = map[string]string{
	llm.PromptPersona:    "every ask: who the agent is and how it answers",
	llm.PromptBytes:      "an ask about bytes",
	llm.PromptString:     "an ask about a string",
	llm.PromptBlob:       "an ask about a blob (a structure, or bytes over 4 KiB)",
	llm.PromptFunction:   "an ask about a function",
	llm.PromptChallenge:  "a challenge of a hypothesis",
	llm.PromptFollowUp:   "a follow-up question",
	llm.PromptRuleHelp:   "help writing a rule",
	llm.PromptRecipeHelp: "help writing a recipe",
	llm.PromptPluginHelp: "help writing a plugin",
}

// promptOf is the prompt as last read.
func (s *settingsState) promptOf(name string) (llm.Prompt, bool) {
	for _, p := range s.prompts {
		if p.Name == name {
			return p, true
		}
	}
	return llm.Prompt{}, false
}

// promptEditor is the prompt's editor, made on first use from its text.
func (s *settingsState) promptEditor(name string) *ruletext.Editor {
	if ed := s.eds[name]; ed != nil {
		return ed
	}
	p, ok := s.promptOf(name)
	if !ok {
		return nil
	}
	if s.eds == nil {
		s.eds = map[string]*ruletext.Editor{}
	}
	ed := ruletext.New(p.Text)
	s.eds[name] = ed
	return ed
}

// promptDrawer is the drawer for the Settings row act: a prompt's.
func (a *App) promptDrawer(act string) *setview.Drawer {
	name, ok := strings.CutPrefix(act, "prompt:")
	if !ok {
		return nil
	}
	s := &a.set
	p, ok := s.promptOf(name)
	ed := s.promptEditor(name)
	if !ok || ed == nil {
		return nil
	}
	editing := a.textEdit != nil && a.textEdit.prompt == name
	btn := func(label, act string) setview.Seg {
		return setview.Seg{Text: "[" + label + "]", Role: theme.Button, Act: act}
	}
	sp := setview.Seg{Text: " "}
	head := []setview.Seg{{Text: "PROMPT ", Role: theme.Title}, {Text: name, Role: theme.TitleFocus}}
	if p.Changed {
		head = append(head, setview.Seg{Text: " · changed", Role: theme.Uncommon})
	} else {
		head = append(head, setview.Seg{Text: " · built-in", Role: theme.Dim})
	}
	head = append(head, setview.Seg{Text: "   "})
	dirty := ed.Dirty()
	switch {
	case s.promptBusy != "":
	case editing:
		head = append(head, btn("ctrl+s save", "promptsave:"+name), sp, btn("esc done typing", "promptdone:"+name))
	default:
		head = append(head, btn("type", "promptedit:"+name))
		if dirty {
			head = append(head, sp, btn("save", "promptsave:"+name))
		}
		if p.Changed || dirty {
			head = append(head, sp, btn("reset to built-in", "promptreset:"+name))
		}
	}
	st := []setview.Seg{{Text: " after the fixed core (read only, above)", Role: theme.Dim}}
	if name != llm.PromptPersona {
		st[0].Text += " and the persona"
	}
	switch {
	case s.promptBusy != "":
		st = append(st, setview.Seg{Text: " · " + s.promptBusy, Role: theme.Uncommon})
	case dirty:
		st = append(st, setview.Seg{Text: " · not saved", Role: theme.LintWarning})
	case s.promptNote != "" && s.promptNoteFor == name:
		role := theme.Dim
		if s.promptNoteBad {
			role = theme.LintError
		}
		st = append(st, setview.Seg{Text: " · " + s.promptNote, Role: role})
	default:
		st = append(st, setview.Seg{Text: " · the next ask uses it", Role: theme.Dim})
	}
	if p.Changed {
		st = append(st, setview.Seg{Text: " · " + tilde(p.Path), Role: theme.Dim})
	}
	return &setview.Drawer{Head: head, Ed: ed, Editing: editing, TextAct: "promptedit:" + name, Status: st}
}

// --- actions ---

// llmAct runs a Settings action of this file; false when act is not one.
func (a *App) llmAct(kind, name string, at *views.Point) (tea.Cmd, bool) {
	switch kind {
	case "llm":
		a.llmEdit(name)
	case "llmreset":
		a.llmReset(name)
	case "core":
		a.set.coreOpen = !a.set.coreOpen
		a.set.ver++
		a.status = "the fixed core is shown, read only: it cannot be edited"
		if !a.set.coreOpen {
			a.status = "the fixed core is hidden"
		}
	case "prompt", "promptedit":
		a.promptEdit(name, at)
	case "promptdone":
		a.endTextEdit()
		a.status = "prompt text kept · q v saves it"
	case "promptsave":
		return a.promptSave(name), true
	case "promptreset":
		return a.promptReset(name), true
	default:
		return nil, false
	}
	return nil, true
}

// llmEdit opens the one-line editor on a value; confirm is stepped.
func (a *App) llmEdit(name string) {
	s := &a.set
	cur, _ := agentcli.FromSettings(s.opts.LLM, config.UI{Agent: "claude", LLMModel: s.ui.LLMModel, LLMTimeoutS: s.ui.LLMTimeoutS, LLMMaxCostUSD: s.ui.LLMMaxCostUSD})
	switch name {
	case "model":
		a.openWizEdit(llmModelField, "the model the agent CLI is asked for (empty: config.toml's)", cur.Model)
	case "timeout":
		a.openWizEdit(llmTimeoutField, "one run's timeout: seconds, or 90s, 5m (empty: config.toml's)", strconv.Itoa(int(cur.Timeout/time.Second)))
	case "budget":
		a.openWizEdit(llmBudgetField, "the most one turn may cost, in dollars; 0 is none (empty: config.toml's)", strconv.FormatFloat(cur.MaxCostUSD, 'f', -1, 64))
	case "confirm":
		i := 0
		for j, m := range confirmModes {
			if m == cmpOr(s.ui.LLMConfirm, "first") {
				i = j
			}
		}
		next := confirmModes[(i+1)%len(confirmModes)]
		s.ui.LLMConfirm = next
		if next == "first" {
			s.ui.LLMConfirm = "" // the default
		}
		a.status = map[string]string{
			"first":  "llm_confirm first: the first send of a session waits for Send",
			"always": "llm_confirm always: every send waits for Send",
			"never":  "llm_confirm never: an ask is sent at once",
		}[next]
		a.saveUI()
		return
	default:
		a.status = "no agent value " + name
		return
	}
	a.status = "type the value · Enter keeps it in ui.toml · Esc cancels"
}

// applyLLMEdit takes a value typed in the one-line editor; false when
// the field is not one of these.
func (a *App) applyLLMEdit(field, value string) bool {
	s := &a.set
	v := strings.TrimSpace(value)
	switch field {
	case llmModelField:
		if v == "" {
			s.ui.LLMModel = nil
			a.status = "model: config.toml's again"
		} else {
			s.ui.LLMModel = &v
			a.status = "the agent asks for the model " + v + " from now on"
		}
	case llmTimeoutField:
		if v == "" {
			s.ui.LLMTimeoutS = nil
			a.status = "timeout: config.toml's again"
			break
		}
		n, err := parseSeconds(v)
		if err != nil {
			a.status = "timeout not changed: " + err.Error()
			return true
		}
		s.ui.LLMTimeoutS = &n
		a.status = fmt.Sprintf("one run may take %s from now on", time.Duration(n)*time.Second)
	case llmBudgetField:
		if v == "" {
			s.ui.LLMMaxCostUSD = nil
			a.status = "budget: config.toml's again"
			break
		}
		f, err := strconv.ParseFloat(strings.TrimPrefix(v, "$"), 64)
		if err != nil || f < 0 || f > 1000 {
			a.status = "budget not changed: type dollars, 0 or more (0 is none)"
			return true
		}
		s.ui.LLMMaxCostUSD = &f
		a.status = fmt.Sprintf("one turn may cost at most $%.2f from now on", f)
		if f == 0 {
			a.status = "no budget: a turn is not stopped for what it costs"
		}
	default:
		return false
	}
	a.saveUI()
	return true
}

// parseSeconds reads "300", "300s" or "5m" as whole seconds, 1 to 86400.
func parseSeconds(v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil {
		d, derr := time.ParseDuration(v)
		if derr != nil {
			return 0, errors.New("type seconds, or a duration such as 90s or 5m")
		}
		n = int(d / time.Second)
	}
	if n < 1 || n > 86400 {
		return 0, errors.New("between 1 second and 24 hours")
	}
	return n, nil
}

// llmReset drops a ui.toml value: config.toml's is used again.
func (a *App) llmReset(name string) {
	s := &a.set
	switch name {
	case "model":
		s.ui.LLMModel = nil
	case "timeout":
		s.ui.LLMTimeoutS = nil
	case "budget":
		s.ui.LLMMaxCostUSD = nil
	case "confirm":
		s.ui.LLMConfirm = ""
	default:
		return
	}
	a.status = name + ": config.toml's again (removed from ui.toml)"
	if name == "confirm" {
		a.status = "llm_confirm: first, the default (removed from ui.toml)"
	}
	a.saveUI()
}

// cmdSettingsLLM is settings.llm (q m, q t, q b, q y): the value is
// typed, or confirm stepped, wherever the focus is.
func (a *App) cmdSettingsLLM(args Args) tea.Cmd {
	a.llmEdit(args.Name)
	return nil
}

// cursorPrompt is the prompt under the Settings cursor.
func (a *App) cursorPrompt(args Args) (*setview.View, string, bool) {
	v, ok := a.panels[a.target(args)].view().(*setview.View)
	if !ok {
		a.status = "the prompts are in Settings (,): put the cursor on one under PROMPTS"
		return nil, "", false
	}
	name, ok := strings.CutPrefix(v.CursorAct(), "prompt:")
	if !ok {
		a.status = "put the cursor on a prompt under PROMPTS"
		return v, "", false
	}
	return v, name, true
}

// cmdSettingsPrompt is settings.prompt (q e, q v, q z, q o).
func (a *App) cmdSettingsPrompt(args Args) tea.Cmd {
	if args.Name == "core" {
		if !a.showSettings() {
			a.status = "no panel to show the settings in"
			return nil
		}
		v, _ := a.panels[PanelCenter].view().(*setview.View)
		a.focus = PanelCenter
		a.set.coreOpen = !a.set.coreOpen
		a.set.ver++
		if v != nil {
			v.Select("core")
		}
		a.status = "the fixed core is shown under PROMPTS, read only"
		if !a.set.coreOpen {
			a.status = "the fixed core is hidden"
		}
		return nil
	}
	name := ""
	if te := a.textEdit; te != nil && te.prompt != "" {
		name = te.prompt
	} else {
		_, n, ok := a.cursorPrompt(args)
		if !ok {
			return nil
		}
		name = n
	}
	switch args.Name {
	case "edit":
		a.promptEdit(name, nil)
	case "save":
		return a.promptSave(name)
	case "reset":
		return a.promptReset(name)
	}
	return nil
}

// promptEdit starts typing in the drawer's prompt, at a point of the
// view when the mouse chose the place.
func (a *App) promptEdit(name string, at *views.Point) {
	panel := a.focus
	v, ok := a.panels[panel].view().(*setview.View)
	if !ok {
		panel = PanelCenter
		if v, ok = a.panels[panel].view().(*setview.View); !ok {
			a.status = "the prompts are in Settings (,)"
			return
		}
	}
	if !v.Select("prompt:" + name) {
		a.status = "no prompt " + name
		return
	}
	ed := a.set.promptEditor(name)
	if ed == nil {
		a.status = "the prompts are still being read"
		return
	}
	if v.DrawerRows() == 0 {
		a.set.ver++ // drawn with the next frame
	}
	if at != nil && v.InDrawerText(*at) {
		ed.Click(v.DrawerText(*at))
	}
	a.keys.Reset()
	a.menu, a.palette, a.wizEdit = nil, nil, nil
	a.textEdit = &textEdit{panel: panel, ed: ed, prompt: name, ver: ed.Ver()}
	a.focus = panel
	a.set.ver++
	a.status = "typing in the prompt " + name + " · Esc when done · ctrl+s saves it (the next ask uses it)"
}

// promptSave writes the drawer's text as prompts/<name>.md, in a job. A
// text that is the built-in's removes the copy instead.
func (a *App) promptSave(name string) tea.Cmd {
	s := &a.set
	ed := s.eds[name]
	dir := s.opts.Home.Prompts
	switch {
	case ed == nil:
		a.status = "nothing typed in the prompt " + name
		return nil
	case dir == "":
		a.status = "no staticbench home: the prompt cannot be saved"
		return nil
	case strings.TrimSpace(ed.Value()) == "":
		a.status = "an empty prompt is not saved (reset to built-in puts the built-in back)"
		return nil
	case len(ed.Value()) > llm.MaxPromptSize:
		a.status = fmt.Sprintf("the prompt is %d bytes, over %d: not saved", len(ed.Value()), llm.MaxPromptSize)
		return nil
	case s.promptBusy != "":
		return nil
	}
	if a.textEdit != nil && a.textEdit.prompt == name {
		a.endTextEdit()
	}
	text := ed.Value()
	s.promptBusy = "saving…"
	s.ver++
	return func() tea.Msg {
		m := promptsMsg{Name: name}
		builtin, _ := llm.BuiltinText(name)
		if strings.TrimSpace(text) == strings.TrimSpace(builtin) {
			m.Err = removePrompt(dir, name)
			m.Note = "the same as the built-in: no copy is kept"
		} else {
			m.Err = writePrompt(dir, name, text)
			m.Note = "saved: the next ask uses it"
		}
		m.Prompts, m.Errs = loadPrompts(dir)
		return m
	}
}

// promptReset removes prompts/<name>.md, in a job: the built-in is used.
func (a *App) promptReset(name string) tea.Cmd {
	s := &a.set
	dir := s.opts.Home.Prompts
	if dir == "" || s.promptBusy != "" {
		return nil
	}
	if a.textEdit != nil && a.textEdit.prompt == name {
		a.endTextEdit()
	}
	s.promptBusy = "resetting…"
	s.ver++
	return func() tea.Msg {
		m := promptsMsg{Name: name, Reset: true, Err: removePrompt(dir, name), Note: "the built-in again: the next ask uses it"}
		m.Prompts, m.Errs = loadPrompts(dir)
		return m
	}
}

func (a *App) applyPromptsMsg(m promptsMsg) {
	s := &a.set
	s.promptBusy = ""
	if m.Err != nil {
		s.promptNote, s.promptNoteBad = "not saved: "+m.Err.Error(), true
	} else {
		s.promptNote, s.promptNoteBad = m.Note, false
		if ed := s.eds[m.Name]; ed != nil {
			if m.Reset {
				t, _ := llm.BuiltinText(m.Name)
				ed.Set(t)
			} else {
				ed.Saved()
			}
		}
	}
	s.promptNoteFor = m.Name
	a.applyPrompts(m.Prompts, m.Errs)
	a.status = "prompt " + m.Name + ": " + s.promptNote
}

// writePrompt writes text as dir/<name>.md in place (fsutil).
func writePrompt(dir, name, text string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name+".md")
	return fsutil.WriteAtomic(path, []byte(text), 0o600)
}

// removePrompt removes dir/<name>.md; one that is not there is no error.
func removePrompt(dir, name string) error {
	if err := os.Remove(filepath.Join(dir, name+".md")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// onPrompt: the Settings cursor is on a prompt (a menu item's Can).
func onPrompt(a *App, id layout.ID) (bool, string) {
	if v, ok := a.panels[id].view().(*setview.View); ok && strings.HasPrefix(v.CursorAct(), "prompt:") {
		return true, ""
	}
	return false, "the cursor is not on a prompt"
}
