package tui

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/assist"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views"
	agentview "staticbench/internal/tui/views/agent"
	"staticbench/internal/tui/views/dis"
	"staticbench/internal/wizard"
)

// The Agent page. Q asks
// the agent about what is under the cursor: the bytes or selection in
// Hex, a string, a Structure node, an evidence row, an instruction or
// the function in Dis. The ask is a thread of the sample tab's, shown on
// its Agent page: a card for each turn's answer, with buttons on each
// hypothesis (cart, challenge, reject, accept), on each rule
// fragment and recipe, and for the thread (keep, ask again, follow up).
//
// Nothing reads a file or runs the CLI on the UI goroutine. A job builds
// the sample's packet over a snapshot of the store (the subject, the
// bytes it sends, whether the replay cache has the turn); a turn that
// would send waits on the page for Send the first time in a session
// (ui.toml's llm_confirm); the run is a bus job whose streamed text and
// answer arrive as messages.

// agentState is the app's: the kept answers and the replay cache, the
// first-send confirm and the session's running cost.
type agentState struct {
	kept  *llmstore.Kept
	cache *llmstore.Cache
	// The kept answers, loaded in a job. An answer is kept in the sample
	// it was asked in (Thread.Where.Sample): keptBy is each sample's, the
	// newest first, and keptKeys its subjects (the ✦).
	keptKeys map[string]map[string]int
	keptBy   map[string][]*llmstore.Thread
	keptList []*llmstore.Thread
	keptVer  uint64
	sent     bool    // a turn was sent this session
	cost     float64 // what this session's turns cost, as the CLIs reported it
	turns    int
	seq      uint64
	drafts   []assist.Draft // plugins/_drafts, read in a job (assist.go)
}

// askState is a sample tab's agent page.
type askState struct {
	view    *agentview.View
	ver     uint64
	threads []*askThread
	cur     int // the thread shown, -1 for none
	code    *llm.Code
	run     *askRun
	prep    bool // a prepare job is out
	// keptOpen is the kept answer shown in the KEPT ANSWERS card (a
	// thread's ID): one at a time, "" for none.
	keptOpen string
}

// askThread is one thread of the tab's.
type askThread struct {
	th      *llmstore.Thread
	sub     llm.Subject // as found in this sample
	label   string
	pending *askTurn // waiting for Send
	kept    bool
	// foreign marks a kept answer opened in a sample that does not have
	// its subject: it is read here, and nothing can be asked or made of it.
	foreign bool
}

// askTurn is a prepared turn: its Ask, the sample it is asked in, and
// what goes out.
type askTurn struct {
	q      llm.Ask
	smp    *llm.Sample
	bytes  int
	replay bool
	fresh  bool // Ask again: past the replay cache
}

// askRun is the turn in flight.
type askRun struct {
	id      uint64
	cancel  context.CancelFunc
	thread  *askThread
	turn    *askTurn
	text    strings.Builder
	started time.Time
}

// askWhere is what Q points at, read on the UI goroutine; the job makes
// the subject from it.
type askWhere struct {
	kind   llm.SubjectKind
	off, n int64
	va     uint64
	start  bool // the function starting at va (else containing off)
	atOff  bool // the function containing off
	key    string
	label  string
	// The help tasks (assist.go): the prompt, the plugin's
	// kind, and a rule subject's text, lint and last test.
	task, pluginKind     string
	rule, lint, lastTest string
}

// Messages.
type (
	askPreparedMsg struct {
		tab    *sampleTab
		thread *askThread // nil: a new thread from where
		turn   *askTurn
		sub    llm.Subject
		label  string
		err    error
		code   *llm.Code
	}
	askDeltaMsg struct {
		id   uint64
		text string
	}
	askDoneMsg struct {
		id   uint64
		res  *llm.Result
		err  error
		code *llm.Code
	}
	askKeptMsg struct {
		list []*llmstore.Thread
		errs []error
	}
	askSavedMsg struct {
		id  string
		err error
	}
	// askBatch carries a run's messages when there is no bus.
	askBatch struct{ msgs []tea.Msg }
)

const maxStream = 64 << 10

func askCommands() []Command {
	return []Command{
		{
			ID: "agent.ask", Title: "Ask the LLM about what is under the cursor",
			Bindings: []Binding{
				{Keys: []string{"Q"}, Short: "Ask the LLM", Title: "Ask the LLM… about what is under the cursor (bytes, a string, a node, an evidence row, a function)"},
				{Keys: []string{"q q"}, Args: Args{Name: "question"}, Short: "Ask the LLM a question", Title: "Ask the LLM a question about what is under the cursor…"},
			},
			Run: (*App).cmdAgentAsk,
		},
		{
			ID: "agent.page", Title: "Show the Agent page",
			Bindings: []Binding{{Keys: []string{"q p"}, Short: "Agent page", Title: "Show the Agent page: this sample's asks, their answers and the kept answers"}},
			Run:      (*App).cmdAgentPage,
		},
		{
			ID: "agent.send", Title: "Agent: send the turn that is waiting",
			Bindings: []Binding{{Keys: []string{"q s"}, Short: "Send to the agent"}},
			Run:      (*App).cmdAgentSend,
		},
		{
			ID: "agent.stop", Title: "Agent: cancel the turn waiting, or stop the one running",
			Bindings: []Binding{{Keys: []string{"q x"}, Short: "Cancel or stop"}},
			Run:      (*App).cmdAgentStop,
		},
		{
			ID: "agent.rule", Title: "Agent: rule on the hypothesis under the cursor",
			Bindings: []Binding{
				{Keys: []string{"q a"}, Args: Args{Name: "accept"}, Short: "Accept hypothesis", Title: "Agent: accept the hypothesis under the cursor (later turns build on it)"},
				{Keys: []string{"q r"}, Args: Args{Name: "reject"}, Short: "Reject hypothesis", Title: "Agent: reject the hypothesis under the cursor (it is not offered again)"},
				{Keys: []string{"q c"}, Args: Args{Name: "challenge"}, Short: "Challenge hypothesis", Title: "Agent: challenge the hypothesis under the cursor, with a reason…"},
			},
			Run: (*App).cmdAgentRule,
		},
		{
			ID: "agent.followup", Title: "Agent: ask a follow-up question in this thread…",
			Bindings: []Binding{{Keys: []string{"q f"}, Short: "Follow up"}},
			Run:      (*App).cmdAgentFollowUp,
		},
		{
			ID: "agent.keep", Title: "Agent: keep this thread's answer in this sample (or stop keeping it, or the kept answer under the cursor)",
			Bindings: []Binding{{Keys: []string{"q k"}, Short: "Keep the answer"}},
			Run:      (*App).cmdAgentKeep,
		},
		{
			ID: "agent.yara", Title: "Agent: a YARA-X rule from this answer",
			Bindings: []Binding{{Keys: []string{"q Y"}, Short: "Rule from the answer", Title: "Agent: a YARA-X rule from the kept answer under the cursor, or from the shown thread's answer (a new rule in progress; the cart is not touched)"}},
			Run:      (*App).cmdAgentYara,
		},
		{
			ID: "agent.again", Title: "Agent: ask the last turn again, past the replay cache",
			Bindings: []Binding{{Keys: []string{"q g"}, Short: "Ask again"}},
			Run:      (*App).cmdAgentAgain,
		},
		{
			ID: "agent.use", Title: "Agent: use the rule fragment, recipe or drafted rule under the cursor",
			Bindings: []Binding{{Keys: []string{"q w"}, Short: "Use fragment, recipe or rule", Title: "Agent: the rule fragment or drafted rule under the cursor as a new rule tab, or the recipe in the recipe editor (unapplied)"}},
			Run:      (*App).cmdAgentUse,
		},
		{
			ID: "agent.thread", Title: "Agent: show the next or previous thread",
			Bindings: []Binding{
				{Keys: []string{"] q"}, Args: Args{Step: 1}, Title: "Agent: next thread"},
				{Keys: []string{"[ q"}, Args: Args{Step: -1}, Title: "Agent: previous thread"},
			},
			Run: (*App).cmdAgentThread,
		},
	}
}

// --- the stores ---

// agentStores sets up the kept answers and the replay cache under the
// home and queues the load of the kept answers (for the ✦ marks).
func (a *App) agentStores() {
	h := a.set.opts.Home
	if h.Home == "" {
		return
	}
	a.agent.kept = &llmstore.Kept{Dir: h.Answers}
	a.agent.cache = &llmstore.Cache{Dir: h.LLMCache}
	a.queued = append(a.queued, a.loadKept(), a.loadDrafts())
}

func (a *App) loadKept() tea.Cmd {
	k := a.agent.kept
	if k == nil {
		return nil
	}
	return func() tea.Msg {
		list, errs := k.All()
		return askKeptMsg{list: list, errs: errs}
	}
}

func (a *App) applyKept(m askKeptMsg) {
	s := &a.agent
	s.keptList = m.list
	s.keptKeys = map[string]map[string]int{}
	s.keptBy = map[string][]*llmstore.Thread{}
	for _, t := range m.list {
		smp := t.Where.Sample
		if s.keptKeys[smp] == nil {
			s.keptKeys[smp] = map[string]int{}
		}
		s.keptKeys[smp][t.Subject]++
		s.keptBy[smp] = append(s.keptBy[smp], t)
	}
	s.keptVer++
	for _, t := range a.allTabs() {
		for _, at := range t.ask.threads {
			at.kept = s.isKeptThread(at.th.ID)
		}
		if t.ask.keptOpen != "" && !s.isKeptThread(t.ask.keptOpen) {
			t.ask.keptOpen = ""
		}
		t.ask.ver++
	}
	if len(m.errs) > 0 {
		a.status = "kept answers: " + m.errs[0].Error()
	}
}

func (s *agentState) isKeptThread(id string) bool {
	for _, t := range s.keptList {
		if t.ID == id {
			return true
		}
	}
	return false
}

// keptSample is the tab's sample as a kept answer names it (its sha256),
// "" for no sample.
func keptSample(t *sampleTab) string {
	if t == nil || t.buf == nil {
		return ""
	}
	return t.buf.ID.String()
}

// keptOf is the answers kept in the tab's sample, the newest first.
func (a *App) keptOf(t *sampleTab) []*llmstore.Thread { return a.agent.keptBy[keptSample(t)] }

// keptThread is one of them, by its ID.
func (a *App) keptThread(t *sampleTab, id string) *llmstore.Thread {
	for _, x := range a.keptOf(t) {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// hasKept says whether the subject has an answer kept in the tab's
// sample (the ✦).
func (a *App) hasKept(t *sampleTab, key string) bool {
	return a.agent.keptKeys[keptSample(t)][key] > 0
}

// keptSummary is the newest answer kept in the tab's sample for a
// subject, for the Inspector.
func (a *App) keptSummary(t *sampleTab, key string) []string {
	if !a.hasKept(t, key) {
		return nil
	}
	for _, t := range a.keptOf(t) {
		if t.Subject != key {
			continue
		}
		if ans := t.Latest(); ans != nil {
			return []string{fmt.Sprintf("%s %s: %s", keptGlyph, ans.Classification, ans.Summary)}
		}
	}
	return nil
}

// keptGlyph marks a subject with a kept answer.
const keptGlyph = "✦"

// --- asking ---

func (a *App) agentConfig() (agentcli.Config, bool) {
	return agentcli.FromSettings(a.set.opts.LLM, a.set.ui)
}

// agentOff says why there is no agent, or "".
func (a *App) agentOff() string {
	if ok, why := a.agentReady(); !ok {
		return why
	}
	return ""
}

func (a *App) newProvider() (llm.Provider, error) {
	cfg, ok := a.agentConfig()
	if !ok {
		return nil, errors.New(a.agentOff())
	}
	return a.providerFor(cfg)
}

func (a *App) providerFor(cfg agentcli.Config) (llm.Provider, error) {
	if f := a.set.opts.Agent; f != nil {
		return f(cfg)
	}
	return agentcli.New(cfg)
}

// askTarget is what Q points at.
func (a *App) askTarget(args Args) (askWhere, bool) {
	v := a.panels[a.target(args)].view()
	pt := views.Point{X: args.X, Y: args.Y}
	if d, ok := v.(*dis.View); ok {
		if args.Point {
			d.MoveTo(pt)
		}
		if g := d.Function(); g != nil && a.dis.landed {
			return askWhere{kind: llm.SubjectFunction, va: g.Func.Start, start: true, label: "function " + termsafe.Line(g.Func.Label())}, true
		}
		if off, _, ok := d.CursorSpan(); ok {
			return askWhere{kind: llm.SubjectFunction, off: off, atOff: true, label: fmt.Sprintf("the function at %#x", off)}, true
		}
		a.status = "nothing to ask about here: put the cursor on an instruction"
		return askWhere{}, false
	}
	if fp, ok := v.(views.FuncPicker); ok {
		var f views.FuncRef
		var hit bool
		if args.Point {
			f, hit = fp.FuncAt(pt)
		} else {
			f, hit = fp.CursorFunc()
		}
		if hit && f.Group == "" {
			return askWhere{kind: llm.SubjectFunction, va: f.VA, start: true, label: "function " + termsafe.Line(cmpOr(f.Label, fmt.Sprintf("%#x", f.VA)))}, true
		}
	}
	key, span, ok := a.cursorTarget(args)
	if !ok {
		a.status = "nothing to ask about here"
		return askWhere{}, false
	}
	if strings.HasPrefix(key, "string:") {
		label := "a string"
		if e, ok := a.ev.Key(key); ok {
			label = "string " + strconv.Quote(clipCell(e.Value, 40))
		}
		return askWhere{kind: llm.SubjectString, key: key, label: label}, true
	}
	if span == nil && key != "" {
		if e, ok := a.ev.Key(key); ok && len(e.Spans) > 0 && e.Spans[0].BufferID == a.buf.ID {
			sp := e.Spans[0]
			span = &sp
		}
	}
	if span == nil || span.BufferID != a.buf.ID || span.Length <= 0 {
		a.status = "nothing to ask about here: it has no bytes in this sample"
		return askWhere{}, false
	}
	kind := llm.SubjectBytes
	if span.Label == "struct" || span.Length > llm.MaxSubjectBytes {
		kind = llm.SubjectBlob
	}
	return askWhere{kind: kind, off: span.Offset, n: span.Length, label: fmt.Sprintf("%s %#x+%d", kind, span.Offset, span.Length)}, true
}

func (a *App) cmdAgentAsk(args Args) tea.Cmd {
	t := a.sampleTab
	switch {
	case t.buf == nil || t.scratch:
		a.status = "no sample open"
		return nil
	case a.provisional || t.ev == nil:
		a.status = "hashing… the agent waits for the sha256"
		return nil
	case a.agentOff() != "":
		a.status = a.agentOff()
		return nil
	case t.ask.run != nil || t.ask.prep:
		a.status = "a turn is running: q x stops it"
		return nil
	}
	w, ok := a.askTarget(args)
	if !ok {
		return nil
	}
	if args.Name == "question" {
		a.askAt = &w
		a.openWizEdit(askQuestionField, "your question about "+w.label, "")
		a.status = "type the question · Enter asks · Esc cancels"
		return nil
	}
	return a.askNew(w, "")
}

// askQuestionField is the one-line editor's field for q q's question;
// App.askAt holds Q's target while it is typed.
const askQuestionField = "agent:question"

// askNew prepares the first turn of a new thread about w.
func (a *App) askNew(w askWhere, question string) tea.Cmd {
	t := a.sampleTab
	a.showAgent()
	a.focus = PanelCenter
	t.ask.prep = true
	t.ask.ver++
	a.status = "agent: reading " + w.label + "…"
	smp := a.askSample(t)
	cache := a.agent.cache
	prov, perr := a.newProvider()
	now := a.now()
	return func() tea.Msg {
		m := askPreparedMsg{tab: t, label: w.label}
		if perr != nil {
			m.err = perr
			return m
		}
		var sub llm.Subject
		var err error
		gerr := askGuard(func() { sub, err = w.subject(smp) })
		if err == nil {
			err = gerr
		}
		m.code = smp.Code()
		if err != nil {
			m.err = err
			return m
		}
		th := llmstore.NewThread(sub, smp, now)
		th.Help, th.PluginKind = w.task, w.pluginKind
		q, err := th.Next(sub, question, "")
		if err != nil {
			m.err = err
			return m
		}
		m.thread = &askThread{th: th, sub: sub, label: w.label}
		m.sub = sub
		m.turn, m.err = prepareTurn(prov, cache, smp, q)
		return m
	}
}

// askSample is the tab's sample over a snapshot of its store, with the
// code model an earlier ask built.
func (a *App) askSample(t *sampleTab) *llm.Sample {
	var st *session.Store
	if t.ev != nil { // a rule tab has none: its rule help needs none
		st = t.ev.Snapshot()
	}
	smp := llm.NewSample(t.buf, st)
	smp.Path = t.path
	smp.UseCode(t.ask.code)
	return smp
}

func (w askWhere) subject(smp *llm.Sample) (llm.Subject, error) {
	switch w.kind {
	case llm.SubjectRule:
		return llm.RuleSubject(w.rule, w.lint, w.lastTest), nil
	case llm.SubjectString:
		return smp.StringSubject(w.key)
	case llm.SubjectFunction:
		if w.atOff {
			return smp.FunctionSubjectAt(w.off)
		}
		return smp.FunctionSubject(w.va, w.start)
	case llm.SubjectBlob:
		return smp.BlobSubject(w.off, min(w.n, 1<<20))
	}
	return smp.BytesSubject(w.off, min(w.n, llm.MaxSubjectBytes))
}

// prepareTurn builds the turn's packet (sending nothing) and looks in the
// replay cache. It runs in a job.
func prepareTurn(prov llm.Provider, cache *llmstore.Cache, smp *llm.Sample, q llm.Ask) (*askTurn, error) {
	ag := &llm.Agent{Provider: prov}
	var pk *llm.Packet
	var err error
	if gerr := askGuard(func() { _, pk, err = ag.Prepare(smp, q) }); gerr != nil {
		return nil, gerr
	}
	if err != nil {
		return nil, err
	}
	turn := &askTurn{q: q, smp: smp, bytes: pk.Bytes}
	if cache != nil {
		_, turn.replay = cache.Get(ag.ReplayKey(q))
	}
	return turn, nil
}

func askGuard(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the ask failed: %v", r)
		}
	}()
	f()
	return nil
}

// needConfirm says whether a turn that sends waits for Send.
func (a *App) needConfirm() bool {
	switch a.set.ui.LLMConfirm {
	case "always":
		return true
	case "never":
		return false
	}
	return !a.agent.sent
}

func (a *App) applyAskPrepared(m askPreparedMsg) tea.Cmd {
	t := m.tab
	t.ask.prep = false
	t.ask.ver++
	if m.code != nil {
		t.ask.code = m.code
	}
	if m.err != nil {
		if t == a.sampleTab {
			a.status = "agent: " + m.err.Error()
		}
		return nil
	}
	th := m.thread
	if th == nil {
		return nil
	}
	if !containsThread(t.ask.threads, th) {
		th.kept = a.agent.isKeptThread(th.th.ID)
		t.ask.threads = append(t.ask.threads, th)
	}
	t.ask.cur = indexThread(t.ask.threads, th)
	if m.turn == nil { // a kept answer opened in this sample (openKept)
		switch {
		case t != a.sampleTab:
		case th.foreign:
			a.status = "agent: the kept answer, to read · this sample does not have its subject · nothing was sent"
		default:
			a.status = "agent: the kept answer, on " + th.label + " in this sample · nothing was sent"
		}
		return nil
	}
	if !m.turn.replay && a.needConfirm() {
		th.pending = m.turn
		if t == a.sampleTab {
			a.status = "agent: what goes out is on the Agent page · q s sends · q x cancels"
		}
		return nil
	}
	return a.startTurn(t, th, m.turn)
}

func containsThread(ts []*askThread, th *askThread) bool { return indexThread(ts, th) >= 0 }

func indexThread(ts []*askThread, th *askThread) int {
	for i, x := range ts {
		if x == th {
			return i
		}
	}
	return -1
}

// startTurn runs a prepared turn as a bus job.
func (a *App) startTurn(t *sampleTab, th *askThread, turn *askTurn) tea.Cmd {
	cfg, ok := a.agentConfig()
	if !ok {
		a.status = "agent: " + a.agentOff()
		return nil
	}
	// Plugin help may spend llm.PluginHelpBudget turns' budgets.
	cfg.MaxCostUSD = llm.TurnBudget(turn.q.Task, cfg.MaxCostUSD)
	cfg.Timeout = llm.TurnTimeout(turn.q.Task, cfg.Timeout)
	prov, err := a.providerFor(cfg)
	if err != nil {
		a.status = "agent: " + err.Error()
		return nil
	}
	a.agent.seq++
	id := a.agent.seq
	// The turn runs under its tab's context: closing the tab stops it
	// before it is sent, or while it is answered (ADR 0001).
	ctx, cancel := context.WithCancel(ctxOf(t))
	th.pending = nil
	t.ask.run = &askRun{id: id, cancel: cancel, thread: th, turn: turn, started: a.now()}
	t.ask.ver++
	if !turn.replay {
		a.agent.sent = true
	}
	ag := &llm.Agent{Provider: prov, Cache: a.agent.cache, Fresh: turn.fresh,
		Budget: llm.Budget{MaxSteps: 1, MaxCostUSD: cfg.MaxCostUSD}, Verify: a.verifierFor(t)}
	prompts := a.set.opts.Home.Prompts
	q := turn.q
	smp := turn.smp
	run := func(publish func(tea.Msg)) {
		ps, _ := llm.LoadPrompts(prompts)
		ag.Prompts = ps
		ag.Delta = func(s string) { publish(askDeltaMsg{id: id, text: s}) }
		var res *llm.Result
		var rerr error
		if gerr := askGuard(func() { res, rerr = ag.Run(ctx, smp, q) }); gerr != nil {
			rerr = gerr
		}
		publish(askDoneMsg{id: id, res: res, err: rerr, code: smp.Code()})
	}
	if t == a.sampleTab {
		if turn.replay {
			a.status = "agent: answered from the replay cache, at no cost"
		} else {
			a.status = "agent: " + prov.Name() + " is answering… (q x stops it)"
		}
	}
	if a.bus != nil {
		a.bus.Go(ctx, "agent", func(jctx context.Context, publish func(tea.Msg)) error {
			defer cancel()
			run(publish)
			return jctx.Err()
		})
		return nil
	}
	return func() tea.Msg {
		defer cancel()
		var b askBatch
		run(func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	}
}

// runOf is the tab whose turn in flight is id.
func (a *App) runOf(id uint64) *sampleTab {
	for _, t := range a.allTabs() {
		if t.ask.run != nil && t.ask.run.id == id {
			return t
		}
	}
	return nil
}

func (a *App) applyAskDelta(m askDeltaMsg) {
	t := a.runOf(m.id)
	if t == nil {
		return
	}
	r := t.ask.run
	if r.text.Len() < maxStream {
		r.text.WriteString(m.text)
	}
	t.ask.ver++
}

func (a *App) applyAskDone(m askDoneMsg) tea.Cmd {
	t := a.runOf(m.id)
	if t == nil {
		// Its tab closed while the answer came: what it cost is still
		// spent, so the session's meter counts it.
		if m.res != nil {
			a.agent.cost += m.res.CostUSD
			a.agent.turns++
		}
		return nil
	}
	r := t.ask.run
	t.ask.run = nil
	t.ask.ver++
	if m.code != nil {
		t.ask.code = m.code
	}
	if m.err != nil || m.res == nil {
		msg := "stopped"
		if m.err != nil && !errors.Is(m.err, context.Canceled) {
			msg = m.err.Error()
		}
		if t == a.sampleTab {
			a.status = "agent: " + msg
		}
		return nil
	}
	res := m.res
	r.thread.th.Add(r.turn.q, res, a.now())
	a.agent.cost += res.CostUSD
	a.agent.turns++
	if len(res.Raised) > 0 && t.ev != nil { // llm-injection-text: evidence of the sample's own
		t.ev.Apply(bus.EvidenceBatch{Buffer: t.buf.ID, Engine: "llm", Impl: "agent", Evidence: res.Raised})
	}
	if t == a.sampleTab {
		switch {
		case res.Status != llm.StatusAnswered:
			a.status = fmt.Sprintf("agent: %s: %s", res.Status, res.Error)
		case res.Replay:
			a.status = "agent: answered from the replay cache, at no cost"
		default:
			a.status = fmt.Sprintf("agent: answered · $%.4f · c carts a hypothesis, q c challenges it", res.CostUSD)
		}
	}
	var cmds []tea.Cmd
	for _, c := range res.Checks {
		if c.Dir != "" { // a plugin draft was written: the list is read again
			cmds = append(cmds, a.loadDrafts())
			break
		}
	}
	if r.thread.kept {
		cmds = append(cmds, a.keepThread(r.thread))
	}
	return tea.Batch(cmds...)
}

// --- the page ---

func (a *App) showAgent() {
	t := a.sampleTab
	p := t.panels[PanelCenter]
	if p == nil || t.buf == nil {
		return
	}
	if t.ask.view == nil {
		t.ask.cur = len(t.ask.threads) - 1
		t.ask.view = agentview.New(func() agentview.State { return a.agentPageState(t) })
	}
	p.show(t.ask.view)
}

func (a *App) cmdAgentPage(Args) tea.Cmd {
	if a.buf == nil || a.scratch {
		a.status = "no sample open"
		return nil
	}
	if ok, why := a.agentReady(); !ok { // by its key too: Run does not ask Can
		a.status = why
		return nil
	}
	a.showAgent()
	a.focus = PanelCenter
	n := len(a.ask.threads)
	switch {
	case a.agentOff() != "":
		a.status = a.agentOff()
	case n == 0:
		a.status = "agent: Q on bytes, a string or a function asks about it"
	default:
		a.status = fmt.Sprintf("agent: %d thread(s) · ] q next · q f follows up · q k keeps", n)
	}
	return nil
}

// --- actions ---

// agentJump is Enter or a click on the Agent page.
func (a *App) agentJump(args Args) (tea.Cmd, bool) {
	v, ok := a.panels[a.target(args)].view().(*agentview.View)
	if !ok {
		return nil, false
	}
	act := v.CursorAct()
	if args.Point {
		act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
	}
	if act == "" { // a card's title, or its text: Enter folds the card
		v.Fold(nil)
		return nil, true
	}
	if ok, why := a.agentReady(); !ok && act != "stop" && act != "cancel" && !strings.HasPrefix(act, "kept:") { // the page's own buttons, as its commands; a kept answer is read with no agent
		a.status = why
		return nil, true
	}
	return a.askAct(act, args), true
}

func (a *App) askAct(act string, args Args) tea.Cmd {
	t := a.sampleTab
	if th := t.curThread(); th != nil && th.foreign && foreignRefuses(act) {
		a.status = foreignWhy
		return nil
	}
	switch {
	case act == "send":
		return a.cmdAgentSend(args)
	case act == "cancel", act == "stop":
		return a.cmdAgentStop(args)
	case act == "keep", act == "thread:keep":
		return a.cmdAgentKeep(args)
	case act == "followup":
		return a.cmdAgentFollowUp(args)
	case act == "again":
		return a.cmdAgentAgain(args)
	case act == "yara":
		return a.threadRule()
	case strings.HasPrefix(act, "thread:"):
		if i, err := strconv.Atoi(strings.TrimPrefix(act, "thread:")); err == nil && i >= 0 && i < len(t.ask.threads) {
			t.ask.cur = i
			t.ask.ver++
		}
		return nil
	case strings.HasPrefix(act, "kept:"):
		id, verb, _ := keptAct(act)
		switch verb {
		case "open":
			return a.openKept(id)
		case "rule":
			return a.keptRule(id)
		case "drop":
			return a.dropKept(id)
		}
		// The row itself: it opens, and the one that was open closes.
		if t.ask.keptOpen == id {
			id = ""
		}
		t.ask.keptOpen = id
		t.ask.ver++
		if t.ask.view != nil && id != "" {
			t.ask.view.Select("kept:" + id)
		}
		return nil
	case strings.HasPrefix(act, "install:"):
		return a.installDraft(strings.TrimPrefix(act, "install:"))
	case strings.HasPrefix(act, "frag:"), strings.HasPrefix(act, "recipe:"), strings.HasPrefix(act, "draft:"):
		return a.useAct(act)
	case strings.HasPrefix(act, "hyp:"):
		parts := strings.Split(act, ":")
		if len(parts) < 3 {
			a.status = "c carts the hypothesis, q c challenges it, q r rejects it, q a accepts it"
			return nil
		}
		j, _ := strconv.Atoi(parts[1])
		switch parts[2] {
		case "cart":
			return a.hypCart(j)
		default:
			return a.hypRule(j, parts[2])
		}
	}
	return nil
}

// foreignWhy is said when something is asked of a kept answer whose
// subject this sample does not have.
const foreignWhy = "the kept answer's subject was not found in this sample again: it is read here, and nothing is asked or made of it"

// foreignRefuses reports whether act needs the thread's subject in this
// sample. Keeping, reading and a rule fragment's new rule do not.
func foreignRefuses(act string) bool {
	switch {
	case act == "followup", act == "again", act == "send":
		return true
	case strings.HasPrefix(act, "hyp:"), strings.HasPrefix(act, "recipe:"):
		return true
	}
	return false
}

// cursorHyp is the hypothesis under the Agent page's cursor (or at the
// mouse): its index in the shown thread's latest answer.
func (a *App) cursorHyp(args Args) (int, bool) {
	v, ok := a.panels[a.target(args)].view().(*agentview.View)
	if !ok {
		return 0, false
	}
	act := v.CursorAct()
	if args.Point {
		act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
	}
	rest, ok := strings.CutPrefix(act, "hyp:")
	if !ok {
		return 0, false
	}
	j, err := strconv.Atoi(strings.SplitN(rest, ":", 2)[0])
	return j, err == nil
}

// agentView reports whether the target panel shows the Agent page.
func (a *App) agentView(args Args) bool {
	_, ok := a.panels[a.target(args)].view().(*agentview.View)
	return ok
}

func (a *App) latestHyp(j int) (*askThread, llm.Hypothesis, bool) {
	th := a.curThread()
	if th == nil {
		a.status = "no thread shown"
		return nil, llm.Hypothesis{}, false
	}
	if th.foreign {
		a.status = foreignWhy
		return nil, llm.Hypothesis{}, false
	}
	ans := th.th.Latest()
	if ans == nil || j < 0 || j >= len(ans.Hypotheses) {
		a.status = "put the cursor on a hypothesis (H1, H2…)"
		return nil, llm.Hypothesis{}, false
	}
	return th, ans.Hypotheses[j], true
}

// hypCart makes the hypothesis a cart item: its first span in this
// sample, else the subject's own place; the note is the claim.
func (a *App) hypCart(j int) tea.Cmd {
	th, h, ok := a.latestHyp(j)
	if !ok || !a.caseReady() {
		return nil
	}
	f := evidence.CartItem{Note: fmt.Sprintf("agent %s (%d%%): %s", h.ID, h.Confidence, clipCell(h.Claim, 200))}
	for _, sp := range h.Spans {
		if sp.Buffer == a.buf.ID.String() && sp.Length > 0 && sp.Offset >= 0 && sp.Offset+sp.Length <= a.buf.Size {
			f.Span = &evidence.Span{BufferID: a.buf.ID, Offset: sp.Offset, Length: sp.Length, Label: "agent " + h.ID}
			break
		}
	}
	if f.Span == nil {
		switch sub := th.sub; sub.Kind {
		case llm.SubjectString:
			f.Key = sub.Key
		case llm.SubjectFunction:
			if fi := sub.Func; fi != nil && fi.End > fi.Start {
				f.Span = &evidence.Span{BufferID: a.buf.ID, Offset: fi.Offset, Length: int64(fi.End - fi.Start), Label: "fn " + fi.Label} //nolint:gosec // a function's size
			}
		default:
			sp := sub.Span
			f.Span = &sp
		}
	}
	if f.Key == "" && f.Span == nil {
		a.status = "the hypothesis has nothing in this sample to put in the cart"
		return nil
	}
	got := a.cs.kase.Add(f, a.now())
	if f.Span == nil {
		a.cartBuiltData(a.sampleTab, f.Key) // a built string's bytes in data
	}
	a.caseChanged(a.sampleTab)
	a.status = fmt.Sprintf("%v in the cart: %s %s", got.ID, h.ID, clipCell(h.Claim, 60))
	return nil
}

func (a *App) cmdAgentRule(args Args) tea.Cmd {
	j, ok := a.cursorHyp(args)
	if !ok {
		a.status = "put the cursor on a hypothesis of the Agent page (H1, H2…)"
		return nil
	}
	return a.hypRule(j, args.Name)
}

// hypRule accepts, rejects or challenges hypothesis j.
func (a *App) hypRule(j int, verdict string) tea.Cmd {
	th, h, ok := a.latestHyp(j)
	if !ok {
		return nil
	}
	switch verdict {
	case "accept", "reject":
		var err error
		if verdict == "accept" {
			err = th.th.Accept(h.ID, a.now())
		} else {
			err = th.th.Reject(h.ID, a.now())
		}
		if err != nil {
			a.status = err.Error()
			return nil
		}
		a.ask.ver++
		if verdict == "reject" {
			a.status = h.ID + " rejected: the next turn is told not to offer it again (q f asks one)"
		} else {
			a.status = h.ID + " accepted: later turns build on it (q f asks one)"
		}
		if th.kept {
			return a.keepThread(th)
		}
		return nil
	case "challenge":
		if a.busyAsk() {
			return nil
		}
		a.askChal = h.ID
		a.openWizEdit(askChallengeField, "why "+h.ID+" is wrong", "")
		a.status = "type your reason · Enter sends the challenge · Esc cancels"
	}
	return nil
}

const (
	askChallengeField = "agent:challenge"
	askFollowUpField  = "agent:followup"
)

func (a *App) busyAsk() bool {
	if a.ask.run != nil || a.ask.prep {
		a.status = "a turn is running: q x stops it"
		return true
	}
	if a.agentOff() != "" {
		a.status = a.agentOff()
		return true
	}
	return false
}

func (a *App) cmdAgentFollowUp(Args) tea.Cmd {
	th := a.curThread()
	if th == nil || th.th.Latest() == nil {
		a.status = "no answer to follow up: Q asks first"
		return nil
	}
	if th.foreign {
		a.status = foreignWhy
		return nil
	}
	if a.busyAsk() {
		return nil
	}
	a.openWizEdit(askFollowUpField, "your follow-up about "+th.label, "")
	a.status = "type the follow-up · Enter asks · Esc cancels"
	return nil
}

// applyAskEdit is Enter in the one-line editor for an agent field; false
// when the field is not the agent's.
func (a *App) applyAskEdit(field, value string) bool {
	switch field {
	case askQuestionField:
		w := a.askAt
		a.askAt = nil
		if w != nil {
			a.queued = append(a.queued, a.askNew(*w, strings.TrimSpace(value)))
		}
	case askChallengeField:
		a.queued = append(a.queued, a.askNext("", strings.TrimSpace(value), a.askChal))
	case askHelpField:
		w := a.askAt
		a.askAt = nil
		if w != nil {
			a.queued = append(a.queued, a.askNew(*w, strings.TrimSpace(value)))
		}
	case askFollowUpField:
		if strings.TrimSpace(value) == "" {
			a.status = "a follow-up needs a question"
			return true
		}
		a.queued = append(a.queued, a.askNext("", strings.TrimSpace(value), ""))
	default:
		return false
	}
	return true
}

// askNext prepares the shown thread's next turn.
func (a *App) askNext(task, words, challenge string) tea.Cmd {
	t := a.sampleTab
	th := t.curThread()
	if th == nil {
		return nil
	}
	if th.foreign {
		a.status = foreignWhy
		return nil
	}
	q, err := th.th.Next(th.sub, words, challenge)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	q.Task = task
	t.ask.prep = true
	t.ask.ver++
	smp := a.askSample(t)
	cache := a.agent.cache
	prov, perr := a.newProvider()
	return func() tea.Msg {
		m := askPreparedMsg{tab: t, thread: th, label: th.label}
		if perr != nil {
			m.err = perr
			return m
		}
		var sub llm.Subject
		var serr error
		// The packet is the sample's as it is now: find the subject again in
		// the snapshot (the store may have grown since the first turn).
		if gerr := askGuard(func() { sub, serr = llmstore.NewFinder(smp).Find(th.th) }); gerr != nil || serr != nil {
			sub = th.sub
		}
		q.Subject = sub
		m.code = smp.Code()
		m.turn, m.err = prepareTurn(prov, cache, smp, q)
		return m
	}
}

// cmdAgentAgain asks the last turn of the shown thread again, past the
// replay cache.
func (a *App) cmdAgentAgain(Args) tea.Cmd {
	t := a.sampleTab
	th := t.curThread()
	if th == nil || len(th.th.Turns) == 0 {
		a.status = "nothing asked yet: Q asks"
		return nil
	}
	if th.foreign {
		a.status = foreignWhy
		return nil
	}
	if a.busyAsk() {
		return nil
	}
	last := th.th.Turns[len(th.th.Turns)-1]
	// The same turn again: the thread as it was before it, and the same words.
	saved := th.th.Turns
	th.th.Turns = saved[:len(saved)-1]
	chal := ""
	if last.Hyp != nil {
		chal = last.Hyp.ID
	}
	q, err := th.th.Next(th.sub, last.Words, chal)
	th.th.Turns = saved
	if err != nil {
		a.status = err.Error()
		return nil
	}
	turn := &askTurn{q: q, smp: a.askSample(t), fresh: true}
	if a.needConfirm() {
		th.pending = turn
		t.ask.ver++
		a.status = "agent: q s sends the turn again · q x cancels"
		return nil
	}
	return a.startTurn(t, th, turn)
}

func (a *App) cmdAgentSend(Args) tea.Cmd {
	t := a.sampleTab
	for _, th := range t.ask.threads {
		if th.pending != nil {
			if t.ask.run != nil {
				a.status = "a turn is running: q x stops it"
				return nil
			}
			return a.startTurn(t, th, th.pending)
		}
	}
	a.status = "nothing is waiting to be sent"
	return nil
}

func (a *App) cmdAgentStop(Args) tea.Cmd {
	t := a.sampleTab
	if r := t.ask.run; r != nil {
		r.cancel()
		a.status = "stopping the turn…"
		return nil
	}
	for _, th := range t.ask.threads {
		if th.pending != nil {
			th.pending = nil
			t.ask.ver++
			if len(th.th.Turns) == 0 { // a new thread that never went out
				t.ask.threads = removeThread(t.ask.threads, th)
				t.ask.cur = len(t.ask.threads) - 1
			}
			a.status = "cancelled: nothing was sent"
			return nil
		}
	}
	a.status = "nothing is running or waiting"
	return nil
}

func removeThread(ts []*askThread, th *askThread) []*askThread {
	out := ts[:0]
	for _, x := range ts {
		if x != th {
			out = append(out, x)
		}
	}
	return out
}

func (a *App) cmdAgentThread(args Args) tea.Cmd {
	t := a.sampleTab
	n := len(t.ask.threads)
	if n == 0 {
		a.status = "no threads: Q asks"
		return nil
	}
	t.ask.cur = ((t.ask.cur+cmpStep(args.Step))%n + n) % n
	t.ask.ver++
	a.showAgent()
	a.status = "agent: " + t.ask.threads[t.ask.cur].label
	return nil
}

// cmdAgentKeep keeps the shown thread, or stops keeping it. On a row of
// the KEPT ANSWERS card it stops keeping that answer.
func (a *App) cmdAgentKeep(args Args) tea.Cmd {
	if id, ok := a.cursorKept(args); ok {
		return a.dropKept(id)
	}
	th := a.curThread()
	switch {
	case a.agent.kept == nil:
		a.status = "no staticbench home: answers cannot be kept"
		return nil
	case th == nil || th.th.Latest() == nil:
		a.status = "nothing to keep: the thread has no answer yet"
		return nil
	}
	if th.kept {
		th.kept = false
		a.ask.ver++
		k, id := a.agent.kept, th.th.ID
		a.status = "no longer kept"
		return func() tea.Msg { return askSavedMsg{id: id, err: k.Unkeep(id)} }
	}
	th.kept = true
	a.ask.ver++
	a.status = "kept in this sample: " + keptGlyph + " marks " + th.label
	return a.keepThread(th)
}

// keptAct splits a kept answer's action, "kept:<id>" (the row) or
// "kept:<id>:<verb>" (a button of the open one: open, rule, drop).
func keptAct(act string) (id, verb string, ok bool) {
	s, ok := strings.CutPrefix(act, "kept:")
	if !ok {
		return "", "", false
	}
	id, verb, _ = strings.Cut(s, ":")
	return id, verb, true
}

// cursorKept is the kept answer under the Agent page's cursor (or at the
// point of a click).
func (a *App) cursorKept(args Args) (string, bool) {
	v, ok := a.panels[a.target(args)].view().(*agentview.View)
	if !ok {
		return "", false
	}
	act := v.CursorAct()
	if args.Point {
		act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
	}
	id, _, ok := keptAct(act)
	return id, ok
}

// dropKept stops keeping an answer of this sample's, by its thread's ID.
func (a *App) dropKept(id string) tea.Cmd {
	t, k := a.sampleTab, a.agent.kept
	if k == nil || a.keptThread(t, id) == nil {
		return nil
	}
	for _, th := range t.ask.threads {
		if th.th.ID == id {
			th.kept = false
		}
	}
	if t.ask.keptOpen == id {
		t.ask.keptOpen = ""
	}
	t.ask.ver++
	a.status = "no longer kept"
	return func() tea.Msg { return askSavedMsg{id: id, err: k.Unkeep(id)} }
}

// keepThread saves the thread in a job (it is kept again after each
// turn and ruling).
func (a *App) keepThread(th *askThread) tea.Cmd {
	k := a.agent.kept
	if k == nil {
		return nil
	}
	cp := *th.th
	if !th.foreign {
		cp.Label = th.label
	}
	cp.Turns = append([]llmstore.Turn(nil), th.th.Turns...)
	cp.Rulings = append([]llmstore.Ruling(nil), th.th.Rulings...)
	return func() tea.Msg { return askSavedMsg{id: cp.ID, err: k.Keep(&cp)} }
}

func (a *App) applyAskSaved(m askSavedMsg) tea.Cmd {
	if m.err != nil {
		a.status = "agent: " + m.err.Error()
	}
	return a.loadKept()
}

// openKept opens a thread kept in this sample on this tab. Its subject
// is found again in a job (a function by its masked code); when it is
// not, the answer is shown to read (askThread.foreign).
func (a *App) openKept(id string) tea.Cmd {
	t := a.sampleTab
	for i, th := range t.ask.threads {
		if th.th.ID == id {
			t.ask.cur = i
			t.ask.ver++
			return nil
		}
	}
	kt := a.keptThread(t, id)
	if kt == nil {
		return nil
	}
	foreign := &askThread{th: kt, label: keptLabel(kt), kept: true, foreign: true}
	if t.ev == nil { // no sample to look in
		return a.applyAskPrepared(askPreparedMsg{tab: t, label: foreign.label, thread: foreign})
	}
	smp := a.askSample(t)
	a.status = "agent: looking for its subject in this sample…"
	return func() tea.Msg {
		m := askPreparedMsg{tab: t, label: string(kt.Kind)}
		var sub llm.Subject
		var err error
		if gerr := askGuard(func() { sub, err = llmstore.NewFinder(smp).Find(kt) }); gerr != nil {
			err = gerr
		}
		m.code = smp.Code()
		if err != nil {
			m.thread = foreign
			return m
		}
		m.sub = sub
		// No turn: the kept thread is shown as it is, and nothing runs.
		m.thread = &askThread{th: kt, sub: sub, label: subjectLabel(sub), kept: true}
		return m
	}
}

func subjectLabel(sub llm.Subject) string {
	switch {
	case sub.Func != nil:
		return "function " + sub.Func.Label
	case sub.String != nil:
		return "string " + strconv.Quote(clipCell(sub.String.Value, 40))
	}
	return fmt.Sprintf("%s %#x+%d", sub.Kind, sub.Span.Offset, sub.Span.Length)
}

func (a *App) cmdAgentUse(args Args) tea.Cmd {
	v, ok := a.panels[a.target(args)].view().(*agentview.View)
	if !ok {
		a.status = "q w uses a rule fragment, recipe or drafted rule of the Agent page (q p shows it)"
		return nil
	}
	act := v.CursorAct()
	if args.Point {
		act, _ = v.ActAt(views.Point{X: args.X, Y: args.Y})
	}
	return a.useAct(act)
}

// useAct opens a fragment as a new rule, or a recipe in the recipe
// editor over its span, unapplied.
func (a *App) useAct(act string) tea.Cmd {
	th := a.curThread()
	var ans *llm.Answer
	if th != nil {
		ans = th.th.Latest()
	}
	if ans == nil {
		a.status = "put the cursor on a rule fragment, a recipe or a drafted rule"
		return nil
	}
	if s, ok := strings.CutPrefix(act, "frag:"); ok {
		j, _ := strconv.Atoi(s)
		if j < 0 || j >= len(ans.RuleFragments) {
			return nil
		}
		id := a.agentRuleID(a.sampleTab, th.th, th.foreign, fragmentRuleName)
		return a.newRule(ruleStart{name: id.name, text: fragmentRule(ans.RuleFragments[j], th.label, id), note: "a new rule from the agent's fragment: test it before you trust it", from: "agent"})
	}
	if s, ok := strings.CutPrefix(act, "draft:"); ok {
		j, _ := strconv.Atoi(s)
		if j < 0 || j >= len(ans.DraftedRules) {
			return nil
		}
		r := ans.DraftedRules[j]
		return a.newRule(ruleStart{name: r.Name, text: r.Text, note: "the agent's drafted rule, a draft: T tests it over the corpora, S saves it, P publishes it", from: "agent"})
	}
	if s, ok := strings.CutPrefix(act, "recipe:"); ok {
		j, _ := strconv.Atoi(s)
		if j < 0 || j >= len(ans.ProposedRecipes) {
			return nil
		}
		rc := ans.ProposedRecipes[j]
		if rc.Buffer != a.buf.ID.String() || rc.Length <= 0 || rc.Offset < 0 || rc.Offset+rc.Length > a.buf.Size {
			a.status = "the recipe is over another buffer: open that buffer first"
			return nil
		}
		ed := &recipeEditor{parent: a.buf.ID, off: rc.Offset, n: rc.Length, scan: true, text: rc.Steps}
		ed.cur = len(ed.text)
		a.keys.Reset()
		a.menu, a.palette = nil, nil
		a.recipeEd = ed
		a.status = "the agent's recipe, unapplied: Enter applies it, Esc closes"
		return a.recipeChanged()
	}
	a.status = "put the cursor on a rule fragment or a recipe"
	return nil
}

// fragmentRuleName is the name a fragment's rule has when its thread is
// about no sample that is open here.
const fragmentRuleName = "agent_fragment"

// agentRule is what a rule begun from the agent's answer is called and
// the sample it is from: the cart's automatic name with the suffix
// Agent (MAL_Win_06d7db54_Agent, then _Agent_2), and the sample's
// sha256 for reference_sha256, as a rule from the cart has them. sha is
// "" when the answer is about no sample open here.
type agentRule struct {
	name, sha string
}

// meta is the rule's reference_sha256 line at the given indent, "" for
// a rule about no sample.
func (r agentRule) meta(indent string) string {
	if r.sha == "" {
		return ""
	}
	return indent + "reference_sha256 = " + wizard.MetaString(r.sha) + "\n"
}

// agentRuleID names a rule begun from thread th's answer in tab t.
// fallback is its name when the answer is not about t's sample: a kept
// answer read in another sample (foreign, or first asked elsewhere), or
// a thread of a rule with no sample.
func (a *App) agentRuleID(t *sampleTab, th *llmstore.Thread, foreign bool, fallback string) agentRule {
	if t == nil || t.buf == nil || t.scratch || t.provisional || foreign {
		return agentRule{name: fallback}
	}
	sha := t.buf.ID.String()
	if th != nil && th.Where.Sample != "" && th.Where.Sample != sha {
		return agentRule{name: fallback}
	}
	taken := map[string]bool{}
	for _, x := range a.allTabs() {
		taken[x.scratchName] = true
		if x.wiz.draft != nil {
			taken[x.wiz.draft.Name] = true
		}
	}
	if a.lib.data != nil {
		for _, e := range a.lib.data.Entries {
			taken[e.Rule] = true
		}
	}
	d := wizard.Draft{Sample: wizSample(t), Suffix: "Agent"}
	name := d.AutoName()
	for k := 2; taken[name]; k++ {
		d.Suffix = fmt.Sprintf("Agent_%d", k)
		name = d.AutoName()
	}
	return agentRule{name: name, sha: sha}
}

// fragmentRule is a rule around a fragment: a string definition goes
// under strings:, anything else is left as a comment to work from. It is
// named id.name and names id's sample in its meta.
func fragmentRule(frag, about string, id agentRule) string {
	frag = strings.TrimSpace(frag)
	if strings.HasPrefix(frag, "$") && strings.Contains(frag, "=") {
		return "rule " + id.name + " {\n  meta:\n    description = " + wizard.MetaString("from the agent's answer about "+about) + "\n" + id.meta("    ") +
			"  strings:\n    " + frag + "\n  condition:\n    any of them\n}\n"
	}
	// about is quoted on one line; a "*/" in it would end the comment.
	q := strings.ReplaceAll(wizard.MetaString(about), "*/", "* /")
	meta := ""
	if m := id.meta("    "); m != "" {
		meta = "  meta:\n" + m
	}
	return "/* the agent suggested, about " + q + ":\n   " + strings.ReplaceAll(frag, "*/", "* /") + "\n*/\nrule " + id.name + " {\n" + meta + "  condition:\n    false\n}\n"
}
