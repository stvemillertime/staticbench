package tui

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/llm/llmtest"
	"staticbench/internal/racebuild"
	"staticbench/internal/rulesets"
	"staticbench/internal/theme"
	agentview "staticbench/internal/tui/views/agent"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// agentFake answers with two hypotheses on the subject the packet names:
// H1 over the subject's own span when it has one in the sample, a rule
// fragment and a recipe; a turn told H2 was rejected leaves it out.
func agentFake(span func() (evidence.Span, bool)) *llmtest.Fake {
	return &llmtest.Fake{NoTools: true, ProviderName: "claude", ModelName: "default", Func: func(n int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		i := strings.Index(text, "Subject: ")
		key := text[i+len("Subject: "):]
		key = key[:strings.IndexAny(key, " \n")]
		h1 := llm.Hypothesis{ID: "H1", Claim: "An API name resolved at run time", Confidence: 70}
		var recipes []llm.Recipe
		if sp, ok := span(); ok {
			h1.Spans = []llm.SpanRef{{Buffer: sp.BufferID.String(), Offset: sp.Offset, Length: sp.Length}}
			recipes = []llm.Recipe{{Buffer: sp.BufferID.String(), Offset: sp.Offset, Length: sp.Length, Steps: "xor(key=0x5a)", Why: "a guess at a key"}}
		}
		a := llm.Answer{Subject: key, Classification: "string_table", Summary: fmt.Sprintf("Answer %d: a dynamic import name.", n),
			Hypotheses: []llm.Hypothesis{h1}, RuleFragments: []string{`$api = "GetProcAddress" ascii`}, ProposedRecipes: recipes,
			NextSteps: []string{"Ask about the function that uses it"}}
		if !strings.Contains(text, "rejected hypothesis H2") {
			a.Hypotheses = append(a.Hypotheses, llm.Hypothesis{ID: "H2", Claim: "Part of a packer stub", Confidence: 20})
		}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a), CostUSD: 0.0123}
	}}
}

// agentApp is the fixture with a staticbench home and fake as the agent.
func agentApp(t testing.TB, w, h int, fake llm.Provider) (*App, config.Paths) {
	t.Helper()
	paths := config.PathsFor(t.TempDir())
	fixtureSettings = &SettingsOptions{Home: paths, SweepEvery: -1, LLM: config.LLMConfig{Agent: "claude"},
		Agent: func(agentcli.Config) (llm.Provider, error) { return fake, nil }}
	t.Cleanup(func() { fixtureSettings = nil })
	a := newSampleApp(t, fixtureSample(), w, h, nil)
	fixtureSettings = nil
	return a, paths
}

func agentPage(t testing.TB, a *App) *agentview.View {
	t.Helper()
	v, ok := a.Panel(PanelCenter).view().(*agentview.View)
	if !ok {
		t.Fatalf("the center view is %T, not the Agent page (status %q)", a.Panel(PanelCenter).view(), a.Status())
	}
	return v
}

// selectAct puts the Agent page's cursor on the row whose action is act.
func selectAct(t testing.TB, a *App, act string) {
	t.Helper()
	if !agentPage(t, a).Select(act) {
		t.Fatalf("no row %q on the Agent page:\n%s", act, strings.Join(plain(a), "\n"))
	}
}

func screen(a *App) string { return strings.Join(plain(a), "\n") }

// TestAgentAsk is an ask end to end with the fake agent: Q on a string
// shows what goes out and waits for Send; q s sends; the answer is a card;
// c carts a hypothesis on its span; q r rejects H2 and q f's
// follow-up tells the agent; q k keeps the thread and ✦ marks the string
// in Strings and the Inspector; asking the same again is a replay; q c
// challenges; q w opens the fragment as a rule.
func TestAgentAsk(t *testing.T) {
	var span evidence.Span
	var haveSpan bool
	fake := agentFake(func() (evidence.Span, bool) { return span, haveSpan })
	a, paths := agentApp(t, 160, 48, fake)
	pressDrain(a, "2") // Strings
	key, ok := a.panels[PanelCenter].view().(interface{ InspectKey() (string, bool) }).InspectKey()
	if !ok {
		t.Fatal("no string under the cursor")
	}
	e, _ := a.ev.Key(key)
	span, haveSpan = e.Spans[0], true

	pressDrain(a, "Q")
	agentPage(t, a)
	scr := screen(a)
	for _, want := range []string{"READY TO SEND", "nothing has gone out yet", a.buf.ID.String(), "[send]", "[cancel]"} {
		if !strings.Contains(scr, want) {
			t.Errorf("confirm card lacks %q:\n%s", want, scr)
		}
	}
	if len(fake.Requests()) != 0 {
		t.Fatal("sent before Send")
	}
	pressDrain(a, "q", "s")
	if len(fake.Requests()) != 1 {
		t.Fatalf("%d requests after Send (status %q)", len(fake.Requests()), a.Status())
	}
	scr = screen(a)
	for _, want := range []string{"TURN 1", "answered", "string_table  Answer 0: a dynamic import name.", "H1  70%", "H2  20%", "[cart]", "[challenge]", "rule fragment", "recipe", "next  Ask about the function", "session 1 turn(s), $0.0123"} {
		if !strings.Contains(scr, want) {
			t.Errorf("card lacks %q:\n%s", want, scr)
		}
	}

	// c on H1 carts its span with the claim; f is no key.
	selectAct(t, a, "hyp:0")
	pressDrain(a, "f")
	pressDrain(a, "c")
	var notes []string
	for _, f := range a.cs.kase.Items {
		if f.Span != nil && f.Span.Offset == span.Offset && strings.Contains(f.Note, "agent H1") {
			notes = append(notes, f.Note)
		}
	}
	sort.Strings(notes)
	if len(notes) != 1 || strings.Contains(scr, "[flag]") {
		t.Errorf("cart items from H1: %v (status %q)", notes, a.Status())
	}

	// q r on H2, then a follow-up: the agent is told, and H2 is gone.
	selectAct(t, a, "hyp:1")
	pressDrain(a, "q", "r")
	pressDrain(a, "q", "f")
	pasteDrain(a, "Is it used by the loader?")
	pressDrain(a, "enter")
	if n := len(fake.Requests()); n != 2 {
		t.Fatalf("%d requests after the follow-up (status %q)", n, a.Status())
	}
	if text := fake.Requests()[1].Messages[0].Text(); !strings.Contains(text, "rejected hypothesis H2") || !strings.Contains(text, "Is it used by the loader?") {
		t.Errorf("follow-up request:\n%s", text)
	}
	scr = screen(a)
	if !strings.Contains(scr, "TURN 2") || strings.Contains(scr, "H2  20%") || !strings.Contains(scr, "Answer 1") {
		t.Errorf("after the follow-up:\n%s", scr)
	}

	// q k keeps the thread: the file is written, ✦ marks the string.
	pressDrain(a, "q", "k")
	all, _ := a.agent.kept.All()
	if len(all) != 1 || len(all[0].Turns) != 2 || len(all[0].Rulings) != 1 {
		t.Fatalf("kept: %+v (status %q)", all, a.Status())
	}
	if _, err := os.Stat(paths.Answers); err != nil {
		t.Error(err)
	}
	if !a.hasKept(a.sampleTab, key) || !strings.Contains(screen(a), "KEPT ANSWERS · 1") || all[0].Label == "" || all[0].Where.Sample != a.buf.ID.String() {
		t.Errorf("not marked kept:\n%s", screen(a))
	}
	pressDrain(a, "2")
	if scr := screen(a); !strings.Contains(scr, "✦") || !strings.Contains(scr, "AGENT ✦ KEPT ANSWER") {
		t.Errorf("Strings and the Inspector show no ✦:\n%s", scr)
	}

	// The same first ask again is a replay: no request, no cost.
	pressDrain(a, "Q")
	if n := len(fake.Requests()); n != 2 || !strings.Contains(a.Status(), "replay cache") {
		t.Errorf("%d requests, status %q", n, a.Status())
	}
	if scr := screen(a); !strings.Contains(scr, "replay") || !strings.Contains(scr, "THREADS · 2") {
		t.Errorf("replay card:\n%s", scr)
	}

	// q c challenges H1 with a reason.
	selectAct(t, a, "hyp:0")
	pressDrain(a, "q", "c")
	pasteDrain(a, "It is never called")
	pressDrain(a, "enter")
	if n := len(fake.Requests()); n != 3 {
		t.Fatalf("%d requests after the challenge (status %q)", n, a.Status())
	}
	if text := fake.Requests()[2].Messages[0].Text(); !strings.Contains(text, "challenges hypothesis H1") || !strings.Contains(text, "It is never called") {
		t.Errorf("challenge request:\n%s", text)
	}

	// q w on the fragment begins it as a new rule, with no tab: named as
	// a rule from the cart is, with the suffix Agent, and with the
	// sample's sha256 in its meta. A second one gets another name.
	selectAct(t, a, "frag:0")
	n := len(a.samples)
	pressDrain(a, "q", "w")
	if len(a.samples) != n || !strings.Contains(a.wizTab().scratchText, `$api = "GetProcAddress" ascii`) {
		t.Errorf("fragment: %d tabs, text %q (status %q)", len(a.samples), a.wizTab().scratchText, a.Status())
	}
	name, ref := fmt.Sprintf("MAL_Win_%x_Agent", a.buf.ID[:4]), `reference_sha256 = "`+a.buf.ID.String()+`"`
	if h := a.wizTab(); h.scratchName != name || !strings.Contains(h.scratchText, "rule "+name+" {") || !strings.Contains(h.scratchText, ref) {
		t.Errorf("the fragment's rule: named %q, want %q with %s:\n%s", h.scratchName, name, ref, h.scratchText)
	}
	settleJobs(a)
	if d, r, _ := a.Wizard(); d == nil || r.Name != name || !strings.Contains(r.Text, ref) {
		t.Errorf("the wizard's rule: %q, want %q with %s:\n%s", r.Name, name, ref, r.Text)
	}
	drain(a, a.useAct("frag:0"))
	if h := a.wip.hosts[len(a.wip.hosts)-1]; len(a.wip.hosts) != 2 || h.scratchName != name+"_2" || !strings.Contains(h.scratchText, "rule "+name+"_2 {") || !strings.Contains(h.scratchText, ref) {
		t.Errorf("the second rule: %d rules in progress, named %q, want %q:\n%s", len(a.wip.hosts), h.scratchName, name+"_2", h.scratchText)
	}
}

// TestAgentConfirmAndStop: the confirm comes once a session (llm_confirm
// "first"); q x cancels a waiting turn and nothing is sent; the agent off
// says how to switch it on.
func TestAgentConfirmAndStop(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2", "Q")
	pressDrain(a, "q", "x")
	if len(fake.Requests()) != 0 || !strings.Contains(a.Status(), "nothing was sent") || len(a.ask.threads) != 0 {
		t.Fatalf("cancel: %d requests, status %q", len(fake.Requests()), a.Status())
	}
	pressDrain(a, "2", "Q", "q", "s")
	pressDrain(a, "2", "j", "Q") // another string: no confirm the second time
	if n := len(fake.Requests()); n != 2 {
		t.Fatalf("%d requests (status %q)", n, a.Status())
	}
	a.set.ui.LLMConfirm = "always"
	pressDrain(a, "2", "j", "Q")
	if n := len(fake.Requests()); n != 2 || !strings.Contains(screen(a), "READY TO SEND") {
		t.Errorf("always: %d requests", n)
	}

	off, _ := agentApp(t, 98, 22, fake)
	off.set.opts.LLM.Agent = ""
	pressDrain(off, "2", "Q")
	if !strings.Contains(off.Status(), "no agent: Settings → AGENT picks one (g O)") || len(fake.Requests()) != 2 {
		t.Errorf("off: %q", off.Status())
	}
}

// TestAgentMouse: the toolbar's Ask and Agent, a click on a card's
// buttons and the right-click menu reach the same commands.
func TestAgentMouse(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2")
	clickTool(t, a, "Ask")
	settleJobs(a)
	clickButton(t, a, "[send]")
	if len(fake.Requests()) != 1 {
		t.Fatalf("a click on [send] sent %d (status %q)", len(fake.Requests()), a.Status())
	}
	clickButton(t, a, "[reject]")
	if _, rej := a.ask.threads[0].th.Verdicts(); len(rej) != 1 || rej[0].ID != "H1" {
		t.Errorf("a click on [reject]: %v (status %q)", rej, a.Status())
	}
	pressDrain(a, "1") // Hex
	clickTool(t, a, "Agent")
	agentPage(t, a)
	if a.pageCmd() != "agent.page" {
		t.Errorf("lit page %q", a.pageCmd())
	}
}

// clickButton clicks the first drawn [text] on the screen.
func clickButton(t testing.TB, a *App, text string) {
	t.Helper()
	for y, l := range plain(a) {
		if x := strings.Index(l, text); x >= 0 {
			clickDrain(a, ansi.StringWidth(l[:x])+1, y, 1)
			settleJobs(a)
			return
		}
	}
	t.Fatalf("no %s on screen:\n%s", text, screen(a))
}

// TestGoldenAgent: the page with a confirm card, and with an answer card.
func TestGoldenAgent(t *testing.T) {
	for _, sz := range goldenSizes {
		fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
		a, _ := agentApp(t, sz[0], sz[1], fake)
		pressDrain(a, "2", "Q")
		checkGolden(t, "agent_confirm", sz[0], sz[1], a.Render())
		pressDrain(a, "q", "s")
		checkGolden(t, "agent_card", sz[0], sz[1], a.Render())
		// Kept, and shown in the KEPT ANSWERS card.
		pressDrain(a, "q", "k")
		settleJobs(a)
		kt := a.keptOf(a.sampleTab)
		if len(kt) != 1 {
			t.Fatalf("kept: %d (status %q)", len(kt), a.Status())
		}
		selectAct(t, a, "kept:"+kt[0].ID)
		pressDrain(a, "enter")
		checkGolden(t, "agent_kept", sz[0], sz[1], a.Render())
	}
}

// TestAgentGlossary: every word the Agent page draws is explained, and
// every Agent entry is drawn.
func TestAgentGlossary(t *testing.T) {
	var span evidence.Span
	have := false
	fake := agentFake(func() (evidence.Span, bool) { return span, have })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2")
	k, _ := a.panels[PanelCenter].view().(interface{ InspectKey() (string, bool) }).InspectKey()
	e, _ := a.ev.Key(k)
	span, have = e.Spans[0], true
	var frames []string
	shot := func() { frames = append(frames, screen(a)) }
	pressDrain(a, "Q")
	shot()
	pressDrain(a, "q", "s")
	shot()
	selectAct(t, a, "hyp:1")
	pressDrain(a, "q", "r")
	selectAct(t, a, "hyp:0")
	pressDrain(a, "q", "a")
	shot()
	pressDrain(a, "q", "k")
	shot()
	// A kept answer shown in its card, with a summary longer than the card shows.
	kt := a.keptOf(a.sampleTab)[0]
	kt.Turns[0].Result.Answer.Summary = strings.Repeat("a long summary of the answer ", 60)
	a.ask.keptOpen = kt.ID
	a.ask.ver++
	agentPage(t, a).Select("kept:" + kt.ID)
	shot()
	a.ask.keptOpen = ""
	a.ask.ver++
	pressDrain(a, "2", "j", "Q")
	shot()
	pressDrain(a, "2", "k", "Q") // the first string again: a replay
	shot()
	pressDrain(a, "1", "Q") // the byte under the Hex cursor
	shot()
	// A running turn and a failed one are drawn by hand.
	th := a.ask.threads[0]
	a.ask.run = &askRun{id: 99, thread: th, turn: &askTurn{q: llm.Ask{}}, started: a.now()}
	a.ask.run.text.WriteString("streaming…")
	a.ask.cur = 0
	a.ask.ver++
	shot()
	a.ask.run = nil
	th.th.Turns = append(th.th.Turns, th.th.Turns[0])
	th.th.Turns[len(th.th.Turns)-1].Result = &llm.Result{Status: llm.StatusFailed, Error: "claude failed"}
	th.th.Turns = append(th.th.Turns, th.th.Turns[0])
	th.th.Turns[len(th.th.Turns)-1].Kind = llm.TurnFollowUp
	th.th.Turns[len(th.th.Turns)-1].Words = strings.Repeat("why does it resolve the import at run time? ", 3) // longer than a title: "asked"
	th.th.Turns[len(th.th.Turns)-1].Result = &llm.Result{Status: llm.StatusRefused, Error: "x"}
	th.th.Turns = append(th.th.Turns, th.th.Turns[0])
	th.th.Turns[len(th.th.Turns)-1].Result = &llm.Result{Status: llm.StatusDeclined}
	th.th.Turns = append(th.th.Turns, th.th.Turns[0])
	th.th.Turns[len(th.th.Turns)-1].Result = &llm.Result{Status: llm.StatusOverBudget}
	th.th.Turns = append(th.th.Turns, th.th.Turns[1])
	a.ask.ver++
	agentPage(t, a).FoldAll(false)
	shot()
	all := strings.Join(frames, "\n")
	for _, g := range glossary {
		if g.scope != "Agent" || isAssistGloss(g) {
			continue
		}
		for _, term := range g.terms {
			if !strings.Contains(all, term) {
				t.Errorf("Agent: %q is never drawn", term)
			}
		}
	}
	for _, word := range []string{"AGENT", "TURN", "READY TO SEND", "RUNNING", "KEPT ANSWERS", "THREADS", "send", "cancel", "stop", "cart",
		"challenge", "reject", "accept", "keep", "follow up…", "ask again", "open thread", "YARA-X rule", "stop keeping", "asked", "about", "new rule", "recipe editor", "H1", "70%"} {
		if _, ok := explainTerm("Agent", word); !ok {
			t.Errorf("Agent: %q has no glossary entry", word)
		}
	}
}

// TestBudgetAgentKeystrokes: a keystroke on the Agent page is drawn
// within the 16 ms budget while the agent's text streams in.
func TestBudgetAgentKeystrokes(t *testing.T) {
	if why := racebuild.SkipBudget(); why != "" {
		t.Skip(why)
	}
	if testing.Short() {
		t.Skip("budget test")
	}
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2", "Q", "q", "s")
	for i := range 20 { // threads with cards, so the page has rows to move over
		pressDrain(a, "2")
		for range i % 5 {
			pressDrain(a, "j")
		}
		pressDrain(a, "q", "q")
		pasteDrain(a, fmt.Sprintf("question %d", i))
		pressDrain(a, "enter")
	}
	th := a.ask.threads[0]
	a.ask.cur = 0
	a.ask.run = &askRun{id: 1234, thread: th, turn: &askTurn{}, started: a.now()}
	chunk := strings.Repeat("the model is still writing its answer, ", 2)
	var worst []time.Duration
	for i := range 400 {
		start := time.Now()
		a.Update(askDeltaMsg{id: 1234, text: chunk})
		k := "j"
		if i%2 == 1 {
			k = "k"
		}
		a.Update(keyMsg(k))
		_ = a.Render()
		worst = append(worst, time.Since(start))
	}
	sort.Slice(worst, func(i, j int) bool { return worst[i] < worst[j] })
	if p95 := worst[len(worst)*95/100]; p95 > 16*time.Millisecond {
		t.Errorf("p95 %v over the 16 ms keystroke budget while deltas stream", p95)
	} else {
		t.Logf("p95 %v", p95)
	}
}

// explainTerm is what hovering word, drawn alone in scope, explains.
func explainTerm(scope, word string) (string, bool) {
	_, text, ok := lookupTermIn(nil, []string{scope}, []rune(word), 0)
	return text, ok
}

// TestAgentScrollFoldFilter: the cursor reaches every row of a long page
// (the last row of the last card too), space folds a card and unfolds it,
// earlier turns start folded, and / keeps only the cards that say what is
// typed.
func TestAgentScrollFoldFilter(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 98, 22, fake)
	pressDrain(a, "2", "Q", "q", "s")
	for _, q := range []string{"first follow-up", "second follow-up", "third follow-up"} {
		pressDrain(a, "q", "f")
		pasteDrain(a, q)
		pressDrain(a, "enter")
	}
	v := agentPage(t, a)
	if n := len(a.ask.threads[0].th.Turns); n != 4 {
		t.Fatalf("%d turns (status %q)", n, a.Status())
	}
	id := a.ask.threads[0].th.ID
	if !v.Folded(id+"/turn0") || !v.Folded(id+"/turn2") || v.Folded(id+"/turn3") {
		t.Error("the earlier turns do not start folded, or the last one does")
	}
	// G and j reach the bottom: the last card's last line is drawn.
	v.FoldAll(false)
	rows := v.Rows()
	pressDrain(a, "G")
	if !strings.Contains(screen(a), "next  Ask about the function that uses") {
		t.Errorf("the bottom of the page is not reachable:\n%s", screen(a))
	}
	pressDrain(a, "g", "g")
	for range rows {
		pressDrain(a, "j")
	}
	if top, vis, total := v.ScrollPos(); top+vis < total {
		t.Errorf("j stops at %d+%d of %d rows", top, vis, total)
	}
	// space folds the card under the cursor, and again unfolds it.
	if !v.Select("hyp:0") {
		t.Fatal("no hypothesis row")
	}
	before := v.Rows()
	pressDrain(a, "space")
	if v.Rows() >= before || !v.Folded(id+"/turn3") {
		t.Errorf("space did not fold the turn: %d rows, was %d", v.Rows(), before)
	}
	pressDrain(a, "space")
	if v.Rows() != before {
		t.Errorf("space did not unfold it: %d rows, want %d", v.Rows(), before)
	}
	// / filters the cards by what they say; Esc clears it.
	pressDrain(a, "/")
	for _, r := range "second follow" {
		k := string(r)
		if r == ' ' {
			k = "space"
		}
		pressDrain(a, k)
	}
	scr := screen(a)
	if !strings.Contains(scr, "/ filter: second follow") || !strings.Contains(scr, "second follow-up") || strings.Contains(scr, "third follow-up") {
		t.Errorf("filter:\n%s", scr)
	}
	pressDrain(a, "esc")
	if v.Filter() != "" || v.Rows() != before {
		t.Errorf("esc did not clear the filter (%q)", v.Filter())
	}
}

// TestProse: what the agent wrote is coloured by what it is.
func TestProse(t *testing.T) {
	segs := prose(`calls "GetProcAddress" at 0x401a40 over 4D 5A 90 with $cfg and `+"`xor eax`"+`; be added`, theme.Text)
	got := map[string]theme.Role{}
	for _, s := range segs {
		got[s.Text] = s.Role
	}
	for text, role := range map[string]theme.Role{`"GetProcAddress"`: theme.String, "0x401a40": theme.SynNumber, "4D 5A 90": theme.SynNumber, "$cfg": theme.SynVariable, "`xor eax`": theme.SynVariable} {
		if got[text] != role {
			t.Errorf("%q: role %v, want %v (%+v)", text, got[text], role, segs)
		}
	}
	for _, s := range segs {
		if strings.Contains(s.Text, "be") && s.Role != theme.Text {
			t.Errorf("plain words coloured: %+v", s)
		}
	}
}

// TestAgentOpenKept: Enter on a kept answer the tab has no thread for
// (another sample's, or an earlier session's) finds its subject here and
// shows the thread: nothing is sent and nothing runs (it used to
// start a turn with no sample, which panicked in the job).
func TestAgentOpenKept(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2", "Q", "q", "s", "q", "k")
	settleJobs(a)
	all, _ := a.agent.kept.All()
	if len(all) != 1 {
		t.Fatalf("kept: %d (status %q)", len(all), a.Status())
	}
	a.ask.threads, a.ask.cur = nil, -1 // as in a tab that never asked
	a.ask.ver++
	n := len(fake.Requests())
	// Enter on its row shows it there; [open thread] shows the thread.
	selectAct(t, a, "kept:"+all[0].ID)
	pressDrain(a, "enter")
	if a.ask.keptOpen != all[0].ID || a.ask.cur >= 0 || !strings.Contains(screen(a), "[open thread] [YARA-X rule] [stop keeping]") {
		t.Fatalf("Enter on a kept answer did not show it (status %q):\n%s", a.Status(), screen(a))
	}
	selectAct(t, a, "kept:"+all[0].ID+":open")
	pressDrain(a, "enter")
	settleJobs(a)
	if a.ask.run != nil || a.ask.prep || len(fake.Requests()) != n {
		t.Fatalf("opening a kept answer ran a turn: %d requests (status %q)", len(fake.Requests())-n, a.Status())
	}
	if a.ask.cur < 0 || a.ask.threads[a.ask.cur].th.ID != all[0].ID || !a.ask.threads[a.ask.cur].kept {
		t.Fatalf("the kept thread is not shown (status %q)", a.Status())
	}
	if !strings.Contains(a.Status(), "nothing was sent") || !strings.Contains(screen(a), "Answer 0") {
		t.Errorf("status %q:\n%s", a.Status(), screen(a))
	}
	// q k on its row stops keeping it: the file goes, and the ✦.
	selectAct(t, a, "kept:"+all[0].ID) // the card is folded under a thread: Select unfolds it
	pressDrain(a, "q", "k")
	settleJobs(a)
	if left, _ := a.agent.kept.All(); len(left) != 0 || len(a.keptOf(a.sampleTab)) != 0 || a.ask.threads[a.ask.cur].kept {
		t.Errorf("q k on a kept row: %d kept (status %q)", len(left), a.Status())
	}
}

// TestAgentWrap: the Agent page's text is cut to the card's width in
// cells: a word longer than a line (a path, hex) goes over several lines
// with nothing lost, wide characters count two cells, and a hidden
// character counts as the escape it is drawn as ("the
// pane does not wrap").
func TestAgentWrap(t *testing.T) {
	long := strings.Repeat("4d5a9000", 20) // 160 cells, no space
	for _, tc := range []struct {
		name, in string
		w        int
	}{
		{"long word", "the key is " + long + " in the config", 40},
		{"wide", strings.Repeat("漢字", 30) + " and more", 21},
		{"hidden", "name " + strings.Repeat("a\u202eb ", 30), 25},
		{"narrow", "abc def", 1},
	} {
		ls := wrap(tc.in, tc.w)
		for _, l := range ls {
			if n := ansi.StringWidth(l); n > tc.w {
				t.Errorf("%s: line %q is %d cells, over %d", tc.name, l, n, tc.w)
			}
			var drawn strings.Builder
			for _, s := range prose(l, theme.Text) {
				drawn.WriteString(s.Text)
			}
			if drawn.String() != l {
				t.Errorf("%s: drawn as %q, wrapped as %q", tc.name, drawn.String(), l)
			}
		}
		if tc.name == "long word" && strings.ReplaceAll(strings.Join(ls, ""), " ", "") != strings.ReplaceAll(tc.in, " ", "") {
			t.Errorf("long word: text lost: %q", ls)
		}
	}
	// A line of several pieces that is wider than the card goes over more
	// rows: a button whole, the later rows under the first one's text.
	l := line("x", "what", seg("    ", theme.Text), seg("answered · claude default · 1000 in / 100 out · ", theme.Dim), seg("$0.0100", theme.SynNumber), gap(), btn("follow up…", "followup"), gap(), btn("ask again", "again"))
	got := foldLine(l, 30)
	joined := ""
	for i, r := range got {
		n := 0
		for _, s := range r.Segs {
			n += ansi.StringWidth(s.Text)
			joined += s.Text
			if s.Act != "" && s.Text != "[follow up…]" && s.Text != "[ask again]" {
				t.Errorf("a button was cut: %q", s.Text)
			}
		}
		if n > 30 || r.Act != "x" || !strings.HasPrefix(r.Segs[0].Text, "    ") {
			t.Errorf("row %d: %d cells, act %q, %+v", i, n, r.Act, r.Segs)
		}
	}
	if len(got) < 3 || strings.Join(strings.Fields(joined), " ") != "answered · claude default · 1000 in / 100 out · $0.0100 [follow up…] [ask again]" {
		t.Errorf("folded into %d rows: %q", len(got), joined)
	}
	if one := foldLine(l, 200); len(one) != 1 {
		t.Errorf("a line that fits is %d rows", len(one))
	}
	// A rule line longer than the card is rows, the later ones marked.
	rows := ruleRows(seg("    ", theme.Text), `$s1 = "`+strings.Repeat("A", 100)+`" ascii wide`, 60)
	if len(rows) < 2 {
		t.Fatalf("a long rule line is %d row(s)", len(rows))
	}
	text := ""
	for i, r := range rows {
		n := 0
		for _, s := range r {
			n += ansi.StringWidth(s.Text)
		}
		if n > 60 {
			t.Errorf("rule row %d is %d cells", i, n)
		}
		if i > 0 && r[1].Text != foldMark {
			t.Errorf("rule row %d has no fold mark: %+v", i, r)
		}
		for _, s := range r[min(i, 1)+1:] {
			text += s.Text
		}
	}
	if !strings.Contains(text, strings.Repeat("A", 100)) {
		t.Errorf("rule text lost: %q", text)
	}
}

func keptThread(id, subject, summary string) *llmstore.Thread {
	return &llmstore.Thread{ID: id, Subject: subject, Kind: llm.SubjectString, Turns: []llmstore.Turn{{Kind: llm.TurnAsk,
		Result: &llm.Result{Status: llm.StatusAnswered, Answer: &llm.Answer{Classification: "config", Summary: summary}}}}}
}

// TestAgentKeptAll: the answers kept in this sample are on the page a line
// each, with the question (there was every summary whole: a wall of
// text); one is shown at a time, its summary cut to keptSummaryLines;
// another sample's are not listed and give no ✦; the card is above the
// shown thread and folded while there is one; and one whose subject is
// not found again opens to read, with nothing asked of it.
func TestAgentKeptAll(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	summary := strings.Repeat("the string names the C2 host and its port ", 30) + "END-OF-SUMMARY"
	var list []*llmstore.Thread
	for i := range 60 {
		kt := keptThread(fmt.Sprintf("20261101T0000%02d-0000beef", i), fmt.Sprintf("string:%040x", i+1), summary)
		kt.Where.Sample = a.buf.ID.String()
		kt.Turns[0].Words = fmt.Sprintf("is number %d the C2 host?", i)
		list = append(list, kt)
	}
	other := keptThread("20261102T000000-0000f00d", "string:"+strings.Repeat("ab", 20), "OTHER-SAMPLE")
	other.Where.Sample = strings.Repeat("ee", 32)
	a.applyKept(askKeptMsg{list: append(list, other)})
	pressDrain(a, "q", "p")
	body := func() (rows map[string]int, text string) {
		c, ok := a.keptCard(a.sampleTab, false)
		if !ok {
			t.Fatal("no kept card")
		}
		rows = map[string]int{}
		for _, l := range c.Body {
			rows[l.Act]++
			for _, s := range l.Segs {
				text += s.Text
			}
			text += "\n"
		}
		return rows, text
	}
	rows, text := body()
	if len(rows) != 60 || strings.Count(text, "\n") != 60 || strings.Contains(text, "END-OF-SUMMARY") || strings.Contains(text, "OTHER-SAMPLE") {
		t.Fatalf("%d kept answers on %d lines, want 60 on 60:\n%s", len(rows), strings.Count(text, "\n"), text)
	}
	for _, want := range []string{"▸ ✦ is number 7 the C2 host? · string:000000000000… · config · "} {
		if !strings.Contains(text, want) {
			t.Errorf("no row %q:\n%s", want, text)
		}
	}
	if !a.hasKept(a.sampleTab, list[3].Subject) || a.hasKept(a.sampleTab, other.Subject) || a.keptSummary(a.sampleTab, other.Subject) != nil {
		t.Error("the ✦ is not this sample's alone")
	}
	if !strings.Contains(screen(a), "KEPT ANSWERS · 60  ✦ kept in this sample") {
		t.Errorf("title:\n%s", screen(a))
	}
	// Enter shows one: the question, six lines of the summary and its
	// buttons. Enter on another shows that one and closes the first.
	for _, i := range []int{5, 7} {
		selectAct(t, a, "kept:"+list[i].ID)
		pressDrain(a, "enter")
		rows, text = body()
		if a.ask.keptOpen != list[i].ID || rows["kept:"+list[i].ID+":open"] != 1 || len(rows) != 61 {
			t.Fatalf("answer %d is not the one shown: open %q, %d rows", i, a.ask.keptOpen, len(rows))
		}
		if n := rows["kept:"+list[i].ID]; n != 1+1+1+keptSummaryLines+1 { // the row, asked, about, the summary's head, "more lines"
			t.Errorf("answer %d shown on %d lines", i, n)
		}
		for _, want := range []string{fmt.Sprintf("  asked  is number %d the C2 host?", i), "  about  string:", " more lines: the thread has them all", "[open thread] [YARA-X rule] [stop keeping]"} {
			if !strings.Contains(text, want) {
				t.Errorf("answer %d shown without %q:\n%s", i, want, text)
			}
		}
		if strings.Contains(text, "END-OF-SUMMARY") {
			t.Errorf("answer %d is shown whole", i)
		}
		if act := agentPage(t, a).CursorAct(); act != "kept:"+list[i].ID {
			t.Errorf("the cursor is on %q", act)
		}
	}
	pressDrain(a, "enter") // again: it closes
	if rows, _ = body(); a.ask.keptOpen != "" || len(rows) != 60 {
		t.Errorf("Enter again did not close it: %q, %d rows", a.ask.keptOpen, len(rows))
	}
	// The last one's thread opens, though the sample has no such string.
	last := list[59]
	n := len(fake.Requests())
	selectAct(t, a, "kept:"+last.ID)
	pressDrain(a, "enter")
	selectAct(t, a, "kept:"+last.ID+":open")
	pressDrain(a, "enter")
	settleJobs(a)
	th := a.curThread()
	if th == nil || th.th.ID != last.ID || !th.foreign || len(fake.Requests()) != n {
		t.Fatalf("the kept answer did not open to read: %+v (status %q)", th, a.Status())
	}
	if s := screen(a); !strings.Contains(s, "END-OF-SUMMARY") || !strings.Contains(s, "to read") {
		t.Errorf("the answer is not on screen:\n%s", s)
	}
	// The kept card is above the thread, folded now that one is shown.
	if !agentPage(t, a).Folded("kept") {
		t.Error("the kept card is not folded while a thread is shown")
	}
	s := plain(a)
	kept := slices.IndexFunc(s, func(l string) bool { return strings.Contains(l, "KEPT ANSWERS · 60") })
	turn := slices.IndexFunc(s, func(l string) bool { return strings.Contains(l, "TURN 1") })
	if kept < 0 || turn < 0 || kept > turn {
		t.Errorf("KEPT ANSWERS on row %d, TURN 1 on row %d", kept, turn)
	}
	// Nothing is asked of it here.
	pressDrain(a, "q", "f")
	if a.Status() != foreignWhy || a.ask.prep || len(fake.Requests()) != n {
		t.Errorf("follow up on an answer whose subject is not here: status %q", a.Status())
	}
	pressDrain(a, "q", "g")
	if len(fake.Requests()) != n {
		t.Error("ask again sent a turn for an answer whose subject is not here")
	}
}

// TestAgentAnswerRule: q Y makes a rule in progress of the shown
// thread's answer, and of the kept answer under the cursor: the subject
// as its first string, the agent's fragments after it, no import line,
// and the cart untouched. The text compiles against the prelude whatever
// the summary, the label and the fragments hold.
func TestAgentAnswerRule(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2", "Q", "q", "s")
	settleJobs(a)
	th := a.curThread()
	if th == nil || th.sub.String == nil {
		t.Fatalf("no string thread (status %q)", a.Status())
	}
	value, tabs, items := th.sub.String.Value, len(a.samples), len(a.cartItems(a.sampleTab))
	check := func(how, name string) {
		t.Helper()
		text := a.wizTab().scratchText
		if got := a.wizTab().scratchName; got != name {
			t.Errorf("%s: the rule is named %q, want %q", how, got, name)
		}
		for _, want := range []string{"rule " + name + "\n", `reference_sha256 = "` + a.buf.ID.String() + `"`, `description = "Answer 0: a dynamic import name."`, `"` + value + `"`, `$api = "GetProcAddress" ascii`, "any of them"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the rule has no %q (status %q):\n%s", how, want, a.Status(), text)
			}
		}
		if strings.HasPrefix(text, "import ") || strings.Contains(text, "\nimport ") || len(a.samples) != tabs {
			t.Errorf("%s: an import line, or a new tab (%d):\n%s", how, len(a.samples), text)
		}
		if res := wizhome.Lint(wizard.Rendered{Name: name, Text: text}, rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports); !res.Compiles {
			t.Errorf("%s: the rule does not compile: %+v\n%s", how, res.Findings, text)
		}
	}
	pressDrain(a, "q", "Y")
	settleJobs(a)
	auto := fmt.Sprintf("MAL_Win_%x_Agent", a.buf.ID[:4])
	check("q Y on the thread", auto)
	// Kept, and from its row in a tab that has no thread for it.
	pressDrain(a, "q", "p", "q", "k")
	settleJobs(a)
	all, _ := a.agent.kept.All()
	if len(all) != 1 {
		t.Fatalf("kept: %d (status %q)", len(all), a.Status())
	}
	a.ask.threads, a.ask.cur = nil, -1
	a.ask.ver++
	selectAct(t, a, "kept:"+all[0].ID)
	pressDrain(a, "enter")
	clickButton(t, a, "[YARA-X rule]")
	settleJobs(a)
	check("[YARA-X rule] on a kept answer", auto+"_2")
	if got := len(a.cartItems(a.sampleTab)); got != items {
		t.Errorf("the cart went from %d to %d items", items, got)
	}

	// The text alone, with what a sample's author can put in it.
	for _, tc := range []struct {
		name    string
		ans     llm.Answer
		about   string
		snippet string
		n       int
	}{
		{"quotes and a comment end", llm.Answer{Summary: "says \"hi\" */ and \\ more\nline two", Classification: "c2 */",
			RuleFragments: []string{`$a = "one"`, `$a = "two" wide`, `$ = { 4D 5A }`, "uint16(0) == 0x5A4D */ and filesize < 1MB", "$multi = \"x\"\n$line = \"y\""}},
			`string "a */ b\x00\u202e"`, `$s1 = "cmd.exe /c \"x\"" ascii`, 4},
		{"nothing to write", llm.Answer{Summary: "\x00\xff\u202e"}, "bytes 0x0+4", "", 0},
		{"the subject alone", llm.Answer{Summary: strings.Repeat(`a "long" one `, 100)}, "function sub_401000", "$h1 = { 55 8B EC ?? ?? 5D C3 }", 1},
	} {
		// With no sample the rule has the plain name and no
		// reference_sha256.
		text, n := answerRuleText(&tc.ans, tc.about, tc.snippet, agentRule{name: answerRuleName})
		if strings.Contains(text, "reference_sha256") || !strings.Contains(text, "rule "+answerRuleName+"\n") {
			t.Errorf("%s: a rule with no sample:\n%s", tc.name, text)
		}
		if n != tc.n {
			t.Errorf("%s: %d strings, want %d:\n%s", tc.name, n, tc.n, text)
		}
		res := wizhome.Lint(wizard.Rendered{Name: answerRuleName, Text: text}, rulesets.DefaultPrelude, wizard.DefaultSetup("").Imports)
		if !res.Compiles {
			t.Errorf("%s: does not compile: %+v\n%s", tc.name, res.Findings, text)
		}
		for _, f := range res.Findings {
			if strings.Contains(f.Text, "description") {
				t.Errorf("%s: the lint does not take the description: %+v", tc.name, f)
			}
		}
		if strings.ContainsAny(text, "\x00\u202e") || strings.Contains(text, "\nimport ") {
			t.Errorf("%s: raw bytes or an import in the rule:\n%q", tc.name, text)
		}
	}
}
