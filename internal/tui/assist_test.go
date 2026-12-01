package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/llm"
	"staticbench/internal/llm/assist"
	"staticbench/internal/llm/llmtest"
	"staticbench/internal/plugin"
	"staticbench/internal/wizard/wizhome"
)

// assistFake answers each help task with what it drafts: rule help a
// rule that does not compile the first time and does the second, recipe
// help a recipe over the first 16 bytes, plugin help the scaffold of an
// engine.
func assistFake(t *testing.T) *llmtest.Fake {
	ruleTurns := 0
	return &llmtest.Fake{NoTools: true, ProviderName: "claude", ModelName: "default", Func: func(_ int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		i := strings.Index(text, "Subject: ")
		key := text[i+len("Subject: "):]
		key = key[:strings.IndexAny(key, " \n")]
		a := llm.Answer{Subject: key, Classification: "rule", Summary: "help"}
		sys := req.System[len(req.System)-1].Text
		sample := ""
		if j := strings.Index(text, "Sample: sha256 "); j >= 0 {
			sample = text[j+15 : j+15+64]
		}
		switch {
		case strings.Contains(sys, "drafted_plugins:"):
			files, err := plugin.ScaffoldFiles("fixture-fmt", plugin.Engine, plugin.Exec)
			if err != nil {
				t.Error(err)
			}
			d := llm.PluginDraft{Name: "fixture-fmt", Kind: "engine", Why: "reads the fixture's header"}
			for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
				d.Files = append(d.Files, llm.DraftFile{Path: f, Content: string(files[f])})
			}
			a.DraftedPlugins = []llm.PluginDraft{d}
		case strings.Contains(sys, "drafted_rules:"):
			cond := "filesize > 0"
			if len(req.Messages) == 1 { // the first try of a turn
				ruleTurns++
				if ruleTurns == 1 {
					cond = "$nope"
				}
			}
			a.DraftedRules = []llm.DraftRule{{Name: "Assist_Draft", Text: "rule Assist_Draft {\n  meta:\n    description = \"drafted\"\n  condition:\n    " + cond + "\n}\n", Why: "matches anything"}}
		case strings.Contains(sys, "proposed_recipes, the recipes"):
			a.ProposedRecipes = []llm.Recipe{{Buffer: sample, Offset: 0, Length: 16, Steps: "xor(key=0x5a)", Why: "a guess"}}
		}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a), CostUSD: 0.01}
	}}
}

// TestAssistAgent is rule help in the TUI: rule help from the
// Wizard drafts a rule that is sent back once when it does not compile,
// then compiled and tested before the card shows it, and opens as a new
// draft rule tab; recipe help's recipe is run and opens unapplied in the
// recipe editor; plugin help's draft is written under plugins/_drafts,
// is not listed or started, and is installed off.
func TestAssistAgent(t *testing.T) {
	fake := assistFake(t)
	a, paths := agentApp(t, 160, 48, fake)
	var frames []string
	shot := func() { frames = append(frames, screen(a)) }

	// Rule help from the Wizard.
	pressDrain(a, "W")
	settle(a)
	pressDrain(a, "q", "h")
	if a.ask.cur < 0 || !strings.HasPrefix(a.ask.threads[a.ask.cur].label, "rule help: ") {
		t.Fatalf("no rule help thread (status %q)", a.Status())
	}
	pressDrain(a, "q", "s") // the session's first send is confirmed
	settle(a)
	reqs := fake.Requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests for rule help, want 2 (a compile error sent back once); status %q", len(reqs), a.Status())
	}
	if pk := reqs[0].Messages[0].Text(); !strings.Contains(pk, "Subject: rule:") || !strings.Contains(pk, "rule text") {
		t.Errorf("rule help packet:\n%s", pk)
	}
	if back := reqs[1].Messages[2].Text(); !strings.Contains(back, "rule Assist_Draft does not compile") {
		t.Errorf("sent back: %s", back)
	}
	scr := screen(a)
	for _, want := range []string{"rule help: ", "drafted rule  Assist_Draft", "[open as draft]", "✓ checked compiles against the prelude", "this sample: matches", "filesize > 0"} {
		if !strings.Contains(scr, want) {
			t.Errorf("rule help card lacks %q:\n%s", want, scr)
		}
	}
	shot()
	sampleTab := a.sampleTab
	selectAct(t, a, "draft:0")
	pressDrain(a, "q", "w")
	settle(a)
	if !a.wizTab().scratch || !strings.Contains(a.wizTab().scratchText, "rule Assist_Draft") || a.wizTab().scratchName != "Assist_Draft" {
		t.Fatalf("q w did not begin the drafted rule (status %q)", a.Status())
	}

	// Recipe help over the Hex cursor's bytes.
	a.switchTab(slices.Index(a.samples, sampleTab))
	pressDrain(a, "1", "q", "d")
	settle(a)
	scr = screen(a)
	for _, want := range []string{"recipe help: ", "xor(key=0x5a)", "✓ checked makes 16 bytes"} {
		if !strings.Contains(scr, want) {
			t.Errorf("recipe help card lacks %q:\n%s", want, scr)
		}
	}
	shot()
	tabs := len(a.samples)
	selectAct(t, a, "recipe:0")
	pressDrain(a, "q", "w")
	if a.recipeEd == nil || a.recipeEd.text != "xor(key=0x5a)" || len(a.samples) != tabs {
		t.Fatalf("the recipe is not open unapplied in the editor (status %q)", a.Status())
	}
	pressDrain(a, "esc")

	// Plugin help: a parser for the bytes, described in the editor.
	pressDrain(a, "1", "q", "n")
	pasteDrain(a, "read the fixture's header")
	pressDrain(a, "enter")
	settle(a)
	last := fake.Requests()[len(fake.Requests())-1]
	if pk := last.Messages[0].Text(); !strings.Contains(pk, "wants an engine plugin") || !strings.Contains(pk, "read the fixture's header") {
		t.Errorf("plugin help packet lacks the kind or the words")
	}
	draft := filepath.Join(paths.Plugins, assist.DraftsDir, "fixture-fmt")
	if _, err := os.Stat(filepath.Join(draft, "main.go")); err != nil {
		t.Fatalf("the draft was not written: %v (status %q)", err, a.Status())
	}
	if got := plugin.List(paths.Plugins); len(got) != 0 {
		t.Errorf("a draft is listed: %+v", got)
	}
	scr = screen(a)
	for _, want := range []string{"plugin help (engine): ", "plugin draft  fixture-fmt", "engine · 3 files", "[install draft]", "✓ checked written to", "plugin.toml  main.go  go.mod"} {
		if !strings.Contains(scr, want) {
			t.Errorf("plugin help card lacks %q:\n%s", want, scr)
		}
	}
	agentPage(t, a).FoldAll(false)
	a.ask.ver++
	shot()
	if !strings.Contains(screen(a), "PLUGIN DRAFTS · 1") {
		t.Errorf("no drafts card:\n%s", screen(a))
	}

	// Install: moved into plugins/, listed, off.
	a.set.ui.Plugins = []string{"fixture-fmt"} // an earlier plugin's switch
	selectAct(t, a, "install:fixture-fmt")
	pressDrain(a, "q", "i")
	settle(a)
	got := plugin.List(paths.Plugins)
	if len(got) != 1 || got[0].Name != "fixture-fmt" || got[0].Dir != filepath.Join(paths.Plugins, "fixture-fmt") {
		t.Fatalf("after install: %+v (status %q)", got, a.Status())
	}
	if len(a.set.ui.Plugins) != 0 || !strings.Contains(a.Status(), "installed fixture-fmt, off") {
		t.Errorf("install: plugins on %v, status %q", a.set.ui.Plugins, a.Status())
	}
	if _, err := os.Stat(draft); err == nil {
		t.Error("the draft is still in _drafts")
	}

	// A failed check and the other kinds are drawn by hand.
	th := a.ask.threads[a.ask.cur]
	res := th.th.Turns[len(th.th.Turns)-1].Result
	res.Checks[0].OK = false
	p := res.Answer.DraftedPlugins[0]
	res.Answer.DraftedPlugins = []llm.PluginDraft{p, p}
	res.Answer.DraftedPlugins[0].Kind, res.Answer.DraftedPlugins[1].Kind = "view", "transform"
	a.ask.ver++
	shot()

	// By mouse: [open as draft] opens the drafted rule too.
	for i := range a.ask.threads {
		if strings.HasPrefix(a.ask.threads[i].label, "rule help: ") {
			a.ask.cur = i
		}
	}
	a.ask.ver++
	tabs = len(a.samples)
	if !clickText(t, a, "[open as draft]") || len(a.samples) != tabs || !a.wizTab().scratch {
		t.Errorf("a click on [open as draft]: %d tabs (status %q)", len(a.samples), a.Status())
	}
	a.switchTab(slices.Index(a.samples, sampleTab))

	// Rule help from the Library's drawer: the drawer's rule is the subject.
	fp := &fakeProber{}
	a.probes.init(fp)
	a.publisher = &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, a.buf.ID)}
	pressDrain(a, "L")
	a.LibraryView().SelectRule("MAL_Win_Alpha")
	settle(a)
	a.Render()
	n := len(fake.Requests())
	pressDrain(a, "q", "h")
	settle(a)
	if len(fake.Requests()) == n {
		t.Fatalf("no rule help from the drawer (status %q)", a.Status())
	}
	if pk := fake.Requests()[n].Messages[0].Text(); !strings.Contains(pk, "MAL_Win_Alpha") || !strings.Contains(pk, "Subject: rule:") {
		t.Errorf("drawer rule help packet:\n%s", pk)
	}
	if th := a.ask.threads[a.ask.cur]; th.label != "rule help: MAL_Win_Alpha" {
		t.Errorf("thread %q", th.label)
	}

	// Every word the help answers draw is explained.
	frames = append(frames, screen(a))
	all := strings.Join(frames, "\n")
	for _, g := range assistGloss {
		for _, term := range g.terms {
			if !strings.Contains(all, term) {
				t.Errorf("Agent: %q is never drawn", term)
			}
			if _, ok := explainTerm("Agent", term); !ok {
				t.Errorf("Agent: %q has no glossary entry", term)
			}
		}
	}
}

// TestGoldenAssist: the card of a rule help answer, its drafted rule and
// what the check found; and of a plugin help answer.
func TestGoldenAssist(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _ := agentApp(t, sz[0], sz[1], assistFake(t))
		// The draft's author is in its text, and the text's hash is in the
		// frame: a named author, not whoever runs the test.
		a.wizHome = &wizhome.Home{Author: "sm"}
		pressDrain(a, "W")
		settle(a)
		pressDrain(a, "q", "h", "q", "s")
		settle(a)
		checkGolden(t, "agent_rule_help", sz[0], sz[1], a.Render())
		pressDrain(a, "1", "q", "n", "enter")
		settle(a)
		checkGolden(t, "agent_plugin_help", sz[0], sz[1], a.Render())
	}
}
