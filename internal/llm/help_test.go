package llm_test

import (
	"context"
	"strings"
	"testing"

	"staticbench/internal/llm"
	"staticbench/internal/llm/llmtest"
)

func draftRule(name string) llm.DraftRule {
	return llm.DraftRule{Name: name, Text: "rule " + name + " {\n  meta:\n    description = \"x\"\n  strings:\n    $a = \"abc\"\n  condition:\n    $a\n}\n", Why: "w"}
}

func draftPlugin() llm.PluginDraft {
	return llm.PluginDraft{Name: "my-fmt", Kind: "engine", Why: "w", Files: []llm.DraftFile{
		{Path: "plugin.toml", Content: "name = \"my-fmt\"\n"}, {Path: "main.go", Content: "package main\n"}}}
}

// TestCheckDrafts: drafted rules and plugin drafts are held to their
// rules before anything is written or compiled.
func TestCheckDrafts(t *testing.T) {
	cases := []struct {
		name string
		edit func(a *llm.Answer)
		want string
	}{
		{"ok", func(*llm.Answer) {}, ""},
		{"import", func(a *llm.Answer) { a.DraftedRules[0].Text = "import \"pe\"\n" + a.DraftedRules[0].Text }, "import line"},
		{"bad name", func(a *llm.Answer) { a.DraftedRules[0].Name = "9x" }, "not a rule identifier"},
		{"twice", func(a *llm.Answer) { a.DraftedRules = append(a.DraftedRules, draftRule("R1")) }, "used twice"},
		{"other rule", func(a *llm.Answer) { a.DraftedRules[0].Name = "R2" }, "does not define rule R2"},
		{"too many rules", func(a *llm.Answer) {
			a.DraftedRules = []llm.DraftRule{draftRule("A"), draftRule("B"), draftRule("C"), draftRule("D"), draftRule("E")}
		}, "5 drafted_rules"},
		{"plugin name", func(a *llm.Answer) { a.DraftedPlugins[0].Name = "My Fmt" }, "not a plugin name"},
		{"plugin kind", func(a *llm.Answer) { a.DraftedPlugins[0].Kind = "llm" }, "kind \"llm\""},
		{"dotdot", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Path = "../../x.go" }, "each part"},
		{"absolute", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Path = "/etc/x" }, "each part"},
		{"hidden", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Path = ".git/config" }, "each part"},
		{"backslash", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Path = `a\b.go` }, `has a \`},
		{"no manifest", func(a *llm.Answer) { a.DraftedPlugins[0].Files[0].Path = "README.md" }, "no plugin.toml"},
		{"dup", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Path = "PLUGIN.toml" }, "there twice"},
		{"big", func(a *llm.Answer) { a.DraftedPlugins[0].Files[1].Content = strings.Repeat("x", llm.MaxDraftFile+1) }, "content is over"},
		{"two plugins", func(a *llm.Answer) { a.DraftedPlugins = append(a.DraftedPlugins, draftPlugin()) }, "2 drafted_plugins"},
	}
	for _, c := range cases {
		a := answer("bytes:x")
		a.DraftedRules = []llm.DraftRule{draftRule("R1")}
		a.DraftedPlugins = []llm.PluginDraft{draftPlugin()}
		c.edit(&a)
		err := a.Check("bytes:x", llm.Known{}, nil)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

type fakeVerifier struct {
	calls int
	fix   []string // what each call asks to fix
}

func (v *fakeVerifier) Verify(_ context.Context, _ *llm.Sample, a *llm.Answer) llm.Verification {
	fix := ""
	if v.calls < len(v.fix) {
		fix = v.fix[v.calls]
	}
	v.calls++
	ok := fix == ""
	return llm.Verification{Checks: []llm.Check{{What: "rule " + a.DraftedRules[0].Name, OK: ok}}, Fix: fix}
}

// TestVerifySentBackOnce: what the verifier finds is sent back once; the
// answer after that is kept with its checks; a replay is checked again
// with nothing sent.
func TestVerifySentBackOnce(t *testing.T) {
	fx := buildFixture(8, 0x10, false)
	smp := open(t, fx.data)
	sub, err := smp.BytesSubject(fx.textOffset, 18)
	if err != nil {
		t.Fatal(err)
	}
	a1 := answer(sub.Key)
	a1.DraftedRules = []llm.DraftRule{draftRule("First")}
	a2 := answer(sub.Key)
	a2.DraftedRules = []llm.DraftRule{draftRule("Second")}
	fake := &llmtest.Fake{NoTools: true, Replies: []llmtest.Reply{{Text: llmtest.AnswerJSON(a1)}, {Text: llmtest.AnswerJSON(a2)}}}
	v := &fakeVerifier{fix: []string{"rule First: line 7: syntax error", "rule Second: still wrong"}}
	cache := map[string]*llm.Result{}
	ag := &llm.Agent{Provider: fake, Verify: v, Cache: mapCache(cache)}
	q := llm.Ask{Subject: sub, Task: llm.PromptRuleHelp}
	res, err := ag.Run(context.Background(), smp, q)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != llm.StatusAnswered || !res.Rechecked || res.Requests != 2 || res.Answer.DraftedRules[0].Name != "Second" {
		t.Fatalf("result %+v", res)
	}
	if len(res.Checks) != 1 || res.Checks[0].OK {
		t.Errorf("checks %+v: the second answer's checks are kept as they are", res.Checks)
	}
	back := lastUserText(fake.Requests()[1])
	if !strings.Contains(back, "staticbench checked what you drafted") || !strings.Contains(back, "line 7: syntax error") {
		t.Errorf("sent back: %s", back)
	}
	sys := fake.Requests()[0].System
	if !strings.Contains(sys[len(sys)-1].Text, "drafted_rules") {
		t.Errorf("the task prompt is not rule help: %s", sys[len(sys)-1].Text)
	}
	// A replay sends nothing and is checked again.
	v.fix = nil
	res, err = ag.Run(context.Background(), smp, q)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Replay || len(fake.Requests()) != 2 || v.calls != 3 || !res.Checks[0].OK {
		t.Errorf("replay %+v, %d calls", res, v.calls)
	}
}

type mapCache map[string]*llm.Result

func (m mapCache) Get(k string) (*llm.Result, bool) {
	r, ok := m[k]
	if !ok {
		return nil, false
	}
	cp := *r
	return &cp, true
}
func (m mapCache) Put(k string, r *llm.Result) error { cp := *r; m[k] = &cp; return nil }

// TestPluginReference: plugin help is given the kind's scaffold and the
// parts of PLUGINS.md it needs, fenced; another kind's section is not.
func TestPluginReference(t *testing.T) {
	fx := buildFixture(8, 0x10, false)
	smp := open(t, fx.data)
	sub, err := smp.BlobSubject(0, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"engine", "view", "transform"} {
		req, _, err := (&llm.Agent{Provider: &llmtest.Fake{NoTools: true}}).Prepare(smp, llm.Ask{Subject: sub, Task: llm.PromptPluginHelp, PluginKind: kind})
		if err != nil {
			t.Fatal(err)
		}
		text := lastUserText(*req)
		for _, want := range []string{" " + kind + " plugin. The reference", "reference: scaffold: plugin.toml", "reference: scaffold: main.go", "reference: docs/PLUGINS.md: The handshake", "reference: docs/PLUGINS.md: The manifest"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q", kind, want)
			}
		}
		if kind != "engine" && strings.Contains(text, "### An engine: `engine.analyze`") {
			t.Errorf("%s: has the engine section", kind)
		}
	}
	if _, err := llm.PluginReference("llm"); err == nil {
		t.Error("an unknown kind is refused")
	}
	// The kind is in the replay key.
	ag := &llm.Agent{Provider: &llmtest.Fake{NoTools: true}}
	if ag.ReplayKey(llm.Ask{Subject: sub, Task: llm.PromptPluginHelp, PluginKind: "view"}) == ag.ReplayKey(llm.Ask{Subject: sub, Task: llm.PromptPluginHelp, PluginKind: "engine"}) {
		t.Error("the kind is not in the replay key")
	}
}
