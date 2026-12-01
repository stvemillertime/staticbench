package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/llmtest"
	"staticbench/internal/plugin"
	"staticbench/testdata/gen"
)

// helpFake answers with what each help task drafts: a rule (broken the
// first time), a recipe, or the scaffold of the plugin kind asked for.
func helpFake(t *testing.T) *llmtest.Fake {
	return &llmtest.Fake{Func: func(n int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		i := strings.Index(text, "Subject: ")
		key := text[i+9:]
		key = key[:strings.IndexByte(key, ' ')]
		a := llm.Answer{Subject: key, Classification: "rule", Summary: "help"}
		sys := req.System[len(req.System)-1].Text
		switch {
		case strings.Contains(sys, "drafted_plugins:"):
			files, err := plugin.ScaffoldFiles("calls-fmt", plugin.Engine, plugin.Exec)
			if err != nil {
				t.Error(err)
			}
			d := llm.PluginDraft{Name: "calls-fmt", Kind: "engine", Why: "reads the fixture"}
			for _, f := range []string{"plugin.toml", "main.go", "go.mod"} {
				d.Files = append(d.Files, llm.DraftFile{Path: f, Content: string(files[f])})
			}
			a.DraftedPlugins = []llm.PluginDraft{d}
		case strings.Contains(sys, "drafted_rules:"):
			cond := "$a"
			if n == 0 {
				cond = "$missing" // sent back once
			}
			a.DraftedRules = []llm.DraftRule{{Name: "Calls_Fixture", Text: "rule Calls_Fixture {\n  strings:\n    $a = \"calls.fixture.b\"\n  condition:\n    is_pe and " + cond + "\n}\n", Why: "the fixture string"}}
		}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a)}
	}}
}

// TestLLMAskHelp: rule help compiles and tests the drafted rule (a
// compile error is sent back once); plugin help writes the draft under
// plugins/_drafts, which is not listed until install-draft, and then off.
func TestLLMAskHelp(t *testing.T) {
	hermeticHome(t)
	home := os.Getenv(config.EnvHome)
	data, _ := gen.CallsPE32()
	p := filepath.Join(t.TempDir(), "calls.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := helpFake(t)
	useFake(t, fake)
	out, _ := run(t, "llm", "ask", p, "--string", "calls.fixture.b", "--help-with", "rule", "--floss", noFloss)
	for _, want := range []string{"drafted rule Calls_Fixture", "checked rule Calls_Fixture: ok", "compiles against the prelude", "calls.exe: matches (1 hits of $a)", "sent back once"} {
		if !strings.Contains(out, want) {
			t.Errorf("rule help lacks %q:\n%s", want, out)
		}
	}
	if back := fake.Requests()[1].Messages[2].Text(); !strings.Contains(back, "rule Calls_Fixture does not compile") {
		t.Errorf("sent back: %s", back)
	}

	out, _ = run(t, "llm", "ask", p, "--blob", "0:0x40", "--help-with", "plugin", "--floss", noFloss)
	draft := filepath.Join(home, "plugins", "_drafts", "calls-fmt")
	for _, want := range []string{"drafted plugin calls-fmt (engine, 3 files)", "checked plugin calls-fmt: ok", "written to " + draft} {
		if !strings.Contains(out, want) {
			t.Errorf("plugin help lacks %q:\n%s", want, out)
		}
	}
	if pk := fake.Requests()[len(fake.Requests())-1].Messages[0].Text(); !strings.Contains(pk, "reference: scaffold: main.go") {
		t.Error("plugin help was not given the scaffold")
	}
	out, _ = run(t, "plugin", "list")
	if strings.Contains(out, "calls-fmt") {
		t.Errorf("a draft is listed:\n%s", out)
	}
	out, _ = run(t, "plugin", "drafts")
	if !strings.Contains(out, "calls-fmt") || !strings.Contains(out, "engine") {
		t.Errorf("drafts:\n%s", out)
	}
	// Switched on by an earlier plugin of that name: install switches it off.
	if err := config.WriteUI(filepath.Join(home, "ui.toml"), config.UI{Plugins: []string{"calls-fmt"}}); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "plugin", "install-draft", "calls-fmt")
	if !strings.Contains(out, "installed "+filepath.Join(home, "plugins", "calls-fmt")+", off") {
		t.Errorf("install:\n%s", out)
	}
	ui, err := config.ReadUI(filepath.Join(home, "ui.toml"))
	if err != nil || len(ui.Plugins) != 0 {
		t.Errorf("ui.toml plugins %v %v", ui.Plugins, err)
	}
	out, _ = run(t, "plugin", "list")
	if !strings.Contains(out, "calls-fmt") || !strings.Contains(out, " off ") {
		t.Errorf("after install:\n%s", out)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--string", "calls.fixture.b", "--help-with", "poem"}, "rule, recipe or plugin"},
		{[]string{"--string", "calls.fixture.b", "--kind", "view"}, "--kind is for --help-with plugin"},
		{[]string{"--string", "calls.fixture.b", "--help-with", "plugin", "--kind", "llm"}, "engine, view or transform"},
	} {
		if _, err := runOutErr(t, append([]string{"llm", "ask", p}, tc.args...)...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}
