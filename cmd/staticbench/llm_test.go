package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli/agenttest"
	"staticbench/internal/llm/llmtest"
	"staticbench/testdata/gen"
)

// subjectFake answers every ask with a valid answer about the subject the
// packet names.
func subjectFake() *llmtest.Fake {
	return &llmtest.Fake{Func: func(_ int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		i := strings.Index(text, "Subject: ")
		key := text[i+9:]
		key = key[:strings.IndexByte(key, ' ')]
		return llmtest.Reply{Text: llmtest.AnswerJSON(llm.Answer{Subject: key, Classification: "code", Summary: "A fixture routine."}), CostUSD: 0.01}
	}}
}

func useFake(t *testing.T, f *llmtest.Fake) {
	t.Helper()
	old := newProvider
	newProvider = func(*cobra.Command, config.Paths, string) (llm.Provider, error) { return f, nil }
	t.Cleanup(func() { newProvider = old })
}

// TestLLMAsk is the CLI half of an ask: a synthetic PE's
// function and one of its strings are answered with the fake provider,
// through the same open as triage.
func TestLLMAsk(t *testing.T) {
	hermeticHome(t)
	data, in := gen.CallsPE32()
	p := filepath.Join(t.TempDir(), "calls.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := subjectFake()
	useFake(t, fake)

	out, _ := run(t, "llm", "ask", p, "--function", fmt.Sprintf("%#x", in.B), "--json", "--floss", noFloss)
	var res llm.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if res.Status != llm.StatusAnswered || !strings.HasPrefix(res.Subject, "func:") || res.Kind != "function" || res.Provider != "fake" {
		t.Fatalf("function: %+v", res)
	}
	pk := fake.Requests()[0].Messages[0].Text()
	if !strings.Contains(pk, `"calls.fixture.b"`) || !strings.Contains(pk, "push 0x") {
		t.Errorf("function packet:\n%s", pk)
	}

	out, _ = run(t, "llm", "ask", p, "--string", "calls.fixture.b", "--question", "what is it for?", "--floss", noFloss)
	if !strings.Contains(out, "string:") || !strings.Contains(out, "answered") || !strings.Contains(out, "A fixture routine.") || !strings.Contains(out, "$0.0100") {
		t.Errorf("string, text output:\n%s", out)
	}

	out, _ = run(t, "llm", "ask", p, "--span", "0x400:0x20", "--floss", noFloss)
	if !strings.Contains(out, "bytes:") {
		t.Errorf("span:\n%s", out)
	}
}

// TestLLMAskDryRunAndErrors: --dry-run sends nothing and prints the
// request with an edited prompt; no provider, no subject and two subjects
// are errors.
func TestLLMAskDryRunAndErrors(t *testing.T) {
	hermeticHome(t)
	home := os.Getenv(config.EnvHome)
	if err := os.MkdirAll(filepath.Join(home, "prompts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "prompts", "string.md"), []byte("Task: an edited string prompt."), 0o600); err != nil {
		t.Fatal(err)
	}
	data, _ := gen.CallsPE32()
	p := filepath.Join(t.TempDir(), "calls.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := run(t, "llm", "ask", p, "--string", "calls.fixture.c", "--dry-run", "--floss", noFloss)
	for _, want := range []string{"Task: an edited string prompt.", "=====BEGIN DATA ", `"calls.fixture.c"`, "6 tools", "(the fixed core"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--string", "calls.fixture.c"}, "no LLM provider"},
		{[]string{"--dry-run"}, "exactly one of"},
		{[]string{"--dry-run", "--span", "0:4", "--string", "x"}, "exactly one of"},
		{[]string{"--dry-run", "--span", "4"}, "OFF:LEN"},
		{[]string{"--dry-run", "--string", "not in the file"}, "no such string"},
	} {
		root := newRoot()
		var o, e bytes.Buffer
		root.SetOut(&o)
		root.SetErr(&e)
		root.SetArgs(append([]string{"llm", "ask", p, "--floss", noFloss}, tc.args...))
		err := root.ExecuteContext(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}

// writeAgentConfig writes config.toml's [llm] for the fake agent CLI.
func writeAgentConfig(t *testing.T, kind string) {
	t.Helper()
	home := os.Getenv(config.EnvHome)
	toml := fmt.Sprintf("[llm]\nagent = %q\ntimeout_s = 20\n\n[llm.%s]\npath = %q\n", kind, kind, agenttest.Path(t, kind))
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLLMAskAgentCLI is the agent CLI through the command: the
// fake Claude Code answers an ask, and the sample's path reaches none of
// its arguments, its environment, its working folder or its input, even
// with staticbench started from the sample's own folder.
func TestLLMAskAgentCLI(t *testing.T) {
	hermeticHome(t)
	writeAgentConfig(t, "claude")
	data, _ := gen.CallsPE32()
	dir := filepath.Join(t.TempDir(), "evil-sample-folder")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "dropper-x9.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PWD", dir)
	recf := filepath.Join(t.TempDir(), "record.json")
	t.Setenv("CLAUDE_FAKEAGENT_MODE", "ok")
	t.Setenv("CLAUDE_FAKEAGENT_RECORD", recf)

	out, _ := run(t, "llm", "ask", p, "--string", "calls.fixture.b", "--json", "--floss", noFloss)
	var res llm.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if res.Status != llm.StatusAnswered || res.Provider != "claude" || res.Model != "default" || res.CostUSD != 0.0123 || len(res.Calls) != 0 {
		t.Fatalf("%+v", res)
	}
	if !strings.HasPrefix(res.Prompts[0], "core=") || res.Prompts[0] == "core="+llm.CoreVersion() {
		t.Errorf("the replay key names the tools core: %v", res.Prompts)
	}
	b, err := os.ReadFile(recf)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Args     []string `json:"args"`
		Env      []string `json:"env"`
		Cwd      string   `json:"cwd"`
		CwdFiles []string `json:"cwd_files"`
		Stdin    string   `json:"stdin"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.CwdFiles) != 0 {
		t.Errorf("the working folder held %v", r.CwdFiles)
	}
	all := strings.Join(append(append(r.Args, r.Env...), r.Cwd, r.Stdin), "\n")
	for _, leak := range []string{p, dir, "evil-sample-folder", "dropper-x9"} {
		if strings.Contains(all, leak) {
			t.Errorf("%q reached the CLI", leak)
		}
	}
	if !strings.Contains(r.Stdin, "=====BEGIN DATA ") || !strings.Contains(r.Stdin, `"calls.fixture.b"`) {
		t.Errorf("the packet is not on standard input:\n%s", r.Stdin)
	}
	sys := ""
	for i, a := range r.Args {
		if a == "--system-prompt" {
			sys = r.Args[i+1]
		}
	}
	if !strings.Contains(sys, "## No tools") || strings.Contains(sys, "## Tools") {
		t.Errorf("system prompt:\n%s", sys)
	}

	// Each failure is the turn's one sentence, and the exit is 1. The
	// first answer is in the replay cache: --fresh asks again.
	t.Setenv("CLAUDE_FAKEAGENT_MODE", "exit")
	root := newRoot()
	var o, e bytes.Buffer
	root.SetOut(&o)
	root.SetErr(&e)
	root.SetArgs([]string{"llm", "ask", p, "--string", "calls.fixture.b", "--fresh", "--floss", noFloss})
	if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "no answer: failed") {
		t.Errorf("exit: %v", err)
	}
	if !strings.Contains(o.String(), "claude failed: it ended with exit status 2; it last wrote: Error: the model service could not be reached") {
		t.Errorf("exit:\n%s", o.String())
	}
}

// TestLLMAskDryRunCommand: --dry-run prints the CLI's command line and
// runs nothing; codex is printed though it is not offered, and an ask
// with it says so.
func TestLLMAskDryRunCommand(t *testing.T) {
	hermeticHome(t)
	data, _ := gen.CallsPE32()
	p := filepath.Join(t.TempDir(), "calls.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	recf := filepath.Join(t.TempDir(), "record.json")
	t.Setenv("CLAUDE_FAKEAGENT_RECORD", recf)
	writeAgentConfig(t, "claude")
	out, _ := run(t, "llm", "ask", p, "--span", "0x400:0x20", "--dry-run", "--floss", noFloss)
	for _, want := range []string{"agent claude, model default; nothing is run", "command: " + agenttest.Path(t, "claude") + " -p --output-format stream-json",
		`--tools ""`, "--safe-mode", "<the system prompt: ", "0 tools", "no tools and the answer schema"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	// Settings' values in ui.toml are over config.toml's.
	uiPath := filepath.Join(os.Getenv(config.EnvHome), "ui.toml")
	if err := os.WriteFile(uiPath, []byte("llm_model = \"opus\"\nllm_max_cost_usd = 0.25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "llm", "ask", p, "--span", "0x400:0x20", "--dry-run", "--floss", noFloss)
	for _, want := range []string{"agent claude, model opus; nothing is run", "--max-budget-usd 0.25", "--model opus"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run with ui.toml lacks %q:\n%s", want, out)
		}
	}
	if err := os.Remove(uiPath); err != nil {
		t.Fatal(err)
	}
	writeAgentConfig(t, "codex")
	out, _ = run(t, "llm", "ask", p, "--span", "0x400:0x20", "--dry-run", "--json", "--floss", noFloss)
	var d struct {
		Command struct {
			Agent string   `json:"agent"`
			Args  []string `json:"args"`
		} `json:"command"`
		Tools []llm.ToolSpec `json:"tools"`
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if d.Command.Agent != "codex" || d.Command.Args[0] != "exec" || len(d.Tools) != 0 {
		t.Errorf("codex dry run: %+v", d)
	}
	if _, err := os.Stat(recf); err == nil {
		t.Error("a dry run ran the CLI")
	}
	root := newRoot()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"llm", "ask", p, "--span", "0x400:0x20", "--floss", noFloss})
	if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "codex is not offered yet") {
		t.Errorf("codex ask: %v", err)
	}
}

// TestLLMThreads: the thread store from the shell. An ask is kept and listed;
// asking again is a replay; a kept thread is continued with a rejection
// and a follow-up, then a challenge; rulings alone need no file; show
// prints the thread.
func TestLLMThreads(t *testing.T) {
	hermeticHome(t)
	data, in := gen.CallsPE32()
	p := filepath.Join(t.TempDir(), "calls.exe")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &llmtest.Fake{Func: func(n int, req *llm.Request) llmtest.Reply {
		text := req.Messages[0].Text()
		i := strings.Index(text, "Subject: ")
		key := text[i+9:]
		key = key[:strings.IndexByte(key, ' ')]
		a := llm.Answer{Subject: key, Classification: "code", Summary: fmt.Sprintf("Answer %d.", n), Hypotheses: []llm.Hypothesis{
			{ID: "H1", Claim: "Pushes the fixture string", Confidence: 80},
		}}
		if !strings.Contains(text, "rejected hypothesis H2") {
			a.Hypotheses = append(a.Hypotheses, llm.Hypothesis{ID: "H2", Claim: "Decodes a config", Confidence: 20})
		}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a), CostUSD: 0.01}
	}}
	useFake(t, fake)
	fn := fmt.Sprintf("%#x", in.B)

	out, _ := run(t, "llm", "ask", p, "--function", fn, "--keep", "--json", "--floss", noFloss)
	var first struct {
		llm.Result
		Thread string `json:"thread"`
		Kept   string `json:"kept"`
	}
	if err := json.Unmarshal([]byte(out), &first); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if first.Thread == "" || !strings.HasPrefix(first.Kept, "kept as thread") || first.Replay {
		t.Fatalf("keep: %s", out)
	}
	id := first.Thread

	out, _ = run(t, "llm", "ask", p, "--function", fn, "--floss", noFloss)
	if !strings.Contains(out, "replayed from the cache: no request, no cost") || !strings.Contains(out, "$0.0000") || len(fake.Requests()) != 1 {
		t.Errorf("replay (%d requests):\n%s", len(fake.Requests()), out)
	}

	out, _ = run(t, "llm", "answers")
	if !strings.Contains(out, id) || !strings.Contains(out, "code: Answer 0.") || !strings.Contains(out, fmt.Sprintf("  in %x", sha256.Sum256(data))[:17]) {
		t.Errorf("answers:\n%s", out)
	}
	out, _ = run(t, "llm", "answers", p, "--floss", noFloss)
	if !strings.Contains(out, id) || !strings.Contains(out, "here: function "+fn) {
		t.Errorf("answers in the file:\n%s", out)
	}
	// An answer is kept in its sample: the same code in another file
	// (a byte appended) lists none.
	p2 := filepath.Join(t.TempDir(), "calls2.exe")
	if err := os.WriteFile(p2, append(append([]byte(nil), data...), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _ = run(t, "llm", "answers", p2, "--floss", noFloss); strings.Contains(out, id) || !strings.Contains(out, "no answer is kept in this file") {
		t.Errorf("answers in another file:\n%s", out)
	}

	out, _ = run(t, "llm", "ask", p, "--thread", id[:18], "--reject", "H2", "--question", "Is it a decoder?", "--floss", noFloss)
	if !strings.Contains(out, "Answer 1.") || strings.Contains(out, "Decodes a config") || !strings.Contains(out, "(turn 2)") {
		t.Errorf("follow-up:\n%s", out)
	}
	if text := fake.Requests()[1].Messages[0].Text(); !strings.Contains(text, "your answer, turn 1") || !strings.Contains(text, "Is it a decoder?") {
		t.Errorf("follow-up request:\n%s", text)
	}

	out, _ = run(t, "llm", "ask", p, "--thread", id, "--challenge", "H1", "--question", "It pushes an import name.", "--floss", noFloss)
	if !strings.Contains(out, "Answer 2.") || !strings.Contains(out, "(turn 3)") {
		t.Errorf("challenge:\n%s", out)
	}
	if text := fake.Requests()[2].Messages[0].Text(); !strings.Contains(text, "challenges hypothesis H1.") || !strings.Contains(text, "(hypothesis H1, Go-quoted)=====\n\"Pushes the fixture string\"") {
		t.Errorf("challenge request:\n%s", text)
	}

	out, _ = run(t, "llm", "ask", "--thread", id, "--accept", "H1")
	if !strings.Contains(out, "recorded") {
		t.Errorf("rulings: %s", out)
	}

	out, _ = run(t, "llm", "show", id)
	for _, want := range []string{"thread " + id, "turn 1: ask", "turn 2: followup", "turn 3: challenge", "challenge H1", "accepted H1", "rejected H2", "3 turn(s), $0.0300"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}

	for _, args := range [][]string{
		{"llm", "ask", p, "--function", fn, "--reject", "H1"},
		{"llm", "ask", "--thread", id},
		{"llm", "ask", "--thread", id, "--question", "more?"},
		{"llm", "show", "nope"},
		{"llm", "ask", "--thread", id, "--reject", "H9"},
		{"llm", "ask", p, "--thread", id, "--dry-run", "--question", "x"},
	} {
		root := newRoot()
		var o, e bytes.Buffer
		root.SetOut(&o)
		root.SetErr(&e)
		root.SetArgs(args)
		if err := root.ExecuteContext(context.Background()); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}
