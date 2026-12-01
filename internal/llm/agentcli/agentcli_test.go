package agentcli_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/llm/agentcli/agenttest"
)

// The contract tests:
// the fake CLI in testdata/fakeagent stands in for Claude Code and Codex.
// No test reaches a network.

type rec struct {
	Name     string            `json:"name"`
	Args     []string          `json:"args"`
	Env      []string          `json:"env"`
	Cwd      string            `json:"cwd"`
	CwdFiles []string          `json:"cwd_files"`
	Beside   map[string]string `json:"beside"`
	Stdin    string            `json:"stdin"`
}

const answer = `{"subject":"bytes:00","classification":"unknown","summary":"S.","hypotheses":[],"decoded_artifacts":[],"suggested_rule_fragments":[],"proposed_recipes":[],"next_steps":[]}`

func request() *llm.Request {
	return &llm.Request{
		System:   []llm.Block{{Text: llm.CoreNoTools()}, {Text: "persona"}, {Text: "task", Cache: true}},
		Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.Part{{Type: llm.PartText, Text: "Subject: bytes:00 (bytes).\nthe packet"}}}},
		Output:   json.RawMessage(llm.AnswerSchema),
	}
}

// fake is a CLI over the fake agent in mode, its record file and the
// folder its runs are made in.
func fake(t *testing.T, kind, mode string, env ...string) (*agentcli.CLI, string, string) {
	t.Helper()
	tmp := t.TempDir()
	recf := filepath.Join(t.TempDir(), "record.json")
	ans := filepath.Join(t.TempDir(), "answer.json")
	if err := os.WriteFile(ans, []byte(answer), 0o600); err != nil {
		t.Fatal(err)
	}
	base := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "CLAUDE_FAKEAGENT_MODE=" + mode, "CLAUDE_FAKEAGENT_RECORD=" + recf, "CLAUDE_FAKEAGENT_ANSWER=" + ans}, env...)
	c, err := agentcli.New(agentcli.Config{Kind: kind, Path: agenttest.Path(t, kind), Model: "m1", Timeout: 2 * time.Second, MaxCostUSD: 0.25,
		Env: base, TempDir: tmp, OutputCap: 64 << 10, AllowUnverified: true})
	if err != nil {
		t.Fatal(err)
	}
	return c, recf, tmp
}

func readRec(t *testing.T, p string) rec {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("the fake left no record: %v", err)
	}
	var r rec
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestAnswered: each CLI's answer, streamed text, usage and cost; the
// prompt on standard input, an empty working folder removed afterwards.
func TestAnswered(t *testing.T) {
	for _, kind := range agentcli.Kinds {
		t.Run(kind, func(t *testing.T) {
			c, recf, tmp := fake(t, kind, "ok", "PWD=/cases/evil-sample-dir", "OLDPWD=/cases/evil-sample-dir")
			req := request()
			var streamed strings.Builder
			req.Delta = func(s string) { streamed.WriteString(s) }
			resp, err := c.Complete(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if got := resp.Message.Text(); got != answer || resp.Stop != llm.StopEnd {
				t.Errorf("answer %q stop %q", got, resp.Stop)
			}
			// agy's last delta ends the line.
			if strings.TrimSuffix(streamed.String(), "\n") != answer {
				t.Errorf("streamed %q", streamed.String())
			}
			switch kind {
			case agentcli.Claude:
				if resp.CostUSD != 0.0123 || resp.Usage.InputTokens != 1200 || resp.Usage.CacheRead != 300 {
					t.Errorf("claude usage %+v cost %v", resp.Usage, resp.CostUSD)
				}
			case agentcli.Codex:
				if resp.CostUSD != 0 || resp.Usage.InputTokens != 1500 || resp.Usage.CacheRead != 200 || resp.Usage.OutputTokens != 90 {
					t.Errorf("codex usage %+v cost %v", resp.Usage, resp.CostUSD)
				}
			case agentcli.Antigravity:
				if resp.CostUSD != 0 || resp.Usage.InputTokens != 1100 || resp.Usage.CacheRead != 100 || resp.Usage.OutputTokens != 70 {
					t.Errorf("antigravity usage %+v cost %v", resp.Usage, resp.CostUSD)
				}
			}
			r := readRec(t, recf)
			wantFiles := []string(nil)
			if kind == agentcli.Antigravity {
				wantFiles = []string{".agents"} // its no-tools agent, written by staticbench
			}
			if !slices.Equal(r.CwdFiles, wantFiles) {
				t.Errorf("the working folder held %v, want %v", r.CwdFiles, wantFiles)
			}
			if kind == agentcli.Antigravity && (!strings.HasPrefix(r.Stdin, `{"event":"user","message":{"content":"# Instructions from the host`) || !strings.Contains(r.Stdin, "## No tools") || strings.Count(r.Stdin, "\n") != 1) {
				t.Errorf("antigravity: standard input is not one user event led by the core: %q", r.Stdin[:min(len(r.Stdin), 200)])
			}
			if !strings.Contains(r.Stdin, "the packet") {
				t.Errorf("stdin %q", r.Stdin)
			}
			if kind == agentcli.Codex && (!strings.HasPrefix(r.Stdin, "# Instructions from the host") || !strings.Contains(r.Stdin, "## No tools")) {
				t.Errorf("codex: the core does not lead the prompt: %q", r.Stdin[:min(len(r.Stdin), 200)])
			}
			if kind == agentcli.Codex && r.Beside["schema.json"] != string(llm.AnswerSchema) {
				t.Errorf("codex: the schema file beside the folder: %q", r.Beside)
			}
			for _, kv := range r.Env {
				if strings.Contains(kv, "evil-sample-dir") {
					t.Errorf("the environment kept %q", kv)
				}
			}
			if !slices.Contains(r.Env, "PWD="+r.Cwd) && !slices.Contains(r.Env, "PWD="+strings.TrimPrefix(r.Cwd, "/private")) {
				t.Errorf("PWD is not the working folder %s", r.Cwd)
			}
			if es, _ := os.ReadDir(tmp); len(es) != 0 {
				t.Errorf("the run's folder was not removed: %v", es)
			}
		})
	}
}

// TestContract: every way a run goes wrong ends in one sentence.
func TestContract(t *testing.T) {
	for _, kind := range agentcli.Kinds {
		for _, tc := range []struct{ mode, want string }{
			{"hang", kind + " did not answer within 2s and was stopped"},
			{"crash", kind + " failed: it was killed by signal killed; it last wrote: fakeagent: something inside went badly wrong"},
			{"garbage", kind + ` wrote what staticbench cannot read (not its JSON event stream): "Welcome to the fake agent!"`},
			{"big", kind + " wrote more than 64 KiB on its standard output and was stopped"},
			{"exit", kind + " failed: it ended with exit status 2; it last wrote: Error: the model service could not be reached"},
			{"silent", kind + " ended without an answer"},
			{"tooluse", kind + " used a tool"},
		} {
			t.Run(kind+"/"+tc.mode, func(t *testing.T) {
				t.Parallel()
				c, _, tmp := fake(t, kind, tc.mode)
				start := time.Now()
				_, err := c.Complete(context.Background(), request())
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want %q", err, tc.want)
				}
				if strings.Contains(err.Error(), "\n") {
					t.Errorf("not one line: %q", err)
				}
				if took := time.Since(start); took > 6*time.Second {
					t.Errorf("took %s", took)
				}
				if es, _ := os.ReadDir(tmp); len(es) != 0 {
					t.Errorf("the run's folder was not removed: %v", es)
				}
			})
		}
	}
	for _, tc := range []struct{ kind, mode, want string }{
		{agentcli.Claude, "nologin", "claude failed: Not logged in · Please run /login"},
		{agentcli.Codex, "nologin", "codex failed: Not signed in. Run codex login."},
		{agentcli.Claude, "tools", "claude started with tools on (Bash, Read, Edit) although every tool was switched off, and was stopped before it answered"},
		{agentcli.Codex, "tools", "codex used a tool (command_execution) although every tool was switched off, and was stopped; nothing it said is kept"},
		{agentcli.Claude, "tooluse", "claude used a tool (Bash) although every tool was switched off, and was stopped; nothing it said is kept"},
		{agentcli.Antigravity, "nologin", "antigravity failed: Print mode: not authenticated"},
		{agentcli.Antigravity, "tools", "antigravity used a tool (search_web) although every tool was switched off, and was stopped; nothing it said is kept"},
	} {
		t.Run(tc.kind+"/"+tc.mode, func(t *testing.T) {
			c, _, _ := fake(t, tc.kind, tc.mode)
			if _, err := c.Complete(context.Background(), request()); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestBudgetStop: Claude Code stopped at --max-budget-usd says so in one
// sentence and keeps what it spent (the M4 gate's third live run: a stopped
// plugin draft was counted as free).
func TestBudgetStop(t *testing.T) {
	c, _, _ := fake(t, agentcli.Claude, "budget")
	_, err := c.Complete(context.Background(), request())
	var spent *llm.SpentError
	if !errors.As(err, &spent) || !spent.Budget || spent.CostUSD != 0.51 || spent.Usage.OutputTokens != 9000 || spent.Usage.CacheWrite != 20000 {
		t.Fatalf("got %#v", err)
	}
	if want := "claude stopped at the turn's budget (max_cost_usd) before an answer, having spent $0.5100"; err.Error() != want {
		t.Errorf("got %q, want %q", err, want)
	}
}

// TestMaxTurnsSaysWhy: a run that ends at --max-turns says why, from its
// stream: the schema's words when its answer was refused, or the output
// limit when its reply was cut (the M4 gate's fourth live run said neither).
func TestMaxTurnsSaysWhy(t *testing.T) {
	for mode, want := range map[string]string{
		"maxturns": "claude stopped after 3 turns without an answer: its answer was refused 2 time(s) by the schema, last: Output does not match required schema: /drafted_plugins/0/files/1/content: must NOT have more than 65536 characters",
		"cut":      "claude stopped after 3 turns without an answer: its last reply was cut at the model's output limit",
	} {
		c, _, _ := fake(t, agentcli.Claude, mode)
		_, err := c.Complete(context.Background(), request())
		var spent *llm.SpentError
		if !errors.As(err, &spent) || spent.CostUSD != 1.1 || spent.Budget {
			t.Fatalf("%s: %#v", mode, err)
		}
		if err.Error() != want {
			t.Errorf("%s:\n got %q\nwant %q", mode, err, want)
		}
	}
}

// TestTrace: TraceDir gets the run's standard output as it came.
func TestTrace(t *testing.T) {
	dir := t.TempDir()
	cfg := agentcli.Config{Kind: agentcli.Claude, Path: agenttest.Path(t, agentcli.Claude), TraceDir: dir, Env: append(os.Environ(), "CLAUDE_FAKEAGENT_MODE=ok")}
	c, err := agentcli.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 1 {
		t.Fatalf("%d trace files", len(es))
	}
	b, _ := os.ReadFile(filepath.Join(dir, es[0].Name()))
	if !strings.HasPrefix(es[0].Name(), "claude-") || !strings.Contains(string(b), `"type":"result"`) {
		t.Errorf("%s: %.200s", es[0].Name(), b)
	}
}

// TestMissing: a CLI that is not there.
func TestMissing(t *testing.T) {
	c, err := agentcli.New(agentcli.Config{Kind: agentcli.Claude, Path: filepath.Join(t.TempDir(), "no-claude-here")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Complete(context.Background(), request())
	if err == nil || !strings.HasPrefix(err.Error(), "claude is not installed, or not where config.toml says: no program") || !strings.Contains(err.Error(), "[llm.claude]") {
		t.Fatalf("got %v", err)
	}
	if f := agentcli.Probe(context.Background(), agentcli.Claude, filepath.Join(t.TempDir(), "nope")); f.Err != "not found" || f.Resolved != "" {
		t.Errorf("probe of a missing CLI: %+v", f)
	}
}

// TestKilledGroup: a hang kills the CLI's process group, so what it
// started dies with it.
func TestKilledGroup(t *testing.T) {
	pidf := filepath.Join(t.TempDir(), "child")
	c, _, _ := fake(t, agentcli.Claude, "child", "CLAUDE_FAKEAGENT_CHILD="+pidf)
	if _, err := c.Complete(context.Background(), request()); err == nil || !strings.Contains(err.Error(), "did not answer within") {
		t.Fatalf("got %v", err)
	}
	b, err := os.ReadFile(pidf)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(string(b))
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the CLI's child %d outlived it", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCancel: the caller's context ending is its error, not a sentence.
func TestCancel(t *testing.T) {
	c, _, _ := fake(t, agentcli.Codex, "hang")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Complete(ctx, request()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

// TestArgsToolsOff: the arguments switch every tool off and load nothing
// of the analyst's setup.
func TestArgsToolsOff(t *testing.T) {
	cl, _ := agentcli.New(agentcli.Config{Kind: agentcli.Claude, Model: "sonnet", MaxCostUSD: 0.5})
	inv, err := cl.Command(request())
	if err != nil {
		t.Fatal(err)
	}
	a := strings.Join(inv.Args, "\x00")
	for _, want := range [][]string{
		{"-p"}, {"--tools", ""}, {"--strict-mcp-config"}, {"--mcp-config", `{"mcpServers":{}}`},
		{"--permission-mode", "dontAsk"}, {"--permission-prompts", "none"}, {"--disable-slash-commands"}, {"--no-chrome"},
		{"--safe-mode"}, {"--setting-sources", ""}, {"--no-session-persistence"}, {"--max-turns", "3"},
		{"--output-format", "stream-json"}, {"--max-budget-usd", "0.5"}, {"--model", "sonnet"},
		{"--system-prompt", strings.Join([]string{strings.TrimRight(llm.CoreNoTools(), "\n"), "persona", "task"}, "\n\n")},
		{"--json-schema", string(llm.AnswerSchema)},
	} {
		if !strings.Contains("\x00"+a+"\x00", "\x00"+strings.Join(want, "\x00")+"\x00") {
			t.Errorf("claude args lack %q", want)
		}
	}
	for _, bad := range []string{"--dangerously-skip-permissions", "--allowedTools", "--add-dir", "--resume", "--continue", "bypassPermissions"} {
		if strings.Contains(a, bad) {
			t.Errorf("claude args hold %s", bad)
		}
	}
	line := inv.CommandLine()
	if !strings.Contains(line, "--tools \"\"") || !strings.Contains(line, "<the system prompt: ") || !strings.Contains(line, "<the answer schema: ") || strings.Contains(line, "fixed core") {
		t.Errorf("claude command line: %s", line)
	}

	cx, err := agentcli.New(agentcli.Config{Kind: agentcli.Codex, Model: "gpt-x", AllowUnverified: true})
	if err != nil {
		t.Fatal(err)
	}
	inv, err = cx.Command(request())
	if err != nil {
		t.Fatal(err)
	}
	a = strings.Join(inv.Args, "\x00")
	for _, want := range [][]string{
		{"exec"}, {"--json"}, {"--ephemeral"}, {"--skip-git-repo-check"}, {"--ignore-user-config"}, {"--ignore-rules"},
		{"--sandbox", "read-only"}, {"-c", `approval_policy="never"`}, {"-c", "features.shell_tool=false"},
		{"-c", "features.unified_exec=false"}, {"-c", "features.multi_agent=false"}, {"-c", `web_search="disabled"`},
		{"-m", "gpt-x"}, {"-"},
	} {
		if !strings.Contains("\x00"+a+"\x00", "\x00"+strings.Join(want, "\x00")+"\x00") {
			t.Errorf("codex args lack %q", want)
		}
	}
	if inv.Args[len(inv.Args)-1] != "-" {
		t.Errorf("codex: the prompt is not read from stdin: %q", inv.Args)
	}
	for _, bad := range []string{"--yolo", "--dangerously", "workspace-write", "danger-full-access", "--full-auto", "--add-dir"} {
		if strings.Contains(a, bad) {
			t.Errorf("codex args hold %s", bad)
		}
	}

	ag, err := agentcli.New(agentcli.Config{Kind: agentcli.Antigravity, Model: "gem-x", Timeout: 90 * time.Second, AllowUnverified: true})
	if err != nil {
		t.Fatal(err)
	}
	inv, err = ag.Command(request())
	if err != nil {
		t.Fatal(err)
	}
	if inv.Path != "agy" {
		t.Errorf("antigravity's program is %q, want agy", inv.Path)
	}
	a = strings.Join(inv.Args, "\x00")
	for _, want := range [][]string{
		{"--agent", "staticbench"}, {"--input-format", "stream-json"}, {"--output-format", "stream-json"},
		{"--disable-slash-commands"}, {"--sandbox"}, {"--print-timeout", "90s"}, {"--model", "gem-x"},
	} {
		if !strings.Contains("\x00"+a+"\x00", "\x00"+strings.Join(want, "\x00")+"\x00") {
			t.Errorf("antigravity args lack %q", want)
		}
	}
	// The prompt is never an argument (-p takes it as one), and nothing
	// answers a permission question for the analyst.
	for _, bad := range []string{"-p\x00", "--print\x00", "--prompt", "--dangerously-skip-permissions", "--add-dir", "--continue", "--conversation", "the packet", "always-proceed", "\"allow\""} {
		if strings.Contains(a+"\x00", bad) {
			t.Errorf("antigravity args hold %s", bad)
		}
	}
	for _, want := range []string{`"toolPermission":"strict"`, `"command(*)"`, `"read_file(*)"`, `"write_file(*)"`, `"read_url(*)"`, `"mcp(*)"`, `"allowNonWorkspaceAccess":false`} {
		if !strings.Contains(a, want) {
			t.Errorf("antigravity settings lack %s", want)
		}
	}
	// The no-tools agent the run names is written into its folder.
	def := string(inv.Work[".agents/agents/staticbench.md"])
	for _, want := range []string{"name: staticbench\n", "tools: []\n", "excludeDefaultComponents: true\n", "inheritMcp: false\n"} {
		if !strings.Contains(def, want) {
			t.Errorf("antigravity's agent file lacks %q:\n%s", want, def)
		}
	}
	if len(inv.Work) != 1 || strings.Contains(def, "the packet") {
		t.Errorf("antigravity's folder holds more than its agent file: %v", inv.Work)
	}

	req := request()
	req.Tools = llm.ToolSpecs()
	if _, err := cl.Command(req); err == nil {
		t.Error("a request with tools was taken")
	}
}

// TestUnverified: Codex is not offered until its flags are checked.
func TestUnverified(t *testing.T) {
	if agentcli.Verified[agentcli.Codex] {
		t.Skip("codex is verified")
	}
	if _, err := agentcli.New(agentcli.Config{Kind: agentcli.Codex}); !errors.Is(err, agentcli.ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	if _, err := agentcli.New(agentcli.Config{Kind: "gemini"}); err == nil {
		t.Error("an unknown CLI was taken")
	}
	// Antigravity: one tool cannot be switched off, and the refusal says so.
	if agentcli.Verified[agentcli.Antigravity] {
		return
	}
	_, err := agentcli.New(agentcli.Config{Kind: agentcli.Antigravity})
	if !errors.Is(err, agentcli.ErrUnverified) || !strings.Contains(err.Error(), "manage_task") {
		t.Fatalf("antigravity: got %v", err)
	}
	for _, k := range agentcli.Kinds {
		if !agentcli.Verified[k] && agentcli.WhyUnverified(k) == "" {
			t.Errorf("%s is not offered and nothing says why", k)
		}
	}
}

// TestAntigravityAnswer: a fenced answer is the JSON inside, an error
// result and a run cut by --print-timeout are sentences, and a finish
// step (a tool staticbench does not give) stops the run.
func TestAntigravityAnswer(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"```json\n{\"a\":1}\n```", `{"a":1}`},
		{"  {\"a\":1}\n", `{"a":1}`},
		{"```", "```"},
	} {
		if got := agentcli.Unfence(tc.body); got != tc.want {
			t.Errorf("unfence(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
	for stream, want := range map[string]string{
		`{"event":"result","result":{"status":"ERROR","response":"part","finished_reason":"print_timeout"}}`:               "antigravity did not finish its answer in the time given and was stopped",
		`{"event":"result","result":{"status":"ERROR","error":"unknown agent \"staticbench\"","finished_reason":"error"}}`: `antigravity failed: unknown agent "staticbench"`,
		`{"event":"step_update","step_update":{"state":"DONE","step_type":"finish"}}`:                                      "antigravity used a tool (finish) although every tool was switched off, and was stopped; nothing it said is kept",
		`{"event":"step_update"}`: "antigravity wrote a step staticbench cannot read, and was stopped; nothing it said is kept",
		`{"event":"step_update","step_update":{"step_type":"agent_response","tool_name":"search_web"}}`: "antigravity used a tool (search_web) although every tool was switched off, and was stopped; nothing it said is kept",
		`{"event":"tool_call","name":"search_web"}`:                                                     "antigravity wrote an event staticbench does not know (tool_call), and was stopped; nothing it said is kept",
		`{"pad":1}`: "antigravity wrote an event staticbench does not know (), and was stopped; nothing it said is kept",
		`{"event":"result","result":{"status":"SUCCESS","response":"\n"}}`: "antigravity ended the turn without a message",
	} {
		if got := agentcli.ReadAntigravity(stream); got == nil || got.Error() != want {
			t.Errorf("%s:\n got %v\nwant %s", stream, got, want)
		}
	}
}

// TestRetryTranscript: a retry sends the earlier turns as the host keeps
// them, since no session is resumed.
func TestRetryTranscript(t *testing.T) {
	c, recf, _ := fake(t, agentcli.Claude, "ok")
	req := request()
	req.Messages = append(req.Messages,
		llm.Message{Role: llm.RoleAssistant, Content: []llm.Part{{Type: llm.PartText, Text: "not json"}}},
		llm.Message{Role: llm.RoleUser, Content: []llm.Part{{Type: llm.PartText, Text: "Host: your answer was refused"}}})
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	in := readRec(t, recf).Stdin
	i, j, k := strings.Index(in, "the packet"), strings.Index(in, "----- your earlier reply -----\nnot json"), strings.Index(in, "Host: your answer was refused")
	if i < 0 || j < i || k < j {
		t.Errorf("transcript:\n%s", in)
	}
}

// TestFromConfig: config.toml's [llm] and ui.toml's pick.
func TestFromConfig(t *testing.T) {
	to, cost := 60, 0.0
	c := config.LLMConfig{Agent: "claude", Model: "opus", TimeoutS: &to, MaxCostUSD: &cost, Codex: config.AgentPath{Path: "/opt/codex"}}
	cfg, ok := agentcli.FromConfig(c, "")
	if !ok || cfg.Kind != "claude" || cfg.Path != "claude" || cfg.Model != "opus" || cfg.Timeout != time.Minute || cfg.MaxCostUSD != 0 {
		t.Errorf("config.toml's: %+v %v", cfg, ok)
	}
	if cfg, ok = agentcli.FromConfig(c, "codex"); !ok || cfg.Kind != "codex" || cfg.Path != "/opt/codex" {
		t.Errorf("ui.toml's codex: %+v", cfg)
	}
	if _, ok = agentcli.FromConfig(c, "off"); ok {
		t.Error("off is on")
	}
	if cfg, ok = agentcli.FromConfig(config.LLMConfig{Agent: "claude"}, ""); !ok || cfg.Timeout != agentcli.DefaultTimeout || cfg.MaxCostUSD != agentcli.DefaultMaxCost {
		t.Errorf("defaults: %+v", cfg)
	}
	if _, ok = agentcli.FromConfig(config.LLMConfig{}, ""); ok {
		t.Error("unset is on")
	}

	// FromSettings: ui.toml's model, timeout and budget
	// over config.toml's; a value that cannot be used is not.
	m, uto, ucost := "", 90, 0.25
	cfg, ok = agentcli.FromSettings(c, config.UI{LLMModel: &m, LLMTimeoutS: &uto, LLMMaxCostUSD: &ucost})
	if !ok || cfg.Model != "" || cfg.Timeout != 90*time.Second || cfg.MaxCostUSD != 0.25 {
		t.Errorf("ui.toml's: %+v", cfg)
	}
	bad, badCost := 0, -1.0
	if cfg, _ = agentcli.FromSettings(c, config.UI{LLMTimeoutS: &bad, LLMMaxCostUSD: &badCost}); cfg.Timeout != time.Minute || cfg.MaxCostUSD != 0 || cfg.Model != "opus" {
		t.Errorf("unusable ui.toml values: %+v", cfg)
	}
	if _, ok = agentcli.FromSettings(c, config.UI{Agent: "off", LLMModel: &m}); ok {
		t.Error("off is on")
	}
}

// TestProbe: found, and its version.
func TestProbe(t *testing.T) {
	f := agentcli.Probe(context.Background(), agentcli.Codex, agenttest.Path(t, agentcli.Codex))
	if f.Err != "" || f.Version != "codex-cli 0.0.0-fake" || f.Resolved == "" || f.Verified {
		t.Errorf("%+v", f)
	}
}
