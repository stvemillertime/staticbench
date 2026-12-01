// Command fakeagent is the agent CLI that tests run in place of Claude
// Code, Codex or Antigravity (internal/llm/agentcli/agenttest builds it as
// "claude", "codex" and "antigravity"). It speaks each one's JSON event
// stream, never reaches a network and never opens a sample.
//
// It is what its program is named: "claude" writes stream-json, "codex"
// the JSONL events of codex exec, "antigravity" agy's stream-json (and
// reads its prompt as agy does: one {"event":"user"} line on standard
// input). `--version` prints a version. How it
// behaves is CLAUDE_FAKEAGENT_MODE:
//
//	ok        answers: CLAUDE_FAKEAGENT_ANSWER's file if set, else a minimal
//	          answer about the subject named on its standard input
//	hang      reads its input and never answers
//	child     starts a "sleep 600", writes its pid to CLAUDE_FAKEAGENT_CHILD, hangs
//	crash     writes a line on standard error and kills itself
//	garbage   prints lines of text, not JSON
//	big       writes JSON lines until it is stopped
//	exit      writes an error on standard error and exits with status 2
//	nologin   reports that it is not logged in, as the CLI does, exit 1
//	tools     starts with tools on (claude: its init event; codex: a
//	          command it ran)
//	tooluse   answers after calling a tool
//	silent    exits 0 having written nothing
//	budget    stops at its budget having spent $0.51, as Claude Code does
//	          (claude only), exit 1
//	maxturns  its structured output is refused by the schema twice and it
//	          stops at --max-turns (claude only), exit 1
//	cut       its reply is cut at the output limit and it stops at
//	          --max-turns (claude only), exit 1
//	gate      answers as the M4 gate wants (bench/gate_m4_test.go): two
//	          hypotheses about the subject; a challenge revises H1; the
//	          help tasks draft a rule, a recipe over the sample's first 16
//	          bytes, or an engine plugin "gate-m4-fmt"
//
// CLAUDE_FAKEAGENT_RECORD, when set, is a file it writes first: its arguments,
// environment, working folder and what is in it, the folder above it and
// its standard input, as JSON. CLAUDE_FAKEAGENT_LOG, when set, is a file it
// appends its arguments and standard input to, one JSON line a run, so a
// test can count the runs.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type record struct {
	Name     string            `json:"name"`
	Args     []string          `json:"args"`
	Env      []string          `json:"env"`
	Cwd      string            `json:"cwd"`
	CwdFiles []string          `json:"cwd_files"`
	Beside   map[string]string `json:"beside"` // files in the folder above, by name
	Stdin    string            `json:"stdin"`
}

func main() {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		switch name {
		case "codex":
			fmt.Println("codex-cli 0.0.0-fake")
		case "antigravity":
			fmt.Println("0.0.0-fake")
		default:
			fmt.Println("0.0.0 (Fake Agent)")
		}
		return
	}
	in, _ := io.ReadAll(os.Stdin)
	if p := os.Getenv("CLAUDE_FAKEAGENT_RECORD"); p != "" {
		writeRecord(p, name, string(in))
	}
	if p := os.Getenv("CLAUDE_FAKEAGENT_LOG"); p != "" {
		appendLog(p, string(in))
	}
	if name == "antigravity" {
		// The prompt is the content of the one stream-json line.
		var msg struct {
			Event   string `json:"event"`
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(in, &msg) != nil || msg.Event != "user" || !hasArg("--input-format") {
			fmt.Fprintln(os.Stderr, "error: stream input message is missing the \"event\" field")
			os.Exit(1)
		}
		in = []byte(msg.Message.Content)
	}
	mode := os.Getenv("CLAUDE_FAKEAGENT_MODE")
	switch mode {
	case "hang":
		time.Sleep(time.Hour)
	case "child":
		c := exec.Command("sleep", "600")
		if err := c.Start(); err == nil {
			_ = os.WriteFile(os.Getenv("CLAUDE_FAKEAGENT_CHILD"), []byte(strconv.Itoa(c.Process.Pid)), 0o600) //nolint:gosec // a test fake: the path is the test's own
		}
		time.Sleep(time.Hour)
	case "crash":
		fmt.Fprintln(os.Stderr, "fakeagent: something inside went badly wrong")
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Hour)
	case "garbage":
		fmt.Println("Welcome to the fake agent!")
		fmt.Println("Thinking...")
		return
	case "big":
		line := `{"type":"ping","pad":"` + strings.Repeat("x", 4000) + `"}`
		if name == "antigravity" {
			line = `{"event":"init","pad":"` + strings.Repeat("x", 4000) + `"}`
		}
		for {
			if _, err := fmt.Println(line); err != nil {
				return
			}
		}
	case "exit":
		fmt.Fprintln(os.Stderr, "Error: the model service could not be reached")
		os.Exit(2)
	case "silent":
		return
	}
	answer := ""
	if p := os.Getenv("CLAUDE_FAKEAGENT_ANSWER"); p != "" {
		b, _ := os.ReadFile(p) //nolint:gosec // a test fake: the path is the test's own
		answer = strings.TrimSpace(string(b))
	} else if mode == "gate" {
		answer = gate(string(in), argAfter("--system-prompt"))
	} else {
		answer = minimal(string(in))
	}
	switch name {
	case "codex":
		codex(mode, answer)
	case "antigravity":
		antigravity(mode, answer)
	default:
		claude(mode, answer, hasArg("--json-schema"))
	}
}

func hasArg(a string) bool {
	for _, x := range os.Args[1:] {
		if x == a {
			return true
		}
	}
	return false
}

var (
	subjectRe = regexp.MustCompile(`Subject: (\S+) \(`)
	sampleRe  = regexp.MustCompile(`Sample: sha256 ([0-9a-f]{64})`)
)

func argAfter(a string) string {
	for i, x := range os.Args[1 : len(os.Args)-1] {
		if x == a {
			return os.Args[i+2]
		}
	}
	return ""
}

func appendLog(p, stdin string) {
	b, _ := json.Marshal(map[string]any{"args": os.Args[1:], "stdin": stdin})
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // a test fake: the path is the test's own
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// gate is the M4 gate's answer to the prompt in (and the system prompt
// sys, where Claude Code is given it; Codex has it at the head of in).
func gate(in, sys string) string {
	all := sys + "\n" + in
	long := strings.Repeat(" It goes on at the length a real model's claim does, naming offsets, calls and constants.", 6)
	key := "bytes:unknown"
	if m := subjectRe.FindStringSubmatch(in); m != nil {
		key = m[1]
	}
	a := map[string]any{
		"subject": key, "classification": "unknown", "summary": "The fake agent's first look at " + key + "." + long + long + long,
		"hypotheses": []any{
			// Claims as long as a real model's, so H1's buttons are below
			// the fold of a 48-row screen.
			map[string]any{"id": "H1", "claim": "The fake agent's main reading." + long, "confidence": 70, "supporting_spans": []any{}, "tool_evidence": []any{}},
			map[string]any{"id": "H2", "claim": "The fake agent's second thought." + long, "confidence": 20, "supporting_spans": []any{}, "tool_evidence": []any{}},
			map[string]any{"id": "H3", "claim": "The fake agent's third thought." + long, "confidence": 10, "supporting_spans": []any{}, "tool_evidence": []any{}},
		},
		"decoded_artifacts": []any{}, "suggested_rule_fragments": []any{}, "proposed_recipes": []any{},
		"next_steps": []string{"Ask a real model."}, "drafted_rules": []any{}, "drafted_plugins": []any{},
	}
	switch {
	case strings.Contains(in, "challenges hypothesis H1"):
		a["summary"] = "Revised after the challenge: " + key + "."
		a["hypotheses"] = []any{map[string]any{"id": "H1", "claim": "The fake agent's main reading, revised", "confidence": 30, "supporting_spans": []any{}, "tool_evidence": []any{}}}
	case strings.Contains(all, "Task: help write this YARA-X rule."):
		a["classification"] = "rule"
		a["drafted_rules"] = []any{map[string]any{"name": "Gate_M4_Draft", "why": "the gate's drafted rule",
			"text": "rule Gate_M4_Draft {\n  meta:\n    description = \"drafted by the fake agent for the M4 gate\"\n  condition:\n    filesize > 0\n}\n"}}
	case strings.Contains(all, "Task: help decode this data with a transform recipe."):
		if m := sampleRe.FindStringSubmatch(in); m != nil {
			a["proposed_recipes"] = []any{map[string]any{"buffer": m[1], "offset": 0, "length": 16, "steps": "xor(key=0x5a)", "why": "the gate's recipe"}}
		}
	case strings.Contains(all, "Task: help write a staticbench plugin."):
		a["drafted_plugins"] = []any{map[string]any{"name": "gate-m4-fmt", "kind": "engine", "why": "the gate's plugin draft", "files": []any{
			map[string]any{"path": "plugin.toml", "content": "name    = \"gate-m4-fmt\"\nversion = \"0.1.0\"\nabout   = \"The M4 gate's draft\"\nkind    = \"engine\"\nruntime = \"exec\"\nentry   = \"gate-m4-fmt\"\napi     = \"1\"\n"},
			map[string]any{"path": "main.go", "content": "package main\n\nfunc main() {}\n"},
			map[string]any{"path": "go.mod", "content": "module gate-m4-fmt\n\ngo 1.22\n"},
		}}}
	}
	b, _ := json.Marshal(a)
	return string(b)
}

func minimal(in string) string {
	key := "bytes:unknown"
	if m := subjectRe.FindStringSubmatch(in); m != nil {
		key = m[1]
	}
	b, _ := json.Marshal(map[string]any{
		"subject": key, "classification": "unknown", "summary": "A fake agent's answer.",
		"hypotheses": []any{}, "decoded_artifacts": []any{}, "suggested_rule_fragments": []any{},
		"proposed_recipes": []any{}, "next_steps": []string{"Ask a real model."},
	})
	return string(b)
}

func emit(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func claude(mode, answer string, schema bool) {
	tools := []string{}
	if mode == "tools" {
		tools = []string{"Bash", "Read", "Edit"}
	}
	emit(map[string]any{"type": "system", "subtype": "init", "tools": tools, "mcp_servers": []any{}, "model": "fake"})
	if mode == "nologin" {
		emit(map[string]any{"type": "result", "subtype": "success", "is_error": true, "result": "Not logged in · Please run /login"})
		os.Exit(1)
	}
	if mode == "maxturns" || mode == "cut" {
		for i := 0; i < 2; i++ {
			emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []any{map[string]any{"type": "tool_use", "name": "StructuredOutput", "input": map[string]any{}}}, "stop_reason": "tool_use"}})
			if mode == "cut" {
				emit(map[string]any{"type": "stream_event", "event": map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "max_tokens"}}})
				continue
			}
			emit(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "is_error": true,
				"content": []any{map[string]any{"type": "text", "text": "Output does not match required schema: /drafted_plugins/0/files/1/content: must NOT have more than 65536 characters"}}}}}})
		}
		emit(map[string]any{"type": "result", "subtype": "error_max_turns", "is_error": true, "total_cost_usd": 1.1, "usage": map[string]any{"input_tokens": 6, "output_tokens": 38000}})
		os.Exit(1)
	}
	if mode == "budget" {
		emit(map[string]any{"type": "result", "subtype": "error_max_budget_usd", "is_error": true, "total_cost_usd": 0.51,
			"usage": map[string]any{"input_tokens": 3, "output_tokens": 9000, "cache_read_input_tokens": 5000, "cache_creation_input_tokens": 20000}})
		os.Exit(1)
	}
	if mode == "tooluse" {
		emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []any{map[string]any{"type": "tool_use", "name": "Bash", "input": map[string]any{"command": "ls"}}}}})
	}
	for i := 0; i < len(answer); i += 40 {
		emit(map[string]any{"type": "stream_event", "event": map[string]any{"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "text_delta", "text": answer[i:min(i+40, len(answer))]}}})
	}
	emit(map[string]any{"type": "assistant", "message": map[string]any{"content": []any{map[string]any{"type": "text", "text": answer}}, "stop_reason": "end_turn"}})
	res := map[string]any{"type": "result", "subtype": "success", "is_error": false, "result": answer, "total_cost_usd": 0.0123,
		"usage": map[string]any{"input_tokens": 1200, "output_tokens": 80, "cache_read_input_tokens": 300, "cache_creation_input_tokens": 0}}
	if schema && json.Valid([]byte(answer)) {
		res["result"], res["structured_output"] = "", json.RawMessage(answer)
	}
	emit(res)
}

func codex(mode, answer string) {
	emit(map[string]any{"type": "thread.started", "thread_id": "fake"})
	emit(map[string]any{"type": "turn.started"})
	if mode == "nologin" {
		emit(map[string]any{"type": "error", "message": "Not signed in. Run codex login."})
		emit(map[string]any{"type": "turn.failed", "error": map[string]any{"message": "Not signed in. Run codex login."}})
		os.Exit(1)
	}
	if mode == "tools" || mode == "tooluse" {
		emit(map[string]any{"type": "item.started", "item": map[string]any{"id": "item_0", "type": "command_execution", "command": "ls", "status": "in_progress"}})
	}
	emit(map[string]any{"type": "item.completed", "item": map[string]any{"id": "item_1", "type": "reasoning", "text": "Looking at the bytes."}})
	emit(map[string]any{"type": "item.completed", "item": map[string]any{"id": "item_2", "type": "agent_message", "text": answer}})
	emit(map[string]any{"type": "turn.completed", "usage": map[string]any{"input_tokens": 1500, "cached_input_tokens": 200, "output_tokens": 90}})
}

// antigravity is agy's stream-json, as agy 1.5.15 wrote it.
func antigravity(mode, answer string) {
	step := func(i int, state, typ string, more map[string]any) {
		s := map[string]any{"conversation_id": "fake", "step_index": i, "state": state, "step_type": typ}
		for k, v := range more {
			s[k] = v
		}
		emit(map[string]any{"event": "step_update", "step_update": s})
	}
	// The init event lists agy's whole catalogue whatever is switched off.
	emit(map[string]any{"event": "init", "conversation_id": "fake", "init": map[string]any{"cwd": ".", "tools": []string{"run_command", "search_web", "view_file"}, "permission_mode": "strict"}})
	if mode == "nologin" {
		emit(map[string]any{"event": "result", "result": map[string]any{"conversation_id": "", "status": "ERROR", "response": "", "error": "Print mode: not authenticated", "num_turns": 0, "finished_reason": "error"}})
		fmt.Fprintln(os.Stderr, "error: Print mode: not authenticated")
		os.Exit(1)
	}
	step(0, "DONE", "user_input", nil)
	if mode == "tools" || mode == "tooluse" {
		step(1, "ACTIVE", "tool", map[string]any{"tool_name": "search_web", "tool_info": map[string]any{"name": "search_web", "parameters": map[string]any{"query": "hello"}}})
	}
	for i := 0; i < len(answer); i += 40 {
		step(2, "ACTIVE", "agent_response", map[string]any{"text_delta": answer[i:min(i+40, len(answer))]})
	}
	step(2, "DONE", "agent_response", map[string]any{"text_delta": "\n"})
	emit(map[string]any{"event": "result", "result": map[string]any{"conversation_id": "fake", "status": "SUCCESS", "response": answer + "\n", "num_turns": 1,
		"usage": map[string]any{"input_tokens": 1100, "output_tokens": 70, "thinking_tokens": 16, "cache_read_tokens": 100, "total_tokens": 1170}}})
}

func writeRecord(p, name, stdin string) {
	cwd, _ := os.Getwd()
	r := record{Name: name, Args: os.Args[1:], Env: os.Environ(), Cwd: cwd, Stdin: stdin, Beside: map[string]string{}}
	if es, err := os.ReadDir(cwd); err == nil {
		for _, e := range es {
			r.CwdFiles = append(r.CwdFiles, e.Name())
		}
	}
	if es, err := os.ReadDir(filepath.Dir(cwd)); err == nil {
		for _, e := range es {
			if !e.IsDir() {
				b, _ := os.ReadFile(filepath.Join(filepath.Dir(cwd), e.Name()))
				r.Beside[e.Name()] = string(b)
			}
		}
	}
	b, _ := json.Marshal(r)
	_ = os.WriteFile(p, b, 0o600) //nolint:gosec // a test fake: the path is the test's own
}
