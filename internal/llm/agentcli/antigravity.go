package agentcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"staticbench/internal/llm"
)

// Antigravity (the `agy` CLI). Checked against agy 1.5.15 on Nov 24 2026
// with a fixed harmless prompt in an empty folder, never a sample's
// bytes. What was seen:
//
//   - The prompt. -p takes the prompt as its argument and does not read
//     standard input. The only way in by standard input is
//     --input-format stream-json: one line,
//     {"event":"user","message":{"content":"…"}}, and end of input ends
//     the run after that turn.
//   - The events (--output-format stream-json): "init" (its tools list is
//     the CLI's whole catalogue, 60 names, whatever is switched off, so
//     it says nothing), "step_update" with step_type user_input,
//     agent_response (text_delta), tool (tool_name) or finish, and one
//     "result" (status SUCCESS or ERROR, response, error, usage,
//     finished_reason print_timeout, interrupted or error).
//   - Tools. No flag and no --settings key takes a tool away (--settings
//     refuses a key it does not know; of the 38 it knows, the ones that
//     bear on tools are permissions, toolPermission, agentMode,
//     enableTerminalSandbox and allowNonWorkspaceAccess). With
//     toolPermission "strict" and a deny rule of every kind (command,
//     read_file, write_file, read_url, mcp) a command was refused, but
//     search_web ran with no question asked. So settings alone do not
//     hold the tools off. A project agent does: .agents/agents/<name>.md
//     in the working folder with `tools: []`, `excludeDefaultComponents:
//     true` and `inheritMcp: false`, run by --agent. Under it the model
//     was given no search_web, run_command, list_dir, view_file,
//     read_url_content, call_mcp_tool, invoke_subagent or write_to_file.
//     An agent that is not there fails the run ("unknown agent") before
//     any model is asked.
//   - The one that stays. manage_task (list, status, send_input or kill
//     the conversation's background tasks) is declared to the model even
//     under `tools: []`, and nothing found takes it away. With no command
//     tool there is no task for it to act on, but it is a tool that is
//     on, so Verified keeps antigravity from being offered.
//   - --json-schema is answered through the `finish` tool, which
//     `tools: []` takes away (the run then asks three more times and
//     ends without structured output). The schema goes in the prompt
//     instead, and the answer is the response text.
//   - --mode plan "has no effect while slash command expansion is
//     disabled", so it is not passed.
//   - No system prompt flag (the agent file's body is one, but the
//     host's text is not written into a file's markup), no budget flag,
//     and no flag to keep the conversation off disk: agy saves it under
//     ~/.gemini/antigravity-cli.
//   - Sign-in: it answered with only HOME and PATH in the environment.

// antigravityAgent is the project agent a run names: no tools.
const antigravityAgent = "staticbench"

// antigravityAgentFile is that agent's definition, written into the
// working folder for the run.
const antigravityAgentFile = `---
name: staticbench
description: Answers the host in text. It has no tools.
mainAgent: true
tools: []
excludeDefaultComponents: true
inheritMcp: false
---
# System
You answer the host's message in text only. You have no tools and call none.
`

// antigravitySettings are --settings for the run (never saved): every
// question asked rather than answered for the analyst, the terminal
// sandbox on, nothing outside the folder, and a deny rule of every kind.
// They are the second fence; the agent file is the first.
const antigravitySettings = `{"toolPermission":"strict","agentMode":"","enableTerminalSandbox":true,"allowNonWorkspaceAccess":false,"permissions":{"deny":["command(*)","read_file(*)","read_file(/)","write_file(*)","write_file(/)","read_url(*)","mcp(*)"]}}`

func antigravityCommand(cfg Config, sys, stdin string, schema json.RawMessage) (*Invocation, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	args := []string{
		"--agent", antigravityAgent,
		"--input-format", "stream-json", "--output-format", "stream-json",
		"--disable-slash-commands",
		"--sandbox",
		"--print-timeout", fmt.Sprintf("%ds", int(timeout.Seconds())),
		"--settings", antigravitySettings,
	}
	if cfg.Model != "" {
		args = append(args, "--model", cfg.Model)
	}
	// agy has no system prompt flag: the core, persona and task lead the
	// prompt, as for Codex.
	prompt := "# Instructions from the host (staticbench)\n\n" + sys + "\n\n# The conversation\n\n" + stdin
	if len(schema) > 0 {
		prompt += "\n\n# Your reply\n\nReply with one JSON object and nothing else (no code fence, no words before or after it). It must match this JSON Schema:\n\n" + string(schema) + "\n"
	}
	line, err := json.Marshal(map[string]any{"event": "user", "message": map[string]string{"content": prompt}})
	if err != nil {
		return nil, fmt.Errorf("antigravity was not run: %w", err)
	}
	return &Invocation{
		Path:  cfg.Path,
		Args:  args,
		Work:  map[string][]byte{".agents/agents/" + antigravityAgent + ".md": []byte(antigravityAgentFile)},
		Stdin: string(line) + "\n",
	}, nil
}

// antigravityEvent is one line of agy's stream-json: the fields read.
type antigravityEvent struct {
	Event string `json:"event"`
	Step  *struct {
		State string `json:"state"`
		Type  string `json:"step_type"`
		Tool  string `json:"tool_name"`
		Delta string `json:"text_delta"`
	} `json:"step_update"`
	Result *struct {
		Status   string `json:"status"`
		Response string `json:"response"`
		Error    string `json:"error"`
		Finished string `json:"finished_reason"`
		Usage    *struct {
			Input     int `json:"input_tokens"`
			Output    int `json:"output_tokens"`
			CacheRead int `json:"cache_read_tokens"`
		} `json:"usage"`
	} `json:"result"`
}

// antigravityQuiet are the steps that do nothing: the prompt as agy took
// it and the model's words. Any other step is a tool (step_type "tool",
// or "finish", which is a tool too and is not given).
var antigravityQuiet = map[string]bool{"user_input": true, "agent_response": true}

type antigravityReader struct {
	delta func(string)
	// fenced: a schema was asked for, so a code fence round the whole
	// answer is dropped.
	fenced bool
	res    *antigravityEvent
}

func antigravityUsedTool(name string) error {
	return fmt.Errorf("antigravity used a tool (%s) although every tool was switched off, and was stopped; nothing it said is kept", clip(name))
}

func (r *antigravityReader) line(b []byte) error {
	var ev antigravityEvent
	if err := json.Unmarshal(b, &ev); err != nil {
		return fmt.Errorf("antigravity wrote what staticbench cannot read (not its JSON event stream): %q", clip(string(b)))
	}
	switch ev.Event {
	case "init":
	case "step_update":
		// Anything that is not plainly the prompt or the model's words
		// stops the run: a step with no body, a step that names a tool,
		// a step type this build does not know.
		s := ev.Step
		if s == nil {
			return errors.New("antigravity wrote a step staticbench cannot read, and was stopped; nothing it said is kept")
		}
		if s.Tool != "" {
			return antigravityUsedTool(s.Tool)
		}
		if !antigravityQuiet[s.Type] {
			return antigravityUsedTool(s.Type)
		}
		if s.Type == "agent_response" && s.Delta != "" && r.delta != nil {
			r.delta(s.Delta)
		}
	case "result":
		if ev.Result != nil {
			r.res = &ev
		}
	default:
		return fmt.Errorf("antigravity wrote an event staticbench does not know (%s), and was stopped; nothing it said is kept", clip(ev.Event))
	}
	return nil
}

func (r *antigravityReader) result() (*llm.Response, bool, error) {
	if r.res == nil {
		return nil, false, nil
	}
	res := r.res.Result
	var usage llm.Usage
	if u := res.Usage; u != nil {
		usage = llm.Usage{InputTokens: u.Input, OutputTokens: u.Output, CacheRead: u.CacheRead}
	}
	if res.Status != "SUCCESS" || res.Finished != "" {
		var why error
		switch {
		case res.Finished == "print_timeout":
			why = errors.New("antigravity did not finish its answer in the time given and was stopped")
		case res.Error != "":
			why = fmt.Errorf("antigravity failed: %s", clip(res.Error))
		default:
			why = fmt.Errorf("antigravity failed: it reported %s", clip(strings.TrimSpace(res.Status+" "+res.Finished)))
		}
		return nil, true, &llm.SpentError{Err: why, Usage: usage}
	}
	text := strings.TrimSpace(res.Response)
	if r.fenced {
		text = unfence(text)
	}
	if text == "" {
		return nil, true, errors.New("antigravity ended the turn without a message")
	}
	return &llm.Response{
		Message: llm.Message{Role: llm.RoleAssistant, Content: []llm.Part{{Type: llm.PartText, Text: text}}},
		Stop:    llm.StopEnd,
		Usage:   usage,
	}, true, nil
}

// unfence is s without a Markdown code fence around the whole of it: a
// model asked for one JSON object often wraps it in one.
func unfence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") || !strings.HasSuffix(s, "```") || len(s) < 6 {
		return s
	}
	body := s[3 : len(s)-3]
	nl := strings.IndexByte(body, '\n')
	if nl < 0 {
		return s
	}
	return strings.TrimSpace(body[nl+1:])
}
