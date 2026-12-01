package agentcli

import (
	"encoding/json"
	"fmt"
	"strings"

	"staticbench/internal/llm"
)

// Codex. Not checked against an installed
// codex: it was not on the build machine. The flags are from its
// upstream command reference and feature-flag list (Nov 2026), and
// Verified keeps it from being offered until they are seen to hold.

func codexCommand(cfg Config, sys, stdin string, schema json.RawMessage) *Invocation {
	args := []string{
		"exec",
		"--json",
		"--ephemeral",
		"--skip-git-repo-check",
		// Nothing of the analyst's setup: not $CODEX_HOME/config.toml
		// (its MCP servers and profiles) nor the execpolicy rules. The
		// folder is empty, so there is no AGENTS.md in it.
		"--ignore-user-config", "--ignore-rules",
		// No tools: the shell and its PTY variant off, no sub-agents, no
		// web search, read-only if anything were left, and no approvals.
		"--sandbox", "read-only",
		"-c", `approval_policy="never"`,
		"-c", "features.shell_tool=false",
		"-c", "features.unified_exec=false",
		"-c", "features.multi_agent=false",
		"-c", `web_search="disabled"`,
		"--color", "never",
	}
	files := map[string][]byte{}
	if len(schema) > 0 {
		args = append(args, "--output-schema", schemaArg)
		files["schema.json"] = schema
	}
	if cfg.Model != "" {
		args = append(args, "-m", cfg.Model)
	}
	args = append(args, "-") // the prompt is on standard input
	// Codex has no system prompt flag: the core, persona and task lead
	// the prompt.
	prompt := "# Instructions from the host (staticbench)\n\n" + sys + "\n\n# The conversation\n\n" + stdin
	return &Invocation{Path: cfg.Path, Args: args, Files: files, Stdin: prompt}
}

// codexEvent is one line of `codex exec --json`.
type codexEvent struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Error   *struct {
		Message string `json:"message"`
	} `json:"error"`
	Item *struct {
		Type     string `json:"type"`
		ItemType string `json:"item_type"` // older builds
		Text     string `json:"text"`
	} `json:"item"`
	Usage *struct {
		Input  int `json:"input_tokens"`
		Cached int `json:"cached_input_tokens"`
		Output int `json:"output_tokens"`
	} `json:"usage"`
}

// codexQuiet are the items that do nothing: the answer, the model's
// reasoning, its plan and an error note. Any other item is a tool.
var codexQuiet = map[string]bool{"agent_message": true, "assistant_message": true, "reasoning": true, "todo_list": true, "error": true}

type codexReader struct {
	delta  func(string)
	text   string
	usage  llm.Usage
	done   bool
	failed string
}

func (r *codexReader) line(b []byte) error {
	var ev codexEvent
	if err := json.Unmarshal(b, &ev); err != nil {
		return fmt.Errorf("codex wrote what staticbench cannot read (not its JSON event stream): %q", clip(string(b)))
	}
	switch {
	case strings.HasPrefix(ev.Type, "item.") && ev.Item != nil:
		t := ev.Item.Type
		if t == "" {
			t = ev.Item.ItemType
		}
		if !codexQuiet[t] {
			return fmt.Errorf("codex used a tool (%s) although every tool was switched off, and was stopped; nothing it said is kept", clip(t))
		}
		if ev.Type == "item.completed" && (t == "agent_message" || t == "assistant_message") {
			r.text = ev.Item.Text
			if r.delta != nil {
				r.delta(ev.Item.Text)
			}
		}
	case ev.Type == "turn.completed":
		r.done = true
		if u := ev.Usage; u != nil {
			r.usage = llm.Usage{InputTokens: u.Input, OutputTokens: u.Output, CacheRead: u.Cached}
		}
	case ev.Type == "turn.failed":
		r.failed = "it reported that the turn failed"
		if ev.Error != nil && ev.Error.Message != "" {
			r.failed = ev.Error.Message
		}
	case ev.Type == "error":
		if ev.Message != "" {
			r.failed = ev.Message
		}
	}
	return nil
}

func (r *codexReader) result() (*llm.Response, bool, error) {
	if r.failed != "" {
		return nil, true, fmt.Errorf("codex failed: %s", clip(r.failed))
	}
	if !r.done {
		return nil, false, nil
	}
	if r.text == "" {
		return nil, true, fmt.Errorf("codex ended the turn without a message")
	}
	return &llm.Response{
		Message: llm.Message{Role: llm.RoleAssistant, Content: []llm.Part{{Type: llm.PartText, Text: r.text}}},
		Stop:    llm.StopEnd,
		Usage:   r.usage,
	}, true, nil
}
