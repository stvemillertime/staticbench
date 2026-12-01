package agentcli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"staticbench/internal/llm"
)

// Claude Code (checked against claude 2.1.327's
// --help on Nov 17 2026).

// claudeAllowedTools are the only tools a run may show in its init event:
// none of Claude Code's own. StructuredOutput is how --json-schema
// returns the answer; it can only carry the answer back.
var claudeAllowedTools = map[string]bool{"StructuredOutput": true}

func claudeCommand(cfg Config, sys, stdin string, schema json.RawMessage) *Invocation {
	args := []string{
		"-p",
		"--output-format", "stream-json", "--verbose", "--include-partial-messages",
		"--system-prompt", sys,
		// No tools, and nothing that could give it one or ask for one.
		"--tools", "",
		"--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
		"--permission-mode", "dontAsk", "--permission-prompts", "none",
		"--disable-slash-commands", "--no-chrome",
		// Nothing of the analyst's setup: no CLAUDE.md, hooks, plugins,
		// skills, MCP servers or settings files (the login is kept).
		"--safe-mode", "--setting-sources", "",
		// One answer, kept nowhere.
		"--no-session-persistence",
		"--max-turns", strconv.Itoa(claudeMaxTurns),
	}
	long := map[int]string{6: fmt.Sprintf("<the system prompt: %d bytes>", len(sys))}
	if len(schema) > 0 {
		args = append(args, "--json-schema", string(schema))
		long[len(args)-1] = fmt.Sprintf("<the answer schema: %d bytes>", len(schema))
	}
	if cfg.MaxCostUSD > 0 {
		args = append(args, "--max-budget-usd", strconv.FormatFloat(cfg.MaxCostUSD, 'f', -1, 64))
	}
	if cfg.Model != "" {
		args = append(args, "--model", cfg.Model)
	}
	return &Invocation{Path: cfg.Path, Args: args, Stdin: stdin, Long: long}
}

// claudeEvent is one line of stream-json: the fields read.
type claudeEvent struct {
	Type    string `json:"type"`
	Subtype string `json:"subtype"`
	// system/init
	Tools      []string          `json:"tools"`
	MCPServers []json.RawMessage `json:"mcp_servers"`
	// assistant
	Message *struct {
		Content []struct {
			Type    string          `json:"type"`
			Name    string          `json:"name"`
			IsError bool            `json:"is_error"`
			Content json.RawMessage `json:"content"` // a tool_result's: text, or blocks of text
		} `json:"content"`
		StopReason string `json:"stop_reason"`
	} `json:"message"`
	// stream_event
	Event *struct {
		Type         string `json:"type"`
		ContentBlock *struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"content_block"`
		Delta *struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			PartialJSON string `json:"partial_json"`
			StopReason  string `json:"stop_reason"` // message_delta's
		} `json:"delta"`
	} `json:"event"`
	// result
	IsError    bool            `json:"is_error"`
	Result     string          `json:"result"`
	Structured json.RawMessage `json:"structured_output"`
	CostUSD    float64         `json:"total_cost_usd"`
	StopReason string          `json:"stop_reason"`
	Errors     []string        `json:"errors"`
	Usage      *struct {
		Input      int `json:"input_tokens"`
		Output     int `json:"output_tokens"`
		CacheRead  int `json:"cache_read_input_tokens"`
		CacheWrite int `json:"cache_creation_input_tokens"`
	} `json:"usage"`
}

type claudeReader struct {
	delta func(string)
	res   *claudeEvent
	// What the run's turns ended on, for a run that ends without an
	// answer: the last error Claude Code gave back to the model (its
	// structured output refused by the schema), and the last stop reason.
	refused, stopReason string
	refusals            int
}

// toolResultText is a tool_result's content as text.
func toolResultText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &blocks)
	var b strings.Builder
	for _, x := range blocks {
		b.WriteString(x.Text)
	}
	return b.String()
}

func toolsOn(names []string) []string {
	var on []string
	for _, n := range names {
		if !claudeAllowedTools[n] {
			on = append(on, n)
		}
	}
	return on
}

func claudeUsedTool(name string) error {
	return fmt.Errorf("claude used a tool (%s) although every tool was switched off, and was stopped; nothing it said is kept", clip(name))
}

func (r *claudeReader) line(b []byte) error {
	var ev claudeEvent
	if err := json.Unmarshal(b, &ev); err != nil {
		return fmt.Errorf("claude wrote what staticbench cannot read (not its JSON event stream): %q", clip(string(b)))
	}
	switch ev.Type {
	case "system":
		if ev.Subtype != "init" {
			return nil
		}
		if on := toolsOn(ev.Tools); len(on) > 0 {
			return fmt.Errorf("claude started with tools on (%s) although every tool was switched off, and was stopped before it answered", clip(strings.Join(on, ", ")))
		}
		if len(ev.MCPServers) > 0 {
			return fmt.Errorf("claude started with %d MCP servers although none was given, and was stopped before it answered", len(ev.MCPServers))
		}
	case "user":
		if ev.Message != nil {
			for _, c := range ev.Message.Content {
				if c.Type == "tool_result" && c.IsError {
					r.refusals++
					r.refused = strings.Join(strings.Fields(toolResultText(c.Content)), " ")
				}
			}
		}
	case "assistant":
		if ev.Message != nil {
			if ev.Message.StopReason != "" {
				r.stopReason = ev.Message.StopReason
			}
			for _, c := range ev.Message.Content {
				if (c.Type == "tool_use" || c.Type == "server_tool_use") && !claudeAllowedTools[c.Name] {
					return claudeUsedTool(c.Name)
				}
			}
		}
	case "stream_event":
		e := ev.Event
		if e == nil {
			return nil
		}
		if cb := e.ContentBlock; e.Type == "content_block_start" && cb != nil && (cb.Type == "tool_use" || cb.Type == "server_tool_use") && !claudeAllowedTools[cb.Name] {
			return claudeUsedTool(cb.Name)
		}
		if d := e.Delta; e.Type == "message_delta" && d != nil && d.StopReason != "" {
			r.stopReason = d.StopReason
		}
		if d := e.Delta; e.Type == "content_block_delta" && d != nil && r.delta != nil {
			switch d.Type {
			case "text_delta":
				r.delta(d.Text)
			case "input_json_delta": // the structured answer as it comes
				r.delta(d.PartialJSON)
			}
		}
	case "result":
		r.res = &ev
	}
	return nil
}

func (r *claudeReader) result() (*llm.Response, bool, error) {
	ev := r.res
	if ev == nil {
		return nil, false, nil
	}
	if ev.IsError || (ev.Subtype != "" && ev.Subtype != "success") {
		why := strings.TrimSpace(ev.Result)
		if why == "" && len(ev.Errors) > 0 {
			why = strings.Join(ev.Errors, "; ")
		}
		spent := &llm.SpentError{CostUSD: ev.CostUSD}
		if u := ev.Usage; u != nil {
			spent.Usage = llm.Usage{InputTokens: u.Input, OutputTokens: u.Output, CacheRead: u.CacheRead, CacheWrite: u.CacheWrite}
		}
		switch ev.Subtype {
		case "error_max_budget_usd":
			spent.Err, spent.Budget = fmt.Errorf("claude stopped at the turn's budget (max_cost_usd) before an answer, having spent $%.4f", ev.CostUSD), true
		case "error_max_turns":
			why := ""
			switch {
			case r.stopReason == "max_tokens":
				why = ": its last reply was cut at the model's output limit"
			case r.refused != "":
				why = fmt.Sprintf(": its answer was refused %d time(s) by the schema, last: %s", r.refusals, clip(r.refused))
			}
			spent.Err = fmt.Errorf("claude stopped after %d turns without an answer%s", claudeMaxTurns, why)
		default:
			if why == "" {
				why = "it reported an error (" + ev.Subtype + ")"
			}
			spent.Err = fmt.Errorf("claude failed: %s", clip(why))
		}
		return nil, true, spent
	}
	text := ev.Result
	if s := strings.TrimSpace(string(ev.Structured)); s != "" && s != "null" {
		text = s
	}
	resp := &llm.Response{
		Message: llm.Message{Role: llm.RoleAssistant, Content: []llm.Part{{Type: llm.PartText, Text: text}}},
		Stop:    llm.StopEnd,
		CostUSD: ev.CostUSD,
	}
	if ev.StopReason == "refusal" {
		resp.Stop = llm.StopRefusal
	}
	if u := ev.Usage; u != nil {
		resp.Usage = llm.Usage{InputTokens: u.Input, OutputTokens: u.Output, CacheRead: u.CacheRead, CacheWrite: u.CacheWrite}
	}
	return resp, true, nil
}
