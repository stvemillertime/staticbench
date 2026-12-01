package llm

import (
	"context"
	"encoding/json"
	"time"
)

// The request and response a Provider sees. They are the in-process shape
// of the `llm.complete` call an `llm` plugin gets on the wire: a provider
// never sees more than the host sends it.

// Roles of a Message.
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
)

// Part types.
const (
	PartText       = "text"
	PartToolCall   = "tool_call"
	PartToolResult = "tool_result"
)

// Block is one system block. Cache marks the end of the fixed prefix a
// provider may cache (the core and the tool contract do not change between
// requests; the task prompt may).
type Block struct {
	Text  string `json:"text"`
	Cache bool   `json:"cache,omitempty"`
}

// Part is one piece of a message: text, a tool call the model made, or the
// host's result for one.
type Part struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	// ID names a tool call and its result ("call_1"); the model's own id is
	// kept when it gives one.
	ID    string          `json:"id,omitempty"`
	Name  string          `json:"name,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`
	// IsError marks a tool result that is an error.
	IsError bool `json:"is_error,omitempty"`
}

// Message is one turn of the conversation.
type Message struct {
	Role    string `json:"role"`
	Content []Part `json:"content"`
}

// Text is the message's text parts, joined.
func (m Message) Text() string {
	s := ""
	for _, p := range m.Content {
		if p.Type == PartText {
			s += p.Text
		}
	}
	return s
}

// ToolCalls are the message's tool calls.
func (m Message) ToolCalls() []Part {
	var out []Part
	for _, p := range m.Content {
		if p.Type == PartToolCall {
			out = append(out, p)
		}
	}
	return out
}

// ToolSpec is a tool as the model is told of it.
type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// Request is one model call.
type Request struct {
	System   []Block         `json:"system"`
	Messages []Message       `json:"messages"`
	Tools    []ToolSpec      `json:"tools,omitempty"`
	Output   json.RawMessage `json:"output_schema"`
	// Delta receives streamed text as it arrives (`llm.delta`); nil
	// ignores it. It is called on the provider's goroutine.
	Delta func(text string) `json:"-"`
}

// Stop reasons.
const (
	StopEnd       = "end"        // the model answered
	StopToolUse   = "tool_use"   // the model called tools
	StopMaxTokens = "max_tokens" // cut off
	StopRefusal   = "refusal"    // the model declined
)

// Usage is what one call used.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	CacheRead    int `json:"cache_read_tokens,omitempty"`
	CacheWrite   int `json:"cache_write_tokens,omitempty"`
}

// SpentError is a provider's failure that still cost something: an
// agent CLI stopped at its budget, or one that failed after it ran. The
// turn keeps what it cost (a stopped turn was counted as free).
type SpentError struct {
	Err     error
	Usage   Usage
	CostUSD float64
	// Budget marks a stop at the turn's budget: the turn is over_budget.
	Budget bool
}

func (e *SpentError) Error() string { return e.Err.Error() }
func (e *SpentError) Unwrap() error { return e.Err }

// PluginHelpBudget is how many turns' budgets a plugin help turn may
// spend: the scaffold and the contract go out with it and a whole plugin
// comes back (Claude Code stopped a plugin draft at $0.50, the
// default, where every other turn cost $0.03 to $0.35).
const PluginHelpBudget = 3

// TurnBudget is the budget of a turn of task, given the budget of one.
func TurnBudget(task string, perTurn float64) float64 {
	if task == PromptPluginHelp {
		return perTurn * PluginHelpBudget
	}
	return perTurn
}

// TurnTimeout is the timeout of a turn of task, given one turn's: plugin
// help gets PluginHelpBudget of them too (its live answer took 210 s of
// the default 300, with no room for the CLI's own retry).
func TurnTimeout(task string, perTurn time.Duration) time.Duration {
	if task == PromptPluginHelp {
		return perTurn * PluginHelpBudget
	}
	return perTurn
}

// Add sums u and v.
func (u Usage) Add(v Usage) Usage {
	return Usage{u.InputTokens + v.InputTokens, u.OutputTokens + v.OutputTokens, u.CacheRead + v.CacheRead, u.CacheWrite + v.CacheWrite}
}

// Response is a call's answer.
type Response struct {
	Message Message `json:"message"`
	Stop    string  `json:"stop"`
	Usage   Usage   `json:"usage"`
	CostUSD float64 `json:"cost_usd"`
}

// Provider makes model calls. Name and Model are for the card and the
// replay cache key.
type Provider interface {
	Name() string
	Model() string
	Complete(ctx context.Context, req *Request) (*Response, error)
}

// ToolFree is a Provider that is given no tools: an agent CLI run with
// every tool off. The agent sends it the no-tools core,
// no tool specs and a step budget of 0.
type ToolFree interface {
	ToolFree() bool
}

// toolFree says whether p takes no tools.
func toolFree(p Provider) bool {
	tf, ok := p.(ToolFree)
	return ok && tf.ToolFree()
}
