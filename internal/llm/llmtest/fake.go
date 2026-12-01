// Package llmtest is a scripted llm.Provider for tests: no
// network, no model. Each Complete takes the script's next Reply (or asks
// Func), streams its text as deltas and records the request it was given.
package llmtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"staticbench/internal/llm"
)

// Call is a tool call the fake model makes.
type Call struct {
	Name  string
	Input any // marshalled to JSON; a json.RawMessage or string is sent as is
}

// Reply is one scripted response.
type Reply struct {
	Text  string
	Calls []Call
	// Stop defaults to tool_use with Calls, end without.
	Stop    string
	Usage   llm.Usage
	CostUSD float64
	Err     error
}

// Fake is a scripted provider.
type Fake struct {
	ProviderName, ModelName string
	// NoTools makes it an llm.ToolFree provider, as an agent CLI is.
	NoTools bool
	Replies []Reply
	// Func, when set, makes the reply to the n-th request (0-based) in
	// place of Replies.
	Func func(n int, req *llm.Request) Reply

	mu       sync.Mutex
	requests []llm.Request
}

// ErrScriptEnded is a request after the last scripted reply.
var ErrScriptEnded = errors.New("llmtest: the script has no more replies")

func (f *Fake) Name() string {
	if f.ProviderName == "" {
		return "fake"
	}
	return f.ProviderName
}

func (f *Fake) Model() string {
	if f.ModelName == "" {
		return "fake-model"
	}
	return f.ModelName
}

// ToolFree implements llm.ToolFree.
func (f *Fake) ToolFree() bool { return f.NoTools }

// Complete answers req from the script.
func (f *Fake) Complete(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	n := len(f.requests)
	cp := *req
	cp.Messages = append([]llm.Message(nil), req.Messages...)
	cp.Tools = append([]llm.ToolSpec(nil), req.Tools...)
	f.requests = append(f.requests, cp)
	var r Reply
	switch {
	case f.Func != nil:
		f.mu.Unlock()
		r = f.Func(n, &cp)
		f.mu.Lock()
	case n < len(f.Replies):
		r = f.Replies[n]
	default:
		f.mu.Unlock()
		return nil, ErrScriptEnded
	}
	f.mu.Unlock()
	if r.Err != nil {
		return nil, r.Err
	}
	msg := llm.Message{Role: llm.RoleAssistant}
	if r.Text != "" {
		if req.Delta != nil {
			for i := 0; i < len(r.Text); i += 64 {
				req.Delta(r.Text[i:min(i+64, len(r.Text))])
			}
		}
		msg.Content = append(msg.Content, llm.Part{Type: llm.PartText, Text: r.Text})
	}
	for i, c := range r.Calls {
		in, err := input(c.Input)
		if err != nil {
			return nil, err
		}
		msg.Content = append(msg.Content, llm.Part{Type: llm.PartToolCall, ID: fmt.Sprintf("toolu_%d_%d", n, i), Name: c.Name, Input: in})
	}
	stop := r.Stop
	if stop == "" {
		stop = llm.StopEnd
		if len(r.Calls) > 0 {
			stop = llm.StopToolUse
		}
	}
	u := r.Usage
	if u == (llm.Usage{}) {
		u = llm.Usage{InputTokens: 1000, OutputTokens: 100}
	}
	return &llm.Response{Message: msg, Stop: stop, Usage: u, CostUSD: r.CostUSD}, nil
}

func input(v any) (json.RawMessage, error) {
	switch x := v.(type) {
	case nil:
		return json.RawMessage(`{}`), nil
	case json.RawMessage:
		return x, nil
	case string:
		return json.RawMessage(x), nil
	}
	b, err := json.Marshal(v)
	return b, err
}

// Requests are the requests made so far, in order.
func (f *Fake) Requests() []llm.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]llm.Request(nil), f.requests...)
}

// AnswerJSON is a as the model's final text.
func AnswerJSON(a llm.Answer) string {
	if a.Hypotheses == nil {
		a.Hypotheses = []llm.Hypothesis{}
	}
	for i := range a.Hypotheses {
		if a.Hypotheses[i].Spans == nil {
			a.Hypotheses[i].Spans = []llm.SpanRef{}
		}
		if a.Hypotheses[i].ToolEvidence == nil {
			a.Hypotheses[i].ToolEvidence = []string{}
		}
	}
	if a.DecodedArtifacts == nil {
		a.DecodedArtifacts = []llm.Artifact{}
	}
	if a.RuleFragments == nil {
		a.RuleFragments = []string{}
	}
	if a.ProposedRecipes == nil {
		a.ProposedRecipes = []llm.Recipe{}
	}
	if a.NextSteps == nil {
		a.NextSteps = []string{}
	}
	b, err := json.Marshal(a)
	if err != nil {
		panic(err)
	}
	return string(b)
}
