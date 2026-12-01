package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"staticbench/internal/evidence"
)

// The agent loop: the packet and the request, up to
// Budget.MaxSteps tool calls or Budget.MaxCostUSD for the turn, the answer
// checked against the schema and retried once, and a Result that is shown
// as a card. Nothing is put in the cart, applied or saved here.

// Budget bounds one turn.
type Budget struct {
	MaxSteps   int     // tool calls per turn
	MaxCostUSD float64 // hard stop per turn; 0: no cost limit
}

// DefaultBudget is config.toml's defaults.
var DefaultBudget = Budget{MaxSteps: 8, MaxCostUSD: 0.50}

// Agent asks one provider.
type Agent struct {
	Provider Provider
	Prompts  *Prompts // nil: the built-ins
	Budget   Budget   // zero: DefaultBudget
	// Rand draws the fence boundary (nil: crypto/rand).
	Rand io.Reader
	// Delta receives streamed text (nil: ignored).
	Delta func(string)
	// Cache is the replay cache (nil: none): an answered turn is put in
	// it under ReplayKey, and the same turn asked again is answered from
	// it at once, with no request and no cost.
	Cache Cache
	// Fresh asks again even when the cache holds the turn (the new answer
	// replaces the entry).
	Fresh bool
	// Verify checks what an answer drafted (a rule compiled
	// against the prelude and tested, a recipe run, a plugin draft
	// written and read); nil: nothing is checked. What it says to fix is
	// sent back once, as a schema failure is; the answer after that is
	// kept with its checks, whatever they say. A replay is checked again,
	// with nothing sent.
	Verify Verifier
}

// Verifier checks an answer's drafted parts.
type Verifier interface {
	Verify(ctx context.Context, smp *Sample, a *Answer) Verification
}

// Verification is what a Verifier found.
type Verification struct {
	Checks []Check
	// Fix is what the model is asked to correct ("" when nothing): sent
	// back once.
	Fix string
}

// Check is one thing checked: a drafted rule, a recipe, a plugin draft.
type Check struct {
	// What names it: "rule <name>", "recipe <n>", "plugin <name>".
	What string `json:"what"`
	OK   bool   `json:"ok"`
	// Lines say what was found, one sentence each.
	Lines []string `json:"lines,omitempty"`
	// Dir is where a plugin draft was written.
	Dir string `json:"dir,omitempty"`
}

// Cache keeps answered turns by ReplayKey (llmstore.Cache).
type Cache interface {
	Get(key string) (*Result, bool)
	Put(key string, r *Result) error
}

// Hyp is a hypothesis the analyst ruled on in an earlier turn.
type Hyp struct {
	ID    string
	Claim string
}

// Turn kinds: the first ask of a thread, a challenge of one hypothesis,
// a follow-up question.
const (
	TurnAsk       = "ask"
	TurnChallenge = "challenge"
	TurnFollowUp  = "followup"
)

// Exchange is one earlier turn of a thread as the next turn is told of
// it: what the analyst said and the answer that turn gave.
type Exchange struct {
	Kind   string  `json:"kind"`
	Words  string  `json:"words,omitempty"`
	Hyp    *Hyp    `json:"hyp,omitempty"` // the challenged hypothesis
	Answer *Answer `json:"answer"`
}

// Ask is one turn's question. The fields after Question are the thread's
// state from earlier turns (llmstore.Thread keeps them).
type Ask struct {
	Subject  Subject
	Question string
	// Task is the prompt to use; "" is the turn's own: challenge for a
	// challenge, followup for a turn with history, else the subject's.
	Task string
	// Challenge is the hypothesis challenged; Question is the reason.
	Challenge *Hyp
	// History is the thread's earlier answered turns, oldest first. Each
	// turn is one run with no session resumed, so the thread is sent as
	// staticbench keeps it.
	History []Exchange
	// Rejected hypotheses are not offered again (Check refuses them);
	// Accepted ones are built on.
	Rejected, Accepted []Hyp
	// PluginKind is the kind of plugin the plugin-help task drafts
	// (engine, view, transform; "" is engine).
	PluginKind string
}

// Kind is the turn's kind.
func (q Ask) Kind() string {
	switch {
	case q.Challenge != nil:
		return TurnChallenge
	case len(q.History) > 0:
		return TurnFollowUp
	}
	return TurnAsk
}

// Status is how a turn ended.
type Status string

const (
	StatusAnswered   Status = "answered"
	StatusRefused    Status = "refused"     // the answer failed the schema twice
	StatusDeclined   Status = "declined"    // the model refused to answer
	StatusOverBudget Status = "over_budget" // max_cost_usd reached before an answer
	StatusFailed     Status = "failed"      // the provider failed
)

// Result is one turn.
type Result struct {
	Subject string  `json:"subject"`
	Kind    string  `json:"kind"`
	Task    string  `json:"task"`
	Status  Status  `json:"status"`
	Answer  *Answer `json:"answer,omitempty"`
	Error   string  `json:"error,omitempty"`
	// Problems are why each refused attempt failed the check.
	Problems []string   `json:"problems,omitempty"`
	Retried  bool       `json:"retried"`
	Calls    []ToolCall `json:"tool_calls"`
	// Derived are the buffers run_transform made, marked LLM-made.
	Derived []Derived `json:"-"`
	// Raised is the llm-injection-text evidence found in what was fenced.
	Raised   []evidence.Evidence `json:"raised,omitempty"`
	Usage    Usage               `json:"usage"`
	CostUSD  float64             `json:"cost_usd"`
	Requests int                 `json:"requests"`
	Provider string              `json:"provider"`
	Model    string              `json:"model"`
	Prompts  []string            `json:"prompts"`
	// PacketBytes is how many sample bytes the packet carried.
	PacketBytes int `json:"packet_bytes"`
	// Sample is the sha256 of the sample the answer was made for; a
	// replay in another sample keeps the first one's (its spans name it).
	Sample string `json:"sample"`
	// Key is the turn's ReplayKey.
	Key string `json:"replay_key,omitempty"`
	// Replay marks a turn answered from the cache: no request, no cost.
	Replay bool `json:"replay,omitempty"`
	// Warning is what went wrong around the answer without ending the
	// turn (the cache could not be written).
	Warning string `json:"warning,omitempty"`
	// Checks are what Agent.Verify found in the answer's drafts.
	Checks []Check `json:"checks,omitempty"`
	// Rechecked marks a turn whose drafts were sent back once.
	Rechecked bool `json:"rechecked,omitempty"`
}

// turn is one turn's state: the fence, the buffers the turn may name and
// what the tools made and raised.
type turn struct {
	smp     *Sample
	fence   *Fence
	buffers map[string]*evidence.Buffer
	derived []Derived
	inj     injections
	calls   []ToolCall
	callID  string
}

func (a *Agent) prompts() *Prompts {
	if a.Prompts == nil {
		return Builtin()
	}
	return a.Prompts
}

func (a *Agent) budget() Budget {
	b := a.Budget
	if b == (Budget{}) {
		b = DefaultBudget
	}
	if a.toolFree() {
		b.MaxSteps = 0
	}
	return b
}

// toolFree says whether the agent's provider is given no tools.
func (a *Agent) toolFree() bool { return a.Provider != nil && toolFree(a.Provider) }

// Prepare builds a turn's first request without sending it: what goes out
// (the confirm-before-send, `llm ask --dry-run`).
func (a *Agent) Prepare(smp *Sample, q Ask) (*Request, *Packet, error) {
	_, req, pk, err := a.prepare(smp, q)
	return req, pk, err
}

func (a *Agent) prepare(smp *Sample, q Ask) (*turn, *Request, *Packet, error) {
	f, err := NewFence(a.Rand)
	if err != nil {
		return nil, nil, nil, err
	}
	t := &turn{smp: smp, fence: f, buffers: map[string]*evidence.Buffer{smp.Buf.ID.String(): smp.Buf}}
	pk, err := buildPacket(smp, q.Subject, f, &t.inj)
	if err != nil {
		return nil, nil, nil, err
	}
	task := q.task()
	ps := a.prompts()
	persona, _ := ps.Get(PromptPersona)
	tp, ok := ps.Get(task)
	if !ok {
		return nil, nil, nil, fmt.Errorf("llm: no prompt %q", task)
	}
	var user strings.Builder
	user.WriteString(pk.Text)
	if err := writeHistory(&user, f, q.History); err != nil {
		return nil, nil, nil, err
	}
	writeRulings(&user, f, q)
	if task == PromptPluginHelp {
		writePluginReference(&user, f, q.PluginKind)
	}
	switch {
	case q.Challenge != nil:
		fmt.Fprintf(&user, "\nHost: the analyst challenges hypothesis %s. Its claim, your own words given back as data:\n", q.Challenge.ID)
		user.WriteString(f.Block("hypothesis "+q.Challenge.ID+", Go-quoted", Quote(q.Challenge.Claim)))
		user.WriteString("\nTheir reason: ")
		user.WriteString(f.Block("the analyst's reason", cmpOr(strings.TrimSpace(q.Question), "(none given)")))
	case strings.TrimSpace(q.Question) == "" && IsHelp(task):
		user.WriteString("\nThe analyst asks for the task's help, with no words of their own.")
	case strings.TrimSpace(q.Question) == "":
		user.WriteString("\nQuestion from the analyst: what is this?")
	default:
		user.WriteString("\nQuestion from the analyst: ")
		user.WriteString(f.Block("the analyst's question", q.Question)) // typed text may be pasted sample text
	}
	user.WriteString("\n")
	req := &Request{
		System:   []Block{{Text: Core()}, {Text: persona.Text}, {Text: tp.Text, Cache: true}},
		Messages: []Message{{Role: RoleUser, Content: []Part{{Type: PartText, Text: user.String()}}}},
		Tools:    ToolSpecs(),
		Output:   json.RawMessage(AnswerSchema),
		Delta:    a.Delta,
	}
	if a.toolFree() {
		req.System[0].Text, req.Tools = CoreNoTools(), nil
	}
	return t, req, pk, nil
}

func (q Ask) task() string {
	switch {
	case q.Task != "":
		return q.Task
	case q.Challenge != nil:
		return PromptChallenge
	case len(q.History) > 0:
		return PromptFollowUp
	}
	return q.Subject.Task()
}

// writeHistory gives the thread's earlier turns back, oldest first: the
// analyst's words and each earlier answer, both fenced (an answer can
// quote sample text).
func writeHistory(b *strings.Builder, f *Fence, hist []Exchange) error {
	if len(hist) == 0 {
		return nil
	}
	b.WriteString("\nHost: this is a thread. Its earlier turns follow, oldest first; each earlier answer is your own reply, given back as data.\n")
	for i, x := range hist {
		n := i + 1
		switch {
		case x.Kind == TurnChallenge && x.Hyp != nil:
			fmt.Fprintf(b, "\nHost: turn %d: the analyst challenged hypothesis %s, whose claim was:\n", n, x.Hyp.ID)
			b.WriteString(f.Block(fmt.Sprintf("hypothesis %s, turn %d, Go-quoted", x.Hyp.ID, n), Quote(x.Hyp.Claim)))
			b.WriteString("\nHost: for this reason:\n")
			b.WriteString(f.Block(fmt.Sprintf("the analyst's reason, turn %d", n), cmpOr(strings.TrimSpace(x.Words), "(none given)")))
		case strings.TrimSpace(x.Words) == "":
			fmt.Fprintf(b, "\nHost: turn %d: the analyst asked: what is this?\n", n)
		default:
			fmt.Fprintf(b, "\nHost: turn %d: the analyst asked:\n", n)
			b.WriteString(f.Block(fmt.Sprintf("the analyst's question, turn %d", n), x.Words))
		}
		if x.Answer == nil {
			continue
		}
		js, err := json.Marshal(x.Answer)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "\nHost: your answer to turn %d:\n", n)
		b.WriteString(f.Block(fmt.Sprintf("your answer, turn %d", n), string(js)))
	}
	b.WriteString("\n")
	return nil
}

// versions is what the replay key and the card hold of the prompts.
func (a *Agent) versions(task string) []string {
	v := a.prompts().Versions(PromptPersona, task)
	if a.toolFree() {
		v[0] = "core=" + CoreVersionNoTools()
	}
	return v
}

// ReplayKey is the replay cache's key for q:
// the subject, the question, the thread so far, the prompts' versions, the
// provider and the model. The sample is not in it: the subject's key is
// content-addressed, so the same thing asked in another sample is a replay.
func (a *Agent) ReplayKey(q Ask) string {
	name, model := "", ""
	if a.Provider != nil {
		name, model = a.Provider.Name(), a.Provider.Model()
	}
	sorted := func(hs []Hyp) []Hyp {
		out := slices.Clone(hs)
		slices.SortFunc(out, func(x, y Hyp) int { return strings.Compare(x.ID+"\x00"+x.Claim, y.ID+"\x00"+y.Claim) })
		return out
	}
	task := q.task()
	js, _ := json.Marshal(struct {
		V                  int
		Subject, Task, Q   string
		Challenge          *Hyp
		History            []Exchange
		Accepted, Rejected []Hyp
		Prompts            []string
		Provider, Model    string
		PluginKind         string `json:",omitempty"`
	}{1, q.Subject.Key, task, strings.TrimSpace(q.Question), q.Challenge, q.History,
		sorted(q.Accepted), sorted(q.Rejected), a.versions(task), name, model, q.PluginKind})
	h := sha256.Sum256(js)
	return hex.EncodeToString(h[:])
}

// writeRulings gives back the hypotheses the analyst ruled on. A claim is
// the model's own words, which can quote the sample, so it is fenced.
func writeRulings(b *strings.Builder, f *Fence, q Ask) {
	for _, h := range q.Accepted {
		fmt.Fprintf(b, "\nHost: the analyst accepted hypothesis %s; build on it. Its claim:\n", h.ID)
		b.WriteString(f.Block("accepted hypothesis "+h.ID+", Go-quoted", Quote(h.Claim)))
		b.WriteByte('\n')
	}
	for _, h := range q.Rejected {
		fmt.Fprintf(b, "\nHost: the analyst rejected hypothesis %s; do not offer it again. Its claim:\n", h.ID)
		b.WriteString(f.Block("rejected hypothesis "+h.ID+", Go-quoted", Quote(h.Claim)))
		b.WriteByte('\n')
	}
}

// Run asks q about smp and returns the turn. An error is returned only
// when ctx ends; every other way a turn ends is its Status.
func (a *Agent) Run(ctx context.Context, smp *Sample, q Ask) (*Result, error) {
	if a.Provider == nil {
		return nil, errors.New("llm: no provider")
	}
	t, req, pk, err := a.prepare(smp, q)
	if err != nil {
		return nil, err
	}
	bud := a.budget()
	task := q.task()
	key := a.ReplayKey(q)
	if a.Cache != nil && !a.Fresh {
		if r, ok := a.Cache.Get(key); ok && r.Status == StatusAnswered && r.Answer != nil {
			// What was fenced this time is this sample's: its injection
			// signal is raised as for a sent turn.
			r.Replay, r.Key = true, key
			r.CostUSD, r.Usage, r.Requests = 0, Usage{}, 0
			r.Derived, r.Raised, r.PacketBytes = nil, t.inj.list, pk.Bytes
			if a.Verify != nil {
				r.Checks = a.Verify.Verify(ctx, smp, r.Answer).Checks
			}
			return r, nil
		}
	}
	res := &Result{
		Subject: q.Subject.Key, Kind: string(q.Subject.Kind), Task: task,
		Provider: a.Provider.Name(), Model: a.Provider.Model(),
		Prompts: a.versions(task), PacketBytes: pk.Bytes,
		Sample: smp.Buf.ID.String(), Key: key,
	}
	var rejected []string
	for _, h := range q.Rejected {
		rejected = append(rejected, h.ID)
	}
	finish := func(st Status, msg string) (*Result, error) {
		res.Status, res.Error = st, msg
		res.Calls, res.Derived, res.Raised = t.calls, t.derived, t.inj.list
		return res, nil
	}
	steps := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if bud.MaxCostUSD > 0 && res.CostUSD >= bud.MaxCostUSD {
			return finish(StatusOverBudget, fmt.Sprintf("the turn cost $%.4f, at the limit of $%.2f, before an answer", res.CostUSD, bud.MaxCostUSD))
		}
		resp, err := a.Provider.Complete(ctx, req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var spent *SpentError
			if errors.As(err, &spent) {
				res.Requests++
				res.Usage = res.Usage.Add(spent.Usage)
				res.CostUSD += spent.CostUSD
				if spent.Budget {
					return finish(StatusOverBudget, err.Error())
				}
			}
			return finish(StatusFailed, err.Error())
		}
		res.Requests++
		res.Usage = res.Usage.Add(resp.Usage)
		res.CostUSD += resp.CostUSD
		msg := resp.Message
		msg.Role = RoleAssistant
		req.Messages = append(req.Messages, msg)
		if resp.Stop == StopRefusal {
			return finish(StatusDeclined, cmpOr(strings.TrimSpace(msg.Text()), "the model declined to answer"))
		}
		if calls := msg.ToolCalls(); len(calls) > 0 {
			parts := make([]Part, 0, len(calls))
			for _, c := range calls {
				steps++
				parts = append(parts, t.call(c, steps, bud.MaxSteps))
			}
			if steps >= bud.MaxSteps {
				req.Tools = nil // nothing left to call: the next reply is the answer
				parts = append(parts, Part{Type: PartText, Text: fmt.Sprintf("Host: the tool budget (%d calls) is spent; answer now with what you have.", bud.MaxSteps)})
			}
			req.Messages = append(req.Messages, Message{Role: RoleUser, Content: parts})
			continue
		}
		ans, err := Decode(msg.Text())
		if err == nil {
			err = ans.Check(q.Subject.Key, t.known(), rejected)
		}
		if err == nil && a.Verify != nil {
			v := a.Verify.Verify(ctx, smp, ans)
			res.Checks = v.Checks
			if v.Fix != "" && !res.Rechecked {
				res.Rechecked = true
				req.Messages = append(req.Messages, Message{Role: RoleUser, Content: []Part{{Type: PartText, Text: "Host: staticbench checked what you drafted and found:\n" + v.Fix +
					"\nReply with only the corrected JSON object, matching the output schema."}}})
				continue
			}
		}
		if err == nil {
			res.Answer = ans
			r, _ := finish(StatusAnswered, "")
			if a.Cache != nil {
				if err := a.Cache.Put(key, r); err != nil {
					r.Warning = "the answer was not kept in the replay cache: " + err.Error()
				}
			}
			return r, nil
		}
		res.Problems = append(res.Problems, err.Error())
		if res.Retried {
			return finish(StatusRefused, "the answer did not match the schema twice: "+firstLine(err.Error()))
		}
		res.Retried = true
		req.Messages = append(req.Messages, Message{Role: RoleUser, Content: []Part{{Type: PartText, Text: "Host: your answer was refused, for these reasons:\n" + err.Error() +
			"\nReply with only the corrected JSON object, matching the output schema."}}})
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " (and more)"
	}
	return s
}

// known is what the turn's answer may cite.
func (t *turn) known() Known {
	k := Known{Buffers: map[string]int64{}, Calls: map[string]bool{}}
	for id, b := range t.buffers {
		k.Buffers[id] = b.Size
	}
	for _, c := range t.calls {
		if c.Error == "" {
			k.Calls[c.ID] = true
		}
	}
	return k
}

// call runs one tool call (the n-th of the turn) and returns its result
// part.
func (t *turn) call(c Part, n, maxSteps int) Part {
	id := fmt.Sprintf("%s#%d", c.Name, n)
	tc := ToolCall{ID: id, Name: c.Name, Input: c.Input}
	out, err := "", error(nil)
	switch tl, ok := findTool(c.Name); {
	case n > maxSteps:
		err = fmt.Errorf("the tool budget (%d calls) is spent; answer with what you have", maxSteps)
	case !ok:
		err = fmt.Errorf("no tool %q", clip(c.Name, 40))
	default:
		t.callID = id
		out, err = tl.run(t, c.Input)
	}
	text := "result " + id + "\n"
	if err != nil {
		tc.Error = err.Error()
		text += "error: " + err.Error()
	} else {
		text += out
	}
	tc.Result = len(text)
	t.calls = append(t.calls, tc)
	return Part{Type: PartToolResult, ID: c.ID, Name: c.Name, Text: text, IsError: err != nil}
}
