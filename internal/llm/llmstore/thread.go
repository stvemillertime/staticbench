package llmstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"staticbench/internal/llm"
)

// Where is where a thread's subject was first asked about: enough to find
// it again in the same sample, and the bytes' place to look in another.
type Where struct {
	Sample string `json:"sample"` // sha256
	Path   string `json:"path,omitempty"`
	Offset int64  `json:"offset,omitempty"` // bytes, blob
	Length int64  `json:"length,omitempty"`
	VA     uint64 `json:"va,omitempty"` // function: its start
	Rule   string `json:"rule,omitempty"`
}

// Turn is one turn of a thread: what the analyst said and the result.
type Turn struct {
	Kind   string      `json:"kind"` // llm.TurnAsk, TurnChallenge, TurnFollowUp
	Words  string      `json:"words,omitempty"`
	Hyp    *llm.Hyp    `json:"hyp,omitempty"` // the challenged hypothesis
	Result *llm.Result `json:"result"`
	At     time.Time   `json:"at"`
}

// Verdicts of a Ruling.
const (
	Accepted = "accepted"
	Rejected = "rejected"
)

// Ruling is the analyst accepting or rejecting a hypothesis. The last
// ruling on an id is the one that holds.
type Ruling struct {
	Hyp     llm.Hyp   `json:"hyp"`
	Verdict string    `json:"verdict"`
	At      time.Time `json:"at"`
}

// Thread is one ask and the turns after it.
// Each turn adds an answer version in the same schema.
type Thread struct {
	ID      string          `json:"id"`
	Subject string          `json:"subject"`
	Kind    llm.SubjectKind `json:"kind"`
	// Label names the subject in words (`string "cmd.exe /c"`, `function
	// sub_401000`), as the sample it was kept in showed it; "" in a
	// thread kept before answers were kept per sample.
	Label   string    `json:"label,omitempty"`
	Where   Where     `json:"where"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
	Turns   []Turn    `json:"turns"`
	Rulings []Ruling  `json:"rulings"`
	// Help is a help thread's task (llm.PromptRuleHelp, …; "" for an
	// ask): its first ask and its follow-ups use that prompt, so every
	// turn answers with drafts. PluginKind is plugin help's
	// kind.
	Help       string `json:"help,omitempty"`
	PluginKind string `json:"plugin_kind,omitempty"`
}

// NewID is a thread id: the time and 32 random bits, sortable and safe
// as a file name.
func NewID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return now.UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// validID is an id NewID could have made: letters, digits and '-' only.
func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
			return false
		}
	}
	return true
}

// NewThread starts a thread about sub, asked in smp.
func NewThread(sub llm.Subject, smp *llm.Sample, now time.Time) *Thread {
	w := Where{}
	if smp != nil && smp.Buf != nil {
		w.Sample, w.Path = smp.Buf.ID.String(), smp.Path
	}
	switch sub.Kind {
	case llm.SubjectBytes, llm.SubjectBlob:
		w.Offset, w.Length = sub.Span.Offset, sub.Span.Length
	case llm.SubjectFunction:
		if sub.Func != nil {
			w.VA = sub.Func.Start
		}
	case llm.SubjectRule:
		w.Rule = sub.Rule
	}
	return &Thread{ID: NewID(now), Subject: sub.Key, Kind: sub.Kind, Where: w, Created: now, Updated: now}
}

// Latest is the thread's last answer, nil before one.
func (t *Thread) Latest() *llm.Answer {
	for i := len(t.Turns) - 1; i >= 0; i-- {
		if r := t.Turns[i].Result; r != nil && r.Status == llm.StatusAnswered && r.Answer != nil {
			return r.Answer
		}
	}
	return nil
}

// ErrNoHypothesis is an id no answer of the thread has.
var ErrNoHypothesis = errors.New("llmstore: no such hypothesis in the thread's answers")

// hyp is hypothesis id in the latest answer that has it.
func (t *Thread) hyp(id string) (llm.Hyp, error) {
	for i := len(t.Turns) - 1; i >= 0; i-- {
		r := t.Turns[i].Result
		if r == nil || r.Answer == nil {
			continue
		}
		for _, h := range r.Answer.Hypotheses {
			if strings.EqualFold(h.ID, id) {
				return llm.Hyp{ID: h.ID, Claim: h.Claim}, nil
			}
		}
	}
	return llm.Hyp{}, fmt.Errorf("%w: %s", ErrNoHypothesis, id)
}

func (t *Thread) rule(id, verdict string, now time.Time) error {
	h, err := t.hyp(id)
	if err != nil {
		return err
	}
	t.Rulings = append(t.Rulings, Ruling{Hyp: h, Verdict: verdict, At: now})
	t.Updated = now
	return nil
}

// Accept records that the analyst accepted hypothesis id: later turns
// build on it.
func (t *Thread) Accept(id string, now time.Time) error { return t.rule(id, Accepted, now) }

// Reject records that the analyst rejected hypothesis id: later turns are
// told not to offer it again, and an answer that does is refused.
func (t *Thread) Reject(id string, now time.Time) error { return t.rule(id, Rejected, now) }

// Verdicts are the hypotheses accepted and rejected, the last ruling on
// each id holding, in the order they were first ruled on.
func (t *Thread) Verdicts() (accepted, rejected []llm.Hyp) {
	last := map[string]Ruling{}
	var order []string
	for _, r := range t.Rulings {
		if _, ok := last[r.Hyp.ID]; !ok {
			order = append(order, r.Hyp.ID)
		}
		last[r.Hyp.ID] = r
	}
	for _, id := range order {
		r := last[id]
		if r.Verdict == Accepted {
			accepted = append(accepted, r.Hyp)
		} else {
			rejected = append(rejected, r.Hyp)
		}
	}
	return accepted, rejected
}

// ErrSubject is a turn asked about another subject than the thread's.
var ErrSubject = errors.New("llmstore: the subject is not the thread's")

// Next is the next turn's Ask. With no turns yet it is the first ask
// (words is the question). After one, a challenge (challenge names the
// hypothesis, words is the reason) or a follow-up (words is the question,
// which must not be empty). It carries every earlier answered turn and
// the rulings.
func (t *Thread) Next(sub llm.Subject, words, challenge string) (llm.Ask, error) {
	if sub.Key != t.Subject {
		return llm.Ask{}, fmt.Errorf("%w: %s, not %s", ErrSubject, sub.Key, t.Subject)
	}
	q := llm.Ask{Subject: sub, Question: words, PluginKind: t.PluginKind}
	if challenge == "" {
		q.Task = t.Help
	}
	for _, tn := range t.Turns {
		if tn.Result == nil || tn.Result.Status != llm.StatusAnswered || tn.Result.Answer == nil {
			continue // a turn with no answer gave the model nothing to build on
		}
		q.History = append(q.History, llm.Exchange{Kind: tn.Kind, Words: tn.Words, Hyp: tn.Hyp, Answer: tn.Result.Answer})
	}
	q.Accepted, q.Rejected = t.Verdicts()
	switch {
	case challenge != "":
		if len(q.History) == 0 {
			return llm.Ask{}, errors.New("llmstore: nothing to challenge: the thread has no answer yet")
		}
		h, err := t.hyp(challenge)
		if err != nil {
			return llm.Ask{}, err
		}
		q.Challenge = &h
	case len(q.History) > 0 && strings.TrimSpace(words) == "":
		return llm.Ask{}, errors.New("llmstore: a follow-up needs a question")
	}
	return q, nil
}

// Add records the turn q asked and its result.
func (t *Thread) Add(q llm.Ask, r *llm.Result, now time.Time) {
	t.Turns = append(t.Turns, Turn{Kind: q.Kind(), Words: q.Question, Hyp: q.Challenge, Result: r, At: now})
	t.Updated = now
}

// Cost is what the thread's turns cost, as the CLI reported it (a replay
// costs nothing).
func (t *Thread) Cost() float64 {
	c := 0.0
	for _, tn := range t.Turns {
		if tn.Result != nil {
			c += tn.Result.CostUSD
		}
	}
	return c
}
