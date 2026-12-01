package llm_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/llm"
	"staticbench/internal/llm/llmstore"
	"staticbench/internal/llm/llmtest"
)

// The thread store, on the synthetic PE: a kept function answer
// is found from a second PE that relinks the routine; a replay costs
// nothing; a rejected hypothesis reaches the next turn.

// packetSubject is the subject key the packet names.
func packetSubject(req *llm.Request) string {
	text := req.Messages[0].Text()
	i := strings.Index(text, "Subject: ")
	key := text[i+len("Subject: "):]
	return key[:strings.IndexAny(key, " \n")]
}

func twoHyps(key string) llm.Answer {
	return llm.Answer{Subject: key, Classification: "code", Summary: "Pushes a string and calls B.",
		Hypotheses: []llm.Hypothesis{
			{ID: "H1", Claim: "Passes the C2 string to B", Confidence: 70},
			{ID: "H2", Claim: "B decodes the string", Confidence: 40},
		}}
}

// TestKeptFoundRelinked: the first half of the done-when, and the replay
// in the second sample.
func TestKeptFoundRelinked(t *testing.T) {
	home := t.TempDir()
	kept := &llmstore.Kept{Dir: home + "/llm/answers"}
	cache := &llmstore.Cache{Dir: home + "/cache/llm"}
	fake := &llmtest.Fake{NoTools: true, Func: func(_ int, req *llm.Request) llmtest.Reply {
		return llmtest.Reply{Text: llmtest.AnswerJSON(twoHyps(packetSubject(req))), CostUSD: 0.02}
	}}
	ag := &llm.Agent{Provider: fake, Cache: cache}

	fx1 := buildFixture(8, 0x10, false)
	smp1 := open(t, fx1.data)
	sub, err := smp1.FunctionSubject(fx1.a, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	th := llmstore.NewThread(sub, smp1, now)
	q, err := th.Next(sub, "", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ag.Run(context.Background(), smp1, q)
	if err != nil || res.Status != llm.StatusAnswered || res.Replay || res.CostUSD != 0.02 {
		t.Fatalf("first ask: %v %+v", err, res)
	}
	th.Add(q, res, now)
	if err := kept.Keep(th); err != nil {
		t.Fatal(err)
	}

	// The second sample moves B and the string: A's code differs in its
	// bytes (the call and push targets), not in its masked pattern.
	fx2 := buildFixture(0x40, 0x30, false)
	smp2 := open(t, fx2.data)
	if string(fx1.data) == string(fx2.data) {
		t.Fatal("the fixtures are the same file")
	}
	all, errs := kept.All()
	if len(errs) != 0 || len(all) != 1 {
		t.Fatalf("kept: %v %v", all, errs)
	}
	found, err := llmstore.NewFinder(smp2).Find(all[0])
	if err != nil {
		t.Fatalf("not found in the relinked sample: %v", err)
	}
	if found.Key != sub.Key || found.Func == nil || found.Func.Start != fx2.a {
		t.Errorf("found %s at %+v", found.Key, found.Func)
	}
	if !kept.Has(found.Key) {
		t.Error("Has: the subject has no ✦")
	}
	if ts, err := kept.Lookup(found.Key); err != nil || len(ts) != 1 || ts[0].ID != th.ID || ts[0].Latest().Summary != "Pushes a string and calls B." {
		t.Errorf("lookup: %v %v", ts, err)
	}
	// The changed routine is not found.
	smp3 := open(t, buildFixture(8, 0x10, true).data)
	if _, err := llmstore.NewFinder(smp3).Find(all[0]); err == nil {
		t.Error("a changed routine was found")
	}

	// Asked in the second sample, the same first turn is a replay: no
	// request, no cost, the first sample named.
	q2, _ := llmstore.NewThread(found, smp2, now).Next(found, "", "")
	r2, err := ag.Run(context.Background(), smp2, q2)
	if err != nil || r2.Status != llm.StatusAnswered || !r2.Replay || r2.CostUSD != 0 || r2.Requests != 0 || r2.Usage != (llm.Usage{}) {
		t.Fatalf("replay: %v %+v", err, r2)
	}
	if r2.Sample != smp1.Buf.ID.String() || r2.Answer.Summary != res.Answer.Summary {
		t.Errorf("replay names %s, answer %+v", r2.Sample, r2.Answer)
	}
	if n := len(fake.Requests()); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

// TestReplayCostsNothing: what is in the replay key and what is not.
func TestReplayCostsNothing(t *testing.T) {
	cache := &llmstore.Cache{Dir: t.TempDir()}
	fake := &llmtest.Fake{NoTools: true, Func: func(_ int, req *llm.Request) llmtest.Reply {
		return llmtest.Reply{Text: llmtest.AnswerJSON(llm.Answer{Subject: packetSubject(req), Classification: "string_table", Summary: "A C2 host."}), CostUSD: 0.01}
	}}
	fx := buildFixture(8, 0x10, false)
	smp := open(t, fx.data)
	sub, err := smp.StringSubject(c2String)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ag *llm.Agent, q llm.Ask) *llm.Result {
		t.Helper()
		r, err := ag.Run(context.Background(), smp, q)
		if err != nil || r.Status != llm.StatusAnswered {
			t.Fatalf("%v %+v", err, r)
		}
		return r
	}
	ag := &llm.Agent{Provider: fake, Cache: cache}
	q := llm.Ask{Subject: sub, Question: "what is it?"}
	if r := ask(ag, q); r.Replay || r.CostUSD != 0.01 {
		t.Fatalf("first: %+v", r)
	}
	if r := ask(ag, llm.Ask{Subject: sub, Question: "  what is it?\n"}); !r.Replay || r.CostUSD != 0 {
		t.Errorf("the same question, spaced: %+v", r)
	}
	n := len(fake.Requests())
	if n != 1 {
		t.Fatalf("%d requests", n)
	}
	misses := map[string]func() *llm.Result{
		"another question": func() *llm.Result { return ask(ag, llm.Ask{Subject: sub, Question: "who uses it?"}) },
		"another model": func() *llm.Result {
			return ask(&llm.Agent{Provider: &llmtest.Fake{NoTools: true, ModelName: "m2", Func: fake.Func}, Cache: cache}, q)
		},
		"an edited prompt": func() *llm.Result {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "string.md"), []byte("Say what the string is, in one line."), 0o600); err != nil {
				t.Fatal(err)
			}
			ps, _ := llm.LoadPrompts(dir)
			return ask(&llm.Agent{Provider: fake, Cache: cache, Prompts: ps}, q)
		},
		"a ruling": func() *llm.Result {
			return ask(ag, llm.Ask{Subject: sub, Question: "what is it?", Rejected: []llm.Hyp{{ID: "H9", Claim: "x"}}})
		},
		"--fresh": func() *llm.Result { return ask(&llm.Agent{Provider: fake, Cache: cache, Fresh: true}, q) },
	}
	for name, f := range misses {
		if r := f(); r.Replay {
			t.Errorf("%s was replayed", name)
		}
	}
	// A failed turn is not kept: the next ask sends.
	bad := &llmtest.Fake{NoTools: true, Replies: []llmtest.Reply{{Text: "no json"}, {Text: "still none"}}}
	q3 := llm.Ask{Subject: sub, Question: "and now?"}
	if r, _ := (&llm.Agent{Provider: bad, Cache: cache}).Run(context.Background(), smp, q3); r.Status != llm.StatusRefused {
		t.Fatalf("%+v", r)
	}
	if _, ok := cache.Get((&llm.Agent{Provider: bad}).ReplayKey(q3)); ok {
		t.Error("a refused turn was cached")
	}
}

// TestRejectedReachesNextTurn: the thread's rulings and earlier answers
// go to the next turn; an answer that offers a rejected id again is sent
// back once; a challenge quotes the claim and fences the reason.
func TestRejectedReachesNextTurn(t *testing.T) {
	fx := buildFixture(8, 0x10, false)
	smp := open(t, fx.data)
	sub, err := smp.FunctionSubject(fx.a, true)
	if err != nil {
		t.Fatal(err)
	}
	var reqs []*llm.Request
	fake := &llmtest.Fake{NoTools: true, Func: func(n int, req *llm.Request) llmtest.Reply {
		reqs = append(reqs, req)
		a := twoHyps(sub.Key)
		switch n {
		case 1: // the follow-up offers the rejected H2 again
			a.Summary = "Still: pushes a string and calls B."
		case 2: // the retry drops it
			a.Hypotheses = a.Hypotheses[:1]
			a.Summary = "Pushes a string for B; B only clears eax."
		case 3:
			a.Hypotheses = []llm.Hypothesis{{ID: "H1", Claim: "Passes a string to a stub", Confidence: 30}}
		}
		return llmtest.Reply{Text: llmtest.AnswerJSON(a)}
	}}
	ag := &llm.Agent{Provider: fake}
	now := time.Now()
	th := llmstore.NewThread(sub, smp, now)
	turn := func(words, chal string) *llm.Result {
		t.Helper()
		q, err := th.Next(sub, words, chal)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ag.Run(context.Background(), smp, q)
		if err != nil {
			t.Fatal(err)
		}
		th.Add(q, r, now)
		return r
	}
	if r := turn("", ""); r.Status != llm.StatusAnswered {
		t.Fatalf("%+v", r)
	}
	if _, err := th.Next(sub, "", ""); err == nil {
		t.Error("a follow-up with no question was taken")
	}
	if err := th.Reject("h2", now); err != nil {
		t.Fatal(err)
	}
	if err := th.Accept("H1", now); err != nil {
		t.Fatal(err)
	}
	if err := th.Reject("H7", now); err == nil {
		t.Error("an unknown id was ruled on")
	}

	r := turn("What does B do with it?", "")
	if r.Status != llm.StatusAnswered || !r.Retried || r.Task != llm.PromptFollowUp || len(r.Answer.Hypotheses) != 1 {
		t.Fatalf("follow-up: %+v", r)
	}
	if !strings.Contains(r.Problems[0], "H2") {
		t.Errorf("problems: %v", r.Problems)
	}
	text := reqs[1].Messages[0].Text()
	for _, want := range []string{
		"rejected hypothesis H2; do not offer it again",
		`"B decodes the string"`,
		"accepted hypothesis H1; build on it",
		"Host: turn 1: the analyst asked: what is this?",
		"your answer, turn 1",
		`"summary":"Pushes a string and calls B."`,
		"the analyst's question",
		"What does B do with it?",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("follow-up request lacks %q", want)
		}
	}
	if sys := reqs[1].System[2].Text; !strings.Contains(sys, "follow-up") {
		t.Errorf("task prompt:\n%s", sys)
	}

	// A challenge of H1.
	r = turn("B is xor eax,eax; ret: it decodes nothing", "H1")
	if r.Status != llm.StatusAnswered || r.Task != llm.PromptChallenge {
		t.Fatalf("challenge: %+v", r)
	}
	text = reqs[3].Messages[0].Text()
	for _, want := range []string{
		"the analyst challenges hypothesis H1.",
		`"Passes the C2 string to B"`,
		"the analyst's reason",
		"Host: turn 2: the analyst asked:",
		"your answer, turn 2",
		"rejected hypothesis H2",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("challenge request lacks %q", want)
		}
	}
	if len(th.Turns) != 3 || th.Turns[2].Kind != llm.TurnChallenge || th.Turns[2].Hyp.ID != "H1" {
		t.Errorf("turns: %+v", th.Turns)
	}
	acc, rej := th.Verdicts()
	if len(acc) != 1 || acc[0].ID != "H1" || len(rej) != 1 || rej[0].ID != "H2" {
		t.Errorf("verdicts %v %v", acc, rej)
	}
}
