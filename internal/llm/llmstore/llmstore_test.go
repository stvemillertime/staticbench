package llmstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/llm"
)

func answered(key string, ids ...string) *llm.Result {
	a := &llm.Answer{Subject: key, Classification: "code", Summary: "s"}
	for _, id := range ids {
		a.Hypotheses = append(a.Hypotheses, llm.Hypothesis{ID: id, Claim: "claim " + id})
	}
	return &llm.Result{Subject: key, Status: llm.StatusAnswered, Answer: a}
}

func thread(t *testing.T, key string, at time.Time, ids ...string) *Thread {
	t.Helper()
	sub := llm.Subject{Kind: llm.SubjectString, Key: key}
	th := NewThread(sub, nil, at)
	q, err := th.Next(sub, "", "")
	if err != nil {
		t.Fatal(err)
	}
	th.Add(q, answered(key, ids...), at)
	return th
}

func TestKept(t *testing.T) {
	k := &Kept{Dir: t.TempDir()}
	t0 := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	a := thread(t, "string:aaaa", t0, "H1")
	b := thread(t, "string:bbbb", t0.Add(time.Hour), "H1")
	a2 := thread(t, "string:aaaa", t0.Add(2*time.Hour), "H1")
	b.Label = `string "cmd.exe /c"` // the words it was kept with; a and a2 have none, as an older file
	for _, th := range []*Thread{a, b, a2} {
		if err := k.Keep(th); err != nil {
			t.Fatal(err)
		}
	}
	// Junk beside them is not a kept answer.
	sd := filepath.Join(k.Dir, subjectDir("string:aaaa"))
	_ = os.WriteFile(filepath.Join(sd, ".tmp-123"), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(sd, "notes.txt"), []byte("x"), 0o600)
	_ = os.MkdirAll(filepath.Join(k.Dir, "stray"), 0o700)

	all, errs := k.All()
	if len(errs) != 0 || len(all) != 3 || all[0].ID != a2.ID || all[2].ID != a.ID || all[1].Label != b.Label || all[0].Label != "" {
		t.Fatalf("all: %v %v", all, errs)
	}
	ts, err := k.Lookup("string:aaaa")
	if err != nil || len(ts) != 2 || ts[0].ID != a2.ID {
		t.Errorf("lookup: %v %v", ts, err)
	}
	if !k.Has("string:bbbb") || k.Has("string:cccc") {
		t.Error("Has")
	}
	if got, err := k.Get(b.ID); err != nil || got.Subject != "string:bbbb" {
		t.Errorf("get: %v %v", got, err)
	}
	if _, err := k.Get(b.ID[:20]); err != nil && !strings.Contains(err.Error(), "names") {
		t.Errorf("prefix: %v", err)
	}
	if _, err := k.Get("2026"); err == nil || !strings.Contains(err.Error(), "names 3") {
		t.Errorf("ambiguous prefix: %v", err)
	}
	for _, bad := range []string{"../x", "", "a/b", "nope"} {
		if _, err := k.Get(bad); !errors.Is(err, ErrNotKept) {
			t.Errorf("get %q: %v", bad, err)
		}
	}
	// A kept thread continued is kept again in place.
	_ = a.Accept("H1", t0.Add(3*time.Hour))
	if err := k.Keep(a); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Get(a.ID); len(got.Rulings) != 1 {
		t.Errorf("re-kept: %+v", got)
	}
	if err := k.Unkeep(b.ID); err != nil {
		t.Fatal(err)
	}
	if k.Has("string:bbbb") {
		t.Error("unkept, still there")
	}
	if _, err := os.Stat(filepath.Join(k.Dir, subjectDir("string:bbbb"))); !os.IsNotExist(err) {
		t.Error("the empty subject folder stayed")
	}
	// Nothing to keep before an answer.
	empty := NewThread(llm.Subject{Kind: llm.SubjectString, Key: "string:dddd"}, nil, t0)
	if err := k.Keep(empty); err == nil {
		t.Error("a thread with no answer was kept")
	}
	// A missing folder is no kept answers, not an error.
	if all, errs := (&Kept{Dir: filepath.Join(k.Dir, "none")}).All(); all != nil || errs != nil {
		t.Errorf("missing: %v %v", all, errs)
	}
}

func TestThread(t *testing.T) {
	t0 := time.Now()
	th := thread(t, "string:aaaa", t0, "H1", "H2", "H3")
	sub := llm.Subject{Kind: llm.SubjectString, Key: "string:aaaa"}
	if _, err := th.Next(llm.Subject{Key: "string:bbbb"}, "q", ""); !errors.Is(err, ErrSubject) {
		t.Errorf("other subject: %v", err)
	}
	if _, err := th.Next(sub, "why?", "H9"); !errors.Is(err, ErrNoHypothesis) {
		t.Errorf("challenge of an unknown id: %v", err)
	}
	// The last ruling on an id holds; the order is the first ruling's.
	for _, step := range []struct{ id, v string }{{"H1", Rejected}, {"H2", Accepted}, {"H1", Accepted}, {"H3", Rejected}} {
		var err error
		if step.v == Accepted {
			err = th.Accept(step.id, t0)
		} else {
			err = th.Reject(step.id, t0)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	acc, rej := th.Verdicts()
	if len(acc) != 2 || acc[0].ID != "H1" || acc[1].ID != "H2" || len(rej) != 1 || rej[0].ID != "H3" || rej[0].Claim != "claim H3" {
		t.Errorf("verdicts %v %v", acc, rej)
	}
	q, err := th.Next(sub, "is H2 right?", "H2")
	if err != nil || q.Kind() != llm.TurnChallenge || q.Challenge.Claim != "claim H2" || len(q.History) != 1 || len(q.Rejected) != 1 {
		t.Fatalf("challenge ask: %v %+v", err, q)
	}
	// A failed turn is recorded but not sent as history.
	th.Add(q, &llm.Result{Status: llm.StatusFailed, Error: "x"}, t0)
	q, _ = th.Next(sub, "and?", "")
	if len(q.History) != 1 || q.Kind() != llm.TurnFollowUp {
		t.Errorf("history %+v", q.History)
	}
	fresh := NewThread(sub, nil, t0)
	if _, err := fresh.Next(sub, "why?", "H1"); err == nil {
		t.Error("a challenge before any answer")
	}
	if th.Latest() == nil || fresh.Latest() != nil {
		t.Error("Latest")
	}
}

func TestCache(t *testing.T) {
	c := &Cache{Dir: t.TempDir()}
	key := strings.Repeat("ab", 32)
	if _, ok := c.Get(key); ok {
		t.Error("an empty cache hit")
	}
	r := answered("string:aaaa", "H1")
	r.Raised = []evidence.Evidence{{Key: "string:x"}}
	r.CostUSD = 0.3
	if err := c.Put(key, r); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get(key)
	if !ok || got.Answer.Summary != "s" || got.Raised != nil || got.CostUSD != 0.3 {
		t.Errorf("get: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(c.Dir, "ab", key+".json")); err != nil {
		t.Errorf("layout: %v", err)
	}
	if err := c.Put("../../etc", r); err == nil {
		t.Error("a key that is not a sha256 was taken")
	}
	if _, ok := c.Get("../x"); ok {
		t.Error("a bad key hit")
	}
	other := strings.Repeat("cd", 32)
	if err := c.Put(other, &llm.Result{Status: llm.StatusRefused}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get(other); ok {
		t.Error("a refused turn was kept")
	}
	_ = os.MkdirAll(filepath.Join(c.Dir, "cd"), 0o700)
	_ = os.WriteFile(filepath.Join(c.Dir, "cd", other+".json"), []byte("{garbage"), 0o600)
	if _, ok := c.Get(other); ok {
		t.Error("garbage hit")
	}
}

func TestNewID(t *testing.T) {
	a, b := NewID(time.Now()), NewID(time.Now())
	if a == b || !validID(a) || len(a) != len("20261118T090000-0011aabb") {
		t.Errorf("%s %s", a, b)
	}
}
