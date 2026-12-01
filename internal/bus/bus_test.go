package bus

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
)

// recorder is a Sender that records messages, like a program's loop.
type recorder struct {
	mu   sync.Mutex
	msgs []tea.Msg
	got  chan tea.Msg
	// onSend runs synchronously inside Send, standing in for Update.
	onSend func(tea.Msg)
}

func newRecorder() *recorder { return &recorder{got: make(chan tea.Msg, 1024)} }

func (r *recorder) Send(m tea.Msg) {
	if r.onSend != nil {
		r.onSend(m)
	}
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	r.got <- m
}

func (r *recorder) waitFor(t *testing.T, pred func(tea.Msg) bool) tea.Msg {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m := <-r.got:
			if pred(m) {
				return m
			}
		case <-timeout:
			t.Fatal("timed out waiting for a message")
		}
	}
}

func isDone(m tea.Msg) bool { _, ok := m.(JobDone); return ok }

type tick int

func TestJobLifecycleAndOrder(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	// Published before Attach: queued, then delivered first.
	b.Publish(tick(-1))
	id := b.Go(context.Background(), "count", func(_ context.Context, publish func(tea.Msg)) error {
		for i := range 100 {
			publish(tick(i))
		}
		return nil
	})
	b.Attach(r)
	done := r.waitFor(t, isDone).(JobDone)
	if done.ID != id || done.Name != "count" || done.Err != nil {
		t.Errorf("done %+v", done)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.msgs) != 103 {
		t.Fatalf("%d messages", len(r.msgs))
	}
	if r.msgs[0] != tick(-1) {
		t.Errorf("first %v", r.msgs[0])
	}
	if s, ok := r.msgs[1].(JobStarted); !ok || s.ID != id {
		t.Errorf("second %v", r.msgs[1])
	}
	for i := range 100 {
		if r.msgs[2+i] != tick(i) {
			t.Fatalf("message %d = %v", 2+i, r.msgs[2+i])
		}
	}
}

func TestPublishFromUpdateDoesNotDeadlock(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	r.onSend = func(m tea.Msg) {
		if v, ok := m.(tick); ok && v < 5 {
			b.Publish(v + 1) // what an Update handler might do
		}
	}
	b.Attach(r)
	b.Publish(tick(0))
	r.waitFor(t, func(m tea.Msg) bool { return m == tick(5) })
}

func TestCloseCancelsJobs(t *testing.T) {
	b := New(context.Background())
	r := newRecorder()
	b.Attach(r)
	started := make(chan struct{})
	b.Go(context.Background(), "block", func(ctx context.Context, _ func(tea.Msg)) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	<-started
	b.Close()
	done := r.waitFor(t, isDone).(JobDone)
	if !errors.Is(done.Err, context.Canceled) {
		t.Errorf("err %v", done.Err)
	}
	select {
	case <-b.Stopped():
	case <-time.After(5 * time.Second):
		t.Fatal("forwarder did not stop")
	}
	b.Publish(tick(1)) // no-op after Close, must not panic
}

func TestDigestsJob(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	b.Attach(r)
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i * 7)
	}
	buf := evidence.NewBuffer(sha256.Sum256(data), data, nil)
	b.Digests(context.Background(), buf, false)
	m := r.waitFor(t, func(m tea.Msg) bool { _, ok := m.(DigestsMsg); return ok }).(DigestsMsg)
	if m.ID != buf.ID || m.Digests.SHA256 != buf.ID || m.Digests.TLSH == "" || m.Err != nil {
		t.Errorf("digests %+v", m)
	}
	r.waitFor(t, isDone)
}

func TestDigestsJobProvisional(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	b.Attach(r)
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i * 13)
	}
	var provisional evidence.BufferID
	provisional[0] = 0xee
	buf := evidence.NewBuffer(provisional, data, nil)
	b.Digests(context.Background(), buf, true)
	m := r.waitFor(t, func(m tea.Msg) bool { _, ok := m.(DigestsMsg); return ok }).(DigestsMsg)
	if m.ID != provisional || m.Digests.SHA256 != sha256.Sum256(data) {
		t.Errorf("provisional digests: id %x sha256 %x", m.ID, m.Digests.SHA256)
	}
}

// lenScorer marks strings longer than 8 as chaff, standing in for
// *chaff.Filter.
type lenScorer struct{}

func (lenScorer) Score(s string) chaff.Score {
	if len(s) > 8 {
		return chaff.Score{Verdict: chaff.ExactHit, Files: uint32(len(s))} //nolint:gosec // short test strings
	}
	return chaff.Score{}
}

// ScoreStrings scores string Evidence values as one "chaff" job and
// publishes their verdicts by key.
func TestScoreStringsJob(t *testing.T) {
	b := New(context.Background())
	r := newRecorder()
	b.Attach(r)
	var id evidence.BufferID
	id[0] = 1
	b.ScoreStrings(context.Background(), id, []string{"k1", "k2"}, []string{"short", "a long string"}, lenScorer{})
	r.waitFor(t, func(m tea.Msg) bool {
		d, ok := m.(JobDone)
		if ok && d.Err != nil {
			t.Errorf("%s: %v", d.Name, d.Err)
		}
		return ok && d.Name == "chaff"
	})
	b.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.msgs {
		if v, ok := m.(ChaffVerdicts); ok {
			n++
			if v.Buffer != id || len(v.Keys) != 2 || v.Keys[1] != "k2" || v.Scores[0].Chaff() || !v.Scores[1].Chaff() || v.Scores[1].Files != 13 {
				t.Errorf("verdicts %+v", v)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d verdict messages", n)
	}
}

// TestGoTakesItsContext (ADR 0001): a job runs under the context it is
// given, so cancelling it (a tab's close) stops the job while the bus
// goes on, and a Tracker counts the job until it returns.
func TestGoTakesItsContext(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	b.Attach(r)
	var tr Tracker
	ctx, cancel := context.WithCancel(Track(context.Background(), &tr))
	started := make(chan struct{})
	b.Go(ctx, "tab", func(jctx context.Context, _ func(tea.Msg)) error {
		close(started)
		<-jctx.Done()
		return nil
	})
	<-started
	cancel()
	waited := make(chan struct{})
	go func() { tr.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("the tracked job did not end")
	}
	if done := r.waitFor(t, isDone).(JobDone); !errors.Is(done.Err, context.Canceled) {
		t.Errorf("err %v", done.Err)
	}
	b.Go(context.Background(), "after", func(context.Context, func(tea.Msg)) error { return nil })
	if done := r.waitFor(t, isDone).(JobDone); done.Name != "after" || done.Err != nil {
		t.Errorf("the bus did not go on: %+v", done)
	}
}

// A job that panics (a parser's bug on hostile bytes) ends as a failed
// job, not the process: the program's goroutine never sees the panic,
// so nothing else would restore the terminal.
func TestJobPanicIsAnError(t *testing.T) {
	b := New(context.Background())
	defer b.Close()
	r := newRecorder()
	b.Attach(r)
	var tk Tracker
	b.Go(Track(context.Background(), &tk), "detectors", func(context.Context, func(tea.Msg)) error {
		var s []byte
		_ = s[3]
		return nil
	})
	d := r.waitFor(t, isDone).(JobDone)
	if d.Err == nil || !strings.Contains(d.Err.Error(), "panicked") || !strings.Contains(d.Err.Error(), "index out of range") || !strings.Contains(d.Err.Error(), "bus_test.go") {
		t.Errorf("err %v", d.Err)
	}
	// The job left its tracker: the tab can still close.
	if !tk.CloseWithin(time.Second) {
		t.Error("the panicked job never left its tracker")
	}
}
