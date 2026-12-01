package session

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
)

var bufID = evidence.BufferID{1, 2, 3}

func feat(t testing.TB, path, value string, spans ...[2]int64) evidence.Evidence {
	t.Helper()
	k, err := evidence.FeatureKey(path, value)
	if err != nil {
		t.Fatal(err)
	}
	e := evidence.New(k, "sb.pe", value)
	for _, s := range spans {
		e.Spans = append(e.Spans, evidence.Span{BufferID: bufID, Offset: s[0], Length: s[1]})
	}
	return e
}

func TestStoreLookups(t *testing.T) {
	s := NewStore(bufID, 1000)
	yk, _ := evidence.YaraKey("prod", "Mal_X")
	rule := evidence.New(yk, "prod", "Mal_X")
	rule.Children = []evidence.Evidence{
		{Key: "$s1", Value: "$s1", Spans: []evidence.Span{{BufferID: bufID, Offset: 100, Length: 10, Label: "$s1"}}},
		{Key: "$s2", Value: "$s2", Spans: []evidence.Span{{BufferID: bufID, Offset: 500, Length: 4, Label: "$s2"}},
			Children: []evidence.Evidence{{Spans: []evidence.Span{{BufferID: bufID, Offset: 700, Length: 2, Label: "deep"}}}}},
	}
	str := evidence.New(evidence.StringKey("hello"), "strx", "hello")
	str.Spans = []evidence.Span{{BufferID: bufID, Offset: 102, Length: 5}}
	machine := feat(t, "pe.machine", "MACHINE_AMD64", [2]int64{0x44, 2})
	machine.Meta = map[string]string{"path": "pe.machine"}
	outside := feat(t, "pe.overlay.size", "9", [2]int64{990, 50}) // runs past EOF: kept, not indexed

	lk := s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "yara-x", Evidence: []evidence.Evidence{rule}})
	lk = append(lk, s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "features", Evidence: []evidence.Evidence{machine, outside}})...)
	lk = append(lk, s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{str}, Done: true})...)
	want := []string{rule.Key, machine.Key, outside.Key}
	if !slices.Equal(lk, want) {
		t.Errorf("lookup keys %q, want %q (strings are not indexed)", lk, want)
	}
	if got := s.Apply(bus.EvidenceBatch{Buffer: evidence.BufferID{9}, Engine: "x", Evidence: []evidence.Evidence{str}}); got != nil || s.Len() != 4 {
		t.Error("batch for another buffer applied")
	}

	// Same key from a second engine: merged, spans unioned, meta added.
	machine2 := feat(t, "pe.machine", "MACHINE_AMD64", [2]int64{0x44, 2}, [2]int64{0x84, 2})
	machine2.Meta = map[string]string{"path": "pe.machine", "mirror": "pe.machine"}
	if got := s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "yara-features", Evidence: []evidence.Evidence{machine2}}); len(got) != 0 {
		t.Errorf("merged key asked for again: %q", got)
	}
	e, ok := s.Key(machine.Key)
	if !ok || len(e.Spans) != 2 || e.Meta["mirror"] != "pe.machine" || !slices.Equal(e.Slots, []string{"features", "yara-features"}) {
		t.Errorf("merged entry %+v", e)
	}
	if machine.Meta["mirror"] != "" {
		t.Error("merge wrote into the batch's meta map")
	}

	if n := len(s.Kind(evidence.KindFeature)); n != 2 {
		t.Errorf("features: %d", n)
	}
	hits := s.Overlapping(100, 110)
	var labels []string
	for _, h := range hits {
		labels = append(labels, fmt.Sprintf("%s/%d@%d", h.Entry.Value, h.Child, h.Span.Offset))
	}
	if want := []string{"Mal_X/0@100", "hello/-1@102"}; !slices.Equal(labels, want) {
		t.Errorf("Overlapping(100,110) = %q, want %q", labels, want)
	}
	if h := s.At(701); len(h) != 1 || h[0].Child != 1 || h[0].Span.Label != "deep" {
		t.Errorf("At(701) = %+v", h)
	}
	if h := s.At(995); len(h) != 0 {
		t.Errorf("out-of-bounds span indexed: %+v", h)
	}
	if h := s.At(110); len(h) != 0 {
		t.Errorf("At(110) = %+v; spans are half-open", h)
	}

	// Prevalence: a found key and an absent one (zero counts).
	n := s.ApplyPrevalence(bus.PrevalenceBatch{Keys: []string{rule.Key, machine.Key, "feature:pe.gone=1"},
		Results: map[string]evidence.Prevalence{rule.Key: {MalFiles: 5, Gen: 3}}})
	if n != 2 {
		t.Errorf("ApplyPrevalence changed %d", n)
	}
	if e, _ := s.Key(rule.Key); !e.Resolved || e.Prevalence.MalFiles != 5 {
		t.Errorf("rule prevalence %+v", e.Prevalence)
	}
	if e, _ := s.Key(machine.Key); !e.Resolved || e.Prevalence.MalFiles != 0 || e.Prevalence.Gen != 0 {
		t.Errorf("absent key prevalence %+v", e.Prevalence)
	}
	if u := s.Unresolved(); len(u) != 0 {
		t.Errorf("Unresolved %q: outside was asked already", u)
	}
	s.ApplyPrevalence(bus.PrevalenceBatch{Keys: []string{outside.Key}, Err: errors.New("db locked")})
	if u := s.Unresolved(); !slices.Equal(u, []string{outside.Key}) {
		t.Errorf("after failed lookup Unresolved = %q", u)
	}

	if st, ok := s.Status("strings"); !ok || !st.Done || st.Count != 1 {
		t.Errorf("strings status %+v", st)
	}

	// Reset drops one engine; shared keys keep the other engine's spans
	// and their prevalence.
	s.Reset("features")
	e, ok = s.Key(machine.Key)
	if !ok || !slices.Equal(e.Slots, []string{"yara-features"}) || len(e.Spans) != 2 || !e.Resolved {
		t.Errorf("after Reset: %+v", e)
	}
	if _, ok := s.Key(outside.Key); ok {
		t.Error("features-only key survived Reset")
	}
	if _, ok := s.Status("features"); ok {
		t.Error("status survived Reset")
	}
	if h := s.At(105); len(h) != 2 {
		t.Errorf("index after Reset: %d hits", len(h))
	}
}

// TestIntervalIndexMatchesBruteForce checks the tree against a linear scan
// on random spans added in random batches.
func TestIntervalIndexMatchesBruteForce(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	const size = 1 << 16
	s := NewStore(bufID, size)
	var all []evidence.Span
	for b := range 40 {
		var ev []evidence.Evidence
		for i := range rng.IntN(200) {
			off := rng.Int64N(size)
			n := 1 + rng.Int64N(min(size-off, 1+rng.Int64N(4096)))
			e := feat(t, "sb.t", fmt.Sprintf("%d.%d", b, i), [2]int64{off, n})
			ev = append(ev, e)
			all = append(all, e.Spans[0])
		}
		s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "t", Evidence: ev})
		for range 20 {
			a := rng.Int64N(size)
			z := a + 1 + rng.Int64N(2048)
			var want []string
			for _, sp := range all {
				if sp.Offset < z && sp.End() > a {
					want = append(want, fmt.Sprint(sp.Offset, sp.Length))
				}
			}
			var got []string
			for _, h := range s.Overlapping(a, z) {
				got = append(got, fmt.Sprint(h.Span.Offset, h.Span.Length))
			}
			slices.Sort(want)
			gs := slices.Clone(got)
			slices.Sort(gs)
			if !slices.Equal(gs, want) {
				t.Fatalf("batch %d: Overlapping(%d,%d) found %d, brute force %d", b, a, z, len(got), len(want))
			}
			if !slices.IsSortedFunc(s.Overlapping(a, z), func(x, y Hit) int { return int(x.Span.Offset - y.Span.Offset) }) {
				t.Fatal("hits not ordered by offset")
			}
		}
	}
}

// fakeDB counts calls and answers with MalFiles = len(key).
type fakeDB struct {
	mu    sync.Mutex
	calls [][]string
	err   error
	delay time.Duration
}

func (f *fakeDB) Prevalence(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(keys))
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]evidence.Prevalence{}
	for _, k := range keys {
		if k != "missing" {
			out[k] = evidence.Prevalence{MalFiles: len(k)}
		}
	}
	return out, nil
}

type pubRec struct {
	mu   sync.Mutex
	msgs []bus.PrevalenceBatch
	got  chan struct{}
}

func (p *pubRec) publish(m tea.Msg) {
	p.mu.Lock()
	p.msgs = append(p.msgs, m.(bus.PrevalenceBatch))
	p.mu.Unlock()
	p.got <- struct{}{}
}

func TestResolverCoalesces(t *testing.T) {
	db := &fakeDB{}
	pub := &pubRec{got: make(chan struct{}, 8)}
	r := NewResolver(context.Background(), db, 50*time.Millisecond, pub.publish)
	defer r.Close()

	// 20 engines' batches land within one window from different goroutines.
	var wg sync.WaitGroup
	for g := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys := []string{"shared"}
			for i := range 100 {
				keys = append(keys, fmt.Sprintf("k%d-%d", g, i))
			}
			r.Request(keys)
		}()
	}
	res, err := r.Resolve(context.Background(), []string{"missing", "k0-0"})
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	<-pub.got
	if r.Calls() != 1 || len(db.calls) != 1 {
		t.Fatalf("%d lookups, want 1", r.Calls())
	}
	if n := len(db.calls[0]); n != 20*100+2 {
		t.Errorf("one query of %d keys, want %d (deduplicated)", n, 20*100+2)
	}
	if res["k0-0"].MalFiles != 4 || len(pub.msgs[0].Keys) != 2002 {
		t.Errorf("answer %+v, published keys %d", res["k0-0"], len(pub.msgs[0].Keys))
	}
	if _, ok := res["missing"]; ok {
		t.Error("absent key in results")
	}

	// A later window is a second query.
	r.Request([]string{"later"})
	<-pub.got
	if r.Calls() != 2 {
		t.Errorf("calls %d after second window", r.Calls())
	}
}

func TestResolverErrorsAndClose(t *testing.T) {
	db := &fakeDB{err: errors.New("locked")}
	pub := &pubRec{got: make(chan struct{}, 8)}
	r := NewResolver(context.Background(), db, time.Millisecond, pub.publish)
	if _, err := r.Resolve(context.Background(), []string{"a"}); err == nil {
		t.Error("lookup error not returned")
	}
	r.Request([]string{"b"})
	<-pub.got
	pub.mu.Lock()
	last := pub.msgs[len(pub.msgs)-1]
	pub.mu.Unlock()
	if last.Err == nil || last.Results != nil {
		t.Errorf("failed batch %+v", last)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(ctx, []string{"c"}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled Resolve: %v", err)
	}
	r.Close()
	if _, err := r.Resolve(context.Background(), []string{"d"}); !errors.Is(err, ErrResolverClosed) {
		t.Errorf("Resolve after Close: %v", err)
	}
	r.Request([]string{"e"}) // no-op, no panic
	r.Close()

	// Close with a window open fails its waiters.
	slow := NewResolver(context.Background(), &fakeDB{}, time.Hour, nil)
	done := make(chan error, 1)
	go func() { _, err := slow.Resolve(context.Background(), []string{"x"}); done <- err }()
	time.Sleep(5 * time.Millisecond)
	slow.Close()
	if err := <-done; !errors.Is(err, ErrResolverClosed) {
		t.Errorf("pending at Close: %v", err)
	}
}

// TestStoreStringChaff: a string's prevalence is its chaff verdict. New
// string keys are handed out for scoring once, verdicts land on the
// entries, survive a Reset, and strings never ask the index.
func TestStoreStringChaff(t *testing.T) {
	s := NewStore(bufID, 1000)
	a := evidence.New(evidence.StringValueKey(evidence.EncASCII, "GetProcAddress"), "strx", "GetProcAddress")
	w := evidence.New(evidence.StringValueKey(evidence.EncUTF16LE, "GetProcAddress"), "strx", "GetProcAddress")
	f := feat(t, "pe.machine", "MACHINE_AMD64")
	lk := s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{a, w, a}})
	lk = append(lk, s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "features", Evidence: []evidence.Evidence{f}})...)
	if !slices.Equal(lk, []string{f.Key}) {
		t.Errorf("lookup keys %q", lk)
	}
	keys, values := s.TakeUnscored()
	if !slices.Equal(keys, []string{a.Key, w.Key}) || !slices.Equal(values, []string{"GetProcAddress", "GetProcAddress"}) {
		t.Fatalf("unscored %q %q", keys, values)
	}
	if k, _ := s.TakeUnscored(); len(k) != 0 {
		t.Errorf("handed out twice: %q", k)
	}
	if n := s.ApplyChaff(bus.ChaffVerdicts{Buffer: evidence.BufferID{9}, Keys: keys, Scores: make([]chaff.Score, 2)}); n != 0 {
		t.Error("verdicts for another buffer applied")
	}
	sc := []chaff.Score{{Verdict: chaff.ExactHit, Files: 412}, {Verdict: chaff.Kept}}
	if n := s.ApplyChaff(bus.ChaffVerdicts{Buffer: bufID, Keys: keys, Scores: sc}); n != 2 {
		t.Errorf("applied %d", n)
	}
	e, _ := s.Key(a.Key)
	if e.Chaff == nil || e.Chaff.Files != 412 || e.Prevalence != nil || e.Resolved {
		t.Errorf("entry %+v", e)
	}
	s.Reset("features")
	if e, _ := s.Key(a.Key); e.Chaff == nil || e.Chaff.Files != 412 {
		t.Error("verdict lost on Reset")
	}
	if k, _ := s.TakeUnscored(); len(k) != 0 {
		t.Errorf("rescored after Reset: %q", k)
	}
	if len(s.Unresolved()) != 0 {
		t.Error("strings queued for the index")
	}
}

// The change counters move with what views care about, and Reask hands
// out every indexed key again for a generation change.
func TestStoreChangesAndReask(t *testing.T) {
	s := NewStore(bufID, 1000)
	yk, _ := evidence.YaraKey("prod", "Mal_X")
	rule := evidence.New(yk, "prod", "Mal_X")
	str := evidence.New(evidence.StringKey("hello"), "strx", "hello")
	m := feat(t, "pe.machine", "MACHINE_AMD64", [2]int64{0x44, 2})
	c0 := s.Changes()
	s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "yara-x", Evidence: []evidence.Evidence{rule, str, m}})
	if s.Changes() != c0 {
		t.Errorf("new keys moved a counter: %+v", s.Changes())
	}
	s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "features", Evidence: []evidence.Evidence{m}})
	if c := s.Changes(); c.Merges != 1 {
		t.Errorf("merge: %+v", c)
	}
	s.ApplyPrevalence(bus.PrevalenceBatch{Keys: []string{rule.Key}})
	s.ApplyChaff(bus.ChaffVerdicts{Buffer: bufID, Keys: []string{str.Key}, Scores: []chaff.Score{{}}})
	s.Reset("features")
	if c := s.Changes(); c.Prevalence != 1 || c.Chaff != 1 || c.Resets != 1 {
		t.Errorf("counters %+v", c)
	}
	got := s.Reask()
	slices.Sort(got)
	want := []string{m.Key, rule.Key}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("Reask %q, want %q", got, want)
	}
	if len(s.Unresolved()) != 0 {
		t.Error("reasked keys handed out again by Unresolved")
	}
}

// TestSnapshot: a snapshot keeps what the store held and is not changed
// by what the store takes after it (the agent's ask reads one in a job).
func TestSnapshot(t *testing.T) {
	s := NewStore(bufID, 1000)
	sp := evidence.Span{BufferID: bufID, Offset: 10, Length: 4}
	s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{
		{Key: "string:a", Kind: evidence.KindString, Value: "alpha", Spans: []evidence.Span{sp}},
	}})
	snap := s.Snapshot()
	sp2 := evidence.Span{BufferID: bufID, Offset: 50, Length: 4}
	s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{
		{Key: "string:a", Kind: evidence.KindString, Value: "alpha", Spans: []evidence.Span{sp2}, Meta: map[string]string{"x": "1"}},
		{Key: "string:b", Kind: evidence.KindString, Value: "beta"},
	}})
	if snap.Len() != 1 || s.Len() != 2 {
		t.Fatalf("lens %d %d", snap.Len(), s.Len())
	}
	e, ok := snap.Key("string:a")
	if !ok || len(e.Spans) != 1 || e.Meta["x"] != "" || snap.NumStrings() != 1 {
		t.Errorf("snapshot entry %+v", e)
	}
	if hits := snap.At(11); len(hits) != 1 || len(snap.At(51)) != 0 {
		t.Errorf("snapshot spans: %v", hits)
	}
}
