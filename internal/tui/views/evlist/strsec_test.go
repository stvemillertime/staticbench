package evlist

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// stringStore is a store of n strings in batches of 2,048, with a chaff
// verdict on every third.
func stringStore(t *testing.T, n int) *session.Store {
	t.Helper()
	st := session.NewStore(buf, int64(n)*16)
	var batch []evidence.Evidence
	flush := func(done bool) {
		st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: batch, Done: done})
		batch = nil
	}
	for i := range n {
		text := fmt.Sprintf("str%06d", i)
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "strx", text)
		e.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
		e.Spans = []evidence.Span{{BufferID: buf, Offset: int64(i) * 16, Length: int64(len(text)), Label: evidence.EncASCII}}
		batch = append(batch, e)
		if len(batch) == 2048 {
			flush(false)
		}
	}
	flush(true)
	keys, _ := st.TakeUnscored()
	scores := make([]chaff.Score, len(keys))
	for i := range scores {
		if i%3 == 0 {
			scores[i] = chaff.Score{Verdict: chaff.ExactHit, Files: 40}
		}
	}
	st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf, Keys: keys, Scores: scores})
	return st
}

// rowKeys are the panel's entry rows' keys and its tail rows' text.
func rowKeys(v *View) []string {
	v.sync()
	var out []string
	for _, r := range v.rows {
		switch {
		case r.entry != nil:
			out = append(out, r.entry.Key)
		case r.kind == rowMore || r.kind == rowHeader:
			out = append(out, r.text)
		}
	}
	return out
}

// TestStringsSectionAsync: on a large buffer a lens change reads every
// string in a job, and what the section lists once its result lands is
// what a read in place lists; until then it lists what it had, with "…"
// in its header.
func TestStringsSectionAsync(t *testing.T) {
	st := stringStore(t, asyncMin+5000)
	p := &profile.Profile{ID: "t", Filter: "not chaff", Sort: []string{"offset desc"}}
	mk := func(async bool) (*View, *[]func() func()) {
		lens, err := profile.NewLens(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		var queue []func() func()
		opts := Options{Lens: func(evidence.Kind) *profile.Lens { return lens }, Chaff: true}
		if async {
			opts.Async = func(_ string, work func() func()) { queue = append(queue, work) }
		}
		return New(func() *session.Store { return st }, opts), &queue
	}
	inPlace, _ := mk(false)
	async, queue := mk(true)
	if a, b := rowKeys(async), rowKeys(inPlace); !slices.Equal(a, b) {
		t.Fatalf("first look differs:\n%q\n%q", a, b)
	}
	before := rowKeys(async)
	for _, v := range []*View{inPlace, async} {
		v.lens().Toggle(profile.ChipCarted) // no string is in the cart: the section empties
	}
	stale := rowKeys(async)
	if len(*queue) != 1 {
		t.Fatalf("%d jobs queued, want 1", len(*queue))
	}
	if !slices.Equal(stale[1:], before[1:]) || stale[0] == before[0] {
		t.Errorf("while the job runs the section changed or its header has no …:\n%q\n%q", stale, before)
	}
	// Strings and verdicts that land while the job runs are caught up.
	var late []evidence.Evidence
	for i := range 50 {
		text := fmt.Sprintf("late%04d", i)
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "strx", text)
		e.Spans = []evidence.Span{{BufferID: buf, Offset: int64(i), Length: 8}}
		late = append(late, e)
	}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: late})
	first, _ := st.Key(st.StringKey(1))
	st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf, Keys: []string{first.Key}, Scores: []chaff.Score{{Verdict: chaff.ExactHit}}})
	work := (*queue)[0]
	*queue = nil
	work()()
	if a, b := rowKeys(async), rowKeys(inPlace); !slices.Equal(a, b) {
		t.Errorf("after the job:\n%q\nin place:\n%q", a, b)
	}
	// Toggled back: the result of a superseded job is dropped.
	for _, v := range []*View{inPlace, async} {
		v.lens().Toggle(profile.ChipCarted)
	}
	if a, b := rowKeys(async), rowKeys(inPlace); slices.Equal(a, b) {
		t.Errorf("the second toggle did not wait for its job: %q", a)
	}
	for _, v := range []*View{inPlace, async} {
		v.SetFilter("str0001", false)
	}
	rowKeys(async)
	if len(*queue) != 2 {
		t.Fatalf("%d jobs queued, want 2", len(*queue))
	}
	old, cur := (*queue)[0], (*queue)[1]
	cur()()
	old()() // lands last, for an older lens: dropped
	if a, b := rowKeys(async), rowKeys(inPlace); !slices.Equal(a, b) {
		t.Errorf("after the jobs:\n%q\nin place:\n%q", a, b)
	}
}

// TestFoldedStringsBuiltFirst: folded, the STRINGS section lists the
// strings a deobfuscation built first (a FLOSS stack string, a static
// string a stack string also builds, a decoded child added later by a
// merge), then the rest in arrival order; opened, arrival order.
func TestFoldedStringsBuiltFirst(t *testing.T) {
	st := stringStore(t, 40)
	stack := evidence.New(evidence.StringValueKey(evidence.EncASCII, "built on the stack"), "floss", "built on the stack")
	stack.Meta = map[string]string{"type": "stack", "encoding": evidence.EncASCII}
	both := evidence.New(evidence.StringValueKey(evidence.EncASCII, "str000030"), "stackstr", "str000030")
	both.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack"}}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: []evidence.Evidence{stack}})
	v := New(func() *session.Store { return st }, Options{Strings: func() views.StringFilters { return views.StringFilters{Hide: views.ShowAll} }})
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: []evidence.Evidence{both}})
	dec := evidence.New(evidence.StringValueKey(evidence.EncASCII, "str000035"), "floss", "str000035")
	dec.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded"}}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: []evidence.Evidence{dec}})
	got := rowKeys(v)
	key := func(s string) string { return evidence.StringValueKey(evidence.EncASCII, s).String() }
	want := []string{key("str000030"), key("str000035"), stack.Key, key("str000000"), key("str000001")}
	if len(got) < 1+len(want) || !slices.Equal(got[1:1+len(want)], want) {
		t.Errorf("folded rows %q, want %q first", got, want)
	}
}

// A string a deobfuscation built is drawn in the stack colour, never
// dimmed as chaff.
func TestBuiltStringKeepsItsColour(t *testing.T) {
	st := session.NewStore(buf, 1<<12)
	plain := evidence.New(evidence.StringValueKey(evidence.EncASCII, "ntdll.dll"), "strx", "ntdll.dll")
	plain.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
	plain.Spans = []evidence.Span{{BufferID: buf, Offset: 0x10, Length: 9}}
	stack := evidence.New(evidence.StringValueKey(evidence.EncASCII, "kernel32.dll"), "stackstr", "kernel32.dll")
	stack.Meta = map[string]string{"type": "stack", "encoding": evidence.EncASCII}
	stack.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack",
		Spans: []evidence.Span{{BufferID: buf, Offset: 0x40, Length: 28}}}}
	st.Apply(bus.EvidenceBatch{Buffer: buf, Engine: "strings", Evidence: []evidence.Evidence{plain, stack}, Done: true})
	hit := chaff.Score{Verdict: chaff.ExactHit, Files: 900}
	st.ApplyChaff(bus.ChaffVerdicts{Buffer: buf, Keys: []string{plain.Key, stack.Key}, Scores: []chaff.Score{hit, hit}})
	v := New(func() *session.Store { return st }, Options{Chaff: true})
	raw := v.Render(views.Context{W: 60, H: 20, Tokens: mono})
	if !strings.Contains(raw, mono.RenderEsc(theme.KindStack, `"kernel32.dll"`)) {
		t.Errorf("the stack string is not in the stack colour:\n%q", raw)
	}
	if strings.Contains(raw, mono.RenderEsc(theme.KindStack, `"ntdll.dll"`)) {
		t.Errorf("a static string is in the stack colour:\n%q", raw)
	}
}
