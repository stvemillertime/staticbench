package session

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
)

// strEv is a string as the strings slot sends it, with a span per
// offset; wide strings are labelled and measured as UTF-16LE.
func strEv(text, enc string, offs ...int64) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, text), "strx", text)
	e.Meta = map[string]string{"type": "static", "encoding": enc}
	n := int64(len(text))
	if enc == evidence.EncUTF16LE {
		n *= 2
	}
	for _, o := range offs {
		e.Spans = append(e.Spans, evidence.Span{BufferID: bufID, Offset: o, Length: n, Label: enc})
	}
	return e
}

// sameEvidence compares what a string's Entry says.
func sameEvidence(t *testing.T, what string, got *Entry, want evidence.Evidence) {
	t.Helper()
	if got.Key != want.Key || got.Kind != want.Kind || got.Source != want.Source || got.Value != want.Value ||
		!slices.Equal(got.Spans, want.Spans) || !maps.Equal(got.Meta, want.Meta) || len(got.Children) != len(want.Children) {
		t.Errorf("%s: got %+v, want %+v", what, got.Evidence, want)
	}
}

// TestStringTable: strings held column-wise read back as the Evidence
// that was sent, by key, by row and by offset, through merges, verdicts,
// snapshots and Reset; strings that are not plain (children, other
// meta, spans of another buffer) are full entries, and read back the
// same.
func TestStringTable(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	const size = 1 << 20
	s := NewStore(bufID, size)
	var sent []evidence.Evidence
	for b := range 30 {
		var ev []evidence.Evidence
		for i := range 300 {
			text := fmt.Sprintf("s%d_%d_%s", b, i, string(rune('a'+rng.IntN(26))))
			enc := evidence.EncASCII
			if rng.IntN(4) == 0 {
				enc = evidence.EncUTF16LE
			}
			var offs []int64
			for range 1 + rng.IntN(3) {
				offs = append(offs, rng.Int64N(size-64))
			}
			e := strEv(text, enc, offs...)
			switch rng.IntN(20) {
			case 0:
				e.Children = []evidence.Evidence{{Spans: []evidence.Span{{BufferID: bufID, Offset: 5, Length: 1}}}}
			case 1:
				e.Meta = map[string]string{"type": "decoded", "encoding": enc, "va": "0x10"}
			case 2:
				e.Spans = append(e.Spans, evidence.Span{BufferID: evidence.BufferID{9}, Offset: 1, Length: 1})
			}
			ev = append(ev, e)
		}
		s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: ev})
		sent = append(sent, ev...)
	}
	if s.NumStrings() != len(sent) || s.Len() != len(sent) || len(s.All()) != 0 {
		t.Fatalf("%d strings, Len %d, All %d; sent %d", s.NumStrings(), s.Len(), len(s.All()), len(sent))
	}
	var sc Scratch
	for i, want := range sent {
		e, ok := s.Key(want.Key)
		if !ok {
			t.Fatalf("string %d not found by key", i)
		}
		sameEvidence(t, "Key", e, want)
		sameEvidence(t, "String", s.String(SID(i)), want)
		sameEvidence(t, "StringInto", s.StringInto(SID(i), &sc), want)
		if s.StringKey(SID(i)) != want.Key || s.StringValue(SID(i)) != want.Value {
			t.Fatalf("string %d: key or value", i)
		}
	}
	// Offsets: every span of the buffer, against a brute force.
	for range 200 {
		a := rng.Int64N(size)
		z := a + 1 + rng.Int64N(512)
		var want []string
		for _, e := range sent {
			for _, sp := range e.Spans {
				if sp.BufferID == bufID && sp.Offset < z && sp.End() > a {
					want = append(want, fmt.Sprint(e.Key, sp.Offset))
				}
			}
		}
		var got []string
		hits := s.Overlapping(a, z)
		for _, h := range hits {
			if h.Child < 0 {
				got = append(got, fmt.Sprint(h.Entry.Key, h.Span.Offset))
			}
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("Overlapping(%d,%d): %d hits, brute force %d", a, z, len(got), len(want))
		}
		if !slices.IsSortedFunc(hits, func(x, y Hit) int { return int(x.Span.Offset - y.Span.Offset) }) {
			t.Fatal("hits not ordered by offset")
		}
	}
	// A merge makes the row a full Entry: spans unioned, slots added.
	m := sent[7]
	extra := strEv(m.Value, m.Meta["encoding"], 999)
	extra.Meta = m.Meta
	s.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "floss", Evidence: []evidence.Evidence{extra}})
	if e, _ := s.Key(m.Key); len(e.Spans) != len(m.Spans)+1 || !slices.Equal(e.Slots, []string{"strings", "floss"}) || !s.StringMerged(7) {
		t.Errorf("merged %+v slots %v", e.Spans, e.Slots)
	}
	if got := s.Touched(); len(got) != 1 || got[0] != 7 {
		t.Errorf("Touched %v after a merge", got)
	}
	// Verdicts: counted, and kept by a snapshot as they were.
	keys, values := s.TakeUnscored()
	if len(keys) != len(sent) || values[3] != sent[3].Value {
		t.Fatalf("%d unscored", len(keys))
	}
	scores := make([]chaff.Score, len(keys))
	for i := range scores {
		if i%2 == 0 {
			scores[i] = chaff.Score{Verdict: chaff.ExactHit, Files: uint32(i)}
		}
	}
	s.ApplyChaff(bus.ChaffVerdicts{Buffer: bufID, Keys: keys, Scores: scores})
	if n, scored, ch := s.StringCounts(); n != len(sent) || scored != n || ch != (n+1)/2 {
		t.Errorf("counts %d %d %d", n, scored, ch)
	}
	snap := s.StringsSnapshot()
	full := s.Snapshot()
	s.ApplyChaff(bus.ChaffVerdicts{Buffer: bufID, Keys: keys[:4], Scores: make([]chaff.Score, 4)})
	if c := snap.StringChaff(0); c == nil || c.Files != 0 || c.Verdict != chaff.ExactHit {
		t.Errorf("snapshot verdict %+v", c)
	}
	if c := s.StringChaff(0); c == nil || c.Verdict != chaff.Kept {
		t.Errorf("store verdict %+v", c)
	}
	if e, ok := full.Key(sent[100].Key); !ok || e.Value != sent[100].Value || len(full.Overlapping(0, size)) == 0 {
		t.Error("full snapshot lookups")
	}
	// Reset of another slot keeps the strings and their verdicts.
	s.Reset("features")
	if s.NumStrings() != len(sent) {
		t.Fatalf("%d strings after Reset", s.NumStrings())
	}
	for i, want := range sent {
		e, ok := s.Key(want.Key)
		if !ok || e.Chaff == nil {
			t.Fatalf("string %d after Reset: %v %+v", i, ok, e)
		}
	}
	if k, _ := s.TakeUnscored(); len(k) != 0 {
		t.Errorf("%d rescored after Reset", len(k))
	}
	s.Reset("floss")
	if e, _ := s.Key(m.Key); len(e.Spans) != len(m.Spans) {
		t.Errorf("floss's span outlived its Reset: %+v", e.Spans)
	}
	s.Reset("strings")
	if s.NumStrings() != 0 {
		t.Errorf("%d strings after the strings slot's Reset", s.NumStrings())
	}
}

// A string a deobfuscation built is never noise, whatever its verdict;
// the same verdict on a string only in the file is.
func TestNoiseSparesBuiltStrings(t *testing.T) {
	hit := chaff.Score{Verdict: chaff.ExactHit, Files: 900}
	ent := func(typ string, kids ...evidence.Evidence) *Entry {
		e := &Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncASCII, "kernel32.dll"), "x", "kernel32.dll")}
		e.Meta, e.Children, e.Chaff = map[string]string{"type": typ}, kids, &hit
		return e
	}
	kid := func(v string) evidence.Evidence { return evidence.Evidence{Kind: evidence.KindString, Value: v} }
	for _, tc := range []struct {
		name string
		e    *Entry
		want bool
	}{
		{"static", ent("static"), true},
		{"static, FLOSS lists it", ent("static", kid("static")), true},
		{"stack", ent("stack"), false},
		{"tight", ent("tight"), false},
		{"decoded", ent("decoded"), false},
		{"static and stack", ent("static", kid("stack")), false},
	} {
		if got := tc.e.Noise(); got != tc.want {
			t.Errorf("%s: Noise %v, want %v", tc.name, got, tc.want)
		}
	}
	kept := ent("static")
	kept.Chaff = &chaff.Score{Verdict: chaff.Kept}
	if kept.Noise() || (&Entry{}).Noise() {
		t.Error("a kept or unscored string is noise")
	}
}
