package session

import (
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
)

// TestStringStats: the strings by source are counted from the store's
// entries, each once however many sources sent it; a string two sources
// found is in both columns; a source that only looked and did not find
// is not one of them; and each number is the strings the same test
// (IsKind, FromSource) lets through, which is what the Strings view's
// chips filter by.
func TestStringStats(t *testing.T) {
	st := NewStore(bufID, 1<<20)
	child := func(src, value, label string) evidence.Evidence {
		c := evidence.Evidence{Kind: evidence.KindString, Source: src, Value: value, Meta: map[string]string{"type": value}}
		if label != "" {
			c.Spans = []evidence.Span{{BufferID: bufID, Offset: 4, Length: 2, Label: label}}
		}
		return c
	}
	plain := strEv("plain ascii text", evidence.EncASCII, 10)
	wide := strEv("wide text here", evidence.EncUTF16LE, 40)
	both := strEv("found by two", evidence.EncASCII, 80)
	st.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{plain, wide, both}})
	// FLOSS lists one of strx's strings too, and a stack string of its own.
	again := evidence.Evidence{Key: both.Key, Kind: evidence.KindString, Source: "floss", Value: both.Value, Children: []evidence.Evidence{child("floss", "static", "static")}}
	again.Source = ""
	stack := evidence.New(evidence.StringValueKey(evidence.EncASCII, "built on the stack"), "floss", "built on the stack")
	stack.Meta = map[string]string{"type": "stack", "encoding": evidence.EncASCII}
	stack.Children = []evidence.Evidence{child("floss", "stack", "stack in 0x401000")}
	decoded := evidence.New(evidence.StringValueKey(evidence.EncASCII, "decoded at run time"), "floss", "decoded at run time")
	decoded.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
	decoded.Children = []evidence.Evidence{child("floss", "decoded", "decoded by 0x401000")}
	st.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "strings", Evidence: []evidence.Evidence{again, stack, decoded}, Done: true})
	// The detector places the stack string, and looks for the decoded
	// one without finding it.
	placed := evidence.Evidence{Key: stack.Key, Kind: evidence.KindString, Value: stack.Value, Children: []evidence.Evidence{child("stackstr", "stack", "stack in 0x401000, built")}}
	unplaced := evidence.Evidence{Key: decoded.Key, Kind: evidence.KindString, Value: decoded.Value, Children: []evidence.Evidence{child("stackstr", evidence.Unplaced, "")}}
	st.Apply(bus.EvidenceBatch{Buffer: bufID, Engine: "detectors", Evidence: []evidence.Evidence{placed, unplaced}, Done: true})

	got := st.StringStats()
	if got.Unique != 5 || got.Found != 7 || got.Many != 2 {
		t.Fatalf("unique %d found %d many %d, want 5, 7, 2: %+v", got.Unique, got.Found, got.Many, got)
	}
	bySrc := map[string]SourceStat{}
	for _, s := range got.Sources {
		bySrc[s.Name] = s
	}
	if s := bySrc["strx"]; s.Found != 3 || s.Only != 2 {
		t.Errorf("strx %+v", s)
	}
	if s := bySrc["floss"]; s.Found != 3 || s.Only != 1 {
		t.Errorf("floss %+v", s)
	}
	if s := bySrc["stackstr"]; s.Found != 1 || s.Only != 0 {
		t.Errorf("stackstr %+v (the unplaced string is not one it found)", s)
	}
	if _, ok := bySrc["xorscan"]; ok {
		t.Error("a source that found nothing is listed")
	}
	// Every number is the strings its filter lets through.
	count := func(kind, src string) int {
		n := 0
		var sc Scratch
		st.EachString(&sc, func(_ SID, e *Entry) bool {
			if e.IsKind(kind) && e.FromSource(src) {
				n++
			}
			return true
		})
		return n
	}
	for _, row := range got.Kinds {
		if row.Total != count(row.Kind, "all") || row.Total == 0 {
			t.Errorf("kind %s: total %d, the filter lists %d", row.Kind, row.Total, count(row.Kind, "all"))
		}
		for i, n := range row.By {
			if want := count(row.Kind, got.Sources[i].Name); n != want {
				t.Errorf("kind %s, source %s: %d, the filter lists %d", row.Kind, got.Sources[i].Name, n, want)
			}
		}
	}
	for _, s := range got.Sources {
		if s.Found != count("all", s.Name) {
			t.Errorf("source %s: found %d, the filter lists %d", s.Name, s.Found, count("all", s.Name))
		}
	}
	if count("all", SourceMany) != got.Many || count("all", SourceOne) != got.Unique-got.Many || count("all", "all") != got.Unique {
		t.Errorf("2+ sources %d (want %d), 1 source %d (want %d)", count("all", SourceMany), got.Many, count("all", SourceOne), got.Unique-got.Many)
	}
	pairs := map[string]int{}
	for _, p := range got.Pairs {
		pairs[p.A+"+"+p.B] = p.N
	}
	if pairs["strx+floss"] != 1 || pairs["floss+stackstr"] != 1 || len(pairs) != 2 {
		t.Errorf("pairs %+v", got.Pairs)
	}
}
