package cases

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

var (
	t0     = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	sample = evidence.BufferID(sha256.Sum256([]byte("sample")))
)

func fullCase() *Case {
	c := New(sample, t0)
	c.Add(evidence.CartItem{Key: "yara:prod/SB_Loader", Note: "C2 config blob"}, t0)
	c.Add(evidence.CartItem{Span: &evidence.Span{BufferID: sample, Offset: 0x40, Length: 16, Label: "sel"}}, t0)
	c.History = History{Entries: []Location{{View: "Hex", Match: -1}, {View: "Str", Key: "string:ab", Match: 0}}, At: 1}
	return c
}

func TestRoundTrip(t *testing.T) {
	c := fullCase()
	b, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "{\n  \"format\": \"staticbench.case/2\"") {
		t.Errorf("format is not the first field:\n%s", b)
	}
	for _, want := range []string{`"id": "F-0001"`, `"note": "C2 config blob"`, `"next_item": "F-0003"`, `"items": [`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s:\n%s", want, b)
		}
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := Encode(got)
	if string(b) != string(b2) {
		t.Errorf("round trip differs:\n%s\n---\n%s", b, b2)
	}
}

// TestRestore: a removed flag goes back with its ID at its place; one
// with that ID there already is refused.
func TestRestore(t *testing.T) {
	c := fullCase()
	f := c.Items[0]
	if !c.Remove(f.ID, t0) {
		t.Fatal("remove")
	}
	if !c.Restore(f, 0, t0) || c.Items[0].ID != f.ID || len(c.Items) != 2 {
		t.Fatalf("restore: %+v", c.Items)
	}
	if c.Restore(f, 5, t0) || len(c.Items) != 2 {
		t.Error("restored a flag twice")
	}
}

func TestIDsAndFind(t *testing.T) {
	c := fullCase()
	if !c.Remove(1, t0) || c.Remove(1, t0) {
		t.Fatal("remove")
	}
	f := c.Add(evidence.CartItem{Key: "k"}, t0)
	if f.ID != 3 {
		t.Errorf("added %+v: ids are not reused", f)
	}
	if _, ok := c.Find("k", nil); !ok {
		t.Error("find by key")
	}
	if _, ok := c.Find("", &evidence.Span{BufferID: sample, Offset: 0x40, Length: 16, Label: "sel"}); !ok {
		t.Error("find by span")
	}
	if _, ok := c.Find("", &evidence.Span{BufferID: sample, Offset: 0x41, Length: 16}); ok {
		t.Error("a different span matched")
	}
	// A selection flag the cart keyed (region:sel) is still found by its span.
	sp := evidence.Span{BufferID: sample, Offset: 0x900, Length: 4, Label: "selection"}
	sel := c.Add(evidence.CartItem{Span: &sp, Key: evidence.SelectionKey([]byte("abcd")).String()}, t0)
	if g, ok := c.Find("", &sp); !ok || g.ID != sel.ID {
		t.Error("find a keyed selection by its span")
	}
	if _, ok := c.Find("k", &sp); ok {
		t.Error("another key matched a keyed selection")
	}
	if !c.Carted("k") || c.Carted("yara:prod/SB_Loader") || c.Carted("") {
		t.Error("Flagged")
	}
	cl := c.Clone()
	cl.Items[0].Span.Offset = 99
	if c.Items[0].Span.Offset == 99 {
		t.Error("Clone shares state")
	}
}

func TestDecodeRejects(t *testing.T) {
	good, _ := Encode(fullCase())
	cases := map[string]string{
		"not json":     "nope",
		"no format":    `{"sample":"` + sample.String() + `"}`,
		"other format": `{"format":"other/1"}`,
		"bad version":  `{"format":"staticbench.case/x"}`,
		"no sample":    `{"format":"staticbench.case/2"}`,
		"no sample v1": `{"format":"staticbench.case/1"}`,
		"dup id":       `{"format":"staticbench.case/2","sample":"` + sample.String() + `","items":[{"id":"F-0001"},{"id":"F-0001"}]}`,
		"no id":        `{"format":"staticbench.case/2","sample":"` + sample.String() + `","items":[{"key":"k"}]}`,
		"bad span":     `{"format":"staticbench.case/2","sample":"` + sample.String() + `","items":[{"id":"F-0001","span":{"buffer":"` + sample.String() + `","offset":-1,"length":1}}]}`,
	}
	for name, s := range cases {
		if _, err := Decode([]byte(s)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := Decode([]byte(`{"format":"staticbench.case/3"}`)); !errors.Is(err, ErrNewer) {
		t.Errorf("newer version: %v", err)
	}
	// Unknown fields are ignored (additive changes within a version), and a
	// NextItem at or below an item's ID is repaired.
	s := strings.Replace(string(good), `"next_item": "F-0003"`, `"next_item": "F-0001", "report_draft": {"x": 1}`, 1)
	c, err := Decode([]byte(s))
	if err != nil || c.NextItem != 3 {
		t.Errorf("decode with an unknown field: %v, next %v", err, c.NextItem)
	}
}

func TestStoreSaveLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cases")
	s := Open(dir)
	if c, err := s.Load(sample); c != nil || err != nil {
		t.Fatalf("no case yet: %v %v", c, err)
	}
	c := fullCase()
	if err := s.Save(c, 2); err != nil {
		t.Fatal(err)
	}
	older := c.Clone()
	older.Items = nil
	if err := s.Save(older, 1); err != nil { // stale: dropped
		t.Fatal(err)
	}
	got, err := s.Load(sample)
	if err != nil || len(got.Items) != 2 {
		t.Fatalf("load: %v %+v", err, got)
	}
	fi, err := os.Stat(s.Path(sample))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("case mode %v %v", fi.Mode(), err)
	}
	if di, _ := os.Stat(dir); di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", di.Mode())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("temporary files left: %v", ents)
	}
	// Concurrent saves end with the newest.
	var wg sync.WaitGroup
	for i := 3; i < 40; i++ {
		wg.Add(1)
		go func(seq uint64) {
			defer wg.Done()
			cc := c.Clone()
			cc.History = History{Entries: []Location{{Cursor: int64(seq)}}}
			if err := s.Save(cc, seq); err != nil {
				t.Error(err)
			}
		}(uint64(i))
	}
	wg.Wait()
	got, _ = s.Load(sample)
	if got.History.Entries[0].Cursor != 39 {
		t.Errorf("newest write lost: %+v", got.History)
	}
	// A case for another sample under this name is refused.
	other := New(evidence.BufferID{1}, t0)
	b, _ := Encode(other)
	if err := os.WriteFile(s.Path(sample), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(sample); err == nil {
		t.Error("loaded a case naming another sample")
	}
}

func TestStoreNeverOverwritesNewer(t *testing.T) {
	s := Open(t.TempDir())
	newer := `{"format":"staticbench.case/9","sample":"` + sample.String() + `"}`
	if err := os.WriteFile(s.Path(sample), []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(sample); !errors.Is(err, ErrNewer) {
		t.Fatalf("load: %v", err)
	}
	if err := s.Save(fullCase(), 1); !errors.Is(err, ErrNewer) {
		t.Errorf("save over a newer case: %v", err)
	}
	if b, _ := os.ReadFile(s.Path(sample)); string(b) != newer {
		t.Error("newer case overwritten")
	}
}

func FuzzDecodeCase(f *testing.F) {
	good, _ := Encode(fullCase())
	f.Add(good)
	f.Add([]byte(v1Case("")))                       // a version 1 case: the upgrade runs
	f.Add([]byte(v1Case(`"next_flag": "F-0002",`))) // and one whose next_flag is too low
	f.Add([]byte(`{"format":"staticbench.case/1","sample":"` + sample.String() + `","history":{"entries":[{}],"at":-5}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Decode(b)
		if err != nil {
			return
		}
		if c.History.At < 0 || (len(c.History.Entries) > 0 && c.History.At >= len(c.History.Entries)) {
			t.Fatalf("history at %d of %d", c.History.At, len(c.History.Entries))
		}
		if _, err := Encode(c); err != nil {
			t.Fatal(err)
		}
	})
}
