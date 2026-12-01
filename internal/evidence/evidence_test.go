package evidence

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestEvidenceJSONMatchesPlan pins the --json shape of a
// staticbench evidence record.
func TestEvidenceJSONMatchesPlan(t *testing.T) {
	buf := "9f2c" + strings.Repeat("0", 60)
	const want = `{
  "key": "yara:prod/APT_Loader_XorStub",
  "kind": "yara_rule",
  "source": "prod",
  "value": "APT_Loader_XorStub",
  "spans": [{"buffer": "BUF", "offset": 4196, "length": 24, "label": "$xor_loop"}],
  "meta": {"author": "analyst", "tlp": "amber"},
  "prevalence": {"mal_files": 5, "good_files": 0, "mal_total": 50000, "good_total": 50000, "gen": 41}
}`
	k, err := YaraKey("prod", "APT_Loader_XorStub")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ParseBufferID(buf)
	if err != nil {
		t.Fatal(err)
	}
	ev := New(k, "prod", "APT_Loader_XorStub")
	ev.Spans = []Span{{BufferID: id, Offset: 4196, Length: 24, Label: "$xor_loop"}}
	ev.Meta = map[string]string{"author": "analyst", "tlp": "amber"}
	ev.Prevalence = &Prevalence{MalFiles: 5, MalTotal: 50000, GoodTotal: 50000, Gen: 41}

	got, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(strings.Replace(want, "BUF", buf, 1)), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("JSON mismatch:\n got %s\nwant %s", got, want)
	}

	var back Evidence
	if err := json.Unmarshal(got, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, ev) {
		t.Fatalf("JSON round trip:\n got %#v\nwant %#v", back, ev)
	}
}

func TestEvidenceJSONRejectsBadKindAndBuffer(t *testing.T) {
	var ev Evidence
	if err := json.Unmarshal([]byte(`{"kind":"yara"}`), &ev); err == nil {
		t.Error("accepted unknown kind")
	}
	if err := json.Unmarshal([]byte(`{"kind":"string","spans":[{"buffer":"ABC"}]}`), &ev); err == nil {
		t.Error("accepted bad buffer id")
	}
	if _, err := json.Marshal(Evidence{Kind: Kind(7)}); err == nil {
		t.Error("marshalled undefined kind")
	}
}

func TestBufferID(t *testing.T) {
	s := strings.Repeat("a1", 32)
	id, err := ParseBufferID(s)
	if err != nil || id.String() != s {
		t.Fatalf("ParseBufferID: %v %s", err, id)
	}
	for _, bad := range []string{"", s[:63], s + "0", strings.ToUpper(s), strings.Repeat("zz", 32)} {
		if _, err := ParseBufferID(bad); err == nil {
			t.Errorf("ParseBufferID(%q) accepted", bad)
		}
	}
}

func TestBufferClose(t *testing.T) {
	calls := 0
	b := NewBuffer(BufferID{}, []byte{1, 2}, func() error { calls++; return errors.New("x") })
	if b.Size != 2 {
		t.Fatal("size")
	}
	if err := b.Close(); err == nil || calls != 1 || !b.Closed() {
		t.Fatalf("first close: %v calls=%d", err, calls)
	}
	if err := b.Close(); err != nil || calls != 1 {
		t.Fatalf("second close: %v calls=%d", err, calls)
	}
	var nilBuf *Buffer
	if err := nilBuf.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestBufferAlias: a handle on a mapping's bytes keeps it mapped until
// every handle is closed, closed in any order, from any goroutine; a
// handle dropped unclosed gives its hold back once collected (ADR 0001
// step 5).
func TestBufferAlias(t *testing.T) {
	var calls atomic.Int32
	data := make([]byte, 64)
	b := NewBuffer(BufferID{1}, data, func() error { calls.Add(1); return nil })
	a := b.Alias(BufferID{2}, data[8:16])
	if !b.Holds(a.Data) || b.Holds([]byte{1}) {
		t.Fatal("Holds")
	}
	if err := b.Close(); err != nil || calls.Load() != 0 {
		t.Fatalf("the parent's close unmapped under its alias: %d", calls.Load())
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = a.Close() }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("unmapped %d times", calls.Load())
	}
	c := NewBuffer(BufferID{3}, data, func() error { calls.Add(1); return nil })
	func() { _ = c.Alias(BufferID{4}, data[:4]) }() // dropped unclosed
	_ = c.Close()
	for range 50 {
		if calls.Load() == 2 {
			break
		}
		runtime.GC()
		time.Sleep(2 * time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("a dropped alias kept its mapping: %d unmaps", calls.Load())
	}
	plain := NewBuffer(BufferID{5}, data, nil)
	if p := plain.Alias(BufferID{6}, data[:2]); p.Close() != nil || plain.Close() != nil {
		t.Fatal("memory of its own has nothing to release")
	}
}

func TestSpanValid(t *testing.T) {
	cases := []struct {
		s    Span
		size int64
		ok   bool
	}{
		{Span{Offset: 0, Length: 1}, 1, true},
		{Span{Offset: 10, Length: 6}, 16, true},
		{Span{Offset: 10, Length: 7}, 16, false},
		{Span{Offset: 0, Length: 0}, 16, false},
		{Span{Offset: -1, Length: 2}, 16, false},
		{Span{Offset: 16, Length: 1}, 16, false},
		{Span{Offset: 1, Length: math.MaxInt64}, math.MaxInt64, false},
		{Span{Offset: math.MaxInt64, Length: math.MaxInt64}, math.MaxInt64, false},
		{Span{Offset: 0, Length: 1}, -5, false},
	}
	for _, c := range cases {
		if got := c.s.Valid(c.size); got != c.ok {
			t.Errorf("%+v.Valid(%d) = %v", c.s, c.size, got)
		}
	}
	if (Span{Offset: 10, Length: 6}).End() != 16 {
		t.Error("End")
	}
}

func TestCartID(t *testing.T) {
	parse := func(s string) (CartID, error) {
		var id CartID
		err := id.UnmarshalText([]byte(s))
		return id, err
	}
	for in, want := range map[string]CartID{"F-0001": 1, "F-0007": 7, "F-9999": 9999, "F-12345": 12345, "F-4294967295": math.MaxUint32} {
		got, err := parse(in)
		if err != nil || got != want || got.String() != in {
			t.Errorf("CartID %q = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "F-", "F-1", "F-007", "F-0000", "F-00007", "f-0007", "F-00a7", "F-4294967296", "F-+123", "F- 123"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("CartID %q accepted", bad)
		}
	}
}

// TestCartItemJSON: a cart item is its ID, what it points at and its note,
// and nothing of what a cart item used to carry.
func TestCartItemJSON(t *testing.T) {
	f := CartItem{ID: 7, Key: "capa:x", Note: "n", Mask: "operands", Hood: "fn main @0x1000",
		Span: &Span{BufferID: BufferID{1}, Offset: 4, Length: 2}}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"id":"F-0007"`) {
		t.Fatalf("item JSON %s", b)
	}
	for _, gone := range []string{"purpose", "severity", "created", "modified"} {
		if strings.Contains(string(b), gone) {
			t.Errorf("item JSON has %q: %s", gone, b)
		}
	}
	var back CartItem
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, f) {
		t.Fatalf("item round trip %v %#v", err, back)
	}
}

// BuildSpan: the string's own span when the file holds it; for a built
// string the first span over its instructions, wherever FLOSS's one
// byte sorts; that byte, not known, when it is all there is.
func TestBuildSpan(t *testing.T) {
	sp := func(off, n int64) Span { return Span{Offset: off, Length: n} }
	kid := func(s ...Span) Evidence { return Evidence{Kind: KindString, Value: "stack", Spans: s} }
	call := Span{Offset: 0x90, Length: 5, Label: "decoded by 0x401000" + AtCall}
	for _, tc := range []struct {
		name      string
		e         Evidence
		want      Span
		known, ok bool
	}{
		{"static", Evidence{Spans: []Span{sp(0x10, 8)}, Children: []Evidence{kid(sp(0x40, 28))}}, sp(0x10, 8), true, true},
		{"floss then run", Evidence{Children: []Evidence{kid(sp(0x90, 1)), kid(sp(0x40, 28))}}, sp(0x40, 28), true, true},
		{"floss only", Evidence{Children: []Evidence{kid(sp(0x90, 1))}}, sp(0x90, 1), false, true},
		{"nowhere", Evidence{Children: []Evidence{kid()}}, Span{}, false, false},
		// A decoded string's call is shown before FLOSS's byte, and is
		// no build span.
		{"floss then call", Evidence{Children: []Evidence{kid(sp(0x90, 1)), kid(call)}}, call, false, true},
		{"call then data", Evidence{Children: []Evidence{kid(call), kid(sp(0x400, 12))}}, sp(0x400, 12), true, true},
	} {
		got, known, ok := tc.e.BuildSpan()
		if got != tc.want || known != tc.known || ok != tc.ok {
			t.Errorf("%s: %+v known %v ok %v", tc.name, got, known, ok)
		}
	}
}

func TestScanned(t *testing.T) {
	scan := Evidence{Source: "xorscan", Value: "decoded", Meta: map[string]string{"from": FromScan, "key": "xor 0x5a"}}
	floss := Evidence{Source: "floss", Value: "x", Meta: map[string]string{"type": "decoded", "decoder": "0x401000"}}
	static := Evidence{Source: "floss", Value: "static"}
	for _, tc := range []struct {
		name string
		kids []Evidence
		want bool
	}{
		{"the scan alone", []Evidence{scan}, true},
		{"the scan and the plain text", []Evidence{static, scan}, true},
		{"the scan and FLOSS", []Evidence{floss, scan}, false},
		{"the scan and an unplaced claim", []Evidence{scan, {Source: "stackstr", Value: Unplaced}}, false},
		{"FLOSS alone", []Evidence{floss}, false},
		{"no children", nil, false},
	} {
		e := Evidence{Kind: KindString, Meta: map[string]string{"type": "decoded"}, Children: tc.kids}
		if got := e.Scanned(); got != tc.want {
			t.Errorf("%s: Scanned() = %v", tc.name, got)
		}
	}
}
