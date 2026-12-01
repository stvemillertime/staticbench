package tui

import (
	"bytes"
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"

	"staticbench/internal/bus"
	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

// A stack string in the cart is the instructions that build it with
// their stack offsets wildcarded: the rule
// matches the sample, and the same code with its frame moved, which the
// exact bytes miss.
func TestStackStringCartIsMasked(t *testing.T) {
	a, _ := newDetectApp(t, 160, 48, nil)
	data := a.buf.Data
	encs := map[string]string{"kernel32": evidence.EncUTF16LE}
	for _, text := range gen.DetectStack {
		enc := encs[text]
		if enc == "" {
			enc = evidence.EncASCII
		}
		e, ok := stackEntry(a, text, enc)
		if !ok {
			t.Fatalf("%q: no stack string", text)
		}
		items := cart.Build([]evidence.CartItem{{ID: 1, Key: e.Key}}, a.cartEnv(a.sampleTab))
		if len(items) != 1 {
			t.Fatalf("%q: %d items", text, len(items))
		}
		it := items[0]
		t.Logf("%q: %s\n  %s", text, it.Body, it.Warn)
		if it.Kind != cart.KindHex || it.Span == nil || it.Problem != "" || !strings.Contains(it.Body, "??") ||
			!strings.Contains(it.Warn, "wildcarded") {
			t.Errorf("%q: not masked: %+v", text, it)
			continue
		}
		rules, err := yara_x.Compile("rule t { strings: $h = " + it.Body + " condition: $h }")
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		hits := func(b []byte) bool {
			res, err := rules.Scan(b)
			if err != nil {
				t.Fatal(err)
			}
			return len(res.MatchingRules()) == 1
		}
		if !hits(data) {
			t.Errorf("%q: the rule misses its own sample: %s", text, it.Body)
		}
		// The next build: every store of the span 8 bytes further up the
		// frame (a disp8 after ModRM 44 24 or 45).
		next := bytes.Clone(data)
		sp := next[it.Span.Offset:it.Span.End()]
		moved := 0
		for i := 1; i+1 < len(sp); i++ {
			switch {
			case i+2 < len(sp) && sp[i] == 0x44 && sp[i+1] == 0x24 && (sp[i-1] == 0xc7 || sp[i-1] == 0x89 || sp[i-1] == 0xc6):
				sp[i+2] += 8
				moved++
			case sp[i] == 0x45 && (sp[i-1] == 0xc7 || sp[i-1] == 0xc6):
				sp[i+1] += 8
				moved++
			}
		}
		if moved < 2 {
			t.Fatalf("%q: %d stores found in % x", text, moved, sp)
		}
		if !hits(next) {
			t.Errorf("%q: the rule misses a moved frame: %s", text, it.Body)
		}
		if bytes.Contains(next, data[it.Span.Offset:it.Span.End()]) {
			t.Errorf("%q: the exact bytes are still there", text)
		}
	}
}

// A string two runs of stores built, with its head in the file's data:
// its cart item is both runs, masked, with a
// jump over what lies between them, and the bytes in data are one more
// item, which c adds with the string. The rule of the two compiles and
// matches the sample. Only the first span was written before.
func TestStackStringCartWritesEverySpan(t *testing.T) {
	a, _ := newDetectApp(t, 160, 48, nil)
	tab := a.sampleTab
	one, ok1 := stackEntry(a, gen.DetectStack[0], evidence.EncASCII)
	two, ok2 := stackEntry(a, gen.DetectStack[3], evidence.EncASCII)
	if !ok1 || !ok2 {
		t.Fatal("no stack strings")
	}
	// Two real runs of stores as one string's, and 16 bytes of .rdata.
	r1, _, _ := one.BuildSpan()
	r2, _, _ := two.BuildSpan()
	if r2.Offset <= r1.End() {
		t.Fatalf("runs %+v %+v", r1, r2)
	}
	rd, _ := a.file.Section(".rdata")
	head := evidence.Span{BufferID: a.buf.ID, Offset: rd.Offset, Length: 16, Label: "stack in main" + evidence.FromData}
	r1.Label, r2.Label = "stack in main", "stack in main"
	k := evidence.StringValueKey(evidence.EncASCII, "joined from two runs")
	e := evidence.New(k, "floss", "joined from two runs")
	e.Meta = map[string]string{"encoding": evidence.EncASCII, "type": "stack"}
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack", Spans: []evidence.Span{head, r1, r2}}}
	a.ev.Apply(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: "strings", Evidence: []evidence.Evidence{e}})

	if !a.caseReady() {
		t.Fatal(a.status)
	}
	c := tab.cs.kase
	c.Add(evidence.CartItem{Key: e.Key}, a.now())
	ids := a.cartBuiltData(tab, e.Key)
	if len(ids) != 1 || len(a.cartBuiltData(tab, e.Key)) != 0 {
		t.Fatalf("data items %v, then %v", ids, c.Items)
	}
	items := cart.Build(c.Items, a.cartEnv(tab))
	if len(items) != 2 {
		t.Fatalf("%d items", len(items))
	}
	code, data := items[0], items[1]
	t.Logf("%s\n  %s\n%s\n  %s", code.Snippet, code.Warn, data.Snippet, data.Warn)
	if code.Kind != cart.KindHex || !strings.Contains(code.Body, "[") || !strings.Contains(code.Warn, "1 jump)") || !strings.Contains(code.Warn, "in 2 runs") ||
		!strings.Contains(code.Warn, "not in this pattern") || code.Span.Offset != r1.Offset {
		t.Errorf("code item %+v", code)
	}
	if data.Kind != cart.KindHex || data.Body != cart.HexPattern(a.buf.Data[rd.Offset:rd.Offset+16]) || !strings.Contains(data.Warn, "file's data") {
		t.Errorf("data item %+v", data)
	}
	rules, err := yara_x.Compile("rule t { strings: " + code.Snippet + " " + data.Snippet + " condition: all of them }")
	if err != nil {
		t.Fatal(err)
	}
	res, err := rules.Scan(a.buf.Data)
	if err != nil || len(res.MatchingRules()) != 1 {
		t.Errorf("the rule misses its own sample (%v): %s", err, code.Body)
	}
	// Both runs are in it: the second's first store is after the jump.
	second := cart.Build([]evidence.CartItem{{ID: 9, Key: e.Key, Span: &r2}}, a.cartEnv(tab))[0]
	tail := strings.TrimSuffix(strings.TrimPrefix(second.Body, "{ "), " }")
	if second.Kind != cart.KindHex || !strings.HasSuffix(strings.TrimSuffix(code.Body, " }"), tail) {
		t.Errorf("the second run %q is not the end of %q", tail, code.Body)
	}
}
