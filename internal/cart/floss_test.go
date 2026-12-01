package cart

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// A string FLOSS lists as a static string is a static string in the cart,
// whatever else built it: no FLOSS warning, and the
// wizard does not pick xor/base64 for it.
func TestFLOSSStaticIsStatic(t *testing.T) {
	only := strEv(evidence.EncASCII, "floss alone", "static")
	only.Meta["source"] = "floss"
	built := strEv(evidence.EncASCII, "built and static", "stack")
	built.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "static"}}
	stack := strEv(evidence.EncASCII, "only built", "stack")
	us := strEv(evidence.EncUTF16LE, "userstr", "us")
	evs := []evidence.Evidence{only, built, stack, us}
	var flags []evidence.CartItem
	for i, e := range evs {
		flags = append(flags, det(evidence.CartID(i+1), e.Key, nil))
	}
	items := Build(flags, env(fixture(), evs, nil))
	if len(items) != len(evs) {
		t.Fatalf("items %d", len(items))
	}
	for i, want := range []string{"", "", "stack", ""} {
		if items[i].FLOSS != want {
			t.Errorf("%s: FLOSS %q, want %q (warn %q)", evs[i].Value, items[i].FLOSS, want, items[i].Warn)
		}
	}
}

// A stack string whose building instructions are known is their bytes,
// a hex item: the plaintext is not in the file, so
// the literal would match nothing. One FLOSS only saw at an instruction
// (a span of one byte) stays the plaintext with its warning, and so does
// a run longer than MaxHex.
func TestStackStringIsItsBytes(t *testing.T) {
	data := fixture()
	kid := func(src string, off, n int64) evidence.Evidence {
		return evidence.Evidence{Kind: evidence.KindString, Source: src, Value: "stack",
			Spans: []evidence.Span{{BufferID: sample, Offset: off, Length: n, Label: "stack"}}}
	}
	both := strEv(evidence.EncASCII, "cmd.exe /c whoami", "stack")
	both.Children = []evidence.Evidence{kid("floss", 0x90, 1), kid("stackstr", 0x40, 28), kid("stackstr", 0x200, 28)}
	seen := strEv(evidence.EncASCII, "only seen", "stack")
	seen.Children = []evidence.Evidence{kid("floss", 0x90, 1)}
	long := strEv(evidence.EncASCII, "a long run", "stack")
	long.Children = []evidence.Evidence{kid("stackstr", 0x300, MaxHex+1)}
	evs := []evidence.Evidence{both, seen, long}
	second := both.Children[2].Spans[0]
	items := Build([]evidence.CartItem{det(1, both.Key, nil), det(2, seen.Key, nil), det(3, long.Key, nil), det(4, both.Key, &second)},
		env(data, evs, nil))
	if len(items) != 4 {
		t.Fatalf("items %d", len(items))
	}
	it := items[0]
	if it.Kind != KindHex || it.Body != HexPattern(data[0x40:0x40+28]) || it.Span == nil || it.Span.Offset != 0x40 || it.Span.Length != 28 ||
		len(it.Mods) != 0 || it.FLOSS != "stack" || it.Section() != SecStrings || it.Problem != "" {
		t.Errorf("located: %+v", it)
	}
	for _, it := range items[1:3] {
		if it.Kind != KindString || it.Body == "" || it.Body[0] != '"' || it.FLOSS != "stack" || it.Warn == "" {
			t.Errorf("not located: %+v", it)
		}
	}
	// A flag on one occurrence writes that occurrence.
	if it := items[3]; it.Kind != KindHex || it.Body != HexPattern(data[0x200:0x200+28]) {
		t.Errorf("flagged occurrence: %+v", it)
	}
}

// The instructions that build a stack string are written masked (the
// frame level: stack offsets and addresses wildcarded), not as this
// build's exact bytes. They are the exact
// bytes when the masker cannot write them, the plaintext when those are
// too long as well, and bytes of the file's data are never masked.
func TestStackStringIsMasked(t *testing.T) {
	data := fixture()
	kid := func(off, n int64, label string) evidence.Evidence {
		return evidence.Evidence{Kind: evidence.KindString, Source: "stackstr", Value: "stack",
			Spans: []evidence.Span{{BufferID: sample, Offset: off, Length: n, Label: label}}}
	}
	mk := func(text string, off, n int64, label string) evidence.Evidence {
		e := strEv(evidence.EncASCII, text, "stack")
		e.Children = []evidence.Evidence{kid(off, n, label)}
		return e
	}
	code := mk("cmd.exe /c whoami", 0x40, 28, "stack in sub_1000")
	long := mk("a long build", 0x100, MaxHex+40, "stack in sub_1000")
	fromData := mk("NtQueryInformationProcess", 0x40, 16, "stack in sub_1000"+evidence.FromData)
	unmasked := mk("too little code", 0x200, 28, "stack in sub_1000")
	unmaskedLong := mk("too little, too long", 0x300, MaxHex+1, "stack in sub_1000")
	tooLong := mk("past the masked cap", 0, MaxMasked+1, "stack in sub_1000")
	evs := []evidence.Evidence{code, long, fromData, unmasked, unmaskedLong, tooLong}
	var flags []evidence.CartItem
	for i, e := range evs {
		flags = append(flags, det(evidence.CartID(i+1), e.Key, nil))
	}
	big := make([]byte, MaxMasked+0x400)
	copy(big, data)
	e := env(big, evs, nil)
	var asked []string
	e.Masked = func(sps []evidence.Span, lvl string) (string, string, bool) {
		sp := sps[0]
		asked = append(asked, fmt.Sprintf("%#x+%d %s", sp.Offset, sp.Length, lvl))
		if sp.Offset >= 0x200 {
			return "", "too little fixed code: 2 fixed bytes once masked", false
		}
		return "{ C7 45 ?? 63 6D 64 2E }", "9 of 28 bytes wildcarded", true
	}
	items := Build(flags, e)
	if len(items) != len(evs) {
		t.Fatalf("items %d", len(items))
	}
	for _, it := range items[:2] {
		if it.Kind != KindHex || it.Body != "{ C7 45 ?? 63 6D 64 2E }" || it.Var != "$h1" ||
			it.Span == nil || len(it.Mods) != 0 || it.FLOSS != "stack" || it.Problem != "" ||
			!strings.Contains(it.Warn, "wildcarded") || strings.Contains(it.Warn, "exact") {
			t.Errorf("masked: %+v", it)
		}
	}
	if it := items[2]; it.Kind != KindHex || it.Body != HexPattern(big[0x40:0x40+16]) || !strings.Contains(it.Warn, "file's data") {
		t.Errorf("data: %+v", it)
	}
	if it := items[3]; it.Kind != KindHex || it.Body != HexPattern(big[0x200:0x200+28]) || !strings.Contains(it.Warn, "exact") {
		t.Errorf("not maskable: %+v", it)
	}
	for _, it := range items[4:] {
		if it.Kind != KindString || it.Body == "" || it.Body[0] != '"' || it.Warn == "" {
			t.Errorf("not maskable and long: %+v", it)
		}
	}
	want := []string{"0x40+28 frame", fmt.Sprintf("0x100+%d frame", MaxHex+40), "0x200+28 frame", fmt.Sprintf("0x300+%d frame", MaxHex+1)}
	if !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
}

// A built string whose head the code takes from the file's data (an SSE
// load) and whose tail it stores as immediates: the string's item is
// the instructions, the data is the item with that span (BuiltData), and
// the first says what it leaves out. The data
// was the whole item before, and the instructions were in no rule.
func TestBuiltWithDataPart(t *testing.T) {
	data := fixture()
	e := strEv(evidence.EncASCII, "NtQueryInformationProcess", "stack")
	head := evidence.Span{BufferID: sample, Offset: 0x40, Length: 16, Label: "stack in sub_1000, built xor 0x55" + evidence.FromData}
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "stack", Spans: []evidence.Span{
		head, {BufferID: sample, Offset: 0x200, Length: 20, Label: "stack in sub_1000, built xor 0x55"},
	}}}
	en := env(data, []evidence.Evidence{e}, nil)
	en.Masked = func(sps []evidence.Span, _ string) (string, string, bool) {
		if len(sps) != 1 || sps[0].Offset != 0x200 {
			t.Errorf("asked to mask %+v", sps)
		}
		return "{ C6 45 ?? 50 C6 45 ?? 72 }", "2 of 20 bytes wildcarded", true
	}
	if got := BuiltData(&e, en); !slices.Equal(got, []evidence.Span{head}) {
		t.Fatalf("BuiltData %+v", got)
	}
	items := Build([]evidence.CartItem{det(1, e.Key, nil), det(2, e.Key, &head)}, en)
	if len(items) != 2 {
		t.Fatalf("items %d", len(items))
	}
	if it := items[0]; it.Kind != KindHex || it.Body != "{ C6 45 ?? 50 C6 45 ?? 72 }" || it.Span.Offset != 0x200 ||
		!strings.Contains(it.Warn, "instructions") || !strings.Contains(it.Warn, "16 bytes of it the code takes from the file's data @0x40") {
		t.Errorf("code item %+v", it)
	}
	if it := items[1]; it.Kind != KindHex || it.Body != HexPattern(data[0x40:0x40+16]) || it.Var != "$h2" ||
		!strings.Contains(it.Warn, "file's data") || strings.Contains(it.Warn, "instructions") {
		t.Errorf("data item %+v", it)
	}
	// Instructions that cannot be masked hold nothing of the string (the
	// store of an SSE register): the item is the data, as it was, and
	// there is nothing more to add.
	en.Masked = func([]evidence.Span, string) (string, string, bool) { return "", "too little fixed code", false }
	if got := BuiltData(&e, en); len(got) != 0 {
		t.Errorf("BuiltData with no pattern of the code %+v", got)
	}
	if it := Build([]evidence.CartItem{det(1, e.Key, nil)}, en)[0]; it.Kind != KindHex || it.Body != HexPattern(data[0x40:0x40+16]) ||
		!strings.Contains(it.Warn, "file's data") || strings.Contains(it.Warn, "instructions") {
		t.Errorf("data as the item %+v", it)
	}
	// Data alone (decoded in place, a scan's find) is the string's item.
	only := strEv(evidence.EncASCII, "only in data", "decoded")
	only.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "stackstr", Value: "decoded", Spans: []evidence.Span{head}}}
	if got := BuiltData(&only, en); len(got) != 0 {
		t.Errorf("BuiltData of data alone %+v", got)
	}
}

// A string two runs of stores built is both runs in one pattern: the
// masker is asked for them together, in file order. When it cannot
// write them the item is the first run's exact bytes and says there are
// more.
func TestBuiltFromSeveralRuns(t *testing.T) {
	data := fixture()
	mk := func(text string, offs ...int64) evidence.Evidence {
		e := strEv(evidence.EncASCII, text, "stack")
		k := evidence.Evidence{Kind: evidence.KindString, Source: "stackstr", Value: "stack"}
		for _, o := range offs {
			k.Spans = append(k.Spans, evidence.Span{BufferID: sample, Offset: o, Length: 12, Label: "stack in sub_1000"})
		}
		e.Children = []evidence.Evidence{k}
		return e
	}
	two, bad := mk("http://evil.example", 0x80, 0x40), mk("not maskable", 0x200, 0x240)
	e := env(data, []evidence.Evidence{two, bad}, nil)
	var asked [][]evidence.Span
	e.Masked = func(sps []evidence.Span, lvl string) (string, string, bool) {
		asked = append(asked, sps)
		if sps[0].Offset >= 0x200 || lvl != FrameMask {
			return "", "too little fixed code", false
		}
		return "{ C6 45 ?? 68 [40-56] C6 45 ?? 65 }", "6 of 24 bytes wildcarded", true
	}
	second := two.Children[0].Spans[0] // the run at 0x80, alone
	items := Build([]evidence.CartItem{det(1, two.Key, nil), det(2, bad.Key, nil), det(3, two.Key, &second)}, e)
	if len(items) != 3 {
		t.Fatalf("items %d", len(items))
	}
	if it := items[0]; it.Body != "{ C6 45 ?? 68 [40-56] C6 45 ?? 65 }" || it.Span.Offset != 0x40 || !strings.Contains(it.Warn, "in 2 runs") {
		t.Errorf("two runs: %+v", it)
	}
	if it := items[1]; it.Body != HexPattern(data[0x200:0x200+12]) || !strings.Contains(it.Warn, "the first of the 2 runs") {
		t.Errorf("not maskable: %+v", it)
	}
	if it := items[2]; it.Span.Offset != 0x80 || strings.Contains(it.Warn, "runs") {
		t.Errorf("one run asked for: %+v", it)
	}
	offs := func(sps []evidence.Span) (o []int64) {
		for _, sp := range sps {
			o = append(o, sp.Offset)
		}
		return o
	}
	if len(asked) != 3 || !slices.Equal(offs(asked[0]), []int64{0x40, 0x80}) || !slices.Equal(offs(asked[2]), []int64{0x80}) {
		t.Errorf("asked %+v", asked)
	}
}

// An address the scan for XOR-encoded addresses found
// is the bytes the file holds, the text under its key: the plain text is
// not in the file, and under a key of several bytes no modifier matches.
func TestXorScanItemIsItsEncodedBytes(t *testing.T) {
	data := fixture()
	e := strEv(evidence.EncASCII, "http://c2.example.com/in", "decoded")
	e.Source = "xorscan"
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "xorscan", Value: "decoded",
		Meta:  map[string]string{"from": evidence.FromScan, "key": "xor 0xdeadbeef", "ioc": "url"},
		Spans: []evidence.Span{{BufferID: sample, Offset: 0x40, Length: 24, Label: "url under xor 0xdeadbeef" + evidence.FromData}}}}
	items := Build([]evidence.CartItem{det(1, e.Key, nil)}, env(data, []evidence.Evidence{e}, nil))
	if len(items) != 1 {
		t.Fatalf("items %d", len(items))
	}
	it := items[0]
	if it.Kind != KindHex || it.Body != HexPattern(data[0x40:0x40+24]) || !strings.Contains(it.Warn, "file's data") || it.FLOSS != "decoded" {
		t.Errorf("item %+v", it)
	}
}
