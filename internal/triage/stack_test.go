package triage

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
	"staticbench/testdata/gen"
)

// What FLOSS says of a stack or tight string is one instruction, one
// byte. StackEvidence adds the stores that build it:
// the detector's run for a stack string FLOSS found too, and for a tight
// string the run that put it on the stack encoded, found between FLOSS's
// function and that instruction. BuildSpan, which Hex and the cart read,
// is then that range. A floss-go run that calls itself static only gets
// the same.
func TestStackEvidenceLocatesFLOSSStrings(t *testing.T) {
	xor := func(s string) []byte {
		b := []byte(s)
		for i := range b {
			b[i] ^= 0x55
		}
		return b
	}
	code := []byte{0x55, 0x89, 0xe5} // push ebp; mov ebp, esp
	store := func(disp byte, imm []byte) { code = append(append(code, 0xc7, 0x45, disp), imm...) }
	store(0xb0, []byte("cmd."))
	store(0xb4, []byte("exe\x00"))
	tightAt := len(code)
	store(0xd0, xor("Load"))
	store(0xd4, xor("Libr"))
	store(0xd8, xor("aryA"))
	seenAt := len(code) // where FLOSS saw the strings
	code = append(code, 0x90, 0xc3)
	data := gen.PE(gen.PE32, gen.Section(".text", append(code, make([]byte, 64)...)))
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := f.Section(".text")
	va := func(off int) string {
		v, ok := f.Space().OffsetToVA(sec.Offset + int64(off))
		if !ok {
			t.Fatalf("no VA for %#x", off)
		}
		return fmt.Sprintf("%#x", v)
	}
	id := evidence.BufferID{1}
	flossed := func(text, typ string) evidence.Evidence {
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "floss", text)
		e.Meta = map[string]string{"type": typ, "encoding": evidence.EncASCII}
		e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: typ,
			Meta:  map[string]string{"type": typ, "function": va(0), "pc": va(seenAt)},
			Spans: []evidence.Span{{BufferID: id, Offset: sec.Offset + int64(seenAt), Length: 1}}}}
		return e
	}
	for _, gap := range []*evidence.Gap{nil, {Engine: "strings", Reason: evidence.GapStaticOnly, Detail: "static only"}} {
		st := session.NewStore(id, int64(len(data)))
		st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Impl: "floss", Done: true, Gap: gap,
			Evidence: []evidence.Evidence{flossed("cmd.exe", "stack"), flossed("LoadLibraryA", "tight"), flossed("NotBuiltHere", "tight")}})
		d := &Detected{Stack: stackstr.Find(data, f, nil)}
		ev, _, _ := StackEvidence(st, d, id)
		st.Apply(bus.EvidenceBatch{Buffer: id, Engine: SlotDetectors, Evidence: ev, Done: true})
		for text, want := range map[string]evidence.Span{
			"cmd.exe":      {BufferID: id, Offset: sec.Offset + 3, Length: 14},
			"LoadLibraryA": {BufferID: id, Offset: sec.Offset + int64(tightAt), Length: 21},
		} {
			e, ok := st.Key(evidence.StringValueKey(evidence.EncASCII, text).String())
			if !ok {
				t.Fatalf("%s is gone", text)
			}
			sp, known, ok := e.BuildSpan()
			if sp.Label = ""; !ok || !known || sp != want {
				t.Errorf("gap %v: %s build span %+v known %v, want %+v", gap, text, sp, known, want)
			}
		}
		e, _ := st.Key(evidence.StringValueKey(evidence.EncASCII, "LoadLibraryA").String())
		if !e.Found().Built() || e.InFile() || e.Children[len(e.Children)-1].Meta["key"] != "xor 0x55" {
			t.Errorf("gap %v: LoadLibraryA %+v", gap, e.Children)
		}
		// One no run builds keeps FLOSS's byte, and says it is not known.
		e, _ = st.Key(evidence.StringValueKey(evidence.EncASCII, "NotBuiltHere").String())
		if sp, known, ok := e.BuildSpan(); !ok || known || sp.Length != 1 {
			t.Errorf("gap %v: NotBuiltHere %+v known %v", gap, sp, known)
		}
	}
}

// A string FLOSS saw on the stack that no immediates build is a copy of
// the file's data: StackEvidence finds it in the data its function
// refers to (stackstr.LocateData), and drops the detector's reading of a
// keyed string's encoded bytes (foldEncoded).
func TestStackEvidenceLocatesDataCopies(t *testing.T) {
	wide := func(s string) []byte {
		var b []byte
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	rdata := slices.Concat(wide("\\win.com\x00"), make([]byte, 6), wide("\\system32\\tapi32.dll\x00"), make([]byte, 6), wide("\\notepad.exe\x00"))
	build := func(textVA, rdataVA uint64) (code []byte, seenAt int) {
		lea := func(target uint64) { // lea rcx, [rip+target]
			rel := uint32(target - (textVA + uint64(len(code)) + 7)) //nolint:gosec // a rel32
			code = binary.LittleEndian.AppendUint32(append(code, 0x48, 0x8d, 0x0d), rel)
		}
		code = []byte{0x55, 0x48, 0x89, 0xe5} // push rbp; mov rbp, rsp
		lea(rdataVA)
		lea(rdataVA + 24)
		lea(rdataVA + 72)
		for i, part := range []string{"Load", "Libr", "aryA"} { // LoadLibraryA under 0x55
			code = append(code, 0xc7, 0x45, byte(0xd0+4*i))
			for _, c := range []byte(part) {
				code = append(code, c^0x55)
			}
		}
		seenAt = len(code)
		return append(code, 0x90, 0xc3), seenAt
	}
	var data []byte
	var f *obj.File
	var textVA, rdataVA uint64
	var seenAt int
	for range 2 {
		var code []byte
		code, seenAt = build(textVA, rdataVA)
		data = gen.PE(gen.Section(".text", append(code, make([]byte, 64)...)), gen.Section(".rdata", rdata))
		var err error
		if f, err = parsers.Parse(data); err != nil {
			t.Fatal(err)
		}
		ts, _ := f.Section(".text")
		rs, _ := f.Section(".rdata")
		textVA, _ = f.Space().OffsetToVA(ts.Offset)
		rdataVA, _ = f.Space().OffsetToVA(rs.Offset)
	}
	text, _ := f.Section(".text")
	rd, _ := f.Section(".rdata")
	id := evidence.BufferID{1}
	flossed := func(enc, s, typ string) evidence.Evidence {
		e := evidence.New(evidence.StringValueKey(enc, s), "floss", s)
		e.Meta = map[string]string{"type": typ, "encoding": enc}
		e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: typ,
			Meta:  map[string]string{"type": typ, "function": fmt.Sprintf("%#x", textVA), "pc": fmt.Sprintf("%#x", textVA+uint64(seenAt))}, //nolint:gosec // an offset
			Spans: []evidence.Span{{BufferID: id, Offset: text.Offset + int64(seenAt), Length: 1}}}}
		return e
	}
	ctx := context.Background()
	fm := BuildFuncMaps(ctx, data, f)
	det := Detect(ctx, id, fm, ScanXrefs(ctx, id, fm, data, f), data, f)
	st := session.NewStore(id, int64(len(data)))
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Impl: "floss", Done: true, Evidence: []evidence.Evidence{
		flossed("utf-16be", "\\tapi32", "stack"), flossed(evidence.EncUTF16LE, "\\win.com\\notepad", "stack"), flossed(evidence.EncASCII, "LoadLibraryA", "tight"),
		flossed(evidence.EncASCII, "nowhere at all", "stack"),
		// The file's own strings, as the strings slot lists them.
		{Key: evidence.StringValueKey(evidence.EncUTF16LE, "\\system32\\tapi32.dll").String(), Kind: evidence.KindString, Source: "strx", Value: "\\system32\\tapi32.dll",
			Meta: map[string]string{"type": "static", "encoding": evidence.EncUTF16LE}, Spans: []evidence.Span{{BufferID: id, Offset: rd.Offset + 24, Length: 40}}},
	}})
	ev, _, _ := StackEvidence(st, &det, id)
	// FLOSS said stack of all three; what the detector found says which
	// are built: plain text in the data is copied,
	// a string with no bytes in the function is unplaced, and the store's
	// entry answers so once it has the children.
	st.Apply(CodeBatch(id, "detectors", ev))
	for text, want := range map[string]struct {
		enc, typ string
		found    session.Found
		unplaced bool
		of       string
	}{
		"\\tapi32":           {"utf-16be", evidence.Copied, session.FoundCopied, false, `"\system32\tapi32.dll"`},
		"\\win.com\\notepad": {evidence.EncUTF16LE, evidence.Copied, session.FoundCopied, false, ""},
		"LoadLibraryA":       {evidence.EncASCII, "tight", session.FoundTight, false, ""},
		"nowhere at all":     {evidence.EncASCII, "stack", session.FoundStack, true, ""},
	} {
		e, ok := st.Key(evidence.StringValueKey(want.enc, text).String())
		if !ok {
			t.Fatalf("%q is not in the store", text)
		}
		if got := e.StringType(); got != want.typ {
			t.Errorf("%q: type %q, want %q", text, got, want.typ)
		}
		if got := e.Found(); got != want.found || got.Built() == (want.typ == evidence.Copied) {
			t.Errorf("%q: found %v (built %v), want %v", text, got.Names(), got.Built(), want.found.Names())
		}
		if e.Unplaced() != want.unplaced {
			t.Errorf("%q: unplaced %v, want %v", text, e.Unplaced(), want.unplaced)
		}
		for _, c := range e.Children {
			if c.Value == evidence.Copied && c.Meta["of"] != want.of {
				t.Errorf("%q: part of %s, want %s", text, c.Meta["of"], want.of)
			}
		}
	}
	spans := map[string][]evidence.Span{}
	for _, e := range ev {
		for _, c := range e.Children {
			for _, sp := range c.Spans {
				if !strings.HasSuffix(sp.Label, evidence.FromData) && e.Value != "LoadLibraryA" {
					t.Errorf("%q: span %+v is not labelled as data", e.Value, sp)
				}
				sp.Label = ""
				spans[e.Value] = append(spans[e.Value], sp)
			}
		}
	}
	for text, want := range map[string][]evidence.Span{
		"\\tapi32":           {{BufferID: id, Offset: rd.Offset + 24 + 18, Length: 14}},
		"\\win.com\\notepad": {{BufferID: id, Offset: rd.Offset, Length: 16}, {BufferID: id, Offset: rd.Offset + 72, Length: 16}},
		"LoadLibraryA":       {{BufferID: id, Offset: text.Offset + 25, Length: 21}},
	} {
		if !slices.Equal(spans[text], want) {
			t.Errorf("%q: spans %+v, want %+v", text, spans[text], want)
		}
	}
	// "<7'4'," is LibraryA's bytes under 0x55, printable by chance.
	if len(spans) != 3 {
		t.Errorf("evidence for %d strings, want the three FLOSS found: %+v", len(spans), spans)
	}
}

// What FLOSS says of a decoded string is the call it saw it after and
// its routine, a byte each, and an address. StackEvidence finds the
// bytes: at a GLOBAL address in the file
// the encoded string itself, with its key when the plaintext gives one;
// for one on the stack the stores that build it, in the function that
// calls the decoder or in the routine; and with none of those the call,
// the whole instruction, which is no build span.
func TestStackEvidenceLocatesDecodedStrings(t *testing.T) {
	xor := func(s string, key ...byte) []byte {
		b := []byte(s)
		for i := range b {
			b[i] ^= key[i%len(key)]
		}
		return b
	}
	// .data: a string under one byte, one under a key that never repeats,
	// the buffer a third is decoded into (blank), and one in the clear.
	const (
		oneAt, rollAt, blankAt, clearAt = 0, 16, 48, 80
	)
	dsec := make([]byte, 128)
	copy(dsec[oneAt:], xor("kernel32.dll", 0x21))
	copy(dsec[rollAt:], xor("\\REGISTRY\\Machine", 0x33, 0x11, 0x17, 0xe9, 0x32, 0x18, 0x3e, 0xa0, 0x3b, 0x19, 0x1f, 0xe1, 0x2a, 0x10, 0x36, 0xa8, 0x23))
	copy(dsec[clearAt:], "InTheClear")

	code := []byte{0x55, 0x48, 0x89, 0xe5} // push rbp; mov rbp, rsp
	buildAt := len(code)
	for i, part := range []string{"Load", "Libr", "aryA"} { // under 0x55, decoded by the callee
		code = append(append(code, 0xc7, 0x45, byte(0xd0+4*i)), xor(part, 0x55)...)
	}
	callAt := len(code)
	const decAt = 0x40
	code = append(code, 0xe8, byte(decAt-callAt-5), 0, 0, 0, 0x5d, 0xc3) // call decoder; pop rbp; ret
	callerEnd := len(code)
	code = append(code, bytes.Repeat([]byte{0xcc}, decAt-len(code))...)
	code = append(code, 0x55, 0x48, 0x89, 0xe5) // the decoder builds one more on its own stack
	decBuildAt := len(code)
	for i, part := range []string{"Virt", "ualA", "lloc"} {
		code = append(append(code, 0xc7, 0x45, byte(0xe0+4*i)), xor(part, 0x55)...)
	}
	code = append(code, 0x5d, 0xc3)

	data := gen.PE(gen.Section(".text", append(code, make([]byte, 64)...)), gen.Section(".data", dsec),
		gen.Functions(gen.Func{Off: 0, Size: uint32(callerEnd)}, gen.Func{Off: decAt, Size: uint32(len(code) - decAt)})) //nolint:gosec // small offsets
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := f.Section(".text")
	ds, _ := f.Section(".data")
	va := func(off int64) string {
		v, ok := f.Space().OffsetToVA(off)
		if !ok {
			t.Fatalf("no VA for %#x", off)
		}
		return fmt.Sprintf("%#x", v)
	}
	id := evidence.BufferID{1}
	decoder := va(text.Offset + int64(decAt))
	decoded := func(text0, typ string, at int64) evidence.Evidence {
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text0), "floss", text0)
		e.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
		meta := map[string]string{"decoder": decoder, "decoded_at": va(text.Offset + int64(callAt)), "address": "0x7e0bff00", "address_type": typ}
		if at >= 0 {
			meta["address"], meta["address_offset"] = va(ds.Offset+at), fmt.Sprintf("%#x", ds.Offset+at)
		}
		e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded", Meta: meta,
			Spans: []evidence.Span{
				{BufferID: id, Offset: text.Offset + int64(callAt), Length: 1, Label: "decoded by " + decoder},
				{BufferID: id, Offset: text.Offset + int64(decAt), Length: 1, Label: "decoder"},
			}}}
		return e
	}
	static := decoded("InTheClear", "global", clearAt)
	static.Spans = []evidence.Span{{BufferID: id, Offset: ds.Offset + clearAt, Length: 10}}

	ctx := context.Background()
	fm := BuildFuncMaps(ctx, data, f)
	det := Detect(ctx, id, fm, ScanXrefs(ctx, id, fm, data, f), data, f)
	st := session.NewStore(id, int64(len(data)))
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Impl: "floss", Done: true, Evidence: []evidence.Evidence{
		decoded("kernel32.dll", "global", oneAt), decoded("\\REGISTRY\\Machine", "global", rollAt), decoded("C:\\Users\\flare", "global", blankAt),
		decoded("LoadLibraryA", "stack", -1), decoded("VirtualAlloc", "stack", -1), decoded("OnTheHeap", "heap", -1), static,
	}})
	ev, _, _ := StackEvidence(st, &det, id)
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: SlotDetectors, Evidence: ev, Done: true})

	call := evidence.Span{BufferID: id, Offset: text.Offset + int64(callAt), Length: 5}
	for _, tc := range []struct {
		text, from, key string
		want            evidence.Span
		known           bool
		tail            string
	}{
		{"kernel32.dll", "global", "xor 0x21", evidence.Span{BufferID: id, Offset: ds.Offset + oneAt, Length: 12}, true, "built xor 0x21" + evidence.FromData},
		{"\\REGISTRY\\Machine", "global", "", evidence.Span{BufferID: id, Offset: ds.Offset + rollAt, Length: 17}, true, "key not found" + evidence.FromData},
		{"C:\\Users\\flare", "call", "", call, false, evidence.AtCall},
		{"LoadLibraryA", "stack", "xor 0x55", evidence.Span{BufferID: id, Offset: text.Offset + int64(buildAt), Length: 21}, true, "built xor 0x55"},
		{"VirtualAlloc", "stack", "xor 0x55", evidence.Span{BufferID: id, Offset: text.Offset + int64(decBuildAt), Length: 21}, true, "built xor 0x55"},
		{"OnTheHeap", "call", "", call, false, evidence.AtCall},
	} {
		e, ok := st.Key(evidence.StringValueKey(evidence.EncASCII, tc.text).String())
		if !ok {
			t.Fatalf("%s is gone", tc.text)
		}
		sp, known, ok := e.BuildSpan()
		label := sp.Label
		if sp.Label = ""; !ok || known != tc.known || sp != tc.want {
			t.Errorf("%s: build span %+v known %v, want %+v known %v", tc.text, sp, known, tc.want, tc.known)
		}
		if !strings.HasPrefix(label, "decoded by "+decoder) || !strings.HasSuffix(label, tc.tail) {
			t.Errorf("%s: label %q, want decoded by %s … %s", tc.text, label, decoder, tc.tail)
		}
		c := e.Children[len(e.Children)-1]
		if c.Source != "stackstr" || c.Value != "decoded" || c.Meta["from"] != tc.from || c.Meta["key"] != tc.key || c.Meta["decoder"] != decoder {
			t.Errorf("%s: child %+v, want from %s key %q", tc.text, c, tc.from, tc.key)
		}
	}
	// A string the file holds as it is keeps its own span and gets no child.
	e, _ := st.Key(static.Key)
	if sp, _, _ := e.BuildSpan(); len(e.Children) != 1 || sp.Offset != ds.Offset+clearAt {
		t.Errorf("InTheClear: %+v", e.Evidence)
	}
	// No sample to read (a Detected made by hand): FLOSS's byte stands.
	if ev, _, _ := StackEvidence(st, &Detected{Stack: det.Stack}, id); len(ev) != 0 {
		for _, e := range ev {
			for _, c := range e.Children {
				if c.Value == "decoded" {
					t.Errorf("located %q with no image: %+v", e.Value, c)
				}
			}
		}
	}
}
