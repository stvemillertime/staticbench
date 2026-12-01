package triage

import (
	"context"
	"slices"
	"testing"

	"staticbench/internal/bus"
	"staticbench/internal/derive/brute"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/testdata/gen"
)

func TestXorEvidence(t *testing.T) {
	data := gen.XORC2()
	hits := ScanXor(context.Background(), data)
	var texts []string
	for _, h := range hits {
		texts = append(texts, h.Text)
	}
	if !slices.Equal(texts, gen.XORC2Text) {
		t.Fatalf("the scan found %q, the fixture holds %q", texts, gen.XORC2Text)
	}

	id := evidence.BufferID{1}
	st := session.NewStore(id, int64(len(data)))
	// The store has the second text already, as plain text of the file.
	known := evidence.New(evidence.StringValueKey(evidence.EncASCII, gen.XORC2Text[1]), "strx", gen.XORC2Text[1])
	known.Spans = []evidence.Span{{BufferID: id, Offset: 16, Length: int64(len(gen.XORC2Text[1]))}}
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: []evidence.Evidence{known}, Done: true})
	// The first is in the file twice under one key, and once under another.
	again := hits[0]
	again.Offset += 0x40
	other := hits[0]
	other.Key = []byte{0x11}
	ev := XorEvidence(st, append(hits, again, other), id)
	if len(ev) != len(gen.XORC2Text) {
		t.Fatalf("%d evidence for %d texts", len(ev), len(gen.XORC2Text))
	}
	st.Apply(CodeBatch(id, SlotDetectors, ev))

	for i, want := range []struct {
		typ, ioc, key string
		scanned       bool
		static        bool
	}{
		{"decoded", "url", "xor 0xa1", true, false},
		{"static", "domain", "xor 0x99", true, true},
		{"decoded", "ip", "xor 0x5a", true, false},
		{"decoded", "url", "xor 0xdeadbeef", true, false},
	} {
		e, ok := st.Key(evidence.StringValueKey(evidence.EncASCII, gen.XORC2Text[i]).String())
		if !ok {
			t.Fatalf("%s is not in the store", gen.XORC2Text[i])
		}
		f := e.Found()
		if e.StringType() != want.typ || e.Scanned() != want.scanned || !f.Built() || (f&session.FoundStatic != 0) != want.static {
			t.Errorf("%s: type %s, scanned %v, found %v", e.Value, e.StringType(), e.Scanned(), f.Names())
		}
		var c *evidence.Evidence
		for k := range e.Children {
			if e.Children[k].Source == SourceXorScan && c == nil {
				c = &e.Children[k]
			}
		}
		if c == nil || c.Meta["from"] != evidence.FromScan || c.Meta["ioc"] != want.ioc || c.Meta["key"] != want.key {
			t.Fatalf("%s: the scan's child is %+v", e.Value, c)
		}
		// The span is the encoded bytes: Hex shows them and the cart
		// writes them.
		sp, isKnown, ok := e.BuildSpan()
		if i != 1 && (!ok || !isKnown || sp.Offset != hits[i].Offset || sp.Length != hits[i].Length) {
			t.Errorf("%s: build span %+v, the hit is at %#x+%d", e.Value, sp, hits[i].Offset, hits[i].Length)
		}
		if i == 0 {
			if len(c.Spans) != 2 || len(e.Children) != 2 || e.Children[1].Meta["key"] != "xor 0x11" {
				t.Errorf("two places under one key and one under another: %+v", e.Children)
			}
		}
	}
}

// A string an emulator or the detector also built is not the scan's
// alone: its kind stays stack.
func TestXorEvidenceBesideFloss(t *testing.T) {
	id := evidence.BufferID{2}
	st := session.NewStore(id, 1<<16)
	text := gen.XORC2Text[0]
	fl := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "floss", text)
	fl.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
	fl.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: text,
		Meta: map[string]string{"type": "decoded", "decoder": "0x401000", "decoded_at": "0x401234"}}}
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: []evidence.Evidence{fl}, Done: true})
	hit := brute.C2Hit{Offset: 0x400, Length: int64(len(text)), Key: []byte{0xa1}, Kind: brute.C2URL, Text: text}
	st.Apply(CodeBatch(id, SlotDetectors, XorEvidence(st, []brute.C2Hit{hit}, id)))
	e, _ := st.Key(fl.Key)
	if e.Scanned() || len(e.Children) != 2 {
		t.Errorf("scanned %v with %d children", e.Scanned(), len(e.Children))
	}
}

func TestScanXorLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if hits := ScanXor(ctx, gen.XORC2()); hits != nil {
		t.Errorf("a cancelled scan returned %d hits", len(hits))
	}
	if hits := ScanXor(context.Background(), nil); hits != nil {
		t.Errorf("an empty buffer: %d hits", len(hits))
	}
}

// A hit whose bytes the strings slot's own scan found (FLOSS-GO's -xor
// pass) is not given a second child; the same text at another place is.
func TestXorEvidenceBesideFloggXor(t *testing.T) {
	id := evidence.BufferID{3}
	st := session.NewStore(id, 1<<16)
	text := gen.XORC2Text[0]
	fl := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "floss", text)
	fl.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
	fl.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "decoded",
		Meta:  map[string]string{"from": evidence.FromScan, "key": "xor 0xa1"},
		Spans: []evidence.Span{{BufferID: id, Offset: 0x400, Length: int64(len(text)), Label: "encoded under xor 0xa1" + evidence.FromData}}}}
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: []evidence.Evidence{fl}, Done: true})
	hit := brute.C2Hit{Offset: 0x400, Length: int64(len(text)), Key: []byte{0xa1}, Kind: brute.C2URL, Text: text}
	if ev := XorEvidence(st, []brute.C2Hit{hit}, id); len(ev) != 0 {
		t.Errorf("the same bytes twice: %+v", ev)
	}
	hit.Offset = 0x800
	ev := XorEvidence(st, []brute.C2Hit{hit}, id)
	if len(ev) != 1 || len(ev[0].Children) != 1 || ev[0].Meta != nil {
		t.Fatalf("another place: %+v", ev)
	}
	st.Apply(CodeBatch(id, SlotDetectors, ev))
	if e, _ := st.Key(fl.Key); !e.Scanned() || len(e.Children) != 2 {
		t.Errorf("scanned %v, %d children", e.Scanned(), len(e.Children))
	}
}
