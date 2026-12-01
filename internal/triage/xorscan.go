package triage

import (
	"context"
	"fmt"
	"slices"

	"staticbench/internal/buffer"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/derive/brute"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// XOR-encoded addresses as evidence: the IPv4
// addresses, domain names and URLs brute.ScanC2 finds in a file under an
// XOR key are strings of type decoded, from the source xorscan. The scan
// runs only on a file that is opened (a tab's carve job, staticbench
// triage and evidence); nothing of it goes to the corpus index, which
// holds no strings.

const (
	// SourceXorScan is the source of the scan's strings and of the child
	// that says where each one is.
	SourceXorScan = "xorscan"
	// XorScanMax: a larger buffer is not scanned (the carve job's cap on
	// its whole-file XOR scan).
	XorScanMax = 64 << 20
)

// scannedAt reports whether e has a scan's child over the bytes of h
// already.
func scannedAt(e *session.Entry, h brute.C2Hit) bool {
	for i := range e.Children {
		c := &e.Children[i]
		if c.Meta["from"] != evidence.FromScan {
			continue
		}
		for _, sp := range c.Spans {
			if sp.Offset == h.Offset && sp.Length == h.Length {
				return true
			}
		}
	}
	return false
}

// ScanXor is the scan of data, or nothing: for a buffer over XorScanMax,
// a mapping that faults, or a scan ctx ended (what it found by then is
// not half a list worth showing as the whole).
func ScanXor(ctx context.Context, data []byte) []brute.C2Hit {
	hits, _ := ScanXorFacts(ctx, data)
	return hits
}

// ScanXorFacts is ScanXor, and how the scan ended for the ledger: not
// run on a buffer over XorScanMax, failed on a fault or an error, else
// done with its hits.
func ScanXorFacts(ctx context.Context, data []byte) ([]brute.C2Hit, XorFacts) {
	if len(data) > XorScanMax {
		return nil, XorFacts{Done: true, TooLarge: true}
	}
	var hits []brute.C2Hit
	var err error
	if gerr := buffer.Guard(func() { hits, err = brute.ScanC2(ctx, data) }); gerr != nil {
		return nil, XorFacts{Done: true, Err: gerr}
	}
	if err != nil {
		return nil, XorFacts{Done: true, Err: err}
	}
	return hits, XorFacts{Done: true, Hits: len(hits)}
}

// XorEvidence is hits as string Evidence for store st: the strings
// engine's key (ASCII), and a child for each key the text is under, with
// a span over every place: Value decoded, Meta from evidence.FromScan,
// the key as the detector writes one ("xor 0x5a") and ioc, the hit's
// kind. A text the store does not have gets Meta type decoded; one it
// has keeps its type and gains the child, so a string FLOSS decoded
// stays FLOSS's and the Inspector lists both. A hit whose bytes a scan
// of the strings slot found already (FLOSS-GO's -xor pass) is left out:
// the row is there. It reads the store, so it
// runs once the strings slot and the stack strings have settled.
func XorEvidence(st *session.Store, hits []brute.C2Hit, id evidence.BufferID) []evidence.Evidence {
	var out []evidence.Evidence
	at := map[string]int{}
	for _, h := range hits {
		k := evidence.StringValueKey(evidence.EncASCII, h.Text)
		key := k.String()
		have, known := st.Key(key)
		if known && scannedAt(have, h) {
			continue // the strings slot's own scan has it (FLOSS-GO's -xor)
		}
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			e := evidence.New(k, SourceXorScan, h.Text)
			if !known {
				e.Meta = map[string]string{"type": "decoded", "encoding": evidence.EncASCII}
			}
			out = append(out, e)
		}
		under := fmt.Sprintf("%s %#02x", stackstr.KeyXOR, h.Key[0])
		if len(h.Key) > 1 {
			under = fmt.Sprintf("%s %#x", stackstr.KeyXOR, h.Key)
		}
		sp := evidence.Span{BufferID: id, Offset: h.Offset, Length: h.Length, Label: h.Kind + " under " + under + evidence.FromData}
		e := &out[i]
		c := slices.IndexFunc(e.Children, func(c evidence.Evidence) bool { return c.Meta["key"] == under })
		if c < 0 {
			e.Children = append(e.Children, evidence.Evidence{
				Kind: evidence.KindString, Source: SourceXorScan, Value: "decoded",
				Meta:  map[string]string{"from": evidence.FromScan, "key": under, "ioc": h.Kind},
				Spans: []evidence.Span{sp},
			})
			continue
		}
		e.Children[c].Spans = append(e.Children[c].Spans, sp)
	}
	return out
}
