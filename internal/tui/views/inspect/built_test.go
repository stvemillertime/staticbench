package inspect

import (
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// What the Inspector says of how a string was found:
// FLOSS's observation and the detector's reading are separate lines, a
// copy of the file's data is called one, and a string joined from data
// that is apart says so. The shapes are gallium_tool 6f690ccf…'s.
func TestHowLines(t *testing.T) {
	floss := func(typ string) evidence.Evidence {
		return evidence.Evidence{Source: "floss", Value: typ, Meta: map[string]string{"type": typ, "function": "0x140002830", "pc": "0x140002a18"},
			Spans: []evidence.Span{{Offset: 7704, Length: 1}}}
	}
	data := func(off, n int64) evidence.Span {
		return evidence.Span{Offset: off, Length: n, Label: "copied in 0x140002830" + evidence.FromData}
	}
	for _, tc := range []struct {
		name string
		kids []evidence.Evidence
		want []string // each is in some line
		not  []string
	}{
		{"a string of the file", []evidence.Evidence{{Source: "floss", Value: "static"}}, nil, []string{"by"}},
		{"joined copy", []evidence.Evidence{floss("stack"),
			{Source: "stackstr", Value: evidence.Copied, Meta: map[string]string{"function": "0x140002830", "from": "data", "of": `"\\win.com", "\\notepad.exe"`},
				Spans: []evidence.Span{data(149120, 16), data(149192, 16)}}},
			[]string{"seen by floss as stack: on the stack of 0x140002830, at 0x140002a18", "copied by stackstr: plain text in the file's data, 32 bytes, read by 0x140002830",
				"joined from 2 pieces of data that are apart", `part of "\\win.com", "\\notepad.exe"`}, []string{"built by"}},
		{"one-piece copy", []evidence.Evidence{floss("stack"),
			{Source: "stackstr", Value: evidence.Copied, Meta: map[string]string{"function": "0x140002830", "from": "data"}, Spans: []evidence.Span{data(149162, 14)}}},
			[]string{"copied by stackstr"}, []string{"joined"}},
		{"stack string", []evidence.Evidence{floss("stack"),
			{Source: "stackstr", Value: "stack", Meta: map[string]string{"function": "0x140004b70", "pc": "0x140004b9d"}, Spans: []evidence.Span{{Offset: 16285, Length: 64, Label: "stack in sub_140004b70"}}}},
			[]string{"built by stackstr: 64 bytes of instructions, in 0x140004b70", "immediate values"}, []string{"copied", "under"}},
		{"tight string", []evidence.Evidence{floss("tight"),
			{Source: "stackstr", Value: "tight", Meta: map[string]string{"function": "0x140001000", "key": "xor 0x55"}, Spans: []evidence.Span{{Offset: 1133, Length: 24, Label: "tight in 0x140001000, built xor 0x55"}}}},
			[]string{"after a tight loop ran", "built by stackstr: 24 bytes of instructions under xor 0x55, in 0x140001000", "a loop in the function takes the key off"}, []string{"copied"}},
		{"decoded", []evidence.Evidence{
			{Source: "floss", Value: "decoded", Meta: map[string]string{"address": "0x7ffef00bfe10", "address_type": "stack", "decoded_at": "0x140001694", "decoder": "0x140001000"}, Spans: []evidence.Span{{Offset: 2708, Length: 1}}},
			{Source: "stackstr", Value: "decoded", Meta: map[string]string{"decoder": "0x140001000", "decoded_at": "0x140001694", "from": "global", "key": "xor 0x66"},
				Spans: []evidence.Span{{Offset: 9896, Length: 24, Label: "decoded by 0x140001000, built xor 0x66" + evidence.FromData}}}},
			[]string{"seen by floss as decoded: in stack 0x7ffef00bfe10 after the call at 0x140001694 to 0x140001000", "encoded by stackstr: 24 bytes of data under xor 0x66, decoded in place"}, nil},
		{"an address the XOR scan found", []evidence.Evidence{
			{Source: "xorscan", Value: "decoded", Meta: map[string]string{"from": evidence.FromScan, "key": "xor 0x5a", "ioc": "url"},
				Spans: []evidence.Span{{Offset: 1024, Length: 39, Label: "url under xor 0x5a" + evidence.FromData}, {Offset: 4096, Length: 39, Label: "url under xor 0x5a" + evidence.FromData}}}},
			[]string{"encoded by xorscan: a URL, 39 bytes of data under xor 0x5a, in 2 places", "No code was seen decoding them", "for addresses under an XOR key"}, []string{"seen by", "built by", "decoded in place", "one key byte"}},
		{"FLOSS-GO's -xor pass", []evidence.Evidence{
			{Source: "floss", Value: "decoded", Meta: map[string]string{"from": evidence.FromScan, "key": "add 0x05", "score": "0.80"},
				Spans: []evidence.Span{{Offset: 2048, Length: 21, Label: "encoded under add 0x05" + evidence.FromData}}},
			{Source: "floss", Value: "decoded", Meta: map[string]string{"from": evidence.FromScan, "key": "rol 3", "function": "0x401000"}}},
			[]string{"encoded by floss: text, 21 bytes of data under add 0x05", "encoded by floss: text under rol 3, inside a stack string of 0x401000", "under one key byte"}, []string{"seen by", "0 bytes", "for addresses"}},
		{"unplaced", []evidence.Evidence{floss("stack"), {Source: "stackstr", Value: evidence.Unplaced, Meta: map[string]string{"function": "0x140002830"}}},
			[]string{"unplaced by stackstr: nothing in 0x140002830 builds it", "the emulator's word alone"}, nil},
	} {
		e := evidence.Evidence{Kind: evidence.KindString, Children: tc.kids}
		var all []string
		for _, l := range howLines(&e) {
			all = append(all, l.text)
		}
		got := strings.Join(all, "\n")
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no line has %q in\n%s", tc.name, w, got)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: a line has %q in\n%s", tc.name, w, got)
			}
		}
	}
}
