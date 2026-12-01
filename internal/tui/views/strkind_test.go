package views

import (
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
)

// The kind column says what staticbench could show of a string FLOSS
// called a stack string: stack when its build is
// known, copied when its plain text is in the data the function reads
// (file text: not built, so the goodware filter may hide it), stack?
// when nothing was found.
func TestRowKindOfCopiedStrings(t *testing.T) {
	floss := evidence.Evidence{Source: "floss", Value: "stack", Meta: map[string]string{"type": "stack", "function": "0x1000", "pc": "0x1040"},
		Spans: []evidence.Span{{Offset: 64, Length: 1}}}
	kid := func(value string, spans ...evidence.Span) evidence.Evidence {
		return evidence.Evidence{Source: "stackstr", Value: value, Meta: map[string]string{"function": "0x1000"}, Spans: spans}
	}
	static := evidence.Evidence{Source: "floss", Value: "static", Spans: []evidence.Span{{Offset: 900, Length: 16}}}
	for _, tc := range []struct {
		name, enc string
		kids      []evidence.Evidence
		want      string
		built     bool
		role      theme.Role
	}{
		{"FLOSS alone", evidence.EncASCII, []evidence.Evidence{floss}, KindStack, true, theme.KindStack},
		{"built", evidence.EncASCII, []evidence.Evidence{floss, kid("stack", evidence.Span{Offset: 10, Length: 24})}, KindStack, true, theme.KindStack},
		{"copied", "utf-16be", []evidence.Evidence{floss, kid(evidence.Copied, evidence.Span{Offset: 900, Length: 14})}, KindCopied, false, theme.Text},
		{"copied, and a string of the file", evidence.EncUTF16LE, []evidence.Evidence{floss, kid(evidence.Copied, evidence.Span{Offset: 900, Length: 16}), static}, KindWide, false, theme.KindWide},
		{"unplaced", evidence.EncASCII, []evidence.Evidence{floss, kid(evidence.Unplaced)}, KindStack + "?", true, theme.KindStack},
		{"copied in one function, built in another", evidence.EncASCII, []evidence.Evidence{floss, kid(evidence.Copied, evidence.Span{Offset: 900, Length: 14}),
			{Source: "floss", Value: "stack", Meta: map[string]string{"type": "stack", "function": "0x2000", "pc": "0x2040"}}}, KindStack, true, theme.KindStack},
	} {
		e := &session.Entry{Evidence: evidence.Evidence{Kind: evidence.KindString, Value: "text", Meta: map[string]string{"type": "stack", "encoding": tc.enc}, Children: tc.kids}}
		if got := RowKind(e); got != tc.want {
			t.Errorf("%s: kind %q, want %q", tc.name, got, tc.want)
		}
		if got := e.Found().Built(); got != tc.built {
			t.Errorf("%s: built %v, want %v", tc.name, got, tc.built)
		}
		if got := StrKindRole(RowKind(e)); got != tc.role {
			t.Errorf("%s: role %v, want %v", tc.name, got, tc.role)
		}
	}
	// A copied string's encoding is the file's: FLOSS's utf-16be is wide.
	e := &session.Entry{Evidence: evidence.Evidence{Meta: map[string]string{"encoding": "utf-16be"}}}
	if got := EncodingKind(e); got != KindWide {
		t.Errorf("utf-16be is %q, want wide", got)
	}
}
