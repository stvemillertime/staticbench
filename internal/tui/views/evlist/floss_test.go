package evlist

import (
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

// The typed filter's tag:, section: and structure: words ask for FLOSS's
// words for a string.
func TestFilterFLOSSTerms(t *testing.T) {
	e := &session.Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncASCII, "RegOpenKeyExA"), "strx", "RegOpenKeyExA")}
	e.Children = append(e.Children,
		evidence.Evidence{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: map[string]string{"tags": "#common #winapi", "section": ".idata", "structure": "import table"}},
		evidence.Evidence{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: map[string]string{"section": "Authenticode digital signature"}})
	plain := &session.Entry{Evidence: evidence.New(evidence.StringValueKey(evidence.EncASCII, "tag:winapi"), "strx", "tag:winapi")}
	for _, c := range []struct {
		f          string
		want, none bool
	}{
		{"tag:winapi", true, false},
		{"TAG:#WinAPI", true, false},
		{"tag:capa", false, false},
		{"section:.idata", true, false},
		{"section:authenticode-digital", true, false},
		{"section:.text", false, false},
		{"structure:import", true, false},
		{"structure:import_table regopen", true, false},
		{"structure:export", false, false},
		{"regopen tag:common", true, false},
		{"tag:", false, false}, // not a term: the word itself
	} {
		if got := matchFilter(e, c.f); got != c.want {
			t.Errorf("%q = %v", c.f, got)
		}
		if got := matchFilter(plain, c.f); got != c.none && c.f != "tag:" {
			t.Errorf("%q on an untagged string = %v", c.f, got)
		}
	}
}
