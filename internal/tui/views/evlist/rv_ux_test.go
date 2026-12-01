package evlist

import (
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
)

// TestRVUX014KeysCutWhereTheyDiffer: rows of one section that share a
// prefix stay told apart when the panel is narrow (every
// FEATURES row of a 26-column panel read "sb.pe.sections.m…").
func TestRVUX014KeysCutWhereTheyDiffer(t *testing.T) {
	feat := func(path, value string) *session.Entry {
		k := "feature:" + path + "=" + value
		return &session.Entry{Evidence: evidence.Evidence{Key: k, Kind: evidence.KindFeature, Value: value}}
	}
	for _, pair := range [][2]*session.Entry{
		{feat("sb.pe.sections.md5", "6cb1aa"), feat("sb.pe.sections.sha256", "6cb1aa")},
		{feat("pe.imports", "kernel32.dll!Sleep"), feat("pe.imports", "kernel32.dll!VirtualAlloc")},
		{feat("pe.linker_version.major", "14"), feat("pe.linker_version.minor", "0")},
	} {
		a, b := cutLabel(pair[0], labelWith(termsafe.Line, pair[0]), 13, false), cutLabel(pair[1], labelWith(termsafe.Line, pair[1]), 13, false)
		if a == b {
			t.Errorf("%s and %s both read %q", pair[0].Key, pair[1].Key, a)
		}
		if labelWith(termsafe.Line, pair[0])[:3] == "sb." {
			t.Errorf("%s: the section's sb.pe. prefix is drawn", pair[0].Key)
		}
	}
}
