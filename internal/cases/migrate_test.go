package cases

import (
	"errors"
	"strings"
	"testing"
)

// v1Case is a case as version 1 wrote it: a triage flag, a "both" flag
// and a detection flag, a mark, and the finder's cluster rows.
func v1Case(extra string) string {
	return `{
  "format": "staticbench.case/1",
  "sample": "` + sample.String() + `",
  "created": "2026-11-11T12:00:00Z",
  "modified": "2026-11-11T12:00:00Z",` + extra + `
  "flags": [
    {"id": "F-0001", "purpose": "triage", "key": "yara:prod/SB_Loader", "note": "a note", "severity": "high",
     "created": "2026-11-11T12:00:00Z", "modified": "2026-11-11T12:00:00Z"},
    {"id": "F-0002", "purpose": "both", "key": "string:ab", "note": "kept", "severity": "info",
     "created": "2026-11-11T12:00:00Z", "modified": "2026-11-11T12:00:00Z"},
    {"id": "F-0003", "purpose": "detection", "span": {"buffer": "` + sample.String() + `", "offset": 64, "length": 16},
     "mask": "operands", "hood": "fn main @0x1000", "severity": "low",
     "created": "2026-11-11T12:00:00Z", "modified": "2026-11-11T12:00:00Z"},
    {"id": "F-0006", "purpose": "triage", "key": "capa:x", "severity": "info",
     "created": "2026-11-11T12:00:00Z", "modified": "2026-11-11T12:00:00Z"}
  ],
  "marks": {"a": {"view": "Hex", "cursor": 6720, "match": -1}},
  "history": {"entries": [{"view": "Hex", "cursor": 0, "match": -1}], "at": 0},
  "cluster": {
    "members": [{"sha256": "` + sample.String() + `", "size": 10}],
    "rows": [{"flag": "F-0001", "of": 3, "cover": 2}, {"flag": "F-0002", "of": 3, "cover": 3}]
  }
}`
}

// TestMigrateV1: a version 1 case is upgraded on load. The cart's items
// (purpose detection or both) stay as they were; triage flags and marks
// are dropped; no ID is ever given out again; a cluster row whose flag is
// gone goes with it.
func TestMigrateV1(t *testing.T) {
	c, err := Decode([]byte(v1Case(`
  "next_flag": "F-0009",`)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Format != "staticbench.case/2" {
		t.Errorf("format %q", c.Format)
	}
	if len(c.Items) != 2 || c.Items[0].ID != 2 || c.Items[1].ID != 3 {
		t.Fatalf("kept %+v, want F-0002 and F-0003", c.Items)
	}
	if f := c.Items[0]; f.Key != "string:ab" || f.Note != "kept" {
		t.Errorf("F-0002 %+v", f)
	}
	if f := c.Items[1]; f.Span == nil || f.Span.Offset != 64 || f.Span.Length != 16 || f.Mask != "operands" || f.Hood != "fn main @0x1000" {
		t.Errorf("F-0003 %+v", f)
	}
	if c.NextItem != 9 {
		t.Errorf("next_flag %v, want F-0009 as the file had it", c.NextItem)
	}
	if c.Cluster == nil || len(c.Cluster.Members) != 1 || len(c.Cluster.Rows) != 1 || c.Cluster.Rows[0].Item != 2 {
		t.Errorf("cluster %+v", c.Cluster)
	}
	if len(c.History.Entries) != 1 {
		t.Errorf("history %+v", c.History)
	}
	b, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"items": [`, `"next_item": "F-0009"`, `"item": "F-0002"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the saved case has no %s:\n%s", want, b)
		}
	}
	for _, gone := range []string{"marks", "purpose", "severity", "triage", "a note", `"flags"`, `"next_flag"`, `"flag"`, `"created": "2026-11-11T12:00:00Z",` + "\n      "} {
		if strings.Contains(string(b), gone) {
			t.Errorf("the saved case still has %q:\n%s", gone, b)
		}
	}
	if !strings.HasPrefix(string(b), "{\n  \"format\": \"staticbench.case/2\"") {
		t.Errorf("saved as:\n%s", b)
	}
	// What is saved reads back the same.
	c2, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := Encode(c2); string(b2) != string(b) {
		t.Errorf("the upgraded case does not round-trip:\n%s\n---\n%s", b, b2)
	}
}

// TestMigrateV1IDs: an ID a dropped flag had is not given out again, also
// when the file's next_flag is missing or too low.
func TestMigrateV1IDs(t *testing.T) {
	for name, extra := range map[string]string{"missing": "", "low": `
  "next_flag": "F-0002",`} {
		c, err := Decode([]byte(v1Case(extra)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.NextItem != 7 {
			t.Errorf("%s: next_flag %v, want F-0007 (F-0006 was a triage flag)", name, c.NextItem)
		}
	}
}

// TestMigrateV1Rejects: a version 1 file that was damaged is still
// refused (and so never overwritten), not quietly emptied.
func TestMigrateV1Rejects(t *testing.T) {
	head := `{"format":"staticbench.case/1","sample":"` + sample.String() + `",`
	for name, s := range map[string]string{
		"no purpose":    head + `"flags":[{"id":"F-0001","severity":"info"}]}`,
		"bad purpose":   head + `"flags":[{"id":"F-0001","purpose":"keep"}]}`,
		"dup id":        head + `"flags":[{"id":"F-0001","purpose":"triage"},{"id":"F-0001","purpose":"both"}]}`,
		"bad id":        head + `"flags":[{"id":"F-1","purpose":"both"}]}`,
		"flags no list": head + `"flags":{"id":"F-0001"}}`,
	} {
		if _, err := Decode([]byte(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Decode([]byte(`{"format":"staticbench.case/3"}`)); !errors.Is(err, ErrNewer) {
		t.Errorf("a version 3 case: %v", err)
	}
}
