package views

import (
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// TestOSWords: the split's words, and a folder name's hidden characters
// written as escapes.
func TestOSWords(t *testing.T) {
	split := []evidence.OSCount{{OS: "w11-vm", Files: 3785}, {OS: "", Files: 1}}
	tot := []evidence.OSCount{{OS: "w11-vm", Files: 147188}, {OS: "linux", Files: 9}, {OS: "", Files: 1}}
	if got, want := OSLine(split, tot), "w11-vm 3,785/147,188 · (top) 1/1"; got != want {
		t.Errorf("OSLine = %q, want %q", got, want)
	}
	if got := OSLine(split, nil); got != "w11-vm 3,785 · (top) 1" {
		t.Errorf("OSLine without totals = %q", got)
	}
	if got := OSNone(split, tot); len(got) != 1 || got[0] != "linux" {
		t.Errorf("OSNone = %v", got)
	}
	if got := OSLabel("evil\u202e\x1b[2J"); strings.ContainsAny(got, "\u202e\x1b") || !strings.Contains(got, `\u202e`) {
		t.Errorf("OSLabel kept hidden characters: %q", got)
	}
}
