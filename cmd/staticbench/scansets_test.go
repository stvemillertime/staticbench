package main

import (
	"slices"
	"testing"
)

// TestScanSets: a file that is opened is scanned with prod and nothing
// else: no drafts, no folder beside it.
func TestScanSets(t *testing.T) {
	if got := scanSets(); !slices.Equal(got, []string{"prod"}) {
		t.Errorf("scanSets = %v", got)
	}
}
