package lnk

import "testing"

// TestFileTimeText: a FILETIME is drawn to its 100 ns,
// while the value YARA-X mirrors stays whole unix seconds.
func TestFileTimeText(t *testing.T) {
	const ft = (1708012345+11644473600)*10_000_000 + 1234567
	if got := fileTimeText(ft); got != "2024-02-15 15:52:25.1234567 UTC" {
		t.Errorf("fileTimeText = %q", got)
	}
	if u, ok := unixTime(ft); !ok || u != 1708012345 {
		t.Errorf("unixTime = %d %v", u, ok)
	}
	if got := fileTimeText((1708012345 + 11644473600) * 10_000_000); got != "2024-02-15 15:52:25 UTC" {
		t.Errorf("a whole second = %q", got)
	}
}
