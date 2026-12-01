package analyze

import (
	"testing"

	"staticbench/internal/evidence"
)

// TestBuiltAt: the run carries the raw seconds behind the month-bucketed
// feature:pe.timestamp key, so the index keeps the exact build time;
// a key out of scope or a value that is no number
// carries none, and the writer falls back to the month.
func TestBuiltAt(t *testing.T) {
	key := "feature:pe.timestamp=2011-10"
	ev := []evidence.Evidence{
		{Key: "feature:pe.machine=332", Value: "332"},
		{Key: key, Value: "1318012345"},
	}
	if got := builtAt(ev, map[string]string{key: "pe"}); got != 1318012345 {
		t.Fatalf("builtAt = %d", got)
	}
	if got := builtAt(ev, map[string]string{}); got != 0 {
		t.Fatalf("builtAt out of scope = %d", got)
	}
	ev[1].Value = "2011-10"
	if got := builtAt(ev, map[string]string{key: "pe"}); got != 0 {
		t.Fatalf("builtAt of a non-number = %d", got)
	}
}
