package verdict

import "testing"

func TestCompactCount(t *testing.T) {
	for n, want := range map[uint32]string{0: "0", 412: "412", 9999: "9999", 10000: "10k", 999999: "999k", 1000000: "1M"} {
		if got := compactCount(n); got != want {
			t.Errorf("compactCount(%d) = %q, want %q", n, got, want)
		}
	}
}
