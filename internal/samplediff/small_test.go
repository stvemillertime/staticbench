package samplediff

import "testing"

// A change of at most four bytes that keeps its length is small: an
// operand that moved. Any other is not.
func TestSmallOps(t *testing.T) {
	ops := []Op{
		{ALen: 4, BLen: 4}, {ALen: 1, BLen: 1}, // operands
		{ALen: 5, BLen: 5},   // a longer run
		{ALen: 0, BLen: 4},   // an insertion
		{ALen: 4, BLen: 0},   // a deletion
		{ALen: 2, BLen: 3},   // resized
		{ALen: 24, BLen: 24}, // rewritten code
	}
	for i, want := range []bool{true, true, false, false, false, false, false} {
		if got := ops[i].Small(); got != want {
			t.Errorf("op %d (%d → %d bytes): small %v, want %v", i, ops[i].ALen, ops[i].BLen, got, want)
		}
	}
	if small, larger := Mix(ops); small != 2 || larger != 5 {
		t.Errorf("Mix = %d small, %d larger", small, larger)
	}
	if small, larger := Mix(nil); small != 0 || larger != 0 {
		t.Errorf("Mix(nil) = %d, %d", small, larger)
	}
}
