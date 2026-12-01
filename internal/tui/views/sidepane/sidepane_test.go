package sidepane

import "testing"

// TestSplit: the detail takes what it needs up to its share, the list
// the rest; a short list gives its rows back; a list with nothing to
// show is one line; a pane too short has no list.
func TestSplit(t *testing.T) {
	for _, c := range []struct {
		name                 string
		h, detail, list      int
		focus                Part
		wantDetail, wantList int
	}{
		{"both long, keys in the list", 40, 100, 100, List, 16, 24},
		{"both long, keys in the detail", 40, 100, 100, Detail, 24, 16},
		{"a short detail", 40, 6, 100, List, 6, 34},
		{"a short list gives rows back", 40, 100, 9, List, 31, 9},
		{"nothing to list", 40, 100, 1, Detail, 39, 1},
		{"nothing to list, a short detail", 40, 5, 1, Detail, 39, 1},
		{"no list", 40, 100, 0, Detail, 40, 0},
		{"a short pane keeps a list", 12, 100, 100, Detail, 7, 5},
		{"too short for two parts", 3, 100, 100, Detail, 3, 0},
	} {
		d, l := split(c.h, c.detail, c.list, c.focus)
		if d != c.wantDetail || l != c.wantList || d+l != c.h {
			t.Errorf("%s: split(%d, %d, %d) = %d + %d, want %d + %d", c.name, c.h, c.detail, c.list, d, l, c.wantDetail, c.wantList)
		}
	}
}

// TestDivide: a list with samples gives a row to the divider over it; a
// list that is one line of words, or no list, has none.
func TestDivide(t *testing.T) {
	for n, want := range map[int][2]int{0: {0, 0}, 1: {0, 1}, listMin - 1: {0, listMin - 1}, listMin: {1, listMin - 1}, 24: {1, 23}} {
		if d, l := divide(n); d != want[0] || l != want[1] {
			t.Errorf("divide(%d) = %d + %d, want %d + %d", n, d, l, want[0], want[1])
		}
	}
}
