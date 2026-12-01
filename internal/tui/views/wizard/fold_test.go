package wizard

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// TestFoldSegs: a row that fits is one row; a longer one is cut into rows
// no wider than asked, with every cell kept and each piece in its role.
func TestFoldSegs(t *testing.T) {
	short := []seg{{text: "$s1 = "}, {text: `"abc"`, role: 3}}
	if got := foldSegs(short, 40, 30); len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("short row folded: %v", got)
	}
	lit := `"` + strings.Repeat("http://203.0.113.7/gate.php?id=", 6) + `"`
	long := []seg{{text: "        $s1 = "}, {text: lit, role: 3}, {text: " ascii wide", role: 5}}
	rows := foldSegs(long, 60, 40)
	if len(rows) < 4 {
		t.Fatalf("%d rows", len(rows))
	}
	var all strings.Builder
	for i, r := range rows {
		w, limit := 0, 40
		if i == 0 {
			limit = 60
		}
		for _, s := range r {
			w += ansi.StringWidth(s.text)
			all.WriteString(s.text)
		}
		if w > limit || w == 0 {
			t.Errorf("row %d is %d wide (limit %d)", i, w, limit)
		}
	}
	if all.String() != "        $s1 = "+lit+" ascii wide" {
		t.Errorf("cells lost: %q", all.String())
	}
	if last := rows[len(rows)-1]; last[len(last)-1].role != 5 {
		t.Errorf("the modifiers lost their role: %+v", last)
	}
}
