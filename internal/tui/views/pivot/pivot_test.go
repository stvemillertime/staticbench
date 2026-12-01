package pivot

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/index/pivotrow"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

var mono = theme.Resolve(theme.MonoTheme())

func listOf(n int, pinned bool) *View {
	res := pivotrow.Result{Key: "yara:prod/R", Total: n}
	for i := range n {
		res.Rows = append(res.Rows, pivotrow.Row{SHA256: evidence.BufferID{byte(i + 1)}, Size: 2048,
			Built: int64(1_700_000_000 + i*86_400), Mal: i%2 == 0, Good: i%2 == 1, Corpora: []string{"c"}})
	}
	picked := map[evidence.BufferID]bool{}
	v := New(func() Result { return Result{Key: "yara:prod/R", Res: res, Picked: picked, Pinned: pinned} },
		func() Self { return Self{} })
	v.SetPick(func(id evidence.BufferID, on bool) { picked[id] = on })
	return v
}

func draw(v *View, w, h int) []string {
	return strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: h, Focused: true, Tokens: mono})), "\n")
}

// TestNarrowList: in a panel too narrow for the
// build time beside the hash, a sample has two rows, the time whole on
// the second; the head is the chip and the counts, then the key. Both
// rows of a sample are that sample for the cursor, a click and a drag.
func TestNarrowList(t *testing.T) {
	v := listOf(4, false)
	if got := v.Need(24); got != headerRows+4*2 {
		t.Errorf("Need(24) = %d, want the head and two rows a sample", got)
	}
	lines := draw(v, 24, 20)
	want := []string{
		"[pin] 2 mal / 2 good",
		" pivot from: yara:prod/R", // 24 cells: the words still fit
		"     sha256    pol",
		"▸[ ] 0400…0000 good",
		" 2023-11-17 22:13:20 UTC", // newest first
		" [ ] 0300…0000 mal",
		" 2023-11-16 22:13:20 UTC",
	}
	for i, w := range want {
		if i >= len(lines) || strings.TrimRight(lines[i], " ") != w {
			t.Fatalf("line %d: %q, want %q\n%s", i, lines[min(i, len(lines)-1)], w, strings.Join(lines, "\n"))
		}
	}
	for _, l := range lines {
		if ansi.StringWidth(l) > 24 {
			t.Errorf("%q is wider than the panel", l)
		}
	}
	// Either row of the second sample is the second sample.
	for _, y := range []int{headerRows + 2, headerRows + 3} {
		if i, ok := v.RangeRow(views.Point{X: 8, Y: y}); !ok || i != 1 {
			t.Errorf("row %d of the view is sample %d (%v), want 1", y, i, ok)
		}
		if id, ok := v.SampleAt(views.Point{X: 8, Y: y}); !ok || id != (evidence.BufferID{3}) {
			t.Errorf("row %d of the view: sample %v (%v)", y, id, ok)
		}
	}
	if v.CursorIndex() != 2 {
		t.Errorf("the cursor's screen row is %d, want 2", v.CursorIndex())
	}
	if _, ok := v.RangeRow(views.Point{X: 8, Y: headerRows - 1}); ok {
		t.Error("the column titles are a sample row")
	}
	// The chip is the head's first cells, and nothing else is.
	if !v.PinAt(views.Point{X: 0, Y: 0}) || !v.PinAt(views.Point{X: 4, Y: 0}) || v.PinAt(views.Point{X: 5, Y: 0}) || v.PinAt(views.Point{X: 0, Y: 1}) {
		t.Error("the pin chip's cells")
	}
	if v.Hit(views.Point{X: 1, Y: 0}) != views.ZonePin || v.Hit(views.Point{X: 8, Y: headerRows - 1}) != views.ZoneSort {
		t.Error("the head's zones")
	}
	// A short panel draws whole samples only.
	if lines := draw(v, 24, headerRows+3); len(lines) != headerRows+2 {
		t.Errorf("%d lines in a panel with room for one sample and a row", len(lines))
	}
}

// TestWideList: with room, a sample is one row with every column, the
// counts share the head's first line with the split chips, and the key
// has its words.
func TestWideList(t *testing.T) {
	v := listOf(4, true)
	if got := v.Need(66); got != headerRows+4 {
		t.Errorf("Need(66) = %d", got)
	}
	lines := draw(v, 66, 20)
	for i, w := range []string{
		"[pinned] 2 mal / 2 good",
		" pivot from: yara:prod/R",
		"     sha256    pol  built▾",
		"▸[ ] 0400…0000 good 2023-11-17 22:13:20 UTC 2 KB",
	} {
		if !strings.HasPrefix(lines[i], w) {
			t.Fatalf("line %d: %q, want it to start %q", i, lines[i], w)
		}
	}
	if !strings.HasSuffix(strings.TrimRight(lines[0], " "), "[all 4] [mal 2] [good 2]") {
		t.Errorf("the split chips: %q", lines[0])
	}
	if s, ok := v.SplitAt(views.Point{X: 66 - 3, Y: 0}); !ok || s != SplitGood {
		t.Errorf("a click on the good chip: %v %v", s, ok)
	}
}

// TestNothingToList: with no key the view is one line that says why.
func TestNothingToList(t *testing.T) {
	v := New(func() Result { return Result{Empty: "pivot: strings are not indexed"} }, func() Self { return Self{} })
	if v.Need(24) != 1 {
		t.Errorf("Need = %d", v.Need(24))
	}
	if lines := draw(v, 24, 1); len(lines) != 1 || lines[0] != "pivot: strings are not …" {
		t.Errorf("%q", lines)
	}
	if v.PinAt(views.Point{}) || v.Hit(views.Point{X: 8, Y: 0}) == views.ZoneSort {
		t.Error("an empty view has a chip or a sort row")
	}
}
