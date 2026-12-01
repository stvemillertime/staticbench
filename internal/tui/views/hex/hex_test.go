package hex

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

var mono = theme.Resolve(theme.MonoTheme())

func render(v *View, w, h int) []string {
	return strings.Split(ansi.Strip(v.Render(views.Context{W: w, H: h, Tokens: mono})), "\n")
}

func TestLayoutWidths(t *testing.T) {
	data := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	for _, tc := range []struct{ w, per int }{{200, 16}, {75, 16}, {74, 8}, {42, 8}, {41, 4}, {10, 4}} {
		v := New(data)
		lines := render(v, tc.w, 6)
		if v.per != tc.per {
			t.Errorf("width %d: %d bytes per row, want %d", tc.w, v.per, tc.per)
		}
		if got := ansi.StringWidth(lines[1]); tc.w >= v.rowWidth(v.per) && got != v.rowWidth(v.per) {
			t.Errorf("width %d: row is %d cells, want %d: %q", tc.w, got, v.rowWidth(v.per), lines[1])
		}
	}
	lines := render(New(data), 75, 4)
	want := []string{
		"offset   00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  ascii",
		"00000000 30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  0123456789abcdef",
		"00000010 67 68 69 6a 6b 6c 6d 6e  6f 70 71 72 73 74 75 76  ghijklmnopqrstuv",
		"00000020 77 78 79 7a                                       wxyz",
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d:\n got %q\nwant %q", i, lines[i], want[i])
		}
	}
}

func TestEmptyAndTiny(t *testing.T) {
	v := New(nil)
	if got := render(v, 42, 5); got[0] != "(empty file)" {
		t.Errorf("empty: %q", got)
	}
	v.Move(1, 1)
	v.Page(2)
	v.Bottom()
	v.ToggleSelect()
	v.Scroll(3)
	if _, _, ok := v.CursorSpan(); ok || v.Selecting() || v.Show(0, 1) || v.Where() != "empty" {
		t.Error("empty view should have no cursor span, selection or seek target")
	}
	one := New([]byte{0x41})
	one.Bottom()
	one.Move(5, 0)
	if one.Cursor() != 0 || render(one, 42, 3)[1] != "00000000 41                       A" {
		t.Errorf("one byte: cursor %d %q", one.Cursor(), render(one, 42, 3)[1])
	}
}

func TestHitAndMoveTo(t *testing.T) {
	v := New(make([]byte, 20))
	render(v, 42, 5) // 8 per row, header + 3 rows
	for _, tc := range []struct {
		p    views.Point
		zone views.Zone
		off  int
	}{
		{views.Point{X: 0, Y: 0}, views.ZoneNone, 0}, // header
		{views.Point{X: 3, Y: 2}, views.ZoneAddress, 8},
		{views.Point{X: 9, Y: 1}, views.ZoneData, 0},  // first hex digit
		{views.Point{X: 11, Y: 1}, views.ZoneData, 0}, // the gap after it
		{views.Point{X: 12, Y: 1}, views.ZoneData, 1},
		{views.Point{X: 32, Y: 2}, views.ZoneData, 15},
		{views.Point{X: 33, Y: 2}, views.ZoneNone, 0}, // between hex and ascii
		{views.Point{X: 34, Y: 2}, views.ZoneData, 8},
		{views.Point{X: 41, Y: 2}, views.ZoneData, 15},
		{views.Point{X: 12, Y: 3}, views.ZoneData, 17},
		{views.Point{X: 30, Y: 3}, views.ZoneNone, 0}, // past EOF on the last row
		{views.Point{X: 39, Y: 3}, views.ZoneNone, 0},
		{views.Point{X: 9, Y: 4}, views.ZoneNone, 0}, // below the data
		{views.Point{X: -1, Y: 1}, views.ZoneNone, 0},
	} {
		off, z := v.byteAt(tc.p)
		if z != tc.zone || z != views.ZoneNone && off != tc.off {
			t.Errorf("%+v: zone %d off %d, want %d %d", tc.p, z, off, tc.zone, tc.off)
		}
	}
}

func TestShowAndResize(t *testing.T) {
	v := New(make([]byte, 4096))
	render(v, 42, 10) // 9 data rows
	if !v.Show(0x800, 10) {
		t.Fatal("show failed")
	}
	if lo, hi, ok := v.Selection(); !ok || lo != 0x800 || hi != 0x809 || v.Cursor() != 0x800 {
		t.Errorf("selection %#x..%#x", lo, hi)
	}
	if row := (v.Cursor() - v.TopOffset()) / v.per; row != 3 {
		t.Errorf("target on screen row %d, want 3 (a third down)", row)
	}
	if v.Show(4096, 1) || v.Show(-1, 1) {
		t.Error("out-of-range show accepted")
	}
	// Widening to 16 per row keeps the cursor visible and the top aligned.
	render(v, 80, 10)
	if v.per != 16 || v.TopOffset()%16 != 0 || v.Cursor() < v.TopOffset() || v.Cursor() >= v.TopOffset()+9*16 {
		t.Errorf("after resize: per %d top %#x cursor %#x", v.per, v.TopOffset(), v.Cursor())
	}
}

// Any sequence of operations keeps the cursor in range, the top aligned and
// the cursor on screen.
func TestNavigationInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for _, size := range []int{1, 7, 8, 9, 100, 1000} {
		v := New(make([]byte, size))
		w, h := 42, 6
		for range 2000 {
			switch rng.IntN(10) {
			case 0:
				v.Move(rng.IntN(5)-2, rng.IntN(5)-2)
			case 1:
				v.Page(rng.IntN(5) - 2)
			case 2:
				v.Scroll(rng.IntN(9) - 4)
			case 3:
				v.Top()
			case 4:
				v.Bottom()
			case 5:
				v.ToggleSelect()
			case 6:
				v.Extend(rng.IntN(3)-1, rng.IntN(3)-1)
			case 7:
				v.MoveTo(views.Point{X: rng.IntN(50), Y: rng.IntN(8)})
			case 8:
				v.Show(int64(rng.IntN(size+3)), int64(rng.IntN(20)))
			case 9:
				w, h = 10+rng.IntN(100), 2+rng.IntN(20)
			}
			render(v, w, h)
			if v.cur < 0 || v.cur >= size || v.top%v.per != 0 || v.cur < v.top || v.cur >= v.top+v.rows*v.per {
				t.Fatalf("size %d: cur %d top %d per %d rows %d", size, v.cur, v.top, v.per, v.rows)
			}
		}
	}
}
