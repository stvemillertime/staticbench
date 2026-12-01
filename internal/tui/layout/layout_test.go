package layout

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// triage is the M0 default: evidence | (center | inspector), side panels fixed.
func triage() *Node {
	return SplitFixed(Horizontal, SideA, 28,
		Leaf("evidence", Size{16, 4}),
		SplitFixed(Horizontal, SideB, 26,
			Leaf("center", Size{30, 4}),
			Leaf("inspector", Size{16, 4})))
}

func TestSolveTriageAtMinimumAndWide(t *testing.T) {
	for _, c := range []struct {
		w            int
		ev, ctr, ins int
	}{
		{98, 28, 44, 26},   // the smallest workbench
		{160, 28, 106, 26}, // extra width goes to the center first
	} {
		rs := Solve(triage(), Rect{0, 1, c.w, 19})
		want := map[ID]Rect{
			"evidence":  {0, 1, c.ev, 19},
			"center":    {c.ev, 1, c.ctr, 19},
			"inspector": {c.ev + c.ctr, 1, c.ins, 19},
		}
		for id, r := range want {
			if rs[id] != r {
				t.Errorf("w=%d %s: %+v, want %+v", c.w, id, rs[id], r)
			}
		}
	}
}

func TestSolveRatioAndMinimums(t *testing.T) {
	a, b := Leaf("a", Size{10, 3}), Leaf("b", Size{10, 3})
	for _, c := range []struct {
		axis  Axis
		ratio float64
		total int
		wantA int
	}{
		{Horizontal, 0.3, 100, 30},
		{Vertical, 0.5, 21, 11}, // round half away from zero
		{Horizontal, 0.01, 100, 10},
		{Horizontal, 0.99, 100, 90},
		{Horizontal, 0.5, 15, 8}, // minimums don't fit: shared by minimum
		{Horizontal, 0.5, 0, 0},
	} {
		n := Split(c.axis, c.ratio, a, b)
		r := Rect{0, 0, c.total, c.total}
		rs := Solve(n, r)
		got := rs["a"].W
		other := rs["b"].W
		if c.axis == Vertical {
			got, other = rs["a"].H, rs["b"].H
		}
		if got != c.wantA || got+other != c.total {
			t.Errorf("%+v: a=%d b=%d", c, got, other)
		}
	}
	if n := Split(Horizontal, 7, a, b); n.Ratio != 1 {
		t.Errorf("ratio not clamped: %v", n.Ratio)
	}
}

// randomTree builds a random split tree with n leaves.
func randomTree(rng *rand.Rand, n int, next *int) *Node {
	if n == 1 {
		*next++
		return Leaf(ID(fmt.Sprint("p", *next)), Size{rng.IntN(12), rng.IntN(6)})
	}
	k := 1 + rng.IntN(n-1)
	axis := Axis(rng.IntN(2))
	a, b := randomTree(rng, k, next), randomTree(rng, n-k, next)
	if rng.IntN(3) == 0 {
		return SplitFixed(axis, Side(rng.IntN(2)), 1+rng.IntN(40), a, b)
	}
	return Split(axis, rng.Float64(), a, b)
}

func TestSolveTilesExactly(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 9))
	for i := range 500 {
		next := 0
		leaves := 1 + rng.IntN(8)
		root := randomTree(rng, leaves, &next)
		area := Rect{rng.IntN(5), rng.IntN(5), rng.IntN(200), rng.IntN(60)}
		rs := Solve(root, area)
		if len(rs) != leaves {
			t.Fatalf("case %d: %d rects for %d leaves", i, len(rs), leaves)
		}
		cover := map[[2]int]ID{}
		for id, r := range rs {
			if r.W < 0 || r.H < 0 {
				t.Fatalf("case %d: %s negative %+v", i, id, r)
			}
			for x := r.X; x < r.X+r.W; x++ {
				for y := r.Y; y < r.Y+r.H; y++ {
					if !area.Contains(x, y) {
						t.Fatalf("case %d: %s cell (%d,%d) outside %+v", i, id, x, y, area)
					}
					if prev, dup := cover[[2]int{x, y}]; dup {
						t.Fatalf("case %d: %s overlaps %s at (%d,%d)", i, id, prev, x, y)
					}
					cover[[2]int{x, y}] = id
				}
			}
		}
		if len(cover) != area.W*area.H {
			t.Fatalf("case %d: covered %d of %d cells", i, len(cover), area.W*area.H)
		}
	}
}

func TestHitBorderAndDrag(t *testing.T) {
	l := New(triage())
	l.Solve(Rect{0, 1, 98, 19})
	outer, inner := l.Root, l.Root.B
	for _, c := range []struct {
		x, y int
		want *Node
	}{
		{27, 5, outer}, {28, 5, outer}, // evidence's right edge, center's left edge
		{71, 10, inner}, {72, 10, inner},
		{26, 5, nil}, {50, 5, nil}, {28, 0, nil}, // inside a panel; above the area
	} {
		got, ok := l.HitBorder(c.x, c.y)
		if ok != (c.want != nil) || got != c.want {
			t.Errorf("HitBorder(%d,%d) = %p %v, want %p", c.x, c.y, got, ok, c.want)
		}
	}
	// Dragging the fixed evidence border sets its width, clamped by the
	// center's minimum.
	l.SetSplit(outer, 40)
	if r, _ := l.Rect("evidence"); r.W != 40 || outer.Fixed != 40 {
		t.Errorf("evidence %+v fixed %d", r, outer.Fixed)
	}
	l.SetSplit(outer, 95)
	if r, _ := l.Rect("evidence"); r.W != 98-46 {
		t.Errorf("over-drag: evidence %+v", r)
	}
	// The inner split fixes side B: dragging its border resizes the inspector.
	l.SetSplit(outer, 28)
	l.SetSplit(inner, 40)
	if r, _ := l.Rect("inspector"); r.W != 70-40 || inner.Fixed != 30 {
		t.Errorf("inspector %+v fixed %d", r, inner.Fixed)
	}
}

func TestGrow(t *testing.T) {
	l := New(triage())
	l.Solve(Rect{0, 0, 98, 20})
	if !l.Grow("evidence", Horizontal, 4) {
		t.Fatal("grow evidence")
	}
	if r, _ := l.Rect("evidence"); r.W != 32 {
		t.Errorf("evidence %+v", r)
	}
	// The inspector is side B of its split: growing it moves the boundary left.
	l.Grow("inspector", Horizontal, 3)
	if r, _ := l.Rect("inspector"); r.W != 29 {
		t.Errorf("inspector %+v", r)
	}
	if l.Grow("center", Vertical, 2) {
		t.Error("vertical grow with no vertical split succeeded")
	}
	ratio := New(Split(Vertical, 0.5, Leaf("top", Size{}), Leaf("bottom", Size{})))
	ratio.Solve(Rect{0, 0, 10, 20})
	ratio.Grow("bottom", Vertical, 4)
	if r, _ := ratio.Rect("bottom"); r.H != 14 {
		t.Errorf("bottom %+v", r)
	}
}

func TestNeighbor(t *testing.T) {
	// a | (b / c) | d, with b over c.
	root := Split(Horizontal, 0.25,
		Leaf("a", Size{}),
		Split(Horizontal, 0.66,
			Split(Vertical, 0.5, Leaf("b", Size{}), Leaf("c", Size{})),
			Leaf("d", Size{})))
	l := New(root)
	l.Solve(Rect{0, 0, 100, 40})
	for _, c := range []struct {
		from ID
		d    Direction
		want ID
	}{
		{"a", Right, "b"}, // b and c overlap a equally; the top-most wins
		{"b", Left, "a"}, {"c", Left, "a"},
		{"b", Down, "c"}, {"c", Up, "b"},
		{"b", Right, "d"}, {"c", Right, "d"},
		{"d", Left, "b"},
		{"a", Left, ""}, {"a", Up, ""}, {"d", Right, ""}, {"c", Down, ""},
	} {
		got, ok := l.Neighbor(c.from, c.d)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("Neighbor(%s, %d) = %q, want %q", c.from, c.d, got, c.want)
		}
	}
}

func TestZoom(t *testing.T) {
	l := New(triage())
	area := Rect{0, 1, 98, 19}
	l.Solve(area)
	if !l.Zoom("center") || l.Zoomed() != "center" {
		t.Fatal("zoom center")
	}
	l.Solve(area)
	if r, _ := l.Rect("center"); r != area {
		t.Errorf("zoomed center %+v", r)
	}
	if _, ok := l.Rect("evidence"); ok {
		t.Error("evidence visible while zoomed")
	}
	if _, ok := l.Neighbor("center", Left); ok {
		t.Error("neighbour while zoomed")
	}
	if _, ok := l.HitBorder(27, 5); ok {
		t.Error("border hit while zoomed")
	}
	if l.Zoom("center") || l.Zoomed() != "" {
		t.Error("second zoom did not restore")
	}
	if r, _ := l.Rect("evidence"); r.W != 28 {
		t.Errorf("restored evidence %+v", r)
	}
	if l.Zoom("nope") {
		t.Error("zoomed an unknown panel")
	}
	if got := l.Panels(); fmt.Sprint(got) != "[evidence center inspector]" {
		t.Errorf("Panels() = %v", got)
	}
}
