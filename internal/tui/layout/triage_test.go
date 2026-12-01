package layout

import (
	"reflect"
	"testing"
)

// The one layout: Evidence, the center and the Inspector side by side.
func TestTriage(t *testing.T) {
	got := Solve(Triage(), Rect{0, 0, 160, 40})
	want := map[ID]Rect{Evidence: {0, 0, 28, 40}, Center: {28, 0, 106, 40}, Inspector: {134, 0, 26, 40}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("solved %v, want %v", got, want)
	}
}

// Sizes and SetSizes carry dragged borders through ui.toml; sizes that
// are another tree's change nothing.
func TestLayoutSizes(t *testing.T) {
	root := Triage()
	if got := Sizes(root); !reflect.DeepEqual(got, []float64{28, 26}) {
		t.Fatalf("sizes %v", got)
	}
	if !SetSizes(root, []float64{41, 30}) || root.Fixed != 41 || root.B.Fixed != 30 {
		t.Errorf("sizes not put on: %v", Sizes(root))
	}
	if Triage().Fixed != 28 {
		t.Error("a tree's sizes reached the next Triage()")
	}
	for _, bad := range [][]float64{{41}, {41, 30, 9}, {0.4, 30}, {41, 0.3}, {41.5, 30}, {41, 0}, {-1, 30}, {41, 1001}} {
		if SetSizes(root, bad) || !reflect.DeepEqual(Sizes(root), []float64{41, 30}) {
			t.Errorf("%v was put on: %v", bad, Sizes(root))
		}
	}
}

// A hidden panel has no cell: it is not visible, nobody's neighbour, and
// no border is where it was.
func TestHidden(t *testing.T) {
	l := New(Triage())
	area := Rect{0, 2, 120, 30}
	l.Solve(area)
	if !l.SetFolded(nil, []ID{Evidence}) || l.SetFolded(nil, []ID{Evidence}) {
		t.Fatal("SetFolded: hiding Evidence changes the layout once")
	}
	ev, _ := l.Rect(Evidence)
	c, _ := l.Rect(Center)
	in, _ := l.Rect(Inspector)
	if !ev.Empty() || c.X != 0 || c.W+in.W != 120 || in.W != 26 {
		t.Fatalf("Evidence hidden: evidence %+v center %+v inspector %+v", ev, c, in)
	}
	if vis := l.Visible(); len(vis) != 2 || vis[0] != Center || vis[1] != Inspector {
		t.Fatalf("visible: %v", vis)
	}
	if id, ok := l.Neighbor(Center, Left); ok {
		t.Fatalf("the center has a left neighbour: %s", id)
	}
	if _, ok := l.HitBorder(0, 10); ok {
		t.Fatal("a border at the hidden panel's edge")
	}
	if !l.Hidden(Evidence) || l.Folded(Evidence) || l.Hidden(Center) {
		t.Fatal("Hidden/Folded")
	}
	// Both hidden: the center is the screen. A strip is still one cell.
	l.SetFolded(nil, []ID{Evidence, Inspector})
	if c, _ = l.Rect(Center); c != area {
		t.Fatalf("both hidden: center %+v", c)
	}
	l.SetFolded([]ID{Evidence}, []ID{Inspector})
	if ev, _ = l.Rect(Evidence); ev.W != 1 || !l.Folded(Evidence) {
		t.Fatalf("folded: %+v", ev)
	}
	l.SetFolded(nil, nil)
	if ev, _ = l.Rect(Evidence); ev.W != 28 {
		t.Fatalf("opened: %+v", ev)
	}
}
