package status

import "testing"

// TestGridColumn: in a table's rows (Row.Grid) the cursor goes down a
// column. A row with no link in the column gives it the nearest one, and
// the next row that has the column gets the cursor back in it. A sideways
// move or SelectAct sets a new column.
func TestGridColumn(t *testing.T) {
	cell := func(act string) []Seg {
		if act == "" {
			return []Seg{{Text: "         –"}}
		}
		return []Seg{{Text: "       "}, {Text: "123", Act: act}}
	}
	row := func(id string, acts ...string) Row {
		r := Row{ID: id, Grid: true, Segs: []Seg{{Text: "    label "}}}
		for _, a := range acts {
			r.Segs = append(r.Segs, cell(a)...)
		}
		return r
	}
	rows := []Row{
		row("a", "a0", "a1", "a2"),
		row("b", "b0", "", "b2"),
		row("c", "", "c1", "c2"),
		row("d", "d0", "d1", ""),
		{ID: "plain", Segs: []Seg{{Text: "  "}, {Text: "x", Act: "p0"}, {Text: " "}, {Text: "y", Act: "p1"}}},
	}
	v := New(func() State { return State{Ver: 1, Rows: rows} })
	walk := func(start string, want ...string) {
		t.Helper()
		if !v.SelectAct(start) {
			t.Fatalf("no link %s", start)
		}
		for i, w := range want {
			v.Move(0, 1)
			if got := v.CursorAct(); got != w {
				t.Errorf("from %s, %d down: on %s, want %s", start, i+1, got, w)
			}
		}
	}
	walk("a0", "b0", "c1", "d0", "p0") // the first column, past c's hole
	walk("a1", "b0", "c1", "d1", "p1") // the middle one, past b's hole: left of two as near
	walk("a2", "b2", "c2", "d1", "p1") // the last, to the nearest on d; a plain row keeps the link's number
	// Up again, and a sideways move takes the column with it.
	v.SelectAct("d1")
	v.Move(0, -1)
	v.Move(1, 0)
	if got := v.CursorAct(); got != "c2" {
		t.Fatalf("right of c1: %s", got)
	}
	v.Move(0, -1)
	v.Move(0, -1)
	if got := v.CursorAct(); got != "a2" {
		t.Errorf("up the last column: on %s", got)
	}
}
