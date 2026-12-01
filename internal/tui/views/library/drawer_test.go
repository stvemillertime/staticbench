package library

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/publish/entry"
)

func TestDrawerHeight(t *testing.T) {
	for _, c := range []struct{ h, want, out int }{
		{13, 0, 0},  // too short for a list and a drawer
		{13, 20, 0}, // whatever was asked for
		{20, 0, 8},  // two fifths under 30 rows
		{40, 0, 20}, // half
		{40, 12, 12},
		{40, 2, DrawerMin},              // never shorter than its first rows
		{40, 100, 40 - drawerList},      // the list keeps its rows
		{14, 100, 14 - drawerList},      // the shortest panel with a drawer
		{14, DrawerMin, DrawerMin},      // fits
		{60, 30, 30},                    // a panel taller than asked
		{60, 60, 60 - drawerList},       // held
		{30, 0, 15},                     // half from 30 rows
		{29, 0, 29 * 2 / 5},             // two fifths below
		{40, -3, 20},                    // a bad value is the default
		{14, 0, 14 * 2 / 5},             // the default at 14
		{15, 11, 11},                    // exactly the room there is
		{15, 12, 15 - drawerList},       // one more than the room
		{100, 0, 50},                    // the default on a tall screen
		{100, DrawerMin - 1, DrawerMin}, // just under the shortest
	} {
		if got := drawerHeight(c.h, c.want, false); got != c.out {
			t.Errorf("drawerHeight(%d, %d) = %d, want %d", c.h, c.want, got, c.out)
		}
	}
}

// A rule in progress is what is being worked on: its drawer is taller,
// and a short view keeps one row of the list over it.
func TestDrawerHeightBody(t *testing.T) {
	for _, c := range []struct{ h, want, out int }{
		{13, 0, 12}, {6, 0, 5}, {1, 0, 0}, {14, 0, 10}, {20, 0, 16}, {40, 0, 36}, {40, 12, 12}, {40, 100, 40 - drawerList},
	} {
		if got := drawerHeight(c.h, c.want, true); got != c.out {
			t.Errorf("drawerHeight(%d, %d, body) = %d, want %d", c.h, c.want, got, c.out)
		}
	}
}

func TestSetDrawerRows(t *testing.T) {
	v := &View{}
	v.SetDrawerRows(-4)
	if v.DrawerWant() != 0 {
		t.Errorf("negative: %d", v.DrawerWant())
	}
	v.SetDrawerRows(18)
	if v.DrawerWant() != 18 {
		t.Errorf("18: %d", v.DrawerWant())
	}
}

// TestOneRuleOneRow: a rule in progress that is saved is drawn where its
// draft is listed, in place of the draft's own row, and not under IN
// PROGRESS as well. A rule not saved yet is only under IN PROGRESS.
func TestOneRuleOneRow(t *testing.T) {
	s := State{Ver: 1,
		Entries: []entry.Entry{
			{Rule: "MAL_Pub", Where: entry.Published, Version: "2", Pending: &entry.Pending{Version: "3"}},
			{Rule: "MAL_Saved", Where: entry.Draft, Version: "1"},
			{Rule: "MAL_Other", Where: entry.Draft, Version: "1"},
		},
		InProgress: []Progress{
			{Key: "a", Name: "MAL_New"},
			{Key: "b", Name: "MAL_Saved", SavedAs: "MAL_Saved"},
			{Key: "c", Name: "MAL_Pub", SavedAs: "MAL_Pub"},
			{Key: "d", Name: "MAL_Gone", SavedAs: "MAL_Gone"}, // its draft is not in the library (yet)
		}}
	v := New(func() State { return s })
	v.sync()
	var got []string
	for _, r := range v.rows {
		switch r.kind {
		case rowGroup:
			text := ""
			for _, sg := range r.segs {
				text += sg.text
			}
			got = append(got, "# "+text)
		case rowProgress:
			got = append(got, "● "+s.InProgress[r.i].Name)
		case rowEntry:
			got = append(got, "  "+s.Entries[r.i].Rule)
		}
	}
	want := []string{
		"# IN PROGRESS · 2 · not in the library until saved (S)", "● MAL_New", "● MAL_Gone",
		"# RULE SET drafts · 2", "  MAL_Other", "● MAL_Saved",
		"# RULE SET prod · 1", "  MAL_Pub", "● MAL_Pub",
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The cursor finds a saved rule's row by its key, wherever it is.
	if !v.SelectProgress("b") {
		t.Fatal("the saved rule's row is not selectable")
	}
	if k, ok := v.CursorProgress(); !ok || k != "b" {
		t.Errorf("cursor on %q", k)
	}
}
