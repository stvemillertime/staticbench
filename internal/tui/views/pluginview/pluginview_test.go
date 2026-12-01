package pluginview

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/plugin"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestRoles: every role a plugin may name has a theme role here, and
// nothing else does.
func TestRoles(t *testing.T) {
	names := plugin.ViewRoles()
	if len(names) != len(roles) {
		t.Errorf("%d names, %d roles", len(names), len(roles))
	}
	for _, n := range names {
		if _, ok := roles[n]; !ok {
			t.Errorf("the role %q has no theme role", n)
		}
	}
}

func off(n int64) *int64 { return &n }

func grid(rows int) *plugin.Grid {
	g := &plugin.Grid{}
	g.Rows = append(g.Rows, []plugin.Cell{{Text: "OFFSET", Role: "title"}, {Text: "  [a] [b]", Role: "text"}})
	g.Regions = append(g.Regions,
		plugin.Region{Row: 0, Col: 12, Width: 3, ID: "b"},
		plugin.Region{Row: 0, Col: 8, Width: 3, Action: &plugin.Action{Type: plugin.ActSelect, Offset: off(4), Length: 8}})
	for i := 1; i < rows; i++ {
		g.Rows = append(g.Rows, []plugin.Cell{{Text: "0x0010", Role: "button"}, {Text: "  bytes", Role: "string"}})
		g.Regions = append(g.Regions, plugin.Region{Row: i, Col: 0, Width: 6, Action: &plugin.Action{Type: plugin.ActJump, Offset: off(int64(i) * 16), Length: 4}})
	}
	return g
}

func lines(v *View, w, h int, focused bool) []string {
	out := strings.Split(v.Render(views.Context{W: w, H: h, Focused: focused, Tokens: theme.Resolve(theme.MonoTheme())}), "\n")
	for i := range out {
		out[i] = ansi.Strip(out[i])
	}
	return out
}

// TestView: the view draws the grid it holds under its own line, only
// the rows that fit; the cursor walks the rows and a row's regions; a
// point is a region, a row or the button; and a new grid, an error and
// the asking are drawn without the view asking anybody.
func TestView(t *testing.T) {
	st := State{Ver: 1}
	v := New("Entropy", "my-view", "0.1.0", func() State { return st })
	if got := lines(v, 60, 10, true); got[0] != "plugin my-view 0.1.0  [draw again]" || got[1] != "  not drawn yet" {
		t.Errorf("before the first grid: %q", got)
	}
	st = State{Ver: 2, Asking: true}
	if got := lines(v, 60, 10, true); got[0] != "plugin my-view 0.1.0  [draw again]  asking…" || got[1] != "  asking the plugin for its rows…" {
		t.Errorf("asking: %q", got)
	}
	st = State{Ver: 3, Grid: grid(40)}
	got := lines(v, 60, 10, true)
	if len(got) != 10 || got[0] != "plugin my-view 0.1.0  [draw again]  40 rows" || got[1] != "▸ OFFSET  [a] [b]" || got[2] != "  0x0010  bytes" {
		t.Errorf("the grid: %q", got)
	}
	if w, h, ok := v.Size(); !ok || w != 58 || h != 9 {
		t.Errorf("size %d %d", w, h)
	}
	if v.Name() != "Entropy" || v.Plugin() != "my-view" || v.GlossScopes()[0] != "plugin.my-view" || v.GlossScopes()[1] != Scope {
		t.Errorf("names %v", v.GlossScopes())
	}

	// The cursor: rows, and the regions of a row from the left.
	if r, ok := v.CursorRegion(); !ok || r.Action == nil || r.Action.Type != plugin.ActSelect {
		t.Errorf("the first region of row 0: %+v", r)
	}
	if o, n, ok := v.CursorSpan(); !ok || o != 4 || n != 8 {
		t.Errorf("span %d %d %v", o, n, ok)
	}
	v.Move(1, 0)
	if r, _ := v.CursorRegion(); r.ID != "b" {
		t.Errorf("l: %+v", r)
	}
	if _, _, ok := v.CursorSpan(); ok {
		t.Error("a region with an id has no span")
	}
	v.Move(5, 0)
	if r, _ := v.CursorRegion(); r.ID != "b" {
		t.Errorf("past the last: %+v", r)
	}
	if got := v.Where(); got != "Entropy row 1/40 · Enter asks the plugin (b)" {
		t.Errorf("where %q", got)
	}
	v.Move(0, 3)
	if r, _ := v.CursorRegion(); v.Cursor() != 3 || r.Action == nil || *r.Action.Offset != 48 {
		t.Errorf("row 3: %+v", r)
	}
	if got := v.Where(); got != "Entropy row 4/40 · Enter jumps to 0x30+4" {
		t.Errorf("where %q", got)
	}
	v.Bottom()
	if got := lines(v, 60, 10, true); v.Cursor() != 39 || !strings.HasPrefix(got[9], "▸ 0x0010") {
		t.Errorf("bottom: %d %q", v.Cursor(), got)
	}
	if top, vis, total := v.ScrollPos(); top != 31 || vis != 9 || total != 40 {
		t.Errorf("scroll %d %d %d", top, vis, total)
	}
	v.Top()
	lines(v, 60, 10, true)

	// Points.
	for _, tc := range []struct {
		p    views.Point
		want views.Zone
	}{
		{views.Point{X: 23, Y: 0}, views.ZonePluginRedraw},
		{views.Point{X: 3, Y: 0}, views.ZoneNone},
		{views.Point{X: 10, Y: 1}, views.ZonePlugin}, // [a]
		{views.Point{X: 14, Y: 1}, views.ZonePlugin}, // [b]
		{views.Point{X: 13, Y: 1}, views.ZoneData},   // the blank between
		{views.Point{X: 3, Y: 2}, views.ZonePlugin},  // an offset
		{views.Point{X: 0, Y: 2}, views.ZoneData},    // the gutter
		{views.Point{X: 20, Y: 2}, views.ZoneData},
	} {
		if got := v.Hit(tc.p); got != tc.want {
			t.Errorf("hit %+v: %d, want %d", tc.p, got, tc.want)
		}
	}
	if r, ok := v.RegionAt(views.Point{X: 14, Y: 1}); !ok || r.ID != "b" {
		t.Errorf("region at [b]: %+v", r)
	}
	if o, n, ok := v.SpanAt(views.Point{X: 3, Y: 4}); !ok || o != 48 || n != 4 {
		t.Errorf("span at: %d %d %v", o, n, ok)
	}
	if !v.MoveTo(views.Point{X: 20, Y: 5}) || v.Cursor() != 4 || v.MoveTo(views.Point{X: 0, Y: 0}) {
		t.Errorf("move to: cursor %d", v.Cursor())
	}
	if v.ObjectAt(views.Point{X: 0, Y: 2}) != views.ObjPlugin || v.Cursor() != 1 {
		t.Error("a right-click takes the cursor")
	}

	// An error keeps the rows; a narrow panel cuts them.
	st = State{Ver: 4, Grid: st.Grid, Err: "plugin my-view did not answer view.render within 5s and was stopped"}
	got = lines(v, 40, 10, false)
	if got[0] != "plugin my-view 0.1.0  [draw again]" || got[1] != "plugin my-view did not answer" || got[2] != "view.render within 5s and was stopped" || !strings.HasPrefix(got[3], "  OFFSET") {
		t.Errorf("an error: %q", got)
	}
	if v.Hit(views.Point{X: 3, Y: 4}) != views.ZonePlugin { // the rows moved down with the sentence
		t.Error("the rows under an error are not hit where they are drawn")
	}
	st = State{Ver: 5, Grid: st.Grid}
	if got := lines(v, 12, 10, true); ansi.StringWidth(got[2]) > 12 || got[2] != "▸ 0x0010  by" {
		t.Errorf("narrow: %q", got)
	}
	st = State{Ver: 6, Grid: &plugin.Grid{}}
	if got := lines(v, 60, 10, true); got[1] != "  no rows" {
		t.Errorf("an empty grid: %q", got)
	}
}

// TestCursorRegion: the cursor's region is drawn in the cursor's role,
// cut out of the cell it lies in.
func TestCursorRegion(t *testing.T) {
	st := State{Ver: 1, Grid: grid(3)}
	v := New("V", "v", "1", func() State { return st })
	tk := theme.Resolve(theme.Mocha())
	open, _ := tk.SGR(theme.Cursor)
	row := strings.Split(v.Render(views.Context{W: 40, H: 6, Focused: true, Tokens: tk}), "\n")[1]
	i := strings.LastIndex(row, open)
	if i < 0 || !strings.HasPrefix(ansi.Strip(row[i:]), "[a]") {
		t.Errorf("the cursor's region is not drawn in the cursor role: %q", row)
	}
	if strings.Count(row, open) != 2 { // the mark and the region
		t.Errorf("%d runs in the cursor role: %q", strings.Count(row, open), row)
	}
}
