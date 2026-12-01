package plugin

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// TestCheckGrid: a view plugin's grid is drawn only if every role is one
// staticbench has, every region lies in the grid and has an action or an
// id, and every action names bytes of the buffer, evidence, or a buffer
// by its sha256; text for the screen has no control characters; and the
// refusal names the place.
func TestCheckGrid(t *testing.T) {
	id := evidence.BufferID(sha256.Sum256([]byte("buffer")))
	check := func(js string) (*Grid, error) {
		t.Helper()
		var g Grid
		if err := json.Unmarshal([]byte(js), &g); err != nil {
			t.Fatalf("%s: %v", js, err)
		}
		return &g, CheckGrid(&g, id, 100)
	}
	g, err := check(`{"rows":[
		[{"text":"OFFSET","role":"title"},{"text":"  what\u001b[2J\tit is"}],
		[{"text":"0x10","role":"button"},{"text":" MZ","role":"string"}]],
	 "regions":[
		{"row":1,"col":0,"width":4,"action":{"type":"jump","offset":16,"length":2}},
		{"row":1,"col":5,"width":2,"action":{"type":"select","offset":99}},
		{"row":1,"col":5,"width":2,"action":{"type":"select","key":"feature:pe.is_dll=1"}},
		{"row":0,"col":0,"width":6,"action":{"type":"open-buffer","buffer":"` + id.String() + `"}},
		{"row":0,"col":8,"width":4,"id":"sort"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if g.Rows[0][1].Text != "  what [2J it is" || g.Rows[0][1].Role != "text" {
		t.Errorf("cell %+v", g.Rows[0][1])
	}
	if a := g.Regions[1].Action; a.Length != 1 {
		t.Errorf("a length left out is 1: %+v", a)
	}
	if off, n, ok := g.Regions[0].Action.Span(); !ok || off != 16 || n != 2 {
		t.Errorf("span %d %d %v", off, n, ok)
	}
	if _, _, ok := g.Regions[2].Action.Span(); ok {
		t.Error("an action on a key has no span")
	}
	if g, err := check(`{}`); err != nil || len(g.Rows) != 0 {
		t.Errorf("an empty grid: %v", err)
	}

	row := `"rows":[[{"text":"x"}]]`
	for _, tc := range []struct{ js, want string }{
		{`{"rows":[[{"text":"x","role":"blue"}]]}`, `row 0, cell 0: there is no role "blue" (the roles are text, dim, title`},
		{`{"rows":[[{"text":"` + strings.Repeat("x", MaxGridWidth+1) + `"}]]}`, "row 0 is 513 characters wide"},
		{`{` + row + `,"regions":[{"row":1,"col":0,"width":1,"id":"a"}]}`, "region 0 is on row 1, and the grid has 1 rows"},
		{`{` + row + `,"regions":[{"row":0,"col":-1,"width":1,"id":"a"}]}`, "a region is 1 cell or more inside its row"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":0,"id":"a"}]}`, "a region is 1 cell or more"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1}]}`, "region 0 has no action and no id"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"id":"a","action":{"type":"jump","offset":0}}]}`, "has an id and an action"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":100}}]}`, "region 0: jump: offset 100, length 1 is outside the buffer (100 bytes)"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"select","offset":90,"length":11}}]}`, "outside the buffer"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":-1}}]}`, "outside the buffer"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":5,"length":-2}}]}`, "outside the buffer"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump"}}]}`, "jump has no offset and no key"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":1,"key":"feature:pe.is_dll=1"}}]}`, "it is one or the other"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"select","key":"nonsense"}}]}`, `"nonsense" is not an evidence key`},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"flag","offset":1,"note":"x"}}]}`, `there is no action "flag"`}, // flags are gone: the usual message
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":1,"buffer":"` + strings.Repeat("0", 64) + `"}}]}`, "its buffer is not the one this view is of"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"open-buffer","buffer":"abc"}}]}`, `buffer "abc" is not a sha256`},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"open-buffer","buffer":"` + id.String() + `","offset":1}}]}`, "open-buffer takes a buffer and nothing else"},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{"type":"run"}}]}`, `there is no action "run"`},
		{`{` + row + `,"regions":[{"row":0,"col":0,"width":1,"action":{}}]}`, "an action has no type"},
	} {
		if _, err := check(tc.js); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%.90s:\n got %v\nwant %s", tc.js, err, tc.want)
		}
	}
	many := Grid{Rows: make([][]Cell, MaxGridRows+1)}
	if err := CheckGrid(&many, id, 100); err == nil || !strings.Contains(err.Error(), "5001 rows, and 5000 is the most") {
		t.Errorf("rows: %v", err)
	}
	cells := Grid{Rows: [][]Cell{make([]Cell, MaxGridCells+1)}}
	if err := CheckGrid(&cells, id, 100); err == nil || !strings.Contains(err.Error(), "row 0 has 65 cells") {
		t.Errorf("cells: %v", err)
	}
}

// FuzzCheckGrid: whatever a plugin sends, a grid that is kept has only
// known roles, clean text, regions inside it and actions inside the
// buffer.
func FuzzCheckGrid(f *testing.F) {
	f.Add(`{"rows":[[{"text":"a","role":"title"}]],"regions":[{"row":0,"col":0,"width":1,"action":{"type":"jump","offset":1,"length":2}}]}`, int64(10))
	f.Add(`{"rows":[[{"text":"\u001b[2J"}]],"regions":[{"row":0,"col":0,"width":1,"id":"x"}]}`, int64(0))
	f.Add(`{"rows":[[]],"regions":[{"row":0,"col":511,"width":2,"action":{"type":"flag","key":"feature:pe.a=1"}}]}`, int64(5))
	f.Fuzz(func(t *testing.T, js string, size int64) {
		var g Grid
		if json.Unmarshal([]byte(js), &g) != nil {
			return
		}
		var id evidence.BufferID
		if CheckGrid(&g, id, size) != nil {
			return
		}
		roles := ViewRoles()
		for _, row := range g.Rows {
			for _, c := range row {
				ok := false
				for _, r := range roles {
					ok = ok || r == c.Role
				}
				if !ok {
					t.Fatalf("kept role %q", c.Role)
				}
				for _, r := range c.Text {
					if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
						t.Fatalf("kept a control character in %q", c.Text)
					}
				}
			}
		}
		for _, r := range g.Regions {
			if r.Row < 0 || r.Row >= len(g.Rows) || r.Col < 0 || r.Width < 1 || (r.ID == "") == (r.Action == nil) {
				t.Fatalf("kept region %+v", r)
			}
			if off, n, ok := r.Action.Span(); ok && (off < 0 || n < 1 || off+n > size || off+n < off) {
				t.Fatalf("kept span %d+%d in %d bytes", off, n, size)
			}
		}
	})
}

// TestParseView: [view] and [[glossary]] are a view's, a title is short,
// a view follows the selection, the evidence or nothing, and a glossary
// entry has a term and a text.
func TestParseView(t *testing.T) {
	base := "name = \"v\"\nversion = \"1\"\nkind = \"view\"\nruntime = \"exec\"\nentry = \"run\"\napi = \"1\"\n"
	m, err := Parse("v", []byte(base+"[view]\ntitle = \"Entropy\"\nfollows = [\"selection\"]\n[[glossary]]\nterm = \"H\"\ntext = \"Shannon entropy, 0 to 8.\"\n[[glossary]]\nterm = \"▮\"\ntext = \"One sixteenth of the file.\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.TabTitle() != "Entropy" || !m.View.FollowsSelection() || m.View.FollowsEvidence() || len(m.Glossary) != 2 || m.Glossary[1].Term != "▮" {
		t.Errorf("%+v", m)
	}
	if m, err := Parse("v", []byte(base)); err != nil || m.TabTitle() != "v" {
		t.Errorf("no [view]: %v", err)
	}
	engine := strings.Replace(base, `"view"`, `"engine"`, 1)
	for _, tc := range []struct{ text, want string }{
		{base + "[view]\ntitle = \"a title that is far too long\"\n", "a tab's title is 16 characters at most"},
		{base + "[view]\ntitle = \" x\"\n", "a tab's title is"},
		{base + "[view]\nfollows = [\"clock\"]\n", `a view follows "selection", "evidence", both or nothing`},
		{base + "[view]\ncolour = \"red\"\n", "unknown key view.colour"},
		{base + "[[glossary]]\nterm = \"\"\ntext = \"x\"\n", "a term is the word or mark as the view draws it"},
		{base + "[[glossary]]\nterm = \"H\"\n", `the glossary entry "H" has no text`},
		{base + "[[glossary]]\nterm = \"H\"\ntext = \"a\"\n[[glossary]]\nterm = \"H\"\ntext = \"b\"\n", `the glossary entry "H" is there twice`},
		{base + "[[glossary]]\nterm = \"H\"\ntext = \"a\\nb\"\n", "control character"},
		{engine + "[view]\ntitle = \"x\"\n", "[view] is for view plugins, and this is a engine"},
		{engine + "[[glossary]]\nterm = \"H\"\ntext = \"a\"\n", "[[glossary]] is for view plugins"},
	} {
		if _, err := Parse("v", []byte(tc.text)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v\nwant %s", err, tc.want)
		}
	}
}

// TestOldGridRoleIsText: a plugin from when samples had families may still
// name the role "fam". Its grid is drawn, that cell as plain text.
func TestOldGridRoleIsText(t *testing.T) {
	g := Grid{Rows: [][]Cell{{{Text: "3", Role: "fam"}, {Text: "9", Role: "mal"}}}}
	if err := CheckGrid(&g, evidence.BufferID{}, 100); err != nil {
		t.Fatal(err)
	}
	if g.Rows[0][0].Role != "text" || g.Rows[0][1].Role != "mal" {
		t.Errorf("roles: %+v", g.Rows[0])
	}
	if slices.Contains(ViewRoles(), "fam") {
		t.Error("fam is still a role")
	}
}
