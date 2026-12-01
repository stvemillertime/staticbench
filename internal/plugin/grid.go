package plugin

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
)

// What a view plugin draws: rows of cells, each a text and a theme role, and
// regions of them that do something when the analyst clicks them or
// presses Enter on them. A plugin names roles, never colours, so its
// view is drawn in whatever theme is on. The grid is checked before it
// is kept: a role staticbench does not have, a region outside the grid
// and an action that points outside the buffer are refused with a
// sentence that names the place, and the text has its control characters
// taken out, so a plugin cannot move the terminal's cursor.

// The most a grid may hold.
const (
	// MaxGridRows is the most rows of one grid. The view scrolls over
	// them; a plugin with more to show draws the part asked for.
	MaxGridRows = 5000
	// MaxGridCells is the most cells of one row.
	MaxGridCells = 64
	// MaxGridWidth is the most characters of one row.
	MaxGridWidth = 512
	// MaxGridRegions is the most regions of one grid.
	MaxGridRegions = 20000
	// MaxRegionID is the most bytes of a region's id.
	MaxRegionID = 64
)

// Grid is a view plugin's answer to view.render.
type Grid struct {
	Rows    [][]Cell `json:"rows"`
	Regions []Region `json:"regions"`
}

// Cell is a run of text in one role. Role is one of ViewRoles; "" is
// "text".
type Cell struct {
	Text string `json:"text"`
	Role string `json:"role,omitempty"`
}

// Region is a stretch of one row that does something: Width cells from
// Col (0 is the row's first cell). It has an Action, which staticbench
// runs itself, or an ID, which is sent back to the plugin in view.event.
type Region struct {
	Row    int     `json:"row"`
	Col    int     `json:"col"`
	Width  int     `json:"width"`
	ID     string  `json:"id,omitempty"`
	Action *Action `json:"action,omitempty"`
}

// The actions of a view plugin.
const (
	ActJump       = "jump"        // show the bytes, or the evidence's first match, in the hex view
	ActSelect     = "select"      // select the bytes in the hex view, or the evidence, and stay
	ActOpenBuffer = "open-buffer" // open another buffer in a tab
)

// Action is what a region does, or what a plugin answers view.event
// with. jump and select name bytes of the view's buffer (Offset
// and Length) or evidence (Key); open-buffer names a Buffer.
type Action struct {
	Type   string `json:"type"`
	Offset *int64 `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"` // 1 when left out
	Key    string `json:"key,omitempty"`
	Buffer string `json:"buffer,omitempty"` // open-buffer: a sha256
}

// ViewRoles are the roles a cell may name, in the order docs/PLUGINS.md
// lists them. The view (internal/tui/views/pluginview) holds the theme
// role each one is.
func ViewRoles() []string {
	return []string{
		"text", "dim", "title", "button", "tag",
		"yara", "capa", "feature", "string", "region", "flag", "mark",
		"rare", "uncommon", "common", "unique", "mal", "good",
		"ok", "warning", "error", "changed",
		"code", "data", "packed", "payload", "entropy-low", "entropy-high",
		"keyword", "literal", "number", "variable", "comment",
	}
}

// GridError is why a grid, or an action, was refused.
type GridError struct{ Why string }

func (e *GridError) Error() string { return e.Why }

func gridErr(format string, args ...any) error {
	return &GridError{Why: fmt.Sprintf(format, args...)}
}

// CheckGrid checks a grid a view plugin drew for buffer id, of size
// bytes, and cleans its text in place. The error says what is wrong with
// the first thing that cannot be drawn; nothing of a refused grid is
// shown.
func CheckGrid(g *Grid, id evidence.BufferID, size int64) error {
	if len(g.Rows) > MaxGridRows {
		return gridErr("%d rows, and %d is the most", len(g.Rows), MaxGridRows)
	}
	if len(g.Regions) > MaxGridRegions {
		return gridErr("%d regions, and %d is the most", len(g.Regions), MaxGridRegions)
	}
	roles := ViewRoles()
	for r, row := range g.Rows {
		if len(row) > MaxGridCells {
			return gridErr("row %d has %d cells, and %d is the most", r, len(row), MaxGridCells)
		}
		width := 0
		for c := range row {
			cell := &row[c]
			if cell.Role = oldRole(cell.Role); cell.Role == "" {
				cell.Role = "text"
			}
			if !slices.Contains(roles, cell.Role) {
				return gridErr("row %d, cell %d: there is no role %q (the roles are %s)", r, c, clip(cell.Role, 24), strings.Join(roles, ", "))
			}
			cell.Text = cleanCell(cell.Text)
			width += utf8.RuneCountInString(cell.Text)
		}
		if width > MaxGridWidth {
			return gridErr("row %d is %d characters wide, and %d is the most", r, width, MaxGridWidth)
		}
	}
	for i := range g.Regions {
		reg := &g.Regions[i]
		switch {
		case reg.Row < 0 || reg.Row >= len(g.Rows):
			return gridErr("region %d is on row %d, and the grid has %d rows", i, reg.Row, len(g.Rows))
		case reg.Col < 0 || reg.Width < 1 || reg.Col > MaxGridWidth || reg.Width > MaxGridWidth || reg.Col+reg.Width > MaxGridWidth:
			return gridErr("region %d: col %d, width %d: a region is 1 cell or more inside its row", i, reg.Col, reg.Width)
		case len(reg.ID) > MaxRegionID:
			return gridErr("region %d: its id is longer than %d bytes", i, MaxRegionID)
		case reg.ID != "" && reg.Action != nil:
			return gridErr("region %d has an id and an action: staticbench runs an action itself, and sends an id back in view.event", i)
		case reg.ID == "" && reg.Action == nil:
			return gridErr("region %d has no action and no id, so it does nothing", i)
		}
		reg.ID = clip(reg.ID, MaxRegionID)
		if reg.Action != nil {
			if err := CheckAction(reg.Action, id, size); err != nil {
				return gridErr("region %d: %v", i, err)
			}
		}
	}
	return nil
}

// cleanCell is a cell's text without what would move the cursor: a tab
// is a blank, as every other control character is, and a bidi control or
// a character that draws nothing is a ·.
func cleanCell(s string) string {
	if len(s) > 4*MaxGridWidth {
		s = s[:4*MaxGridWidth] // cut before the walk; the width check refuses the row anyway
	}
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < ' ' || c >= 0x7f {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError:
			r = ' '
		case termsafe.Hidden(r):
			// A bidi control or a character that draws nothing: one
			// column of the grid, shown as one. An escape
			// would move the regions after it.
			r = '·'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// CheckAction checks an action for buffer id, of size bytes, and cleans
// it in place.
func CheckAction(a *Action, id evidence.BufferID, size int64) error {
	switch a.Type {
	case ActJump, ActSelect:
		switch {
		case a.Buffer != "" && a.Buffer != id.String():
			return gridErr("%s: its buffer is not the one this view is of (leave buffer out)", a.Type)
		case a.Key != "" && a.Offset != nil:
			return gridErr("%s has a key and an offset: it is one or the other", a.Type)
		case a.Key != "":
			if _, err := evidence.ParseKey(a.Key); err != nil {
				return gridErr("%s: %q is not an evidence key: %v", a.Type, clip(a.Key, 80), err)
			}
		case a.Offset == nil:
			return gridErr("%s has no offset and no key", a.Type)
		default:
			if a.Length == 0 {
				a.Length = 1
			}
			if off, n := *a.Offset, a.Length; off < 0 || n < 1 || off >= size || n > size-off {
				return gridErr("%s: offset %d, length %d is outside the buffer (%d bytes)", a.Type, off, n, size)
			}
		}
	case ActOpenBuffer:
		if _, err := evidence.ParseBufferID(a.Buffer); err != nil {
			return gridErr("open-buffer: buffer %q is not a sha256 (64 hex digits)", clip(a.Buffer, 80))
		}
		if a.Key != "" || a.Offset != nil {
			return gridErr("open-buffer takes a buffer and nothing else")
		}
	case "":
		return gridErr("an action has no type (jump, select or open-buffer)")
	default:
		return gridErr("there is no action %q (the actions are jump, select and open-buffer)", clip(a.Type, 24))
	}
	return nil
}

// Span is the bytes a jump or select action names; ok is false
// when it names evidence or a buffer.
func (a *Action) Span() (off, n int64, ok bool) {
	if a == nil || a.Offset == nil || a.Type == ActOpenBuffer {
		return 0, 0, false
	}
	return *a.Offset, max(a.Length, 1), true
}
