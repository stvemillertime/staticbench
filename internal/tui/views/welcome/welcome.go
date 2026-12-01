// Package welcome is the center of an empty workbench: the
// first steps of a new home, each a row that a click or Enter runs, and
// a step that is done is dropped.
package welcome

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Step is one first step: what to do, and the key that does it.
type Step struct {
	Text string // "add a corpus: a folder of malware or goodware"
	Key  string // "," — drawn beside it; "" for a step done in a shell
	Act  string // what Enter or a click does (the App's); "" says Text on the status line
}

// Notice is one thing the app could not set up as it started: what it
// is about and why. Both may hold a path or an error's text.
type Notice struct {
	What, Why string
}

// View is a Hex-named stand-in that lists the steps.
type View struct {
	name  string
	note  string
	steps []Step
	notes []Notice
	cur   int
	h     int
	// rowStep is, for each row as last drawn, the step it is a row of
	// (-1: none): a step wraps over as many rows as its text needs.
	rowStep []int
}

// New is a view named name (its strip label) showing note, then steps.
func New(name, note string) *View { return &View{name: name, note: note} }

// SetSteps replaces the steps; the cursor stays on its row when it can.
func (v *View) SetSteps(s []Step) {
	v.steps = s
	v.cur = min(v.cur, max(len(s)-1, 0))
}

// SetNotices replaces the startup warnings listed under the steps.
func (v *View) SetNotices(n []Notice) { v.notes = n }

// Steps are the steps listed.
func (v *View) Steps() []Step { return v.steps }

func (v *View) Name() string { return v.name }

// Works says the first thing a new analyst needs to know: nothing here
// has to be done first.
const Works = "staticbench works with no corpus: open any file. A corpus adds the counts of how many malware and goodware files share each piece of evidence."

// wrap is s in rows of at most w columns, broken at spaces.
func wrap(s string, w int) []string {
	return strings.Split(ansi.Wrap(s, max(w, 1), ""), "\n")
}

// Render draws the note, Works, the steps and the notices, each wrapped
// to the width: a step's or a notice's end is where the command or the
// path is, so it is never cut. rowStep keeps the step each row is of.
func (v *View) Render(c views.Context) string {
	if c.H <= 0 || c.W <= 0 {
		return ""
	}
	v.h = c.H
	tk := c.Tokens
	var lines []string
	v.rowStep = v.rowStep[:0]
	add := func(step int, line string) {
		lines = append(lines, line)
		v.rowStep = append(v.rowStep, step)
	}
	add(-1, tk.Render(theme.Dim, ansi.Truncate(v.note, c.W, "…")))
	for _, l := range wrap(Works, c.W) {
		add(-1, tk.Render(theme.Text, l))
	}
	if len(v.notes) > 0 {
		// What start-up could not do: stderr is behind this screen. The
		// same rows are the Status page's startup group once a file is open.
		add(-1, "")
		add(-1, tk.Render(theme.Title, ansi.Truncate("STARTUP · the app runs without these", c.W, "…")))
		for _, n := range v.notes {
			for j, l := range wrap(termsafe.Line(n.What+": "+n.Why), c.W-2) {
				mark := "  "
				if j == 0 {
					mark = "! "
				}
				add(-1, tk.Render(theme.LintWarning, mark)+tk.Render(theme.Text, l))
			}
		}
	}
	if len(v.steps) > 0 {
		add(-1, "")
		add(-1, tk.Render(theme.Title, ansi.Truncate("FIRST STEPS · a click or Enter does it", c.W, "…")))
		for i, s := range v.steps {
			mark := "  "
			role := theme.Text
			if i == v.cur {
				mark = "▸ "
				if c.Focused {
					role = theme.Cursor
				} else {
					role = theme.Selection
				}
			}
			key := ""
			if s.Key != "" {
				key = "[" + s.Key + "]"
			}
			for j, l := range wrap(s.Text, c.W-ansi.StringWidth(key)-4) {
				text, k := "  "+l, ""
				if j == 0 {
					text, k = mark+l, key
				}
				pad := strings.Repeat(" ", max(c.W-ansi.StringWidth(text)-ansi.StringWidth(k), 0))
				row := tk.Render(role, text+pad)
				if k != "" {
					row += tk.Render(theme.Button, k)
				}
				add(i, row)
			}
		}
	}
	// A panel too short for it all shows the rows down to the cursor's
	// step: the notices are above the steps, so they are cut last.
	if len(lines) > c.H {
		top := 0
		for y, st := range v.rowStep {
			if st == v.cur && y >= c.H {
				top = y - c.H + 1
			}
		}
		lines, v.rowStep = lines[top:top+c.H], v.rowStep[top:top+c.H]
	}
	return strings.Join(lines, "\n")
}

// stepOn is the step drawn on row y, when there is one.
func (v *View) stepOn(y int) (int, bool) {
	if y < 0 || y >= len(v.rowStep) || v.rowStep[y] < 0 || v.rowStep[y] >= len(v.steps) {
		return 0, false
	}
	return v.rowStep[y], true
}

// StepAt is the step on row p.Y, when there is one.
func (v *View) StepAt(p views.Point) (Step, bool) {
	i, ok := v.stepOn(p.Y)
	if !ok {
		return Step{}, false
	}
	return v.steps[i], true
}

// Cursor is the step under the cursor.
func (v *View) Cursor() (Step, bool) {
	if v.cur < 0 || v.cur >= len(v.steps) {
		return Step{}, false
	}
	return v.steps[v.cur], true
}

// Navigator.
func (v *View) Scroll(rows int) { v.Move(0, rows) }
func (v *View) Page(halves int) { v.Move(0, halves) }
func (v *View) Top()            { v.cur = 0 }
func (v *View) Bottom()         { v.cur = max(len(v.steps)-1, 0) }
func (v *View) Move(_, dy int) {
	v.cur = min(max(v.cur+dy, 0), max(len(v.steps)-1, 0))
}

func (v *View) MoveTo(p views.Point) bool {
	i, ok := v.stepOn(p.Y)
	if !ok {
		return false
	}
	v.cur = i
	return true
}

func (v *View) Hit(p views.Point) views.Zone {
	if _, ok := v.StepAt(p); ok {
		return views.ZoneWelcome
	}
	return views.ZoneNone
}
