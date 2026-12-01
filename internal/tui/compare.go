package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	diffview "staticbench/internal/tui/views/diff"
	"staticbench/internal/tui/views/pivot"
)

// The COMPARE group: Common
// and Diff are the two Analysis views that set this file beside others
// of the corpus. They read one selection of samples (finderState), which
// is picked in the pivot list of the Inspector pane, so they stand
// together at the end of the strip, after a heavier separator and a dim
// "compare", and each has the same first row: the compare bar, which
// starts with the list they are fed from. They are still two of the
// Analysis page's eight permanent views.

// compareNames are the group's views, in strip order.
var compareNames = []string{"Common", "Diff"}

// compareLabel is the dim word that starts the group in a strip with
// room for it.
const compareLabel = "compare"

// comparePivot is the compare bar's first word: the pivot list.
const comparePivot = "Pivot"

// isCompare reports whether view i of p is one of the group: one of the
// panel's own views (a plugin's tab of the same name is not).
func isCompare(p *Panel, i int) bool {
	return p != nil && i >= 0 && i < p.Base && i < len(p.Views) && slices.Contains(compareNames, p.Views[i].Name())
}

// compareStart is the place in sh (Panel.shown) of the group's first
// view, or -1: the tab the heavier separator stands before.
func compareStart(p *Panel, sh []int) int {
	for n, i := range sh {
		if isCompare(p, i) {
			return n
		}
	}
	return -1
}

// hasCompareBar reports whether panel id draws the compare bar: the
// center panel on the Analysis page, one of the four views showing, and
// room for the row and the view's own.
func (a *App) hasCompareBar(id layout.ID) bool {
	p := a.panels[id]
	if id != PanelCenter || p == nil || p.onPage() || !isCompare(p, p.Active) {
		return false
	}
	r, ok := a.layout.Rect(id)
	return ok && r.H >= 7
}

// compareRow is the panel row of the compare bar: the last one above
// the view's content and its search row.
func (a *App) compareRow(id layout.ID) int {
	if a.hasSearchBar(id) {
		return a.bodyTop(id) - 2
	}
	return a.bodyTop(id) - 1
}

// cmpSeg is one click target of the compare bar as last drawn: its
// columns in the panel, what it says and what it runs.
type cmpSeg struct {
	x0, x1 int
	label  string
	cmd    CommandID
	args   Args
	off    bool
	why    string
}

// compareButtons are the bar's three buttons: what the selection is
// for, and how it is emptied.
var compareButtons = []struct {
	label string
	cmd   CommandID
	args  Args
}{
	{"[common]", "finder.open", Args{}},
	{"[diff]", "diff.open", Args{}},
	{"[clear]", "marks.clear", Args{Name: "picks"}},
}

// compareLine draws the compare bar for an inner width w and records
// its click targets: "Pivot ▸ Common ▸ Diff" (Pivot gives the pivot list
// the keys; of the two views the one showing is lit), then the selection
// they read and its buttons, greyed by
// Can. A narrower panel closes the arrows up, then draws the short
// form; what still has no room is left out from the right.
func (a *App) compareLine(w int) string {
	a.cmpBar = a.cmpBar[:0]
	p := a.panels[PanelCenter]
	if p == nil {
		return ""
	}
	sh := p.shown()
	type part struct {
		text string
		role theme.Role
		seg  *cmpSeg
	}
	// tight is the narrow panel's bar: the short names the strip uses for
	// the views not showing, the buttons closed up, and no count (the
	// buttons' grey says whether anything is picked).
	build := func(arrow, gap, dot, sep string, tight bool) (parts []part, width int) {
		// The list the selection is picked in: the Inspector pane's.
		pivotLabel := comparePivot
		if tight {
			pivotLabel = "Piv"
		}
		parts = append(parts, part{text: pivotLabel, role: theme.TabInactive,
			seg: &cmpSeg{label: comparePivot, cmd: "pivot.focus", args: Args{}}})
		for _, name := range compareNames {
			at := slices.IndexFunc(sh, func(i int) bool { return isCompare(p, i) && p.Views[i].Name() == name })
			if at < 0 {
				continue
			}
			parts = append(parts, part{text: arrow, role: theme.Dim})
			label, role := name, theme.TabInactive
			if sh[at] == p.Active {
				role = theme.TabActive
			} else if s, ok := p.Views[sh[at]].(views.Shorter); ok && tight {
				label = s.Short()
			}
			parts = append(parts, part{text: label, role: role,
				seg: &cmpSeg{label: name, cmd: "view.select", args: Args{Panel: PanelCenter, View: at + 1}}})
		}
		if !tight {
			n := 0
			if t := a.sampleTab; t != nil {
				n = len(t.fnd.order)
			}
			role := theme.Text
			if n == 0 {
				role = theme.Dim
			}
			parts = append(parts, part{text: gap, role: theme.Dim}, part{text: fmt.Sprintf("%d picked", n), role: role})
		}
		for i, bt := range compareButtons {
			between := sep
			if i == 0 {
				between = dot
			}
			args := bt.args
			args.Panel = PanelCenter
			seg := &cmpSeg{label: bt.label, cmd: bt.cmd, args: args}
			role := theme.Button
			if ok, why := a.Can(bt.cmd, args); !ok {
				seg.off, seg.why, role = true, why, theme.ButtonOff
			}
			if between != "" {
				parts = append(parts, part{text: between, role: theme.Dim})
			}
			parts = append(parts, part{text: bt.label, role: role, seg: seg})
		}
		for _, pt := range parts {
			width += ansi.StringWidth(pt.text)
		}
		return parts, width
	}
	parts, width := build(" ▸ ", "   ", " · ", " ", false)
	if width > w {
		parts, width = build("▸", " ", " ", " ", false)
	}
	if width > w {
		parts, _ = build("▸", "", " ", "", true)
	}
	var b strings.Builder
	x, used := 1, 0 // the left border
	for i, pt := range parts {
		pw := ansi.StringWidth(pt.text)
		// A separator is not the row's last word: it goes with what
		// follows it.
		need := pw
		if pt.seg == nil && i+1 < len(parts) {
			need += ansi.StringWidth(parts[i+1].text)
		}
		if used+need > w {
			break
		}
		b.WriteString(a.tk.Render(pt.role, pt.text))
		if pt.seg != nil {
			pt.seg.x0, pt.seg.x1 = x, x+pw
			a.cmpBar = append(a.cmpBar, *pt.seg)
		}
		x += pw
		used += pw
	}
	return b.String()
}

// comparePress runs the bar's target at panel column x; a button that
// does not apply only says why (as a toolbar button does).
func (a *App) comparePress(x int) tea.Cmd {
	for _, s := range a.cmpBar {
		if x < s.x0 || x >= s.x1 {
			continue
		}
		if ok, why := a.Can(s.cmd, s.args); !ok {
			a.status = strings.Trim(s.label, "[]") + ": " + why
			return nil
		}
		return a.Run(s.cmd, s.args)
	}
	return nil
}

// compareTip explains the bar's target at panel column x.
func (a *App) compareTip(x int) (title, text string, ok bool) {
	for _, s := range a.cmpBar {
		if x < s.x0 || x >= s.x1 || s.cmd == "view.select" || s.cmd == "pivot.focus" {
			continue // a view's name, and the list's, are the glossary's
		}
		text := a.commandDoc(s.cmd, Args{})
		if s.cmd == "marks.clear" {
			text = "Empties the selection Common and Diff read: no sample is picked, and this sample is back in it."
		}
		if c, has := a.reg.Get(s.cmd); has && len(c.Bindings) > 0 && len(c.Bindings[0].Keys) > 0 {
			text += "  Key: " + c.Bindings[0].Keys[0] + "."
		}
		if s.off && s.why != "" {
			text += "  Not available now: " + s.why + "."
		}
		return s.label, text, true
	}
	return "", "", false
}

// CompareBar lists the compare bar's targets of the last frame, a
// greyed one with a "·" before it (tests).
func (a *App) CompareBar() []string {
	out := make([]string, len(a.cmpBar))
	for i, s := range a.cmpBar {
		out[i] = s.label
		if s.off {
			out[i] = "·" + s.label
		}
	}
	return out
}

// clearPicks empties the sample selection: nothing picked, and the open
// sample back in it. It reports how many samples were picked.
func (t *sampleTab) clearPicks() int {
	f := &t.fnd
	n := len(f.order)
	if n == 0 && !f.noSelf {
		return 0
	}
	f.picked, f.order, f.noSelf = nil, nil, false
	t.pickChanged()
	return n
}

// picksToClear reports whether marks.clear, run with args, empties the
// sample selection: the compare bar's [clear] asks for it by name, and
// g V does it in the pivot list, and on a compare view that has no
// marked rows of its own.
func (a *App) picksToClear(args Args) bool {
	t := a.sampleTab
	if t == nil || (len(t.fnd.order) == 0 && !t.fnd.noSelf) {
		return false
	}
	if args.Name == "picks" {
		return true
	}
	p := a.panels[a.target(args)]
	if p == nil {
		return false
	}
	if _, list := p.view().(*pivot.View); list {
		return true // the pivot list: where the samples are ticked
	}
	return p.ID == PanelCenter && !p.onPage() && isCompare(p, p.Active)
}

// The COMPARE group's menu items, with the checks that depend on the
// view the menu was opened on.

// canPivotMenu is the menu's Pivot: the evidence under the cursor, or
// in the Diff view the row's key.
func canPivotMenu(a *App, id layout.ID) (bool, string) {
	if p := a.panels[id]; p != nil {
		if _, ok := p.view().(*diffview.View); ok {
			return canDiffPivot(a, id)
		}
	}
	return canPivotHere(a, id)
}

// notLibEntry: anywhere but on a rule of the library, whose own menu
// pivots on the rule.
func notLibEntry(a *App, id layout.ID) bool { return !libEntryHere(a, id) }

// notDiffView: anywhere but on the Diff view, where d shows or hides the
// changed ranges (its own menu row).
func notDiffView(a *App, id layout.ID) bool {
	if p := a.panels[id]; p != nil {
		_, ok := p.view().(*diffview.View)
		return !ok
	}
	return true
}
