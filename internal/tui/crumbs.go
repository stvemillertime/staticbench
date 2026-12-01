package tui

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// Breadcrumbs: the first row
// inside the center panel shows where the tab is, as a trail from the
// sample down to the cursor: "3f9a… › SB_Loader › $s1 › 0x1a40" with
// evidence selected, "3f9a… › .text › 0x1a40" without. Each crumb is a
// jump back to that level: the sample's start, the evidence's first
// match, the current match, the section's start, the cursor recentred.
// A click on a crumb, "g u" (the crumb above the cursor) and the palette
// run crumb.jump, which records the jump in the history like any other.

// crumbKind says what a crumb jumps to.
type crumbKind uint8

const (
	crumbSample crumbKind = iota
	crumbEvidence
	crumbMatch
	crumbSection
	crumbOffset
)

// crumb is one breadcrumb: its label, its target, and its columns in the
// last frame (relative to the panel).
type crumb struct {
	kind   crumbKind
	label  string
	key    string // crumbEvidence
	match  int    // crumbMatch
	off, n int64  // crumbSection, crumbOffset
	x0, x1 int
}

// crumbLabel caps one crumb's width.
const crumbLabel = 24

// hasCrumbs reports whether panel id draws a breadcrumb row: the center
// panel with a sample, on the Analysis page, when it has room for the row
// and two more. The trail is the sample's position (its section, its
// offset), so the other pages (Cart, Wizard, Library, Settings) do not
// draw it: their first row is their own.
func (a *App) hasCrumbs(id layout.ID) bool {
	if id != PanelCenter || a.buf == nil || a.panels[id].onPage() {
		return false
	}
	r, ok := a.layout.Rect(id)
	return ok && r.H >= 6
}

// bodyTop is the first panel row of panel id's view content: below the
// top border, and below the breadcrumbs, the compare bar (compare.go) and
// the search row (searchbar.go) in the center panel.
func (a *App) bodyTop(id layout.ID) int {
	top := 1
	if a.hasCrumbs(id) {
		top++
	}
	if a.hasCompareBar(id) {
		top++
	}
	if a.hasSearchBar(id) {
		top++
	}
	return top
}

// trail builds the active tab's breadcrumbs (labels and targets only).
func (a *App) trail() []crumb {
	if a.buf == nil {
		return nil
	}
	out := []crumb{{kind: crumbSample, label: "hashing…"}}
	if !a.provisional {
		out[0].label = a.buf.ID.String()[:4] + "…"
		if t := a.sampleTab; t != nil {
			if name := ownName(t); name != "" {
				out[0].label = a.tk.Esc(cutLeft(name, crumbNameW)) // the file, not its hash
			}
		}
	}
	if e := a.selEntry(); e != nil {
		out = append(out, crumb{kind: crumbEvidence, label: a.tk.Esc(evidenceCrumb(e)), key: e.Key})
		if ms := a.selMatches(); a.sel.match >= 0 && a.sel.match < len(ms) {
			m := ms[a.sel.match]
			lbl := m.Label
			if lbl == "" {
				lbl = "match " + strconv.Itoa(a.sel.match+1)
			}
			out = append(out, crumb{kind: crumbMatch, label: a.tk.Esc(lbl), match: a.sel.match})
		}
	}
	if a.hexView == nil {
		return out
	}
	off, n, _ := a.hexView.CursorSpan()
	if len(out) == 1 {
		if s := a.sectionAt(off); s.name != "" {
			out = append(out, crumb{kind: crumbSection, label: a.tk.Esc(s.name), off: s.off, n: 1})
		}
	}
	lbl := fmt.Sprintf("%#x", off)
	if n > 1 {
		lbl = fmt.Sprintf("%#x+%d", off, n)
	}
	out = append(out, crumb{kind: crumbOffset, label: lbl, off: off, n: n})
	for i := range out {
		out[i].label = ansi.Truncate(out[i].label, crumbLabel, "…")
	}
	return out
}

type sectionSpan struct {
	name string
	off  int64
}

// sectionAt names the section holding off, from the tab's native parse.
func (a *App) sectionAt(off int64) sectionSpan {
	if a.file == nil {
		return sectionSpan{}
	}
	for _, f := range files(a.file) {
		if s, ok := f.SectionAt(off); ok {
			name := s.Name
			if name == "" {
				name = s.Segment
			}
			return sectionSpan{name: name, off: s.Offset}
		}
	}
	return sectionSpan{}
}

// evidenceCrumb labels evidence the way the Evidence panel names it: a
// rule by name, a feature as path=value, a string quoted.
func evidenceCrumb(e *session.Entry) string {
	v := strings.Join(strings.Fields(e.Value), " ")
	switch e.Kind {
	case evidence.KindFeature:
		if p := e.Meta["path"]; p != "" {
			return p + "=" + v
		}
	case evidence.KindString:
		return strconv.Quote(v)
	}
	return v
}

// crumbLine draws the breadcrumb row for an inner width w and records the
// crumbs' columns (the row starts at panel column 1).
func (a *App) crumbLine(w int) string {
	a.crumbs = a.trail()
	var b strings.Builder
	x := 1 // the left border
	used := 0
	for i := range a.crumbs {
		c := &a.crumbs[i]
		sep := ""
		if i > 0 {
			sep = " › "
		}
		if used+ansi.StringWidth(sep)+ansi.StringWidth(c.label) > w {
			a.crumbs = a.crumbs[:i]
			break
		}
		if sep != "" {
			b.WriteString(a.tk.Render(theme.Dim, sep))
			x += ansi.StringWidth(sep)
			used += ansi.StringWidth(sep)
		}
		role := theme.TabInactive
		if i == len(a.crumbs)-1 {
			role = theme.TabActive
		}
		lw := ansi.StringWidth(c.label)
		b.WriteString(a.tk.RenderEsc(role, c.label))
		c.x0, c.x1 = x, x+lw
		x += lw
		used += lw
	}
	return b.String()
}

// Crumbs lists the breadcrumb labels of the last frame (tests).
func (a *App) Crumbs() []string {
	out := make([]string, len(a.crumbs))
	for i, c := range a.crumbs {
		out[i] = c.label
	}
	return out
}

// cmdCrumb jumps to a breadcrumb: Args.View names it (1-based, a click or
// the palette), Step -1 is the crumb above the cursor ("g u").
func (a *App) cmdCrumb(args Args) tea.Cmd {
	t := a.trail()
	if len(t) == 0 {
		a.status = "no sample open"
		return nil
	}
	i := len(t) - 2
	if args.View > 0 {
		i = args.View - 1
	}
	if i < 0 || i >= len(t) {
		return nil
	}
	c := t[i]
	switch c.kind {
	case crumbSample:
		a.sel = selection{match: -1}
		a.jumpHex(0, 1)
	case crumbEvidence:
		a.jumpEvidence(c.key)
	case crumbMatch:
		a.gotoMatch(c.match)
	case crumbSection, crumbOffset:
		a.jumpHex(c.off, max(c.n, 1))
	}
	return nil
}

// crumbNameW is how wide the root crumb's file name may be.
const crumbNameW = 24

// cutLeft cuts s to w columns from the left, so a name keeps its
// extension: "…ader_x64.exe".
func cutLeft(s string, w int) string {
	if ansi.StringWidth(s) <= w {
		return s
	}
	return "…" + ansi.TruncateLeft(s, ansi.StringWidth(s)-w+1, "")
}
