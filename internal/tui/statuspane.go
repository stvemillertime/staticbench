package tui

import (
	"fmt"
	"strings"
	"time"

	"staticbench/internal/runlog"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	statusview "staticbench/internal/tui/views/status"
)

// The Detail pane. The Status page has one line
// for a step, cut at the panel's edge, and neither side panel said
// anything about it: both were folded strips that popped open on a
// click. While the Status page shows, the Evidence panel is hidden, and
// the Inspector panel is the Detail pane (Panel.over, as the Cart pane
// is the Evidence panel's on the Rules page): everything the ledger
// holds about the row under the page's cursor. It is never folded and
// has borders of its own (sizesKey), so a wide Detail pane is not a
// wide Inspector.
//
// The pane says what the ledger records and nothing else: a step's
// state, count, whole reason, implementation, time, command line and
// parts are runlog.Step's fields, and what a step is comes from the
// glossary's entry for its label, the one hovering the row gives.

const (
	// statSizesKey is after the layout's name in ui.toml's layout_sizes
	// for its borders with the Detail pane on ("triage@status").
	statSizesKey = "@status"
	// detailCols is the width the Detail pane starts with, or as much of
	// it as leaves the page statusCols: the Inspector's 26 wraps a
	// reason into a column of single words.
	detailCols = 46
	statusCols = 64
)

// statusAside reports whether the Status page shows: the Inspector
// panel is then the Detail pane.
func (a *App) statusAside() bool {
	return a.layout != nil && a.sampleTab != nil && a.panels[PanelInspector] != nil && a.pageCmd() == "status.page"
}

// detailOf is t's Detail view, made on first use.
func (a *App) detailOf(t *sampleTab) *statusview.Detail {
	if t.led.detail == nil {
		t.led.detail = statusview.NewDetail(func() statusview.DetailState { return a.statusDetail(t) })
	}
	return t.led.detail
}

// fitDetail makes the active tab's Inspector panel the Detail pane, or
// itself again. It reports whether the pane came or went with the
// screen laid out: the borders are then the other ones (paneSizes).
func (a *App) fitDetail() bool {
	aside := a.statusAside()
	if p := a.panels[PanelInspector]; p != nil {
		switch {
		case aside:
			p.over = a.detailOf(a.sampleTab)
		case p.over != nil:
			if a.focus == PanelInspector {
				a.focus = PanelCenter // the keys were the Status page's: they stay with the page shown now
			}
			p.over = nil
		}
	}
	if aside == a.statPane || a.w <= 0 {
		return false
	}
	a.statPane = aside
	return true
}

// glossText is the glossary's text for term as scope draws it, "" when
// it has none.
func glossText(scope, term string) string {
	for i := range glossary {
		if g := &glossary[i]; g.scope == scope {
			for _, t := range g.terms {
				if t == term {
					return g.text
				}
			}
		}
	}
	return ""
}

// statusDetail builds the Detail pane for the row under t's Status
// cursor. It is asked at every frame: the paragraphs are built once a
// ledger and a row.
func (a *App) statusDetail(t *sampleTab) statusview.DetailState {
	v := a.statusView(t)
	ver := a.statusState(t).Ver
	row, ok := v.CursorRow()
	act := v.CursorAct()
	l := &t.led
	d := statusview.DetailState{Ver: ver, Subject: row.ID + "\x00" + act}
	if l.det2 != nil && l.det2.Ver == d.Ver && l.det2.Subject == d.Subject {
		return *l.det2
	}
	defer func() { l.det2 = &d }()
	steps, _ := a.ledger(t)
	stepID := func(id string) (runlog.Step, bool) {
		for _, suffix := range []string{"", ".cmd", ".env", ".parts"} {
			if base, cut := strings.CutSuffix(id, suffix); cut {
				if s, found := runlog.Find(steps, base); found {
					return s, true
				}
			}
		}
		return runlog.Step{}, false
	}
	switch {
	case !ok:
		d.Paras = []statusview.Para{{Segs: []statusview.Seg{{Text: "Put the cursor on a row of the Status page: what the ledger holds about it is told here.", Role: theme.Dim}}}}
	case strings.HasPrefix(act, "step:"):
		if s, found := stepID(strings.TrimPrefix(act, "step:")); found {
			d.Paras, d.Where = stepParas(steps, s), "detail of "+s.Label
		}
	case row.Head:
		d.Paras, d.Where = groupParas(steps, row.Group), "detail of "+groupTitle(row.Group)
	case strings.HasPrefix(act, "str:"):
		d.Paras, d.Where = cellParas(row, act), "detail of a count of strings"
	default:
		if s, found := stepID(row.ID); found {
			d.Paras, d.Where = stepParas(steps, s), "detail of "+s.Label
		} else {
			d.Paras = []statusview.Para{{Segs: []statusview.Seg{{Text: row.What, Role: theme.Text}}}}
		}
	}
	return d
}

func dseg(text string, role theme.Role) statusview.Seg {
	return statusview.Seg{Text: text, Role: role}
}

func down(text string, role theme.Role) statusview.Seg {
	return statusview.Seg{Text: text, Role: role, Sample: true}
}

// stateParas is a state in words: its name and what the glossary says
// the state means.
func stateParas(st runlog.State) statusview.Para {
	segs := []statusview.Seg{dseg(st.Glyph()+" ", stateRole(st)), dseg(st.String(), theme.Text)}
	if what := glossText("Status", st.String()); what != "" {
		segs = append(segs, dseg("\n", theme.Text), dseg(what, theme.Dim))
	}
	return statusview.Para{Head: "STATE", Segs: segs}
}

// stepLine is a step on one line of a list: its mark, name, count and
// reason.
func stepLine(s runlog.Step) []statusview.Seg {
	count, rest := ledText(s)
	segs := []statusview.Seg{dseg(s.State.Glyph()+" ", stateRole(s.State)), down(stepName(s), theme.Text)}
	if count != "" {
		segs = append(segs, dseg("  "+count, theme.Text))
	}
	if rest != "" {
		segs = append(segs, dseg(" · ", theme.Dim), down(rest, theme.Dim))
	}
	return segs
}

// stepParas is everything the ledger holds about s.
func stepParas(steps []runlog.Step, s runlog.Step) []statusview.Para {
	title := []statusview.Seg{dseg(s.State.Glyph()+" ", stateRole(s.State)), down(stepName(s), theme.Title)}
	where := groupTitle(s.Group)
	if p, ok := runlog.Find(steps, s.Parent); ok && s.Parent != "" {
		where = "a part of " + p.Label + " · " + where
	}
	title = append(title, dseg("\n", theme.Text), down(where, theme.Dim))
	ps := []statusview.Para{{Segs: title, Copy: stepName(s)}, stateParas(s.State)}
	if what := glossText("Status", s.Label); what != "" {
		ps = append(ps, statusview.Para{Head: "WHAT IT IS", Segs: []statusview.Seg{dseg(what, theme.Text)}})
	}
	if s.Counted {
		found := views.Commas(s.Count) + " " + s.Unit
		segs := []statusview.Seg{dseg(found, theme.Text)}
		if s.Count == 0 {
			segs = append(segs, dseg("\n", theme.Text), dseg("It ran and found none: that is a count, not a gap.", theme.Dim))
		}
		ps = append(ps, statusview.Para{Head: "FOUND", Segs: segs, Copy: found})
	}
	if s.Why != "" {
		head := "WHY"
		if s.State == runlog.OK {
			head = "NOTE" // an ok step's remark, not a gap's reason
		}
		ps = append(ps, statusview.Para{Head: head, Segs: []statusview.Seg{down(s.Why, theme.Text)}, Copy: s.Why})
	}
	var run []string
	if by := strings.TrimSpace(s.Impl + " " + s.Version); by != "" {
		run = append(run, "by "+by)
	}
	if s.Elapsed > 0 {
		run = append(run, "took "+took(s.Elapsed))
	}
	if s.Cached {
		run = append(run, "from the result cache: it was not run again for this open")
	}
	if s.Exit != "" {
		run = append(run, "exit status "+s.Exit)
	}
	if len(run) > 0 {
		text := strings.Join(run, "\n")
		ps = append(ps, statusview.Para{Head: "RUN", Segs: []statusview.Seg{down(text, theme.Text)}, Copy: strings.Join(run, " · ")})
	}
	if len(s.Cmd) > 0 {
		line := s.CmdLine()
		ps = append(ps, statusview.Para{Head: "COMMAND", Copy: line,
			Segs: []statusview.Seg{dseg("$ ", theme.Dim), down(line, theme.Text)}})
		if len(s.Env) > 0 {
			ps = append(ps, statusview.Para{Head: "ENVIRONMENT", Segs: []statusview.Seg{down(strings.Join(s.Env, "\n"), theme.Text)}})
		}
	}
	var parts []statusview.Seg
	var copied []string
	for _, p := range steps {
		if p.Parent != s.ID {
			continue
		}
		if len(parts) > 0 {
			parts = append(parts, dseg("\n", theme.Text))
		}
		parts = append(parts, stepLine(p)...)
		count, rest := ledText(p)
		copied = append(copied, strings.TrimSpace(p.State.Glyph()+" "+stepName(p)+"  "+strings.TrimSpace(count+"  "+rest)))
	}
	if len(parts) > 0 {
		ps = append(ps, statusview.Para{Head: "PARTS", Segs: parts, Copy: strings.Join(copied, "\n")})
	}
	keys := "K copies the row · ctrl+w u runs it again"
	switch {
	case jumps(s) && s.Link.View == "strings":
		keys = "Enter lists these strings in Strings · " + keys
	case jumps(s) && s.Link.View == "features":
		keys = "Enter lists these features in the Evidence panel · " + keys
	case jumps(s):
		keys = "Enter shows the YARA-X matches in the Evidence panel · " + keys
	}
	return append(ps, statusview.Para{Head: "KEYS", Segs: []statusview.Seg{dseg(keys, theme.Dim)}})
}

// took is a duration as the pane says it: the page rounds to the
// millisecond and says nothing under one.
func took(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return d.Round(time.Microsecond).String()
	case d < time.Second:
		return d.Round(10 * time.Microsecond).String()
	}
	return d.Round(time.Millisecond).String()
}

// groupParas is a group of the ledger: what it is, how its steps ended,
// and each of them on a line.
func groupParas(steps []runlog.Step, group string) []statusview.Para {
	name := groupTitle(group)
	ps := []statusview.Para{{Segs: []statusview.Seg{dseg(name, theme.Title), dseg("\n", theme.Text), dseg("a group of steps", theme.Dim)}, Copy: name}}
	if what := glossText("Status", name); what != "" {
		ps = append(ps, statusview.Para{Head: "WHAT IT IS", Segs: []statusview.Seg{dseg(what, theme.Text)}})
	}
	var list []statusview.Seg
	var in []runlog.Step
	var total time.Duration
	for _, s := range steps {
		if s.Group != group {
			continue
		}
		in = append(in, s)
		if s.Parent != "" {
			continue // listed under its step, on the step's own row
		}
		total += s.Elapsed
		if len(list) > 0 {
			list = append(list, dseg("\n", theme.Text))
		}
		list = append(list, stepLine(s)...)
	}
	if len(in) > 0 {
		ps = append(ps, statusview.Para{Head: "STATE", Segs: []statusview.Seg{dseg(tallyLine(runlog.Count(in)), theme.Text)}})
		ps = append(ps, statusview.Para{Head: "STEPS", Segs: list})
	}
	if total > 0 {
		ps = append(ps, statusview.Para{Head: "RUN", Segs: []statusview.Seg{dseg("took "+took(total)+", its steps together", theme.Text)}})
	}
	return append(ps, statusview.Para{Head: "KEYS", Segs: []statusview.Seg{dseg("Enter or space folds the group, or unfolds it", theme.Dim)}})
}

// cellParas is a count of the strings table: which strings it counts,
// and how many.
func cellParas(row statusview.Row, act string) []statusview.Para {
	kind, source, _ := strings.Cut(strings.TrimPrefix(act, "str:"), "|")
	n := ""
	for _, s := range row.Segs {
		if s.Act == act {
			n = s.Text
		}
	}
	title := []statusview.Seg{dseg("strings", theme.Title), dseg("\n", theme.Text)}
	if kind == "" {
		title = append(title, dseg("of any kind", theme.Dim))
	} else {
		title = append(title, dseg("of the kind ", theme.Dim), dseg(kind, theme.Text))
	}
	if source == "" {
		title = append(title, dseg(" · from every source", theme.Dim))
	} else {
		title = append(title, dseg(" · found by ", theme.Dim), down(source, theme.Text))
	}
	ps := []statusview.Para{{Segs: title}}
	if n != "" {
		ps = append(ps, statusview.Para{Head: "FOUND", Segs: []statusview.Seg{dseg(n+" strings", theme.Text)}, Copy: n})
	}
	if row.What != "" {
		what, _, _ := strings.Cut(row.What, " · ")
		what, _, _ = strings.Cut(what, ": ←/→") // the keys are under KEYS
		ps = append(ps, statusview.Para{Head: "WHAT IT IS", Segs: []statusview.Seg{down(fmt.Sprintf("The row: %s.", what), theme.Text)}})
	}
	return append(ps, statusview.Para{Head: "KEYS", Segs: []statusview.Seg{
		dseg("Enter lists exactly these strings in Strings: the kinds and source chips are set to this count · ←/→ move between the counts", theme.Dim)}})
}

// paneSizes puts on the borders that go with a side pane being there or
// not (the Cart pane of the Rules page, the Detail pane of the Status
// page): the ones dragged with it on, or else the layout's own, and for
// a pane those with the pane as wide as it starts.
func (a *App) paneSizes() {
	pane := a.cartPane || a.statPane
	sz, kept := a.set.ui.LayoutSizes[a.sizesKey()]
	if !kept || !pane {
		layout.SetSizes(a.layout.Root, a.ownSizes())
	}
	if kept && pane {
		layout.SetSizes(a.layout.Root, sz)
	}
	a.layout.Solve(a.area())
	if kept || !pane {
		return
	}
	side, cols, room := PanelEvidence, cartCols, centerCols
	if a.statPane {
		side, cols, room = PanelInspector, detailCols, statusCols
	}
	r, ok := a.layout.Rect(side)
	c, okC := a.layout.Rect(PanelCenter)
	if !ok || !okC {
		return
	}
	if want := min(cols, r.W+c.W-room); want > r.W {
		a.layout.Grow(side, layout.Horizontal, want-r.W)
	}
}
