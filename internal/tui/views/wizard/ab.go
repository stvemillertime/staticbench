package wizard

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	abreport "staticbench/internal/abdiff/report"
	rtreport "staticbench/internal/ruletest/report"
	"staticbench/internal/scan/plan"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// abCol is the width of one variant's column (mockup 6's A and B).
const abCol = 16

// abRows are an A/B run (mockup 6): one column per variant for
// the sample, TP, FP, near-misses, cost,
// goals and verdict; then for each variant against A the "delta B−A"
// block with the files it gains and loses per corpus, each a sample row
// (Enter opens it, w r makes it a reference).
func (v *View) abRows(s State, rep *rtreport.Report) {
	ts := s.Test
	type col struct {
		label, from string
		rr          *rtreport.RuleReport
	}
	var cols []col
	if d := ts.Diff; d != nil && d.Test == rep {
		for i, vr := range d.Variants {
			cols = append(cols, col{vr.Label, vr.From, d.Rule(i)})
		}
	} else {
		for _, vr := range s.Variants {
			for _, r := range rep.Rules {
				if strings.HasSuffix(r.Rule, abreport.Suffix+vr.Label) {
					cols = append(cols, col{vr.Label, vr.From, r})
				}
			}
		}
	}
	if len(cols) == 0 {
		return
	}
	head := fmt.Sprintf(" A/B · %d variants in one pass", len(cols))
	if rep.Corpus {
		mal, good := rep.Phases[plan.PhaseMal], rep.Phases[plan.PhaseGood]
		head += fmt.Sprintf(" · %s mal, %s good files read once", num(mal.Scanned), num(good.Scanned))
	}
	v.add(RowSection, Target{}, seg{text: head, role: theme.Title})
	cell := func(s string) string {
		s = ansi.Truncate(s, abCol-1, "…")
		return s + strings.Repeat(" ", max(abCol-ansi.StringWidth(s), 1))
	}
	hdr := []seg{{text: fmt.Sprintf(" %-10s", "")}}
	for _, c := range cols {
		hdr = append(hdr, seg{text: cell(c.label + " " + c.from), role: theme.Title})
	}
	v.add(RowStat, Target{}, hdr...)
	row := func(label string, f func(c col) (string, theme.Role)) {
		segs := []seg{{text: fmt.Sprintf(" %-10s", label)}}
		for _, c := range cols {
			text, role := "—", theme.Dim
			if c.rr != nil {
				text, role = f(c)
			}
			segs = append(segs, seg{text: cell(text), role: role})
		}
		v.add(RowStat, Target{}, segs...)
	}
	row("sample", func(c col) (string, theme.Role) {
		switch {
		case c.rr.Sample == nil:
			return "—", theme.Dim
		case c.rr.Sample.Matched:
			return "✓ hit", theme.TestPass
		}
		return "✗ miss", theme.LintError
	})
	if rep.Corpus {
		row("mal", func(c col) (string, theme.Role) { return num(c.rr.Metrics.TPFiles), theme.Text })
		row("good", func(c col) (string, theme.Role) {
			if c.rr.Metrics.FPFiles > 0 {
				return num(c.rr.Metrics.FPFiles), theme.LintWarning
			}
			return "0", theme.Text
		})
		row("near-miss", func(c col) (string, theme.Role) {
			return num(c.rr.Metrics.NearMisses[plan.PhaseMal]), theme.Text
		})
	}
	if d := ts.Diff; d != nil && d.Test == rep && d.Cost != nil && len(d.Cost.Times) == len(cols) {
		segs := []seg{{text: fmt.Sprintf(" %-10s", "cost")}}
		for i := range cols {
			text := d.Cost.Times[i].Round(10 * time.Microsecond).String()
			if i > 0 && d.Cost.Times[0] > 0 {
				text += fmt.Sprintf(" %+.0f%%", 100*float64(d.Cost.Times[i]-d.Cost.Times[0])/float64(d.Cost.Times[0]))
			}
			segs = append(segs, seg{text: cell(text), role: theme.Text})
		}
		v.add(RowStat, Target{}, segs...)
	}
	done := rep.Stage == rtreport.StageDone || !ts.Running
	if done {
		row("goals", func(c col) (string, theme.Role) {
			pass := 0
			for _, g := range c.rr.Goals {
				if g.State == rtreport.GoalPass {
					pass++
				}
			}
			if len(c.rr.Goals) == 0 {
				return "none", theme.Dim
			}
			role := theme.TestPass
			if pass < len(c.rr.Goals) {
				role = theme.LintError
			}
			return fmt.Sprintf("%d/%d pass", pass, len(c.rr.Goals)), role
		})
		row("verdict", func(c col) (string, theme.Role) {
			role := theme.LintWarning
			switch c.rr.Verdict {
			case rtreport.Pass:
				role = theme.TestPass
			case rtreport.Fail:
				role = theme.LintError
			}
			return strings.ToUpper(string(c.rr.Verdict)), role
		})
		if ts.Stale {
			v.text("            for an earlier version of the variants (T runs them again)")
		}
	}
	if rep.Corpus {
		stat := func(label string, segs ...seg) {
			v.add(RowStat, Target{}, append([]seg{{text: fmt.Sprintf(" %-10s", label)}}, segs...)...)
		}
		mal, good := rep.Phases[plan.PhaseMal], rep.Phases[plan.PhaseGood]
		stat("scan", seg{text: "shared · " + phaseText("mal", mal) + " · " + phaseText("good", good), role: theme.Dim})
		if d := ts.Diff; d != nil && d.Cost != nil {
			if d.Cost.Note != "" {
				stat("cost", seg{text: d.Cost.Note, role: theme.Dim})
			} else {
				stat("cost", seg{text: fmt.Sprintf("each variant alone over %s files, %s (summed YARA-X time)", num(d.Cost.Files), size(d.Cost.Bytes)), role: theme.Dim})
			}
		}
	}
	if !done {
		return
	}
	for _, c := range cols {
		if c.rr == nil || c.rr.Verdict == rtreport.Pass {
			continue
		}
		for _, w := range c.rr.Why[:min(len(c.rr.Why), 3)] {
			v.text(fmt.Sprintf("  %s: %s", c.label, w))
		}
	}
	if ts.Diff == nil || ts.Diff.Test != rep {
		return
	}
	names := [3]string{"malware", "goodware", "other"}
	for _, d := range ts.Diff.Diffs {
		v.add(RowSection, Target{}, seg{text: fmt.Sprintf(" DELTA %s−%s · ", d.Label, d.Base), role: theme.Title}, seg{text: d.Summary(), role: theme.Text})
		for _, g := range d.GoalsChanged {
			v.text("  goal " + g)
		}
		if d.GoodPartial {
			v.text("  the goodware scan stopped early (an fp_files goal): goodware lists are partial")
		}
		for k := range names {
			for _, x := range []struct {
				what string
				fs   abreport.FileSet
			}{{"GAINED", d.Gained[k]}, {"LOST", d.Lost[k]}} {
				if x.fs.Count == 0 {
					continue
				}
				h := fmt.Sprintf("  %s by %s · %s %s", x.what, d.Label, names[k], num(x.fs.Count))
				if len(x.fs.Files) < x.fs.Count {
					h += fmt.Sprintf(" (first %d)", len(x.fs.Files))
				}
				v.add(RowSection, Target{}, seg{text: h, role: theme.Title})
				kind, add := HitTP, chip("+ref", views.ZoneWizRef)
				if k == abreport.Good {
					kind, add = HitFP, chip("+no_match", views.ZoneWizRef)
				}
				note := strings.ToLower(x.what) + " by " + d.Label + " (A/B diff)"
				for _, t := range x.fs.Files {
					info := []string{t.Format}
					rw := v.add(RowHit, Target{SHA: t.SHA256, Hit: kind, Match: kind != HitFP, Note: note},
						seg{text: "   " + ph4(t.Phase.String()) + " " + shortSHA(t.SHA256.String()), role: theme.Text}, seg{text: "  " + strings.Join(info, " · "), role: theme.Dim})
					rw.right = []seg{add, {text: " "}, chip("open", views.ZoneWizOpen)}
				}
			}
		}
	}
}
