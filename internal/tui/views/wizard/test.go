package wizard

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	abreport "staticbench/internal/abdiff/report"
	"staticbench/internal/evidence"
	rtreport "staticbench/internal/ruletest/report"
	"staticbench/internal/scan/plan"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/wizard"
)

// TestState is the wizard's test half (mockup 6's right side)
// as the view shows it.
type TestState struct {
	Spec    rtreport.Spec
	Running bool
	Report  *rtreport.Report // the last run, or a snapshot of the running one
	Err     string
	// Stale: the rule changed since Report's run.
	Stale bool
	// UnitsOnly: Report is a save's unit test (sample and references).
	UnitsOnly bool
	// Held: the background probes are paused for the test.
	Held   bool
	Sample evidence.BufferID // the current sample
	// NoCorpus: no index or store, so only the sample and the references
	// in it can be scanned.
	NoCorpus bool
	// Diff is the last A/B run; Report is then its test
	// report, one rule per variant.
	Diff *abreport.Report
	// Saved: the test is a saved rule's, drawn in the Rules page's
	// drawer and only read there (TestLines). The references are a
	// count, with the ones that failed; a reference is added, and a hit
	// opened, in the wizard (work on a copy).
	Saved bool
}

// statLabel is the first column of a result row.
func statLabel(label string) string { return fmt.Sprintf(" %-10s", label) }

// verdictLabel starts the verdict's row.
var verdictLabel = statLabel("verdict")

// TestSeg is a run of a TEST row drawn outside the wizard.
type TestSeg struct {
	Text string
	Role theme.Role
	// Run: the row's [T run test] or [T cancel] button.
	Run bool
}

// TestLines are the TEST area's rows for a saved rule: what the wizard
// draws under TEST for a rule in progress, to be read in the Rules
// page's drawer. A rule tested there has the same progress line, the
// same counts, goals, verdict and hit lists.
func TestLines(ts TestState) [][]TestSeg {
	ts.Saved = true
	v := &View{}
	v.testRows(State{Test: ts})
	// The drawer is short and the rows may be cut: the verdict, with its
	// reasons, comes first, right under the TEST row, not last.
	rows := v.rows
	from := slices.IndexFunc(rows, func(r row) bool { return r.kind == RowStat && len(r.segs) > 0 && r.segs[0].text == verdictLabel })
	if from > 1 {
		to := from + 1
		for to < len(rows) && rows[to].kind != RowSection {
			to++
		}
		moved := slices.Clone(rows[from:to])
		rest := slices.Concat(rows[1:from], rows[to:])
		rows = slices.Concat(rows[:1:1], moved, rest)
	}
	out := make([][]TestSeg, 0, len(rows))
	for _, r := range rows {
		line := make([]TestSeg, 0, len(r.segs))
		for _, sg := range r.segs {
			line = append(line, TestSeg{Text: sg.text, Role: sg.role, Run: sg.zone == views.ZoneWizTest})
		}
		out = append(out, line)
	}
	return out
}

// Hit kinds of a test row.
const (
	HitRef  = "ref"  // a reference of the unit test
	HitTP   = "tp"   // a matched malware file
	HitFP   = "fp"   // a matched goodware file
	HitNear = "near" // a near-miss
)

func (v *View) testRows(s State) {
	ts := s.Test
	run := chip("T run test", views.ZoneWizTest)
	if ts.Running {
		run = chip("T cancel", views.ZoneWizTest)
	}
	head := []seg{{text: "TEST · ", role: theme.Title}, run}
	switch {
	case ts.Running && ts.Report != nil:
		head = append(head, seg{text: " · " + progressText(ts.Report), role: theme.Dim})
		if ts.Held {
			head = append(head, seg{text: " · probes paused", role: theme.Dim})
		}
	case ts.Running:
		head = append(head, seg{text: " · compiling…", role: theme.Dim})
	case ts.Stale && ts.Report != nil:
		head = append(head, seg{text: " · the rule changed since this run (T runs it again)", role: theme.LintWarning})
	}
	v.add(RowTest, Target{}, head...)
	if ts.Err != "" {
		v.add(RowStat, Target{}, seg{text: " ✗ " + ts.Err, role: theme.LintError})
	}
	switch {
	case ts.NoCorpus && ts.Saved:
		v.text(" no index or sample store: only the rule's references are scanned")
	case ts.NoCorpus:
		v.text(" no index or sample store: only the current sample is scanned")
	}

	// The spec: goals, the references.
	goals := strings.Join(ts.Spec.Goals, "; ")
	grole := theme.Text
	if goals == "" {
		goals, grole = "none (e.g. fp_files == 0; tp_files >= 3)", theme.Dim
	}
	if in := s.Input; in != nil && in.Field == "goals" { // being typed, here on its row
		goals, grole = in.Value+"▏", theme.TitleFocus
	}
	gseg := seg{text: goals, role: grole, zone: views.ZoneWizEdit}
	if ts.Saved {
		gseg.zone = views.ZoneNone
		if len(ts.Spec.Goals) == 0 {
			gseg.text = "none"
		}
	}
	v.add(RowSpec, Target{Field: "goals"}, seg{text: " goals     "}, gseg)
	units := map[string]rtreport.UnitResult{}
	var rep *rtreport.Report
	var rr *rtreport.RuleReport
	label := ""
	if s.Active < len(s.Variants) {
		label = s.Variants[s.Active].Label
	}
	if ts.Report != nil {
		rep = ts.Report
		rr = ruleFor(rep, label)
		if rr != nil {
			for _, u := range rr.Units {
				units[strings.ToLower(u.Ref.SHA256)+fmt.Sprint(u.Match)] = u
			}
		}
	}
	nm := len(ts.Spec.Match) + len(ts.Spec.NoMatch)
	v.add(RowSection, Target{}, seg{text: fmt.Sprintf(" REFERENCES · %d must match, %d must not", len(ts.Spec.Match), len(ts.Spec.NoMatch)), role: theme.Title})
	if nm == 0 && !ts.Saved {
		v.text("  none: w r on a TP file or near-miss adds one (the current sample is added on save)")
	}
	for i, list := range [][]rtreport.Ref{ts.Spec.Match, ts.Spec.NoMatch} {
		for _, r := range list {
			id, _ := r.ID()
			kind := "match   "
			if i == 1 {
				kind = "no_match"
			}
			mark, role, why := "·", theme.Dim, "not run"
			if u, ok := units[strings.ToLower(r.SHA256)+fmt.Sprint(i == 0)]; ok && !ts.Stale {
				mark, role, why = "✓", theme.TestPass, u.Phase
				if !u.Pass {
					mark, role, why = "✗", theme.LintError, strings.Join(u.Why, "; ")
				}
			}
			if ts.Saved && mark != "✗" {
				continue // a saved rule's drawer lists only the references that failed
			}
			label := shortSHA(r.SHA256)
			if id == ts.Sample {
				label += " (this sample)"
			}
			if r.Note != "" {
				label += " · " + r.Note
			}
			rw := v.add(RowHit, Target{SHA: id, Hit: HitRef, Match: i == 0},
				seg{text: "  "}, seg{text: mark, role: role}, seg{text: " " + kind + " " + label, role: theme.Text}, seg{text: "  " + why, role: theme.Dim})
			rw.right = []seg{chip("× ref", views.ZoneWizRef), {text: " "}, chip("open", views.ZoneWizOpen)}
		}
	}
	if rr == nil {
		if !ts.Running {
			what := "the rule"
			if len(s.Variants) > 1 {
				what = fmt.Sprintf("all %d variants in one pass", len(s.Variants))
			}
			if ts.Saved {
				v.text(" T tests this text: the rule's references, then malware and goodware")
				return
			}
			v.text(" T tests " + what + ": this sample, the references, then malware and goodware")
		}
		return
	}
	if len(rep.Rules) > 1 {
		v.abRows(s, rep)
		v.hitLists(rep, rr, ts.Running, " · "+label)
		return
	}

	// Results.
	stat := func(label string, segs ...seg) {
		v.add(RowStat, Target{}, append([]seg{{text: statLabel(label)}}, segs...)...)
	}
	if sr := rr.Sample; sr != nil {
		if sr.Matched {
			stat("sample", seg{text: "✓ hit", role: theme.TestPass}, seg{text: " · " + offsets(sr.Patterns), role: theme.Text})
		} else {
			why := "✗ no match"
			if len(sr.Missing) > 0 {
				why += " · missing " + strings.Join(sr.Missing, ", ")
			}
			if sr.Err != "" {
				why += " · " + sr.Err
			}
			stat("sample", seg{text: why, role: theme.LintError})
		}
	}
	m := rr.Metrics
	if rep.Corpus {
		mal, good := rep.Phases[plan.PhaseMal], rep.Phases[plan.PhaseGood]
		stat("mal", seg{text: fmt.Sprintf("%s / %s scanned", num(m.TPFiles), num(mal.Scanned)), role: theme.Text})
		gtext := fmt.Sprintf("%s / %s scanned", num(m.FPFiles), num(good.Scanned))
		grole := theme.Text
		if m.FPFiles > 0 {
			grole = theme.LintWarning
		}
		cats := ""
		if rep.Stopped == plan.StopGoodLimit {
			cats += fmt.Sprintf(" · stopped at %d (an fp_files goal failed)", rep.StopGood)
		}
		stat("good", seg{text: gtext, role: grole}, seg{text: cats, role: theme.Dim})
		if len(m.FPByCategory) > 0 {
			// Every goodware folder the FP files are in, most first;
			// a file in two folders counts in both.
			named := map[string]int{}
			for k, n := range m.FPByCategory {
				named[views.OSLabel(k)] = n
			}
			stat("by folder", seg{text: topCounts(named, len(named)), role: theme.LintWarning})
		}
		// One row a phase, each timed from its own first file. The summed
		// YARA-X time is not shown: per-file time added over the workers
		// read as the scan's.
		stat("scan", seg{text: phaseText("mal", mal), role: theme.Dim})
		stat("", seg{text: phaseText("good", good), role: theme.Dim})
		if txt := unscannedText(rep); txt != "" {
			stat("unscanned", seg{text: txt, role: theme.LintWarning})
		}
		if rr.Shadow {
			stat("near-miss", seg{text: fmt.Sprintf("%d malware, %d goodware hit at least half the patterns", m.NearMisses[plan.PhaseMal], m.NearMisses[plan.PhaseGood]), role: theme.Text})
		}
		if o, _ := Overfit(s); o != nil {
			// A cluster rule that fits only its selection:
			// say so, and offer the two ways out.
			stat("widen", seg{text: "⚠ " + o.Hint(), role: theme.LintWarning})
			chips := []seg{chip("w + add them to the selection", views.ZoneWizWiden)}
			if len(o.Build) > 0 {
				chips = append(chips, seg{text: "  "}, chip("w l leave out "+o.BuildNames(), views.ZoneWizLoosen))
			}
			stat("", chips...)
		}
	}
	bad := 0
	for _, a := range rr.Atoms {
		if a.Sev != "ok" {
			bad++
			role := theme.LintWarning
			if a.Sev == "info" {
				role = theme.Dim
			}
			stat("atoms", seg{text: "⚠ ", role: role}, seg{text: a.Text, role: theme.Text}, seg{text: " (" + a.Code + ")", role: theme.Dim})
		}
	}
	if bad == 0 && len(rr.Atoms) > 0 {
		stat("atoms", seg{text: fmt.Sprintf("✓ %d patterns, no slow or short atoms", len(rr.Atoms)), role: theme.TestPass})
	}
	for _, o := range rr.Overlaps {
		role, tail := theme.Text, ""
		if o.Redundant {
			role, tail = theme.LintWarning, " ⚠ redundant"
		}
		stat("overlap", seg{text: fmt.Sprintf("%.2f w/ %s", o.Overlap, strings.TrimPrefix(o.Rule, "yara:")), role: role},
			seg{text: fmt.Sprintf(" (%d shared, +%d ours, +%d theirs)%s", o.Shared, o.OursOnly, o.TheirOnly, tail), role: theme.Dim})
	}
	if rep.Stage == rtreport.StageDone || !ts.Running {
		for _, g := range rr.Goals {
			mark, role := "?", theme.LintWarning
			switch g.State {
			case rtreport.GoalPass:
				mark, role = "✓", theme.TestPass
			case rtreport.GoalFail:
				mark, role = "✗", theme.LintError
			}
			tail := " (" + g.Have + ")"
			if g.Why != "" {
				tail += " · " + g.Why
			}
			stat("goal", seg{text: mark + " " + g.Goal, role: role}, seg{text: tail, role: theme.Dim})
		}
		vrole := theme.LintWarning
		switch rr.Verdict {
		case rtreport.Pass:
			vrole = theme.TestPass
		case rtreport.Fail:
			vrole = theme.LintError
		}
		shape, story, srole := StoryNone, "", theme.Dim
		if rep.Corpus && rep.Stage == rtreport.StageDone && !ts.Stale {
			shape, story, srole = storyOf(rep, rr)
		}
		verdict := strings.ToUpper(string(rr.Verdict))
		switch {
		case ts.Saved: // the drawer's buttons say what can be done next
		case rr.Verdict == rtreport.Pass && shape == StoryOnlyItself:
			verdict += " · P asks twice: it finds no corpus malware"
		case rr.Verdict == rtreport.Pass:
			verdict += " · P publishes"
		}
		if ts.Stale {
			verdict += " · for an earlier version of the rule"
		}
		stat("verdict", seg{text: verdict, role: vrole})
		if shape != StoryNone {
			stat("", seg{text: story, role: srole})
		}
		for _, w := range rr.Why {
			v.text("            " + w)
		}
	}
	v.hitLists(rep, rr, ts.Running, "")
}

// ruleFor is the report of the variant labeled label in an A/B run's
// report (its rule is <name>__v<label>), or a single run's only rule.
// Overfit reads the state's test as wizard.Draft.Overfit does: the
// active variant's finished corpus test of the rule as it now stands, on
// a cluster draft. It also returns that variant's report, whose
// near-misses are the samples to widen the selection with. Nil when
// there is nothing to say. The view's hint rows and the shell's
// wizard.widen and wizard.loosen commands both ask here.
func Overfit(s State) (*wizard.Overfit, *rtreport.RuleReport) {
	ts := s.Test
	if s.Draft == nil || ts.Report == nil || ts.Running || ts.Stale || ts.UnitsOnly || !ts.Report.Corpus {
		return nil, nil
	}
	label := ""
	if s.Active < len(s.Variants) {
		label = s.Variants[s.Active].Label
	}
	rr := ruleFor(ts.Report, label)
	if rr == nil || !rr.Shadow {
		return nil, nil
	}
	o := s.Draft.Overfit(s.R, rr.Metrics.TPFiles, rr.Metrics.NearMisses[plan.PhaseMal])
	if o == nil {
		return nil, nil
	}
	return o, rr
}

func ruleFor(rep *rtreport.Report, label string) *rtreport.RuleReport {
	if len(rep.Rules) == 1 {
		return rep.Rules[0]
	}
	for _, r := range rep.Rules {
		if label != "" && strings.HasSuffix(r.Rule, abreport.Suffix+label) {
			return r
		}
	}
	if len(rep.Rules) > 0 {
		return rep.Rules[0]
	}
	return nil
}

// hitLists are a rule's TP files, FP files and near-misses.
func (v *View) hitLists(rep *rtreport.Report, rr *rtreport.RuleReport, running bool, suffix string) {
	m := rr.Metrics
	hitRows := func(title string, total int, ts []plan.Target, kind string) {
		if total == 0 {
			return
		}
		head := fmt.Sprintf(" %s · %s", title, num(total))
		if len(ts) < total {
			head += fmt.Sprintf(" (first %d)", len(ts))
		}
		v.add(RowSection, Target{}, seg{text: head, role: theme.Title})
		for _, t := range ts {
			info := []string{t.Format}
			if kind == HitFP {
				// Its folders, where the goodware has more than one.
				if c, ok := rr.FPCats[t.ID]; ok {
					info = append(info, views.OSLabel(c))
				}
			}
			add := chip("+ref", views.ZoneWizRef)
			if kind == HitFP {
				add = chip("+no_match", views.ZoneWizRef)
			}
			rw := v.add(RowHit, Target{SHA: t.SHA256, Hit: kind, Match: kind != HitFP},
				seg{text: "  " + corpusLabel(t, kind) + " " + shortSHA(t.SHA256.String()), role: theme.Text}, seg{text: "  " + strings.Join(info, " · "), role: theme.Dim})
			rw.right = []seg{add, {text: " "}, chip("open", views.ZoneWizOpen)}
		}
	}
	if rep.Stage == rtreport.StageDone || !running {
		hitRows("TP FILES"+suffix, m.TPFiles, rr.TP, HitTP)
		hitRows("FP FILES"+suffix, m.FPFiles, rr.FP, HitFP)
		if n := m.NearMisses[plan.PhaseMal] + m.NearMisses[plan.PhaseGood] + m.NearMisses[plan.PhaseOther]; n > 0 {
			head := fmt.Sprintf(" NEAR-MISSES%s · %s", suffix, num(n))
			if len(rr.NearMisses) < n {
				head += fmt.Sprintf(" (closest %d)", len(rr.NearMisses))
			}
			v.add(RowSection, Target{}, seg{text: head, role: theme.Title})
			for _, nmr := range rr.NearMisses {
				miss := "every pattern fired: the rest of the condition failed"
				if len(nmr.Missing) > 0 {
					miss = "missing " + strings.Join(nmr.Missing, ", ")
				}
				rw := v.add(RowHit, Target{SHA: nmr.Target.SHA256, Hit: HitNear, Match: true},
					seg{text: "  " + ph4(nmr.Phase) + " " + shortSHA(nmr.SHA256), role: theme.Text},
					seg{text: "  hit " + strings.Join(nmr.Hit, ", ") + " · " + miss, role: theme.Dim})
				rw.right = []seg{chip("+ref", views.ZoneWizRef), {text: " "}, chip("open", views.ZoneWizOpen)}
			}
		}
	}
}

func progressText(r *rtreport.Report) string {
	switch r.Stage {
	case rtreport.StageCompile:
		return "compiling…"
	case rtreport.StageSample:
		return "this sample and the references…"
	case rtreport.StageRedundancy:
		return "redundancy check…"
	case abreport.StageCost:
		return "timing each variant alone…"
	case rtreport.StageCorpus:
		mal, good := r.Phases[plan.PhaseMal], r.Phases[plan.PhaseGood]
		ph, ps := "malware", mal
		if mal.Done == mal.Planned && good.Done > 0 {
			ph, ps = "goodware", good
		}
		pct := 0
		if ps.Planned > 0 {
			pct = 100 * ps.Done / ps.Planned
		}
		live := ""
		switch {
		case len(r.Rules) > 1:
			var tp, fp []string
			for _, rr := range r.Rules {
				l := rr.Rule
				if i := strings.LastIndex(l, abreport.Suffix); i >= 0 {
					l = l[i+len(abreport.Suffix):]
				}
				tp = append(tp, l+" "+num(rr.Metrics.TPFiles))
				fp = append(fp, l+" "+num(rr.Metrics.FPFiles))
			}
			live = " · TP " + strings.Join(tp, " ") + " · FP " + strings.Join(fp, " ")
		case len(r.Rules) > 0:
			m := r.Rules[0].Metrics
			live = fmt.Sprintf(" · TP %s · FP %s", num(m.TPFiles), num(m.FPFiles))
		}
		return fmt.Sprintf("%s %d%% (%s/%s)%s · %s", ph, pct, num(ps.Done), num(ps.Planned), live, r.Elapsed.Round(100*time.Millisecond))
	}
	return string(r.Stage)
}

// unscannedText names the corpus files that timed out or failed:
// they are not non-matches, so the counts above are
// bounds. "" when every file was scanned.
func unscannedText(rep *rtreport.Report) string {
	var to, failed int
	for _, ps := range rep.Phases {
		to += ps.Timeouts
		failed += ps.Errors
	}
	if to+failed == 0 {
		return ""
	}
	var parts []string
	if to > 0 {
		parts = append(parts, fmt.Sprintf("%d timed out", to))
	}
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", failed))
	}
	var ids []string
	for _, e := range rep.Errors {
		if len(ids) == 3 {
			ids = append(ids, "…")
			break
		}
		if e.Timeout || !strings.Contains(e.Err, "missing from the store") {
			ids = append(ids, fmt.Sprintf("%.12s", e.SHA256))
		}
	}
	txt := "⚠ " + strings.Join(parts, ", ") + ": not counted as non-matches"
	if len(ids) > 0 {
		txt += " · " + strings.Join(ids, " ")
	}
	return txt
}

// phaseText is a phase's scan row: "mal 49,735 files · 104.2 GiB · 1m1.4s".
func phaseText(name string, ps plan.PhaseStats) string {
	return fmt.Sprintf("%s %s files · %s · %s", name, num(ps.Scanned), size(ps.Bytes), ps.Elapsed.Round(100*time.Millisecond))
}

func offsets(ps []rtreport.PatternHits) string {
	var parts []string
	for _, p := range ps {
		s := fmt.Sprintf("%s@0x%x", p.ID, p.Offsets[0])
		if p.Count > 1 {
			s += fmt.Sprintf(" (%d×)", p.Count)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// corpusLabel is a TP or FP row's four-letter corpus label: the list's own
// corpus ("malw" for a TP, "good" for an FP), or "both" for a file in both
// corpora, never the phase that happened to scan it (a file in both corpora
// is scanned once, in the malware phase).
func corpusLabel(t plan.Target, kind string) string {
	switch {
	case t.Mal && t.Good:
		return "both"
	case kind == HitFP:
		return "good"
	case kind == HitTP:
		return "malw"
	}
	return ph4(t.Phase.String())
}

// ph4 is a phase's four-letter label ("malw", "good", "othe").
func ph4(s string) string {
	if len(s) > 4 {
		return s[:4]
	}
	return fmt.Sprintf("%-4s", s)
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// num writes n with thousands separators.
func num(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func size(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func topCounts(m map[string]int, n int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, 0, n)
	for _, k := range keys[:min(len(keys), n)] {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	if len(keys) > n {
		parts = append(parts, fmt.Sprintf("+%d", len(keys)-n))
	}
	return strings.Join(parts, ", ")
}

// CursorSample implements views.SamplePicker: a reference, TP, FP or
// near-miss row's sample, so Enter opens it in place and O in a new tab.
func (v *View) CursorSample() (evidence.BufferID, bool) {
	t := v.CursorTarget()
	if t.Row != RowHit || t.SHA == (evidence.BufferID{}) {
		return evidence.BufferID{}, false
	}
	return t.SHA, true
}

// SampleAt implements views.SamplePicker.
func (v *View) SampleAt(p views.Point) (evidence.BufferID, bool) {
	if !v.MoveTo(p) {
		return evidence.BufferID{}, false
	}
	return v.CursorSample()
}

// SelectHit puts the cursor on the first row of a hit kind (tests).
func (v *View) SelectHit(kind string) bool {
	v.sync()
	for i, r := range v.rows {
		if r.kind == RowHit && r.t.Hit == kind {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}
