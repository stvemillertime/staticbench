// Package wizard is the rule wizard view:
// the template, the rule-level tuning
// (guard, filesize, N of, in code), the rule text with syntax colours and
// lint marks in its gutter, the lint findings and the metadata the schema
// asks for, ending in "save draft".
//
// The view only draws and reports what is under the cursor or a point;
// the shell owns the draft (internal/wizard) and runs every action as a
// command. Chips ([…]) are clickable; each maps to a Zone the shell binds
// to the chip's command. Rows are rebuilt only when State.Ver changes and
// only visible rows are drawn.
package wizard

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
	"staticbench/internal/wizard"
)

// State is the wizard as the view shows it.
type State struct {
	Ver uint64
	// Note replaces the body while there is no draft ("loading…").
	Note  string
	Draft *wizard.Draft
	R     wizard.Rendered
	Lint  wizard.LintResult
	// Linting: the lint shown is for an older version of the rule.
	Linting  bool
	Problems []wizard.Problem
	// Schema is where the metadata fields came from; SchemaErr why a
	// schema.toml was not used.
	Schema, SchemaErr string
	Saved             string // the last save ("saved drafts/x/Y.yar"), or why it failed
	SaveErr           bool
	Version           string // YARA-X version
	Test              TestState
	// Variants are the rule's A/B variants, A first; Active
	// is the one the editor shows.
	Variants []Variant
	Active   int
	// Publish is the promotion to prod. Published is
	// "published v1" while the rule shown is the one P promoted: the
	// title says it in place of "draft".
	Publish   PublishState
	Published string
	// Hood says whether the items in use come from one function's
	// neighborhood; HoodWeak when they are
	// scattered across unrelated functions.
	Hood     string
	HoodWeak bool
	// Edit is the rule text while it is typed into: its
	// lines are drawn in place of the rendered rule's, with the cursor.
	Edit *ruletext.Editor
	// Input is a one-line value being typed on its own row (the test's
	// goals): the row draws it in place of its value.
	Input *Input
}

// Input is a value typed on its row.
type Input struct {
	Field, Value string
}

// Options are how a new wizard view opens (they were
// package variables that tests set).
type Options struct {
	// TuneOpen shows the rule-wide tuning unfolded. It is one row until
	// asked for (the analyst found the wizard "extremely
	// busy"); tests that work the tuning set it.
	TuneOpen bool
	// LintOpen lists the lint's findings. They are one row that says how
	// many there are and names the worst until asked
	// for; tests that read the findings set it.
	LintOpen bool
}

// PublishState is a promotion as the view shows it: one line under the
// save row while it runs and after it ends.
type PublishState struct {
	Running bool
	Line    string // "publishing: test 42% · TP 3 · FP 0", "✓ published v2 …", "✗ blocked: …"
	OK, Bad bool   // the outcome's colour
	Why     []string
}

// Variant is one A/B variant as the view shows it.
type Variant struct {
	Label string // A, B, …
	From  string // "draft", "fork of A"
	// Tested is its rule name in an A/B run's compiled set.
	Tested string
}

// RowKind is what a row shows, and so which commands act on it.
type RowKind uint8

const (
	RowTitle    RowKind = iota // the template and rule name
	RowText                    // a dim line of explanation
	RowSection                 // a section header
	RowTuning                  // guard, size, N of, in code
	RowCond                    // the condition (generated or hand-written)
	RowRule                    // a line of rule text
	RowLint                    // a lint finding
	RowMeta                    // a metadata field (or the name)
	RowSave                    // save draft
	RowTest                    // the test header: run or cancel
	RowSpec                    // the goals (editable)
	RowStat                    // a test result line (metric, goal, verdict)
	RowHit                     // a sample: a reference, a TP or FP file, a near-miss
	RowVariant                 // the A/B variants
	RowPublish                 // the promotion's status
	RowTune                    // the template in one row: unfolds the rule-wide tuning
	RowLintHead                // the lint in one row: unfolds the findings
)

// Target is the object under the cursor or a point.
type Target struct {
	Row   RowKind
	Field string // RowMeta: "name" or a meta field; RowCond: "condition"; RowSpec: "goals"
	Line  int    // RowRule, RowLint: the rule line
	// RowHit: the sample, what the row is (HitRef, HitTP, HitFP, HitNear)
	// and, for a reference, whether it must match.
	SHA   evidence.BufferID
	Hit   string
	Match bool
	// Chip is the zone of the chip under a point (ZoneNone elsewhere).
	Chip views.Zone
	// Variant is the variant of a ZoneWizVariant chip (an index into
	// State.Variants); Note says why a gained or lost file is listed.
	Variant int
	Note    string
}

type seg struct {
	text    string
	role    theme.Role
	zone    views.Zone // a chip: clickable
	variant int
}

type row struct {
	kind  RowKind
	segs  []seg
	right []seg // drawn at the right edge
	t     Target
	// edit: a row of the text being typed (State.Edit), drawn by the
	// editor: the sub-th row of line t.Line (a line longer than the
	// panel is several).
	edit bool
	sub  int
}

type span struct {
	x0, x1  int
	zone    views.Zone
	variant int
}

// View is the wizard.
type View struct {
	state func() State
	ver   uint64
	built bool
	cur   State
	rows  []row
	nav   views.ListNav
	spans map[int][]span // chip columns of drawn rows, from the last frame
	w     int
	marks map[int]theme.Role // lint marks by rule line, for the typed text's gutter
	// tuneOpen: the rule-wide tuning is unfolded.
	tuneOpen bool
	// lintOpen: the lint's findings are listed under its row.
	lintOpen bool
	// Two columns (a panel SideBySide wide or wider): the first row stays
	// at the top over both, rows [head, split) are the rule at the left
	// and rows from split on the test at the right, each with its own
	// scroll (nav.Top is the left's, rtop the right's). split is 0 while
	// there is one column.
	wide        bool
	head, split int
	rtop        int
	back        [2]int // the row the cursor left each column on
}

// SideBySide is the panel width from which the test is drawn beside the
// rule, not under it.
const SideBySide = 120

// cols are the left column's width, and the right column's first cell and
// width. With one column the left is the whole panel.
func (v *View) cols() (lw, rx, rw int) {
	if !v.wide {
		return v.w, 0, 0
	}
	lw = (v.w - 1) / 2
	return lw, lw + 1, v.w - lw - 1
}

// column is the rows of the column that holds row i: its first row, how
// many it has, and where its scroll is kept.
func (v *View) column(i int) (base, n int, top *int) {
	if i >= v.split {
		return v.split, len(v.rows) - v.split, &v.rtop
	}
	return v.head, v.split - v.head, &v.nav.Top
}

// ensure scrolls just enough to show the cursor: in two columns, the
// column that holds it.
func (v *View) ensure() {
	if v.split == 0 {
		v.nav.EnsureVisible()
		return
	}
	v.nav.Cur = min(max(v.nav.Cur, 0), max(len(v.rows)-1, 0))
	vis := max(v.nav.Vis-v.head, 1)
	fit := func(top, cur, n int) int {
		if cur >= 0 && cur < n {
			if cur < top {
				top = cur
			} else if cur >= top+vis {
				top = cur - vis + 1
			}
		}
		return min(max(top, 0), max(n-vis, 0))
	}
	v.nav.Top = v.head + fit(v.nav.Top-v.head, v.nav.Cur-v.head, v.split-v.head)
	v.rtop = fit(v.rtop, v.nav.Cur-v.split, len(v.rows)-v.split)
}

// rowAt is the row drawn at p.
func (v *View) rowAt(p views.Point) (int, bool) {
	if v.split == 0 {
		return v.nav.RowAt(p.Y, 0)
	}
	lw, rx, _ := v.cols()
	y := p.Y - v.head
	switch {
	case p.Y < 0:
	case y < 0:
		return p.Y, true
	case p.X < lw:
		r := v.nav.Top + y
		return r, r < v.split
	case p.X >= rx:
		r := v.split + v.rtop + y
		return r, r < len(v.rows)
	}
	return 0, false
}

// New makes the view over the shell's state.
func New(state func() State, o Options) *View {
	v := &View{state: state, spans: map[int][]span{}, tuneOpen: o.TuneOpen, lintOpen: o.LintOpen}
	v.nav.Vis = 16
	return v
}

// Fold implements views.Folder: the condition row unfolds the tuning,
// the lint row its findings, and each folds them away.
func (v *View) Fold(p *views.Point) bool {
	v.sync()
	t := v.cursorTarget()
	if p != nil {
		var ok bool
		if t, ok = v.TargetAt(*p); !ok {
			return false
		}
	}
	switch t.Row {
	case RowTune:
		v.tuneOpen = !v.tuneOpen
	case RowLintHead:
		v.lintOpen = !v.lintOpen
	default:
		return false
	}
	v.rebuild(v.cur)
	v.SelectRow(t.Row)
	return true
}

// LintShown reports whether the lint's findings are listed.
func (v *View) LintShown() bool { return v.lintOpen }

// ShowLint lists (or folds away) the lint's findings.
func (v *View) ShowLint(open bool) {
	if v.lintOpen != open {
		v.lintOpen, v.built = open, false
	}
}

// TuneShown reports whether the tuning is unfolded.
func (v *View) TuneShown() bool { return v.tuneOpen }

// ShowTune unfolds (or folds) the tuning.
func (v *View) ShowTune(open bool) {
	if v.tuneOpen != open {
		v.tuneOpen, v.built = open, false
	}
}

// Name implements views.View.
func (v *View) Name() string { return "Wizard" }

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver {
		return
	}
	v.rebuild(s)
}

func chip(label string, z views.Zone) seg {
	return seg{text: "[" + label + "]", role: theme.Button, zone: z}
}

func (v *View) add(kind RowKind, t Target, segs ...seg) *row {
	t.Row = kind
	v.rows = append(v.rows, row{kind: kind, segs: segs, t: t})
	return &v.rows[len(v.rows)-1]
}

// text adds a dim line of explanation.
func (v *View) text(s string) {
	v.add(RowText, Target{}, seg{text: s, role: theme.Dim})
}

func (v *View) rebuild(s State) {
	keep := v.cursorTarget()
	v.cur, v.ver, v.built = s, s.Ver, true
	v.rows = v.rows[:0]
	d := s.Draft
	v.wide, v.head, v.split = d != nil && v.w >= SideBySide, 0, 0
	if d == nil {
		v.add(RowTitle, Target{}, seg{text: " RULE IN PROGRESS", role: theme.Title})
		v.text(" " + s.Note)
		v.finish(keep)
		return
	}
	r := s.R
	// The first row: what is done with the rule (the
	// wizard is the body of the Rules page's drawer, whose rule line
	// has the name and the state). In two columns it is drawn across
	// both.
	test := "T test"
	if s.Test.Running {
		test = "T cancel"
	}
	pub := "P publish"
	if s.Publish.Running {
		pub = "P cancel"
	}
	edit := "i type in it"
	if s.Edit != nil {
		edit = "esc done typing"
	}
	v.add(RowTitle, Target{Field: "name"}, seg{text: " "}, chip(edit, views.ZoneWizText), seg{text: " "},
		chip(test, views.ZoneWizTest), seg{text: " "}, chip("S save", views.ZoneWizSave), seg{text: " "},
		chip(pub, views.ZoneWizPublish), seg{text: " "}, chip("+ A/B", views.ZoneWizFork), seg{text: " "},
		chip("× close", views.ZoneWizRuleClose))
	head := 1
	if s.Note != "" {
		v.text(" " + s.Note)
	}
	// What the last save or publish said, under the name.
	problems := len(s.Problems) > 0 || wizard.CheckName(r.Name) != ""
	switch {
	case s.Saved != "" && s.SaveErr:
		v.add(RowSave, Target{}, seg{text: " ✗ " + s.Saved, role: theme.LintError})
	case s.Saved != "":
		v.add(RowSave, Target{}, seg{text: " " + s.Saved, role: theme.Dim})
	case problems || s.Lint.Errors() > 0:
		v.add(RowSave, Target{}, seg{text: " not ready to save: fix the ✗ under LINT", role: theme.Dim})
	}
	v.publishRows(s.Publish)
	// The variants have a row when there is more than one, or when the
	// one left came out of an A/B pick (the row says which was kept).
	if len(s.Variants) > 1 || (len(s.Variants) == 1 && s.Variants[0].From != "draft" && s.Variants[0].From != "") {
		v.variantRow(s)
	}
	switch {
	case d.Hand != "":
		v.handRows(s)
	default:
		v.tuneRow(s)
		if v.tuneOpen {
			v.tuneRows(s)
		}
	}
	v.ruleRows(s)
	// The test (steps 5 and 6's first half): under the rule,
	// or beside it in a wide panel.
	from := len(v.rows)
	v.testRows(s)
	if v.wide {
		v.head, v.split = head, from
		v.foldRight()
	} else {
		v.foldStacked(from)
	}
	sub := 0
	if s.Edit != nil { // the cursor row is the row being typed
		keep = Target{Row: RowRule}
		keep.Line, sub = s.Edit.CursorRow()
	}
	v.finish(keep)
	if sub > 0 { // finish found the line's first row
		for i := v.nav.Cur; i < len(v.rows) && v.rows[i].edit && v.rows[i].t.Line == keep.Line; i++ {
			if v.rows[i].sub == sub {
				v.nav.Cur = i
				v.ensure()
				break
			}
		}
	}
}

// tuneRow is the template and the tuning in one row: how the rule is
// generated from the cart's items. The items themselves, and how each is
// used, are the Cart's: the wizard lists none.
func (v *View) tuneRow(s State) {
	d, r := s.Draft, s.R
	used := 0
	for _, e := range r.Entries {
		if e.Used() {
			used++
		}
	}
	mark, word := "▸", "show the tuning"
	if v.tuneOpen {
		mark, word = "▾", "hide it"
	}
	segs := []seg{{text: " " + mark + " CONDITION ", role: theme.Link, zone: views.ZoneFold},
		{text: fmt.Sprintf("%d of the cart's %d items · ", used, len(r.Entries)), role: theme.Text, zone: views.ZoneFold},
		chip(string(d.Template), views.ZoneWizTemplate),
		{text: " · ", role: theme.Dim}, {text: "[" + word + "]", role: theme.Button, zone: views.ZoneFold}}
	if lw, _, _ := v.cols(); v.wide && segsWidth(segs) > lw {
		// The rule's column is too narrow for the row: its button goes
		// under it.
		v.add(RowTune, Target{}, segs[:3]...)
		v.add(RowTune, Target{}, seg{text: "     "}, segs[4])
	} else {
		v.add(RowTune, Target{}, segs...)
	}
	if v.tuneOpen {
		v.text(" " + d.Template.About())
	}
}

// variantRow is the A/B variants: a chip per variant (the active one
// lit), fork, and with more than one, keep and drop for the active one.
func (v *View) variantRow(s State) {
	segs := []seg{{text: " VARIANTS ", role: theme.Title}}
	for i, vr := range s.Variants {
		segs = append(segs, seg{text: "[" + vr.Label + "]", role: views.ChipRole(i == s.Active), zone: views.ZoneWizVariant, variant: i}, seg{text: " "})
	}
	segs = append(segs, chip("+ fork", views.ZoneWizFork))
	if len(s.Variants) > 1 {
		lbl := s.Variants[s.Active].Label
		segs = append(segs, seg{text: " "}, chip("keep "+lbl, views.ZoneWizPick), seg{text: " "}, chip("× drop "+lbl, views.ZoneWizDrop))
	}
	if s.Active < len(s.Variants) {
		segs = append(segs, seg{text: " · " + s.Variants[s.Active].Label + ": " + s.Variants[s.Active].From, role: theme.Dim})
	}
	v.add(RowVariant, Target{}, segs...)
}

// handRows replace the tuning while the rule text is edited by
// hand: the text below is the rule, as typed.
func (v *View) handRows(s State) {
	if len(s.R.Entries) == 0 {
		return // a rule from an idea: there is no cart to go back to
	}
	v.add(RowCond, Target{}, seg{text: fmt.Sprintf(" the cart (%d items) no longer shapes the rule: it is written by hand · ", len(s.R.Entries)), role: theme.Dim},
		chip("× back to generated", views.ZoneWizUnhand))
}

// tuneRows are the rule-wide tuning: the guard, the size, the N of, and
// the condition.
func (v *View) tuneRows(s State) {
	d, r := s.Draft, s.R
	g := d.GuardNow()
	if g == "" {
		g = "none"
	}
	n := "—"
	if r.Counted > 0 {
		n = fmt.Sprintf("%d of %d", r.N, r.Counted)
	}
	tun := []seg{{text: " guard "}, chip(g, views.ZoneWizGuard),
		{text: "  filesize < "}, chip(wizard.SizeLabel(d.SizeNow()), views.ZoneWizSize),
		{text: "  "}, chip(n, views.ZoneWizN)}
	if d.Template == wizard.CodePattern {
		state := "off"
		if d.InCodeNow() {
			state = "on"
		} else if d.InCode {
			state = "on (needs a PE guard)"
		}
		tun = append(tun, seg{text: "  in code "}, chip(state, views.ZoneWizInCode))
	}
	v.add(RowTuning, Target{}, tun...)
	if h := r.GuardHint(); h != "" {
		role := theme.Dim
		if r.HintWarns() {
			role = theme.LintWarning
		}
		v.add(RowText, Target{}, seg{text: " " + h, role: role})
	}
	if h := r.FinderHint(); h != "" {
		v.add(RowText, Target{}, seg{text: " " + h, role: theme.Dim})
	}
	if w := r.FinderWarning(); w != "" {
		v.add(RowText, Target{}, seg{text: " " + w, role: theme.LintWarning})
	}
	if s.Hood != "" {
		role := theme.Dim
		if s.HoodWeak {
			role = theme.LintWarning
		}
		v.add(RowText, Target{}, seg{text: " " + termsafe.Line(s.Hood), role: role}) // a function's name
	}
	if d.Cond != "" {
		v.add(RowCond, Target{Field: "condition"}, seg{text: " condition: hand-written · ", role: theme.Uncommon},
			seg{text: "[edit]", role: theme.Button, zone: views.ZoneWizEdit}, seg{text: " (empty restores the generated one)", role: theme.Dim})
	} else {
		v.add(RowCond, Target{Field: "condition"}, seg{text: " condition: generated · ", role: theme.Dim},
			seg{text: "[edit]", role: theme.Button, zone: views.ZoneWizEdit})
	}
}

// ruleRows are the rule text, the lint, the test and the metadata.
func (v *View) ruleRows(s State) {
	r := s.R
	// The rule text, with lint marks in the gutter.
	marks := map[int]wizard.Severity{}
	for _, f := range s.Lint.Findings {
		if f.Line > 0 {
			if old, ok := marks[f.Line]; !ok || f.Sev < old {
				marks[f.Line] = f.Sev
			}
		}
	}
	for _, p := range metaProblems(s) {
		marks[p.line] = wizard.SevError
	}
	lines := strings.Split(strings.TrimSuffix(r.Text, "\n"), "\n")
	v.marks = map[int]theme.Role{}
	for n, sev := range marks {
		v.marks[n] = sevSeg(sev, "").role
	}
	if s.Edit != nil {
		// Typing: the rows are the editor's, so the cursor is where the
		// text is. A line longer than the panel goes over as many rows
		// as it needs (it was cut, and scrolled sideways).
		v.add(RowSection, Target{}, seg{text: fmt.Sprintf("RULE · %d lines · typing · Esc when done · ", s.Edit.Lines()), role: theme.Title},
			chip("clear", views.ZoneRuleClear))
		lw, _, _ := v.cols()
		s.Edit.SetWidth(lw)
		for i := range s.Edit.Lines() {
			for k := range s.Edit.LineRows(i + 1) {
				rw := v.add(RowRule, Target{Line: i + 1}, seg{text: " ", zone: views.ZoneWizText})
				rw.edit, rw.sub = true, k
			}
		}
		lines = nil
	} else {
		sec := v.add(RowSection, Target{}, seg{text: fmt.Sprintf("RULE · %d lines · ", len(lines)), role: theme.Title},
			chip("i type in it", views.ZoneWizText), seg{text: " "}, chip("clear", views.ZoneRuleClear))
		if s.Draft.Hand != "" { // a hand-written rule takes mutations of strings
			sec.segs = append(sec.segs, seg{text: " "}, chip("+ mutations", views.ZoneWizMutate))
		}
	}
	for i, l := range lines {
		gut := seg{text: fmt.Sprintf("%3d  ", i+1), role: theme.Dim}
		if sev, ok := marks[i+1]; ok {
			gut = sevSeg(sev, fmt.Sprintf("%3d", i+1))
			gut.text += "  "
		}
		// A line longer than the panel (a long text string: a literal
		// cannot be broken in the rule) is folded: the rest follows on
		// rows of its own, further in than the line starts.
		in := len(l) - len(strings.TrimLeft(l, " ")) + 4
		w := v.foldWidth(len(gut.text))
		for n, part := range foldSegs(Highlight(l), w, max(w-in, 16)) {
			if n > 0 {
				part = append([]seg{{text: strings.Repeat(" ", len(gut.text)+in-2) + "↪ ", role: theme.Dim}}, part...)
			} else {
				part = append([]seg{gut}, part...)
			}
			for i := range part { // a click on the rule's text types there
				part[i].zone = views.ZoneWizText
			}
			v.add(RowRule, Target{Line: i + 1}, part...)
		}
	}

	// Lint (step 4): one row, which says whether the rule compiles, how
	// many findings there are and what the worst is. Unfolded, the
	// findings are listed under it. What the metadata lacks is among
	// them, on the line of the rule that holds the field
	// (there is no second list of the metadata to keep in step with the
	// rule's own).
	type finding struct {
		sev  wizard.Severity
		text string
		t    Target
	}
	var finds []finding
	for _, f := range s.Lint.Findings {
		finds = append(finds, finding{f.Sev, f.String(), Target{Line: f.Line}})
	}
	for _, p := range metaProblems(s) {
		finds = append(finds, finding{wizard.SevError, fmt.Sprintf("line %d: %s %s", p.line, p.field, p.text), Target{Line: p.line, Field: p.field}})
	}
	var count [3]int // errors, warnings, notes
	worst := -1
	for i, f := range finds {
		k := 2
		switch f.sev {
		case wizard.SevError:
			k = 0
		case wizard.SevWarning:
			k = 1
		}
		count[k]++
		if worst < 0 || f.sev < finds[worst].sev {
			worst = i
		}
	}
	mark := "▸"
	if v.lintOpen && len(finds) > 0 {
		mark = "▾"
	}
	head := []seg{{text: " " + mark + " LINT ", role: theme.Link, zone: views.ZoneFold}}
	// The YARA-X version is said when the row has no finding to name:
	// folded with findings, the room is the worst finding's.
	with := ""
	if v.lintOpen || len(finds) == 0 {
		with = " (yara-x " + s.Version + ")"
	}
	switch {
	case s.Lint.Compiles:
		head = append(head, seg{text: "✓ compiles" + with, role: theme.Text, zone: views.ZoneFold})
	case s.Lint.Findings == nil && s.Linting:
		head = append(head, seg{text: "compiling…", role: theme.Dim})
	default:
		head = append(head, seg{text: "✗ does not compile" + with, role: theme.LintError, zone: views.ZoneFold})
	}
	if s.Linting && (s.Lint.Compiles || s.Lint.Findings != nil) {
		head = append(head, seg{text: " · checking…", role: theme.Dim})
	}
	var parts []string
	for k, word := range [][2]string{{"error", "errors"}, {"warning", "warnings"}, {"note", "notes"}} {
		if n := count[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, plural(n, word[0], word[1])))
		}
	}
	ht := Target{}
	if len(finds) > 0 {
		role := theme.LintWarning
		if count[0] > 0 {
			role = theme.LintError
		} else if count[1] == 0 {
			role = theme.Dim
		}
		word := "show the findings"
		if v.lintOpen {
			word = "hide the findings"
		}
		head = append(head, seg{text: " · "}, seg{text: strings.Join(parts, ", "), role: role, zone: views.ZoneFold},
			seg{text: " · ", role: theme.Dim}, seg{text: "[" + word + "]", role: theme.Button, zone: views.ZoneFold})
		if !v.lintOpen {
			// Folded, the row is the worst finding: i on it types on
			// that line of the rule.
			f := finds[worst]
			m := sevSeg(f.sev, sevMark(f.sev))
			m.text = " · " + m.text + " "
			head = append(head, m, seg{text: f.text, role: theme.Text})
			ht.Line = f.t.Line
		}
	}
	v.add(RowLintHead, ht, head...)
	if v.lintOpen {
		for _, f := range finds {
			m := sevSeg(f.sev, sevMark(f.sev))
			m.text = "   " + m.text + " "
			v.add(RowLint, f.t, m, seg{text: f.text, role: theme.Text})
		}
	}
	if s.SchemaErr != "" {
		v.add(RowText, Target{}, seg{text: " ! schema.toml not used: " + s.SchemaErr, role: theme.LintWarning})
	}
}

// foldRight folds the test's rows to the right column's width: a row
// longer than it goes on under itself, further in.
func (v *View) foldRight() {
	_, _, w := v.cols()
	v.foldRows(v.split, w, nil)
}

// foldStacked folds the test's long result, goal and hint rows to the
// panel's width when the test is under the rule (a panel under 120
// columns): they used to end in "…". Rows of files and
// the rule's own rows are left whole.
func (v *View) foldStacked(from int) {
	v.foldRows(from, v.w, func(k RowKind) bool { return k == RowStat || k == RowSpec || k == RowText })
}

// foldRows folds the rows from i on to w cells, the ones fold says (nil:
// every one).
func (v *View) foldRows(from, w int, fold func(RowKind) bool) {
	tail := slices.Clone(v.rows[from:])
	v.rows = v.rows[:from]
	for _, r := range tail {
		if fold != nil && !fold(r.kind) {
			v.rows = append(v.rows, r)
			continue
		}
		in := 4
		if r.kind == RowStat {
			in = 12 // under the value, past the label
		}
		chips := 0 // the first row keeps the chips at its right edge
		for _, c := range r.right {
			chips += ansi.StringWidth(c.text)
		}
		if chips > 0 {
			chips++ // and a cell before them
		}
		if w < in+16+chips {
			v.rows = append(v.rows, r)
			continue
		}
		for n, part := range foldSegs(r.segs, w-chips, w-in, true) {
			fr := r
			if n > 0 {
				part = append([]seg{{text: strings.Repeat(" ", in)}}, part...)
				fr.right = nil
			}
			fr.segs = part
			v.rows = append(v.rows, fr)
		}
	}
}

// metaProblem is something the rule's metadata or name lacks, with the
// line of the rule to fix it on.
type metaProblem struct {
	line        int
	field, text string
}

// metaProblems places each problem on the rule's line that holds the
// field, on the meta: line when the field is not there, and on the first
// line for the name.
func metaProblems(s State) []metaProblem {
	var out []metaProblem
	lines := strings.Split(s.R.Text, "\n")
	find := func(field string) int {
		meta := 1
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if t == "meta:" {
				meta = i + 1
			}
			if rest, ok := strings.CutPrefix(t, field); ok && strings.HasPrefix(strings.TrimSpace(rest), "=") {
				return i + 1
			}
		}
		return meta
	}
	if msg := wizard.CheckName(s.R.Name); msg != "" {
		out = append(out, metaProblem{line: 1, field: "name", text: msg})
	}
	for _, p := range s.Problems {
		line := find(p.Field)
		if p.Field == "name" || p.Field == "rule" {
			line = 1
		}
		out = append(out, metaProblem{line: line, field: p.Field, text: p.Text})
	}
	return out
}

// publishRows are the promotion's status line and, when it was blocked,
// its reasons.
func (v *View) publishRows(p PublishState) {
	if p.Line == "" {
		return
	}
	role := theme.Dim
	switch {
	case p.OK:
		role = theme.TestPass
	case p.Bad:
		role = theme.LintError
	}
	v.add(RowPublish, Target{}, seg{text: " PUBLISH ", role: theme.Title}, seg{text: p.Line, role: role})
	for _, w := range p.Why {
		v.add(RowPublish, Target{}, seg{text: "   · " + w, role: theme.Dim})
	}
}

func (v *View) finish(keep Target) {
	v.nav.N = len(v.rows)
	if !v.select_(keep) && !v.selectable(v.nav.Cur) {
		v.first()
	}
	if v.split > 0 {
		v.ensure()
		return
	}
	v.nav.Clamp()
}

// select_ puts the cursor back on the same object after a rebuild.
func (v *View) select_(t Target) bool {
	if t.Row == RowTitle && t.Field == "" {
		return false
	}
	for i, r := range v.rows {
		if r.kind == t.Row && r.t.Field == t.Field && r.t.Line == t.Line && r.t.SHA == t.SHA && r.t.Hit == t.Hit {
			v.nav.Cur = i
			v.ensure()
			return true
		}
	}
	return false
}

func (v *View) selectable(i int) bool {
	return i >= 0 && i < len(v.rows) && v.rows[i].kind != RowSection && v.rows[i].kind != RowText
}

func (v *View) first() { v.nav.Cur = 0 }

// foldWidth is the text columns of a row whose text starts lead columns
// in: the panel's width as last drawn, and never more than the rule's own
// line length.
func (v *View) foldWidth(lead int) int {
	w := wizard.RuleWidth
	if lw, _, _ := v.cols(); lw > 0 {
		w = min(w, lw-lead-1)
	}
	return max(w, 24)
}

func segsWidth(segs []seg) int {
	total := 0
	for _, s := range segs {
		total += ansi.StringWidth(s.text)
	}
	return total
}

// foldSegs cuts a row's segments into rows: the first at most first
// columns wide, the others rest. A row that fits is returned whole. With
// words set a row ends after a space when there is one near its end
// (prose; rule text is cut where the room ends).
func foldSegs(segs []seg, first, rest int, words ...bool) [][]seg {
	total := segsWidth(segs)
	if total <= first {
		return [][]seg{segs}
	}
	var out [][]seg
	var cur []seg
	room := first
	for _, s := range segs {
		t := s.text
		for t != "" {
			if room <= 0 {
				out, cur, room = append(out, cur), nil, rest
			}
			head := ansi.Truncate(t, room, "")
			if head == "" { // a cell wider than the room left
				out, cur, room = append(out, cur), nil, rest
				continue
			}
			if len(words) > 0 && words[0] && len(head) < len(t) {
				if i := strings.LastIndexByte(head, ' '); i > 0 && i >= len(head)-16 {
					head = head[:i+1]
				}
			}
			part := s
			part.text = head
			cur = append(cur, part)
			room -= ansi.StringWidth(head)
			if len(head) < len(t) {
				room = 0 // the rest of the segment starts the next row
			}
			t = t[len(head):]
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	if len(out) == 0 {
		return [][]seg{segs}
	}
	return out
}

func sevMark(s wizard.Severity) string {
	switch s {
	case wizard.SevError:
		return "✗"
	case wizard.SevWarning:
		return "⚠"
	}
	return "·"
}

func sevSeg(s wizard.Severity, text string) seg {
	switch s {
	case wizard.SevError:
		return seg{text: text, role: theme.LintError}
	case wizard.SevWarning:
		return seg{text: text, role: theme.LintWarning}
	}
	return seg{text: text, role: theme.Dim}
}

// keywords are highlighted as SynKeyword.
var keywords = []string{"rule", "private", "global", "meta", "strings", "condition", "and", "or", "not",
	"of", "all", "any", "none", "them", "for", "in", "at", "filesize", "entrypoint", "true", "false",
	"ascii", "wide", "nocase", "xor", "base64", "base64wide", "fullword", "contains", "icontains",
	"startswith", "endswith", "matches", "defined", "with", "iequals"}

// Span is a run of rule text in one role.
type Span = ruletext.Span

// HighlightLine is Highlight for another view that shows rule text (the
// detection library).
func HighlightLine(l string) []Span {
	segs := Highlight(l)
	out := make([]Span, len(segs))
	for i, s := range segs {
		out[i] = Span{Text: s.text, Role: s.role}
	}
	return out
}

// FoldLine is HighlightLine cut into rows for a view with no room for the
// whole line: the first at most first columns wide, the others rest. A
// line that fits is one row.
func FoldLine(l string, first, rest int) [][]Span {
	rows := foldSegs(Highlight(l), max(first, 1), max(rest, 1))
	out := make([][]Span, len(rows))
	for i, row := range rows {
		out[i] = make([]Span, len(row))
		for j, s := range row {
			out[i][j] = Span{Text: s.text, Role: s.role}
		}
	}
	return out
}

// Highlight splits one line of YARA-X into coloured segments: comments,
// text literals, hex patterns and numbers, $/#/@ pattern references and
// keywords. It is a display tokenizer, not a parser: anything it does not
// know is plain text.
func Highlight(l string) []seg {
	var out []seg
	put := func(s string, r theme.Role) {
		if s == "" {
			return
		}
		if n := len(out); n > 0 && out[n-1].role == r {
			out[n-1].text += s
			return
		}
		out = append(out, seg{text: s, role: r})
	}
	word := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	for i := 0; i < len(l); {
		c := l[i]
		switch {
		case strings.HasPrefix(l[i:], "//"):
			put(l[i:], theme.SynComment)
			i = len(l)
		case c == '"':
			j := i + 1
			for j < len(l) && l[j] != '"' {
				if l[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j+1, len(l))
			put(l[i:j], theme.SynLiteral)
			i = j
		case c == '{' && strings.Contains(l[i:], "}") && i > 0 && strings.Contains(l[:i], "="):
			j := i + strings.IndexByte(l[i:], '}') + 1
			put(l[i:j], theme.SynNumber)
			i = j
		case c == '$' || c == '#' || c == '@' || c == '!':
			j := i + 1
			for j < len(l) && (word(l[j]) || l[j] == '*') {
				j++
			}
			if j == i+1 && c == '!' {
				put("!", theme.Text)
			} else {
				put(l[i:j], theme.SynVariable)
			}
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(l) && word(l[j]) {
				j++
			}
			put(l[i:j], theme.SynNumber)
			i = j
		case word(c):
			j := i
			for j < len(l) && word(l[j]) {
				j++
			}
			w := l[i:j]
			if slices.Contains(keywords, w) && (i == 0 || l[i-1] != '.') {
				put(w, theme.SynKeyword)
			} else {
				put(w, theme.Text)
			}
			i = j
		default:
			put(l[i:i+1], theme.Text)
			i++
		}
	}
	return out
}

func (v *View) cursorTarget() Target {
	if !v.built || !v.selectable(v.nav.Cur) {
		return Target{}
	}
	return v.rows[v.nav.Cur].t
}

// CursorTarget is the object under the cursor.
func (v *View) CursorTarget() Target { v.sync(); return v.cursorTarget() }

// TargetAt moves the cursor to the row at p and returns its object, with
// the chip under p.
func (v *View) TargetAt(p views.Point) (Target, bool) {
	if !v.MoveTo(p) {
		return Target{}, false
	}
	t := v.rows[v.nav.Cur].t
	for _, s := range v.spans[v.nav.Cur] {
		if p.X >= s.x0 && p.X < s.x1 {
			t.Chip = s.zone
			if s.zone == views.ZoneWizVariant {
				t.Variant = s.variant
			}
		}
	}
	return t, true
}

// EditAt is the rule line (from 1), which of its rows (from 0) and the
// column in that row, counted from the gutter, at p while the rule is
// typed in (a drag selects there). A p above or below
// the rule's rows is the first or last one; ok is false when p is beside
// them.
func (v *View) EditAt(p views.Point) (line, sub, x int, ok bool) {
	v.sync()
	first, last := -1, -1
	for i, rw := range v.rows {
		if rw.edit {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first < 0 {
		return 0, 0, 0, false
	}
	x0 := 0
	if v.split > 0 && first >= v.split {
		_, x0, _ = v.cols()
	}
	r, in := v.rowAt(p)
	switch {
	case in && r >= first && r <= last:
	case p.Y < 0 || (in && r < first):
		r = first
	default:
		r = last
	}
	return v.rows[r].t.Line, v.rows[r].sub, max(p.X-x0, 0), true
}

// SelectRow puts the cursor on the first row of a kind.
func (v *View) SelectRow(k RowKind) bool {
	v.sync()
	for i, r := range v.rows {
		if r.kind == k {
			v.nav.Cur = i
			v.ensure()
			return true
		}
	}
	return false
}

// SelectField puts the cursor on the lint's finding about a metadata
// field (a save its value blocks goes there).
func (v *View) SelectField(name string) bool {
	v.ShowLint(true)
	v.sync()
	for i, r := range v.rows {
		if r.kind == RowLint && r.t.Field == name {
			v.nav.Cur = i
			v.ensure()
			return true
		}
	}
	return false
}

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// Navigation (views.Navigator).
func (v *View) Top()    { v.sync(); v.nav.Cur, v.nav.Top, v.rtop = 0, 0, 0; v.ensure() }
func (v *View) Bottom() { v.sync(); v.nav.Cur = v.nav.N - 1; v.ensure() }

// Scroll implements views.Navigator. In two columns it scrolls the column
// the cursor is in.
func (v *View) Scroll(rows int) {
	v.sync()
	v.scroll(v.nav.Cur >= v.split, rows)
}

// ScrollAt implements views.PointScroller: the wheel scrolls the column
// it is over.
func (v *View) ScrollAt(p views.Point, rows int) {
	v.sync()
	lw, _, _ := v.cols()
	v.scroll(p.X >= lw, rows)
}

// scroll moves one column's rows, and the cursor with them when it is in
// that column and would leave the screen.
func (v *View) scroll(right bool, rows int) {
	if v.split == 0 {
		v.nav.ScrollRows(rows)
		return
	}
	at := v.head
	if right {
		at = v.split
	}
	base, n, top := v.column(at)
	off := base // nav.Top counts from the view's first row, rtop from the column's
	if right {
		off = 0
	}
	vis := max(v.nav.Vis-v.head, 1)
	t := min(max(*top-off+rows, 0), max(n-vis, 0))
	*top = off + t
	if cur := v.nav.Cur; cur >= v.head && (cur >= v.split) == right { // the first row is always drawn
		v.nav.Cur = base + min(max(cur-base, t), min(t+vis, n)-1)
	}
}

// Page implements views.Navigator.
func (v *View) Page(halves int) {
	v.sync()
	if v.split == 0 {
		v.nav.PageHalves(halves)
		return
	}
	base, n, _ := v.column(v.nav.Cur)
	d := halves * max((v.nav.Vis-v.head)/2, 1)
	v.nav.Cur = base + min(max(v.nav.Cur-base+d, 0), max(n-1, 0))
	v.ensure()
}

// side moves the cursor to the other column (h, l and the arrows in a
// wide panel): to the row it left there, or the column's first.
func (v *View) side(right bool) {
	cur := v.nav.Cur
	if v.split == 0 || cur < v.head || (cur >= v.split) == right {
		return
	}
	from, to := 0, 1
	if !right {
		from, to = 1, 0
	}
	v.back[from] = cur
	base, n, _ := v.column(v.head)
	if right {
		base, n, _ = v.column(v.split)
	}
	i := v.back[to]
	if i < base || i >= base+n || !v.selectable(i) {
		for i = base; i < base+n && !v.selectable(i); i++ {
		}
		if i >= base+n {
			return
		}
	}
	v.nav.Cur = i
	v.ensure()
}

// Move moves the cursor, skipping section headers and text rows.
func (v *View) Move(dx, dy int) {
	v.sync()
	if dx != 0 {
		v.side(dx > 0)
	}
	if dy == 0 {
		return
	}
	step := 1
	if dy < 0 {
		step = -1
	}
	for n := 0; n < abs(dy); n++ {
		i := v.nav.Cur + step
		for i >= 0 && i < len(v.rows) && !v.selectable(i) {
			i += step
		}
		if i < 0 || i >= len(v.rows) {
			break
		}
		v.nav.Cur = i
	}
	v.ensure()
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// MoveTo implements views.Navigator.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.rowAt(p)
	if !ok {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator: a chip's zone, or data.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	r, ok := v.rowAt(p)
	if !ok {
		return views.ZoneNone
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return s.zone
		}
	}
	if !v.selectable(r) {
		return views.ZoneNone
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
// In two columns it is the column the cursor is in.
func (v *View) ScrollPos() (top, visible, total int) {
	if v.split == 0 {
		return v.nav.ScrollPos()
	}
	base, n, t := v.column(max(v.nav.Cur, v.head))
	if t == &v.rtop {
		base = 0
	}
	return *t - base, max(v.nav.Vis-v.head, 1), n
}

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	v.sync()
	if !v.built || v.cur.Draft == nil {
		return views.ObjNone
	}
	switch v.cursorTarget().Row {
	case RowMeta:
		return views.ObjWizMeta
	case RowTitle, RowTuning, RowCond, RowRule, RowLint, RowLintHead, RowSave, RowPublish, RowTune:
		return views.ObjWizRule
	case RowTest, RowSpec, RowStat, RowHit:
		return views.ObjWizTest
	case RowVariant:
		return views.ObjWizVariant
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	t := v.cursorTarget()
	switch t.Row {
	case RowMeta:
		return "wizard meta " + t.Field
	case RowRule:
		return fmt.Sprintf("wizard line %d", t.Line)
	case RowHit:
		return fmt.Sprintf("wizard test %s %.12s", t.Hit, t.SHA)
	case RowTest, RowSpec, RowStat:
		return "wizard test"
	case RowVariant:
		return "wizard variants"
	}
	return "wizard"
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	if c.W != v.w { // rows are folded to the panel's width
		v.w, v.built = c.W, false
	}
	v.sync()
	v.nav.Vis = c.H
	v.ensure()
	clear(v.spans)
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	if v.split == 0 {
		for r := v.nav.Top; r < len(v.rows) && r < v.nav.Top+c.H; r++ {
			if r > v.nav.Top {
				b.WriteByte('\n')
			}
			b.WriteString(v.line(c, r, 0, c.W, false))
		}
		return b.String()
	}
	// Two columns under the head rows (the name, the rules in
	// progress): the rule, a line, the test.
	lw, rx, rw := v.cols()
	for r := 0; r < v.head && r < c.H; r++ {
		if r > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(v.line(c, r, 0, c.W, false))
	}
	for y := 0; y < c.H-v.head; y++ {
		b.WriteByte('\n')
		if l := v.nav.Top + y; l < v.split {
			b.WriteString(v.line(c, l, 0, lw, true))
		} else {
			b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", lw)))
		}
		b.WriteString(tk.Render(theme.Border, "│"))
		if r := v.split + v.rtop + y; r < len(v.rows) {
			b.WriteString(v.line(c, r, rx, rw, false))
		}
	}
	return b.String()
}

// line draws row r in w cells that start at cell x0 of the panel, filled
// to w when pad is set (something is drawn after it).
func (v *View) line(c views.Context, r, x0, w int, pad bool) string {
	tk := c.Tokens
	rw := v.rows[r]
	fill := func(s string, col int) string {
		if !pad || col >= w {
			return s
		}
		return s + tk.Render(theme.Text, strings.Repeat(" ", w-col))
	}
	if rw.edit && v.cur.Edit != nil {
		v.spans[r] = append(v.spans[r], span{x0: x0, x1: x0 + w, zone: views.ZoneWizText})
		s := v.cur.Edit.RenderRow(tk, rw.t.Line, rw.sub, ruletext.Opts{W: w, Editing: true, Marks: v.marks, HL: HighlightLine})
		return fill(s, ansi.StringWidth(s))
	}
	cursor := r == v.nav.Cur && v.selectable(r)
	rightW := 0
	for _, s := range rw.right {
		rightW += ansi.StringWidth(s.text)
	}
	if rightW > 0 && w < rightW+24 {
		rightW = 0 // too narrow: the text keeps the row
	}
	room := w - rightW
	col := 0
	var line strings.Builder
	curRole := theme.Selection
	if c.Focused {
		curRole = theme.Cursor
	}
	draw := func(s seg, limit int) {
		t := ansi.Truncate(strings.ReplaceAll(s.text, "\t", " "), max(limit-col, 0), "…")
		if t == "" {
			return
		}
		tw := ansi.StringWidth(t)
		if s.zone != views.ZoneNone {
			v.spans[r] = append(v.spans[r], span{x0: x0 + col, x1: x0 + col + tw, zone: s.zone, variant: s.variant})
		}
		switch {
		case cursor && !theme.Block(s.role):
			line.WriteString(tk.Render(curRole, t))
		default: // a button or a chip keeps its block on the cursor's row
			line.WriteString(tk.Render(s.role, t))
		}
		col += tw
	}
	for _, s := range rw.segs {
		draw(s, room)
	}
	if rightW > 0 {
		gap := strings.Repeat(" ", max(room-col, 0))
		if cursor {
			line.WriteString(tk.Render(curRole, gap))
		} else {
			line.WriteString(tk.Render(theme.Text, gap))
		}
		col = room
		for _, s := range rw.right {
			draw(s, w)
		}
	}
	if cursor {
		return line.String() + tk.Render(curRole, strings.Repeat(" ", max(w-col, 0)))
	}
	return fill(line.String(), col)
}
