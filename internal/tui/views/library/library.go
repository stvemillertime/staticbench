// Package library is the detection library view
// (`:library`): the rules grouped by
// rule set or TTP, each with its test status (a red ✗ when its
// last test failed, ~ when it was tested under another rule text, prelude
// or YARA-X), prevalence, reference binaries and A/B history.
//
// Enter opens an entry's reference binary in place, O (or [open]) in a
// new tab, with the rule selected so its matches are highlighted. The
// shell owns the data (read off the UI goroutine) and runs every action
// as a command; chips are clickable zones. Rows are rebuilt only when
// State.Ver changes, and only visible rows are drawn.
package library

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/publish/entry"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/ruletext"
	wizview "staticbench/internal/tui/views/wizard"
)

// Grouping is how entries are grouped.
type Grouping int

const (
	// BySet groups the rules by the rule set they are in: prod (the
	// published ones, on or off) and drafts.
	BySet Grouping = iota
	ByTTP
	// ByNone is one flat list: the whole library in the
	// sort order, which is what "sorted by name" means.
	ByNone
	// ByFolder groups the published rules by their folder in prod
	// (prod/sbrules: the rules of one import), with
	// the ones at prod's top and the drafts as groups of their own.
	ByFolder
	numGroupings
)

func (g Grouping) String() string {
	switch g {
	case ByTTP:
		return "ttp"
	case ByNone:
		return "nothing"
	case ByFolder:
		return "folder"
	}
	return "rule set"
}

// SortKey is the order of the rules, inside their groups.
type SortKey int

const (
	SortName   SortKey = iota // a to z
	SortMal                   // most malware files first
	SortGood                  // most goodware files first: the rules to look at
	SortState                 // failing first, then stale, then the rest
	SortVer                   // highest version first
	SortCommit                // last changed first
	SortWhere                 // drafts first, then the rules switched off, then the published
	SortTime                  // slowest first (the last profile's own time)
	numSorts
)

var sortNames = [...]string{"name", "malware matches", "goodware matches", "test result", "version", "last change", "state", "time"}

func (k SortKey) String() string { return sortNames[k] }

// Step is the next (or previous) grouping.
func (g Grouping) Step(n int) Grouping {
	return Grouping(((int(g)+n)%int(numGroupings) + int(numGroupings)) % int(numGroupings))
}

// State is the library as the view shows it.
type State struct {
	Ver     uint64
	Entries []entry.Entry
	Group   Grouping
	Note    string   // "loading…", an error; shown under the header
	Notes   []string // the library's own notes (untracked files, …)
	Running string   // a test of every rule in flight ("testing: corpus 41%")
	// Profiling is a profile of every rule in flight ("profiling 3/12").
	Profiling string
	// Importing is an import of rules in flight.
	Importing bool
	// Confirm is the rule a second press is awaited for (moving it back
	// to drafts; "discard:<rule>" for discarding its draft); Busy the
	// rules being worked on, with what the row says.
	Confirm string
	Busy    map[string]string
	// Drawer is the rule under the cursor, shown and edited at the
	// bottom of the view; nil when no rule is.
	Drawer *Drawer
	// InProgress are the rules being written and not saved to the
	// library yet: the list's first group.
	InProgress []Progress
}

// Progress is a rule in progress as its row shows it.
type Progress struct {
	// Key names the rule for the cursor: it stays the same while the
	// rule is in progress.
	Key  string
	Name string
	// From is where it came from: a sample's name, "blank", "library",
	// "mutation", "agent", or a closed sample's name.
	From string
	// State is what was done to it ("edited", "by hand", "saved",
	// "published v1"), Lint and Test its last check and test, each in
	// its role.
	State    string
	Lint     string
	LintRole theme.Role
	Test     string
	TestRole theme.Role
	Busy     bool // it cannot be closed now (a test, a save or a publish runs)
	// SavedAs is the name the rule has in drafts once it is saved ("":
	// not saved yet). A saved rule is one of the library's: its row is
	// drawn where its draft is listed, in place of the draft's own row,
	// and not under IN PROGRESS. One rule is one row.
	SavedAs string
}

// Body draws a drawer's body in the drawer's rows: the rule wizard over
// a rule in progress.
type Body interface {
	Render(c views.Context) string
}

// Drawer is the bottom part of the Library: the text of the rule under
// the cursor, typed into in place, with what can be done with it. The
// analyst: "i should not 'show/hide' a rule on a per row basis. there
// should be a 'drawer' on the bottom that lets me see and edit rule
// content."
type Drawer struct {
	Rule string
	Ed   *ruletext.Editor
	// Editing: keys go to the text.
	Editing bool
	// Versions are the rule's texts (the published one, its draft); the
	// active one is shown.
	Versions []DrawerChip
	// Actions are the buttons, left to right.
	Actions []DrawerChip
	// Marks colour the numbers of the lines the lint has findings on.
	Marks map[int]theme.Role
	// Status is the drawer's last line: the lint, the last test, the
	// last save.
	Status []DrawerText
	// Test is the rule's TEST area, under its text: the last test of
	// this text, or the one running, as the wizard draws it for a rule
	// in progress (wizview.TestLines). Nil before the rule is tested.
	Test [][]wizview.TestSeg
	// Body, when set, draws everything under the rule line (a rule in
	// progress: its text and the wizard's report); the text, the buttons
	// and the status line are then the body's own. State is what the
	// rule line says after the name, and BodyFocused that the keys go to
	// the body.
	Body        Body
	State       string
	BodyFocused bool
}

// DrawerChip is a version chip or a button of the drawer.
type DrawerChip struct {
	Label  string
	Zone   views.Zone
	Active bool // the version shown
	Index  int  // which version
}

// DrawerText is a run of the drawer's status line.
type DrawerText struct {
	Text string
	Role theme.Role
}

type rowKind uint8

const (
	rowHeader rowKind = iota
	rowNote
	rowCols // the column headings
	rowFilter
	rowGroup
	rowEntry
	rowText     // a line of an entry's unfolded details and rule text
	rowProgress // a rule in progress (i: its index in State.InProgress)
)

type seg struct {
	text string
	role theme.Role
	zone views.Zone
	// heads: the text is the column headings, and the ones that sort
	// are drawn as such (views.SortHeads).
	heads bool
}

// sortHeads are the headings a click sorts by; refs, A/B and ttp are not.
var sortHeads = []string{"rule", "state", "ver", "mal", "good", "time"}

type row struct {
	kind  rowKind
	i     int // entry index (rowEntry)
	segs  []seg
	right []seg
}

type span struct {
	x0, x1 int
	zone   views.Zone
}

// dspan is a chip of the drawer, on row y of the view.
type dspan struct {
	y, x0, x1 int
	zone      views.Zone
	index     int
}

// View is the library.
type View struct {
	state func() State
	ver   uint64
	built bool
	w     int // the width last drawn at: the header is laid out for it
	cur   State
	rows  []row
	nav   views.ListNav
	spans map[int][]span
	// The drawer as last drawn: the rows the list has above it, where
	// its text starts, and its chips (y is a row of the view).
	listH, textTop, textH int
	textW                 int // the cells the drawer's text has (the left half beside a test)
	bodyTop, bodyH        int // the drawer's body (a rule in progress), 0 rows with none
	lastH                 int // the rows last drawn in
	dspans                []dspan
	// drawerWant is the drawer's height the analyst asked for, in rows;
	// 0 is the default. drawerH is the height last
	// drawn, after the clamp, which a drag starts from.
	drawerWant, drawerH int
	// nameW is the rule column's width, from the longest name listed.
	nameW int

	// filter narrows the list to the rules whose name, tags,
	// description, author, file, commit or text hold every word typed;
	// filterEdit draws the typing cursor. hay is each
	// entry's text to search, lowercased once per state. sort and rev are
	// the order inside a group. shown is how many rules are listed.
	filter     string
	filterEdit bool
	hay        []string
	hayVer     uint64
	hayOK      bool
	lower      []string // each rule's name in lower case, for the sort
	nameVer    uint64
	nameOK     bool
	sort       SortKey
	rev        bool
	dirty      bool
	shown      int
	shownProg  int // the rules in progress the filter lists
}

// SetFilter implements views.Filterer.
func (v *View) SetFilter(text string, editing bool) {
	if text != v.filter {
		v.filter, v.dirty = text, true
	}
	if editing != v.filterEdit {
		v.filterEdit, v.dirty = editing, true
	}
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.filter }

// Shown is how many rules the filter lists.
func (v *View) Shown() int { v.sync(); return v.shown }

// CycleSort implements views.Sorter: the next order.
func (v *View) CycleSort() {
	v.sort, v.rev, v.dirty = (v.sort+1)%numSorts, false, true
}

// SortOrder is the order's name, with "reversed" when it is.
func (v *View) SortOrder() string {
	if v.rev {
		return v.sort.String() + ", reversed"
	}
	return v.sort.String()
}

// SetSort sorts by k; the same order again reverses it.
func (v *View) SetSort(k SortKey) {
	if k == v.sort {
		v.rev = !v.rev
	} else {
		v.sort, v.rev = k, false
	}
	v.dirty = true
}

// SortAt implements views.SortClicker: a click on a column heading sorts
// by that column, and again reverses it.
func (v *View) SortAt(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || (v.rows[r].kind != rowCols && v.rows[r].kind != rowHeader) {
		return false
	}
	if v.rows[r].kind == rowHeader { // the [sorted by] button: the next order
		v.CycleSort()
		return true
	}
	x := p.X - entryLead
	switch {
	case x < v.nameW:
		v.SetSort(SortName)
	case x < v.nameW+1+wWhere:
		v.SetSort(SortWhere)
	case x < v.nameW+1+wWhere+1+wVer:
		v.SetSort(SortVer)
	case x < v.nameW+1+wWhere+1+wVer+1+wMal:
		v.SetSort(SortMal)
	case x < v.nameW+1+wWhere+1+wVer+1+wMal+1+wGood:
		v.SetSort(SortGood)
	case x >= v.nameW+1+wWhere+1+wVer+1+wMal+1+wGood+1+wRefs+1+wAB &&
		x < v.nameW+1+wWhere+1+wVer+1+wMal+1+wGood+1+wRefs+1+wAB+1+wTime:
		v.SetSort(SortTime)
	default: // refs, A/B and ttp do not sort
		return false
	}
	return true
}

// haystack is entry i's text to search, lowercased, built once per state.
func (v *View) haystack(s State, i int) string {
	if !v.hayOK || v.hayVer != s.Ver || len(v.hay) != len(s.Entries) {
		v.hay, v.hayVer, v.hayOK = make([]string, len(s.Entries)), s.Ver, true
	}
	if v.hay[i] == "" {
		e := s.Entries[i]
		v.hay[i] = strings.ToLower(strings.Join([]string{e.Rule, strings.Join(e.TTP, " "), e.Description,
			e.Author, e.Case, "v" + e.Version, e.Score, string(e.State), e.StateWhy, e.File, e.Commit, e.Text, whereWord(e)}, "\n"))
	}
	return v.hay[i]
}

// matches reports whether entry i passes the typed filter: every word is
// somewhere in its text, in any case.
func (v *View) matches(s State, i int, words []string) bool {
	if len(words) == 0 {
		return true
	}
	hay := v.haystack(s, i)
	for _, w := range words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// WhereOf is the entry's place; an entry that names none is published.
func WhereOf(e entry.Entry) entry.Where {
	if e.Where == "" {
		return entry.Published
	}
	return e.Where
}

// whereWord is the state column's word.
func whereWord(e entry.Entry) string {
	switch WhereOf(e) {
	case entry.Off:
		return "off"
	case entry.Draft:
		return "draft"
	}
	return "pub"
}

// whereRank orders the places for SortWhere: what is not matching first.
func whereRank(e entry.Entry) int {
	switch WhereOf(e) {
	case entry.Draft:
		return 0
	case entry.Off:
		return 1
	}
	return 2
}

// stateRank orders the states for SortState: what needs a look first.
func stateRank(st entry.State) int {
	switch st {
	case entry.StateFail:
		return 0
	case entry.StateStale:
		return 1
	case entry.StateUntested:
		return 2
	}
	return 3
}

// ownTime is an entry's last profile time, -1 with none (sorted last).
func ownTime(e entry.Entry) time.Duration {
	if e.Profile == nil {
		return -1
	}
	return e.Profile.Own
}

// commitDate is the date of an entry's commit line ("<hash> <date> …").
func commitDate(c string) string {
	if f := strings.Fields(c); len(f) > 1 {
		return f[1]
	}
	return ""
}

// versionParts is a version as dotted numbers ("10" after "9"), its
// trailing zeros dropped so "1" and "1.0" compare equal as numbers.
func versionParts(v string) []int {
	fs := strings.Split(v, ".")
	out := make([]int, len(fs))
	for i, f := range fs {
		out[i], _ = strconv.Atoi(f)
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return out
}

// order sorts entry indices ids by the view's sort; ties go by name.
func (v *View) order(s State, ids []int) {
	name := func(a, b int) int {
		return cmp.Or(strings.Compare(v.lower[a], v.lower[b]), cmp.Compare(a, b))
	}
	// A key that takes work to read is read once an entry, not once a
	// comparison: one group can be the whole library (grouped by rule
	// set, 10,000 rules in prod), and the sort is a keystroke.
	var dates map[int]string
	var vers map[int][]int
	switch v.sort {
	case SortCommit:
		dates = make(map[int]string, len(ids))
		for _, i := range ids {
			dates[i] = commitDate(s.Entries[i].Commit)
		}
	case SortVer:
		vers = make(map[int][]int, len(ids))
		for _, i := range ids {
			vers[i] = versionParts(s.Entries[i].Version)
		}
	}
	slices.SortStableFunc(ids, func(a, b int) int {
		x, y := &s.Entries[a], &s.Entries[b]
		c := 0
		switch v.sort {
		case SortMal:
			c = cmp.Compare(y.Prev.MalFiles, x.Prev.MalFiles)
		case SortGood:
			c = cmp.Compare(y.Prev.GoodFiles, x.Prev.GoodFiles)
		case SortState:
			c = cmp.Compare(stateRank(x.State), stateRank(y.State))
		case SortVer:
			c = cmp.Or(slices.Compare(vers[b], vers[a]), strings.Compare(y.Version, x.Version))
		case SortCommit:
			c = strings.Compare(dates[b], dates[a])
		case SortWhere:
			c = cmp.Compare(whereRank(*x), whereRank(*y))
		case SortTime:
			c = cmp.Compare(ownTime(*y), ownTime(*x))
		}
		if c == 0 {
			c = name(a, b)
		}
		if v.rev {
			c = -c
		}
		return c
	})
}

// New makes the view over the shell's state.
func New(state func() State) *View {
	v := &View{state: state, spans: map[int][]span{}}
	v.nav.Vis = 16
	return v
}

// GlossScopes implements views.Scoped: the list's and the drawer's own
// words, then the wizard's, whose TEST rows the drawer draws for a saved
// rule (Drawer.Test).
func (v *View) GlossScopes() []string { return []string{"Rules", "Wizard"} }

// Name implements views.View.
func (v *View) Name() string { return "Rules" }

// segsWidth is the cells segs take.
func segsWidth(segs []seg) int {
	w := 0
	for _, s := range segs {
		w += ansi.StringWidth(s.text)
	}
	return w
}

func (v *View) sync() {
	s := v.state()
	if v.built && s.Ver == v.ver && !v.dirty {
		return
	}
	v.dirty = false
	v.rebuild(s)
}

// Badge is an entry's test state as a glyph and role.
func Badge(st entry.State) (string, theme.Role) {
	switch st {
	case entry.StatePass:
		return "✓", theme.TestPass
	case entry.StateFail:
		return "✗", theme.LintError
	case entry.StateStale:
		return "~", theme.Uncommon
	case entry.StateIncomplete:
		return "?", theme.Uncommon
	case entry.StateUntested:
		return "–", theme.Dim
	}
	return "·", theme.Dim
}

// groupsOf lists the groups an entry belongs to.
func groupsOf(e entry.Entry, g Grouping) []string {
	switch g {
	case ByTTP:
		if len(e.TTP) == 0 {
			return []string{"(no ttp)"}
		}
		return e.TTP
	case ByNone:
		return []string{""}
	}
	if WhereOf(e) == entry.Draft {
		return []string{rulesetDrafts}
	}
	// The first folder of the rule's path in prod: an import's name.
	if i := strings.IndexByte(e.File, '/'); i > 0 && g == ByFolder {
		return []string{rulesetProd + "/" + e.File[:i]}
	}
	return []string{rulesetProd}
}

// The rule sets a library entry is in, as the group heading names them.
const (
	rulesetProd   = "prod"
	rulesetDrafts = "drafts"
)

func (v *View) rebuild(s State) {
	keep, had := v.cursorKey()
	v.cur, v.ver, v.built = s, s.Ver, true
	v.rows = v.rows[:0]
	fails := 0
	for _, e := range s.Entries {
		if e.State == entry.StateFail {
			fails++
		}
	}
	words := strings.Fields(strings.ToLower(v.filter))
	var keepIdx []int
	for i := range s.Entries {
		if v.matches(s, i, words) {
			keepIdx = append(keepIdx, i)
		}
	}
	v.shown = len(keepIdx)
	var keepProg []int
	for i, p := range s.InProgress {
		hay := strings.ToLower(p.Name + "\n" + p.From + "\n" + p.State + "\nin progress")
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(hay, w)
		}
		if ok {
			keepProg = append(keepProg, i)
		}
	}
	v.shownProg = len(keepProg)
	count := fmt.Sprintf("RULES · %s in the library", views.Commas(len(s.Entries)))
	notSaved := 0
	for _, p := range s.InProgress {
		if p.SavedAs == "" {
			notSaved++
		}
	}
	if notSaved > 0 {
		count = fmt.Sprintf("RULES · %d in progress · %s in the library", notSaved, views.Commas(len(s.Entries)))
	}
	if len(words) > 0 {
		count = fmt.Sprintf("RULES · %s of %s rules", views.Commas(v.shown+len(keepProg)), views.Commas(len(s.Entries)+len(s.InProgress)))
	}
	head := []seg{{text: count, role: theme.Title}}
	if fails > 0 {
		head = append(head, seg{text: fmt.Sprintf(" · %d failing", fails), role: theme.LintError})
	}
	// The page's actions sit at the right end of its first row, each a
	// button; what the list is grouped by reads as a sentence.
	head = append(head, seg{text: " · grouped by ", role: theme.Dim}, seg{text: "[" + s.Group.String() + "]", role: theme.Button, zone: views.ZoneLibGroup},
		seg{text: " sorted by ", role: theme.Dim}, seg{text: "[" + v.SortOrder() + "]", role: theme.Button, zone: views.ZoneSort})
	var acts []seg
	if s.Running != "" {
		acts = append(acts, seg{text: s.Running + " ", role: theme.Dim}, seg{text: "[R cancel]", role: theme.Button, zone: views.ZoneLibTest})
	} else {
		acts = append(acts, seg{text: "[R test all]", role: theme.Button, zone: views.ZoneLibTest})
	}
	acts = append(acts, seg{text: "  "})
	if s.Profiling != "" {
		acts = append(acts, seg{text: s.Profiling + " ", role: theme.Dim}, seg{text: "[B cancel]", role: theme.Button, zone: views.ZoneLibProfile})
	} else {
		acts = append(acts, seg{text: "[B profile]", role: theme.Button, zone: views.ZoneLibProfile})
	}
	acts = append(acts, seg{text: "  "}, seg{text: "[+ new rule]", role: theme.Button, zone: views.ZoneLibNew},
		seg{text: " "}, seg{text: "[+ mutations]", role: theme.Button, zone: views.ZoneLibMutate}, seg{text: " "})
	if s.Importing {
		acts = append(acts, seg{text: "importing…", role: theme.Dim})
	} else {
		acts = append(acts, seg{text: "[+ import…]", role: theme.Button, zone: views.ZoneLibImport})
	}
	if v.w > 0 && segsWidth(head)+segsWidth(acts)+1 > v.w {
		// Too narrow for both: the buttons get a row of their own under
		// the sentence, so neither is cut.
		v.rows = append(v.rows, row{kind: rowHeader, segs: head}, row{kind: rowNote, segs: append([]seg{{text: " "}}, acts...)})
	} else {
		v.rows = append(v.rows, row{kind: rowHeader, segs: head, right: acts})
	}
	note := func(text string, role theme.Role) {
		v.rows = append(v.rows, row{kind: rowNote, segs: []seg{{text: " " + text, role: role}}})
	}
	if s.Note != "" {
		note(s.Note, theme.Dim)
	}
	for _, n := range s.Notes {
		note(n, theme.Uncommon)
	}
	if len(s.Entries) == 0 && s.Note == "" {
		note("no rules in the library yet: [+ new rule] starts one, W builds one from the cart; S saves a draft and P publishes it", theme.Dim)
	}
	if len(s.Entries)+len(s.InProgress) > 0 {
		v.rows = append(v.rows, row{kind: rowFilter})
	}
	if len(words) > 0 && v.shown+len(keepProg) == 0 {
		note("no rule holds "+strconv.Quote(v.filter)+": the name, tags, description, author, file and the rule's text are searched", theme.Dim)
	}
	if !v.nameOK || v.nameVer != s.Ver || len(v.lower) != len(s.Entries) {
		v.nameW, v.nameVer, v.nameOK = 12, s.Ver, true
		v.lower = make([]string, len(s.Entries))
		for i, e := range s.Entries {
			v.nameW = min(max(v.nameW, ansi.StringWidth(e.Rule)), 44)
			v.lower[i] = strings.ToLower(e.Rule)
		}
		for _, p := range s.InProgress {
			v.nameW = min(max(v.nameW, ansi.StringWidth(p.Name)), 44)
		}
	}
	if v.shown > 0 {
		// The heading of the column the list is sorted by carries the mark.
		h := map[SortKey]string{SortName: "rule", SortVer: "ver", SortMal: "mal", SortGood: "good", SortWhere: "state", SortTime: "time"}
		if _, ok := h[v.sort]; ok {
			mark := "▾"
			if v.rev {
				mark = "▴"
			}
			h[v.sort] += mark
		}
		v.rows = append(v.rows, row{kind: rowCols, segs: []seg{{text: colLine(v.nameW, h[SortName], h[SortWhere], h[SortVer], h[SortMal], h[SortGood], "refs", "A/B", h[SortTime]) + "  ttp", role: theme.Dim, zone: views.ZoneSort, heads: true}}})
	}
	// A rule in progress that is saved has a draft in the library: its
	// row goes where that draft is listed (below), and the draft's own
	// row is not drawn. One rule is one row.
	listed := map[string]bool{} // rules whose draft the list shows
	for _, i := range keepIdx {
		if e := s.Entries[i]; WhereOf(e) == entry.Draft || e.Pending != nil {
			listed[e.Rule] = true
		}
	}
	saved := map[string][]int{} // by the draft's rule name
	var unsaved []int
	for _, i := range keepProg {
		if n := s.InProgress[i].SavedAs; n != "" && listed[n] {
			saved[n] = append(saved[n], i)
		} else {
			unsaved = append(unsaved, i)
		}
	}
	// The rules not saved yet come first: they are only here.
	if len(unsaved) > 0 {
		v.rows = append(v.rows, row{kind: rowGroup, segs: []seg{{text: "IN PROGRESS", role: theme.Title},
			{text: fmt.Sprintf(" · %d", len(unsaved)), role: theme.Dim}, {text: " · not in the library until saved (S)", role: theme.Dim}}})
		for _, i := range unsaved {
			v.rows = append(v.rows, row{kind: rowProgress, i: i})
		}
	}
	groups := map[string][]int{}
	var names []string
	for _, i := range keepIdx {
		e := s.Entries[i]
		for _, g := range groupsOf(e, s.Group) {
			if _, ok := groups[g]; !ok {
				names = append(names, g)
			}
			groups[g] = append(groups[g], i)
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	for _, g := range names {
		ids := groups[g]
		v.order(s, ids)
		if s.Group != ByNone {
			v.rows = append(v.rows, row{kind: rowGroup, segs: []seg{{text: strings.ToUpper(s.Group.String()) + " ", role: theme.Dim},
				{text: g, role: theme.Title}, {text: " · " + views.Commas(len(ids)), role: theme.Dim}}})
		}
		for _, i := range ids {
			// An entry's row is laid out when it is drawn (Render): a
			// library of thousands of rules is rebuilt at each letter of
			// the filter, and only a screen of them is seen.
			e := s.Entries[i]
			open := saved[e.Rule]
			if len(open) == 0 || WhereOf(e) != entry.Draft {
				// A published rule keeps its row; its draft, open in
				// the wizard, is the row under it.
				v.rows = append(v.rows, row{kind: rowEntry, i: i})
			}
			for _, pi := range open {
				v.rows = append(v.rows, row{kind: rowProgress, i: pi})
			}
		}
	}
	v.nav.N = len(v.rows)
	if !had || !v.selectKey(keep) {
		if !v.pickable(v.nav.Cur) {
			v.first()
		}
	}
	v.nav.Clamp()
}

// progressRow lays out a rule in progress: a dot, its name, where it
// came from, and what its last check and test said.
func (v *View) progressRow(s State, i int) row {
	p := s.InProgress[i]
	// The name and where it came from may be a sample's text: their
	// hidden characters are written as escapes.
	name := ansi.Truncate(termsafe.Line(p.Name), v.nameW, "…")
	segs := []seg{{text: " ● ", role: theme.Uncommon}, {text: name + strings.Repeat(" ", max(v.nameW-ansi.StringWidth(name), 0)), role: theme.Text}}
	if p.From != "" {
		segs = append(segs, seg{text: " · " + termsafe.Line(p.From), role: theme.Dim})
	}
	if p.State != "" {
		segs = append(segs, seg{text: "  " + p.State, role: theme.Uncommon})
	}
	if p.Lint != "" {
		segs = append(segs, seg{text: "  " + p.Lint, role: p.LintRole})
	}
	if p.Test != "" {
		segs = append(segs, seg{text: "  " + p.Test, role: p.TestRole})
	}
	var right []seg
	if !p.Busy {
		right = []seg{{text: "[× close]", role: theme.Button, zone: views.ZoneWizRuleClose}}
	}
	return row{kind: rowProgress, i: i, segs: segs, right: right}
}

// Column widths after the rule name: version, malware files,
// goodware files, references, A/B decisions, the last profile's time.
// Numbers are right-aligned under their headings, so a column reads down
// the page.
const (
	wVer, wMal, wGood, wRefs, wAB = 4, 6, 5, 5, 4
	wTime                         = 6 // "~1.25s"
	wWhere                        = 5 // "draft"
	entryLead                     = 3 // " ✓ "
)

func rpad(s string, w int) string {
	return strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)) + s
}

// colLine is the column headings, laid out as an entry row is.
func colLine(nameW int, name, where, ver, mal, good, refs, ab, tm string) string {
	n := ansi.Truncate(name, nameW, "…")
	return strings.Repeat(" ", entryLead) + n + strings.Repeat(" ", nameW-ansi.StringWidth(n)) +
		" " + where + strings.Repeat(" ", max(wWhere-ansi.StringWidth(where), 0)) +
		" " + rpad(ver, wVer) + " " + rpad(mal, wMal) + " " + rpad(good, wGood) + " " + rpad(refs, wRefs) + " " + rpad(ab, wAB) + " " + rpad(tm, wTime)
}

func (v *View) entryRow(s State, i int) row {
	e := s.Entries[i]
	glyph, role := Badge(e.State)
	name := ansi.Truncate(e.Rule, v.nameW, "…")
	// A rule that is off is dim from end to end: it is there, and it is
	// not working.
	where := WhereOf(e)
	nameRole, whereRole := theme.Text, theme.TestPass
	switch where {
	case entry.Off:
		nameRole, whereRole = theme.Dim, theme.Dim
	case entry.Draft:
		whereRole = theme.Uncommon
	}
	word := whereWord(e)
	segs := []seg{{text: " " + glyph + " ", role: role}, {text: name + strings.Repeat(" ", v.nameW-ansi.StringWidth(name)), role: nameRole},
		{text: " " + word + strings.Repeat(" ", wWhere-len(word)), role: whereRole}}
	ver := "—"
	if e.Version != "" {
		ver = "v" + e.Version
	}
	segs = append(segs, seg{text: " " + rpad(ver, wVer), role: theme.Dim})
	count := func(n int, w int, role theme.Role) seg {
		if !e.HasPrev {
			return seg{text: " " + rpad("—", w), role: theme.Dim}
		}
		if n == 0 {
			role = theme.Dim
		}
		return seg{text: " " + rpad(views.Count(n), w), role: role}
	}
	segs = append(segs, count(e.Prev.MalFiles, wMal, theme.CountMal), count(e.Prev.GoodFiles, wGood, theme.CountGood))
	segs = append(segs, seg{text: " " + rpad(fmt.Sprint(len(e.Match)+len(e.NoMatch)), wRefs), role: theme.Dim})
	ab := "—"
	if len(e.Decisions) > 0 {
		ab = fmt.Sprint(len(e.Decisions))
	}
	segs = append(segs, seg{text: " " + rpad(ab, wAB), role: theme.Dim})
	segs = append(segs, timeSeg(e))
	if !e.HasPrev && where == entry.Published {
		segs = append(segs, seg{text: "  not indexed", role: theme.Dim})
	}
	if e.Pending != nil {
		next := "next version"
		if e.Pending.Version != "" {
			next = "v" + e.Pending.Version
		}
		segs = append(segs, seg{text: "  +" + next + " draft", role: theme.Uncommon})
	}
	if s.Group != ByTTP && len(e.TTP) > 0 {
		segs = append(segs, seg{text: "  " + strings.Join(e.TTP, ","), role: theme.Dim})
	}
	var right []seg
	switch {
	case s.Busy[e.Rule] != "":
		right = append(right, seg{text: s.Busy[e.Rule], role: theme.Dim})
	case s.Confirm == e.Rule:
		right = append(right, seg{text: "g U again: back to drafts", role: theme.LintWarning})
	case s.Confirm == "discard:"+e.Rule:
		right = append(right, seg{text: "g D again: delete the draft", role: theme.LintWarning})
	default:
		if _, ok := e.Reference(); ok {
			right = append(right, seg{text: "[open sample]", role: theme.Button, zone: views.ZoneLibOpen}, seg{text: " "})
		}
		switch where {
		case entry.Published:
			right = append(right, seg{text: "[disable]", role: theme.Button, zone: views.ZoneLibToggle})
		case entry.Off:
			right = append(right, seg{text: "[enable]", role: theme.Button, zone: views.ZoneLibToggle})
		}
	}
	return row{kind: rowEntry, i: i, segs: segs, right: right}
}

// timeSeg is the time column: the rule's own time over the profile slice,
// "~" before it when the rule, the prelude or YARA-X changed since, in
// the warning role when YARA-X warned about the rule or a scan timed out.
func timeSeg(e entry.Entry) seg {
	p := e.Profile
	if p == nil {
		return seg{text: " " + rpad("—", wTime), role: theme.Dim}
	}
	t, role := entry.ShortDur(p.Own), theme.Text
	switch {
	case e.ProfileStale != "":
		t, role = "~"+t, theme.Dim
	case len(p.Warnings) > 0 || p.Timeouts > 0:
		role = theme.LintWarning
	}
	return seg{text: " " + rpad(t, wTime), role: role}
}

// ProfileLine says what the entry's last profile found, for the status
// bar: "" with none.
func ProfileLine(e entry.Entry) string {
	p := e.Profile
	if p == nil {
		return ""
	}
	s := fmt.Sprintf("time %s of its own over %d files (%s with the prelude's %s)", entry.ShortDur(p.Own), p.Files,
		entry.ShortDur(p.Total), entry.ShortDur(p.Baseline))
	if p.Slowest != "" && p.SlowestTime > 0 {
		s += fmt.Sprintf(", most on %.12s (%s)", p.Slowest, entry.ShortDur(p.SlowestTime))
	}
	if p.Timeouts > 0 {
		s += fmt.Sprintf(", %d timeouts", p.Timeouts)
	}
	for _, w := range p.Warnings {
		s += "; " + w
	}
	if e.ProfileStale != "" {
		s += " (" + e.ProfileStale + ")"
	}
	return s
}

// isEntry reports the row of a library rule.
func (v *View) isEntry(r int) bool {
	return r >= 0 && r < len(v.rows) && v.rows[r].kind == rowEntry
}

// pickable reports a row the cursor rests on: a library rule, or a rule
// in progress.
func (v *View) pickable(r int) bool {
	return r >= 0 && r < len(v.rows) && (v.rows[r].kind == rowEntry || v.rows[r].kind == rowProgress)
}

func (v *View) first() {
	for i := range v.rows {
		if v.pickable(i) {
			v.nav.Cur = i
			return
		}
	}
	v.nav.Cur = 0
}

// curKey names the row under the cursor across a rebuild: a library
// rule by its name, a rule in progress by its key.
type curKey struct {
	progress bool
	key      string
}

func (v *View) cursorKey() (curKey, bool) {
	if !v.built || !v.pickable(v.nav.Cur) {
		return curKey{}, false
	}
	r := v.rows[v.nav.Cur]
	if r.kind == rowProgress {
		if r.i >= len(v.cur.InProgress) {
			return curKey{}, false
		}
		return curKey{progress: true, key: v.cur.InProgress[r.i].Key}, true
	}
	return curKey{key: v.cur.Entries[r.i].Rule}, true
}

func (v *View) selectKey(k curKey) bool {
	if !k.progress {
		return v.selectRule(k.key)
	}
	for i, r := range v.rows {
		if r.kind == rowProgress && v.cur.InProgress[r.i].Key == k.key {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// SelectProgress puts the cursor on the rule in progress named key.
func (v *View) SelectProgress(key string) bool {
	v.sync()
	return v.selectKey(curKey{progress: true, key: key})
}

// CursorProgress is the key of the rule in progress under the cursor.
func (v *View) CursorProgress() (string, bool) {
	v.sync()
	if v.nav.Cur < 0 || v.nav.Cur >= len(v.rows) || v.rows[v.nav.Cur].kind != rowProgress {
		return "", false
	}
	return v.cur.InProgress[v.rows[v.nav.Cur].i].Key, true
}

func (v *View) selectRule(rule string) bool {
	for i, r := range v.rows {
		if r.kind == rowEntry && v.cur.Entries[r.i].Rule == rule {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// SelectRule puts the cursor on rule's (first) entry.
func (v *View) SelectRule(rule string) bool { v.sync(); return v.selectRule(rule) }

// CursorEntry is the entry under the cursor.
func (v *View) CursorEntry() (entry.Entry, bool) {
	v.sync()
	if !v.isEntry(v.nav.Cur) {
		return entry.Entry{}, false
	}
	return v.cur.Entries[v.rows[v.nav.Cur].i], true
}

// CursorSample implements views.SamplePicker: the entry's reference
// binary.
func (v *View) CursorSample() (evidence.BufferID, bool) {
	e, ok := v.CursorEntry()
	if !ok {
		return evidence.BufferID{}, false
	}
	return e.Reference()
}

// SampleAt implements views.SamplePicker.
func (v *View) SampleAt(p views.Point) (evidence.BufferID, bool) {
	if !v.MoveTo(p) {
		return evidence.BufferID{}, false
	}
	return v.CursorSample()
}

// SampleKey implements views.SampleKeyer: opening an entry's reference
// selects the rule, so its matches are highlighted.
func (v *View) SampleKey() string {
	e, ok := v.CursorEntry()
	if !ok {
		return ""
	}
	return e.Key
}

// InspectKey implements views.Inspectable: the Inspector follows the rule
// (its prevalence and pivots).
func (v *View) InspectKey() (string, bool) {
	e, ok := v.CursorEntry()
	return e.Key, ok && e.Key != ""
}

// Rows is the number of rows.
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// Navigation (views.Navigator).
func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.first(); v.nav.EnsureVisible() }
func (v *View) Bottom() {
	v.sync()
	for i := len(v.rows) - 1; i >= 0; i-- {
		if v.pickable(i) {
			v.nav.Cur = i
			break
		}
	}
	v.nav.EnsureVisible()
}

// Move moves the cursor between entries, skipping headers.
func (v *View) Move(_, dy int) {
	v.sync()
	step := 1
	if dy < 0 {
		step, dy = -1, -dy
	}
	for n := 0; n < dy; n++ {
		i := v.nav.Cur + step
		for i >= 0 && i < len(v.rows) && !v.pickable(i) {
			i += step
		}
		if i < 0 || i >= len(v.rows) {
			break
		}
		v.nav.Cur = i
	}
	v.nav.EnsureVisible()
}

// MoveTo implements views.Navigator: an entry row takes the cursor.
func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	if v.InDrawer(p) {
		return false
	}
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || !v.pickable(r) {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator: a chip's zone, or data.
func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if v.InDrawer(p) {
		z, _ := v.DrawerHit(p)
		return z
	}
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return views.ZoneNone
	}
	for _, s := range v.spans[r] {
		if p.X >= s.x0 && p.X < s.x1 {
			return s.zone
		}
	}
	if !v.pickable(r) {
		return views.ZoneNone
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if v.InDrawer(p) { // the drawer is the rule under the cursor
		return v.CursorObject()
	}
	if !v.MoveTo(p) {
		v.sync()
		if r, ok := v.nav.RowAt(p.Y, 0); ok && v.rows[r].kind == rowHeader {
			return views.ObjLibrary
		}
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	if _, ok := v.CursorEntry(); ok {
		return views.ObjLibEntry
	}
	if _, ok := v.CursorProgress(); ok {
		return views.ObjWizRules
	}
	return views.ObjLibrary
}

// Where implements views.Describer: the entry's state, description and
// last commit, for the status bar.
func (v *View) Where() string {
	e, ok := v.CursorEntry()
	if !ok {
		if r := v.nav.Cur; r >= 0 && r < len(v.rows) && v.rows[r].kind == rowProgress {
			p := v.cur.InProgress[v.rows[r].i]
			return "rule in progress " + termsafe.Line(p.Name) + " · " + termsafe.Line(p.From)
		}
		return fmt.Sprintf("rules %d", len(v.cur.Entries))
	}
	s := "rule " + e.Rule + " · " + string(e.State)
	if e.StateWhy != "" {
		s += ": " + e.StateWhy
	}
	if e.Commit != "" {
		s += " · " + e.Commit
	}
	if p := ProfileLine(e); p != "" {
		s += " · " + p
	}
	return s
}

// InDrawer reports a point in the drawer.
func (v *View) InDrawer(p views.Point) bool { return v.listH > 0 && p.Y >= v.listH }

// DrawerHit is the drawer's chip at p, with its version index, or
// ZoneLibText on its text.
func (v *View) DrawerHit(p views.Point) (views.Zone, int) {
	for _, s := range v.dspans {
		if p.Y == s.y && p.X >= s.x0 && p.X < s.x1 {
			return s.zone, s.index
		}
	}
	if p.Y >= v.textTop && p.Y < v.textTop+v.textH && (v.textW == 0 || p.X < v.textW) {
		return views.ZoneLibText, 0
	}
	if p.Y == v.listH {
		return views.ZoneLibHandle, 0 // the rule line, off its chips
	}
	return views.ZoneNone, 0
}

// DrawerText is p as a place in the drawer's text: the column from the
// text's left edge and the line shown, for the editor's Click.
func (v *View) DrawerText(p views.Point) (x, y int) { return p.X, p.Y - v.textTop }

// DrawerRows is how many lines of rule text the drawer shows.
func (v *View) DrawerRows() int { return v.textH }

// DrawerMin is the shortest drawer: the rule line, the buttons, two lines
// of text and the status line.
const DrawerMin = 5

// drawerList is the rows the list keeps under a drawer: the filter row
// and three rules.
const drawerList = 4

// drawerHeight is the rows the drawer takes of h: want, or by default the
// bottom half (two fifths under 30 rows), held between DrawerMin and what
// leaves the list drawerList rows; none in a view too short to hold both.
//
// A rule in progress (body) is what is being worked on: by default the
// list keeps drawerList rows over it and the rule has the rest, and in a
// view too short to hold both the list keeps one row, the rule's own.
func drawerHeight(h, want int, body bool) int {
	if h < 14 {
		if body {
			return max(h-1, 0)
		}
		return 0
	}
	if want <= 0 {
		switch {
		case body:
			return h - drawerList
		case h < 30:
			return h * 2 / 5
		}
		return h / 2
	}
	return min(max(want, DrawerMin), h-drawerList)
}

// Need is the rows the view fills: its list's, or with a drawer every
// row it is given.
func (v *View) Need() int {
	v.sync()
	if v.cur.Drawer != nil {
		return 1 << 20
	}
	return len(v.rows)
}

// ListRows is how many rows the list had when last drawn: the view's,
// less the drawer's.
func (v *View) ListRows() int {
	if v.listH > 0 {
		return v.listH
	}
	return max(v.lastH-v.drawerH, 0)
}

// Body is where the drawer's body was last drawn: its first row in the
// view and how many rows it has (0 with none).
func (v *View) Body() (top, h int) { return v.bodyTop, v.bodyH }

// SetDrawerRows asks for a drawer of n rows; 0 puts the default back. A
// panel too short for n draws less and keeps n for when it is taller.
func (v *View) SetDrawerRows(n int) { v.drawerWant = max(n, 0) }

// DrawerWant is the drawer's height as asked for, 0 for the default.
func (v *View) DrawerWant() int { return v.drawerWant }

// DrawerHeight is the drawer's height as last drawn, 0 with no drawer.
func (v *View) DrawerHeight() int { return v.drawerH }

// renderDrawer draws the drawer's h rows, the first on row top of the
// view: a rule line with the rule's name and its versions, the buttons,
// the text, and the status line. Each row starts with a newline.
func (v *View) renderDrawer(b *strings.Builder, c views.Context, d *Drawer, top, h int) {
	tk := c.Tokens
	chip := func(line *strings.Builder, x *int, y int, ch DrawerChip, role theme.Role) {
		t := "[" + ch.Label + "]"
		w := ansi.StringWidth(t)
		if *x+w > c.W {
			return
		}
		v.dspans = append(v.dspans, dspan{y: y, x0: *x, x1: *x + w, zone: ch.Zone, index: ch.Index})
		line.WriteString(tk.Render(role, t) + " ")
		*x += w + 1
	}
	// The rule line.
	var l strings.Builder
	name := ansi.Truncate(termsafe.Line(d.Rule), max(c.W-6, 0), "…")
	// The rule line is the drawer's handle: dragged, it makes the drawer
	// taller or shorter.
	l.WriteString(tk.Render(theme.Border, "↕─ ") + tk.Render(theme.Title, name) + " ")
	x := 4 + ansi.StringWidth(name)
	for _, ch := range d.Versions {
		chip(&l, &x, top, ch, views.ChipRole(ch.Active))
	}
	if d.Ed != nil && d.Ed.Dirty() {
		t := ansi.Truncate("edited, not saved ", max(c.W-x, 0), "")
		l.WriteString(tk.Render(theme.Uncommon, t))
		x += ansi.StringWidth(t)
	}
	if d.State != "" {
		t := ansi.Truncate(termsafe.Line(d.State)+" ", max(c.W-x, 0), "")
		l.WriteString(tk.Render(theme.Uncommon, t))
		x += ansi.StringWidth(t)
	}
	l.WriteString(tk.Render(theme.Border, strings.Repeat("─", max(c.W-x, 0))))
	b.WriteString("\n" + l.String())
	if d.Body != nil {
		// A rule in progress: the rows under the rule line are the
		// wizard's.
		v.bodyTop, v.bodyH = top+1, max(h-1, 0)
		lines := strings.Split(d.Body.Render(views.Context{W: c.W, H: v.bodyH, Focused: c.Focused && d.BodyFocused, Tokens: tk}), "\n")
		for i := range v.bodyH {
			b.WriteByte('\n')
			if i < len(lines) {
				b.WriteString(lines[i])
			}
		}
		return
	}
	// The buttons.
	l.Reset()
	l.WriteString(" ")
	x = 1
	for _, ch := range d.Actions {
		chip(&l, &x, top+1, ch, theme.Button)
	}
	b.WriteString("\n" + l.String())
	// The text and the TEST area, laid out as the rule wizard lays out a
	// rule in progress: in a panel wizview.SideBySide wide or wider the
	// test is the right half, beside the rule; in a narrower one it is
	// under it.
	body := max(h-3, 0)
	testRow := func(i, x0, w, rows, y int) string {
		var t strings.Builder
		x := 0
		if i == rows-1 && rows < len(d.Test) {
			// Cut: say so on the last row, and how to see the rest.
			return tk.Render(theme.Dim, ansi.Truncate(fmt.Sprintf(" … %d more rows of the test: } makes the drawer taller, z gives the panel the screen", len(d.Test)-rows+1), w, "…"))
		}
		for _, sg := range d.Test[i] {
			// A hit's name is a sample's text: hidden characters are
			// written as escapes.
			txt := ansi.Truncate(termsafe.Line(sg.Text), max(w-x, 0), "…")
			sw := ansi.StringWidth(txt)
			if sg.Run && sw > 0 {
				v.dspans = append(v.dspans, dspan{y: y, x0: x0 + x, x1: x0 + x + sw, zone: views.ZoneLibRuleTest})
			}
			t.WriteString(tk.Render(sg.Role, txt))
			x += sw
		}
		return t.String()
	}
	edLines := func(w, rows int) []string {
		if d.Ed == nil {
			return nil
		}
		return d.Ed.Render(tk, ruletext.Opts{W: w, H: rows, Editing: d.Editing, Marks: d.Marks, HL: wizview.HighlightLine})
	}
	if len(d.Test) > 0 && c.W >= wizview.SideBySide {
		lw := (c.W - 1) / 2
		rx, rw := lw+1, c.W-lw-1
		v.textTop, v.textH, v.textW = top+2, body, lw
		lines := edLines(lw, body)
		rows := min(len(d.Test), body)
		for i := range body {
			b.WriteByte('\n')
			left := ""
			if i < len(lines) {
				left = lines[i]
			}
			b.WriteString(left + tk.Render(theme.Text, strings.Repeat(" ", max(lw-ansi.StringWidth(left), 0))))
			b.WriteString(tk.Render(theme.Border, "│"))
			if i < rows {
				b.WriteString(testRow(i, rx, rw, rows, v.textTop+i))
			}
		}
	} else {
		testH := max(min(len(d.Test), body-max(body/3, min(body, 3))), 0)
		v.textTop, v.textH, v.textW = top+2, body-testH, c.W
		lines := edLines(c.W, v.textH)
		for i := range v.textH {
			b.WriteByte('\n')
			if i < len(lines) {
				b.WriteString(lines[i])
			}
		}
		for i := range testH {
			b.WriteString("\n" + testRow(i, 0, c.W, testH, v.textTop+v.textH+i))
		}
	}
	// The status line.
	l.Reset()
	x = 0
	for _, st := range d.Status {
		t := ansi.Truncate(st.Text, max(c.W-x, 0), "…")
		l.WriteString(tk.Render(st.Role, t))
		x += ansi.StringWidth(t)
	}
	b.WriteString("\n" + l.String())
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	if c.W != v.w { // the header's buttons may need a row of their own, or no longer
		v.w, v.dirty = c.W, true
	}
	v.sync()
	// The drawer takes the bottom of the view; the list has the rest.
	dh := 0
	if d := v.cur.Drawer; d != nil {
		dh = drawerHeight(c.H, v.drawerWant, d.Body != nil)
	}
	v.lastH = c.H
	v.drawerH = dh
	v.listH, v.textTop, v.textH = 0, 0, 0
	v.bodyTop, v.bodyH = 0, 0
	v.dspans = v.dspans[:0]
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	if dh > 0 {
		c.H -= dh
		v.listH = c.H
	}
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	clear(v.spans)
	tk := c.Tokens
	for r := v.nav.Top; r < v.nav.Top+c.H; r++ {
		if r >= len(v.rows) && dh == 0 {
			break
		}
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		if r >= len(v.rows) {
			continue // blank rows down to the drawer
		}
		rw := v.rows[r]
		if rw.kind == rowFilter {
			v.spans[r] = append(v.spans[r], span{x0: 0, x1: c.W, zone: views.ZoneFilter})
			v.filterLine(&b, tk, c.W)
			continue
		}
		switch rw.kind {
		case rowEntry:
			rw = v.entryRow(v.cur, rw.i)
		case rowProgress:
			rw = v.progressRow(v.cur, rw.i)
		}
		cursor := r == v.nav.Cur && v.pickable(r)
		rightW := segsWidth(rw.right)
		if rightW > 0 && c.W < rightW+minText {
			rightW = 0 // too narrow: the chips give way to the text
		}
		avail := c.W
		if rightW > 0 {
			avail = c.W - rightW - 1
		}
		x := 0
		var line strings.Builder
		for _, s := range rw.segs {
			if x >= avail {
				break
			}
			t := ansi.Truncate(s.text, avail-x, "…")
			w := ansi.StringWidth(t)
			if s.zone != views.ZoneNone {
				v.spans[r] = append(v.spans[r], span{x0: x, x1: x + w, zone: s.zone})
			}
			role := s.role
			if cursor {
				role = cursorRole(c.Focused)
			}
			if s.heads && !cursor {
				line.WriteString(views.SortHeads(tk, t, func(word string) bool { return slices.Contains(sortHeads, word) }))
			} else {
				line.WriteString(tk.Render(role, t))
			}
			x += w
		}
		if rightW > 0 {
			pad := c.W - rightW - x
			fill := strings.Repeat(" ", max(pad, 0))
			if cursor {
				line.WriteString(tk.Render(cursorRole(c.Focused), fill))
			} else {
				line.WriteString(fill)
			}
			x += max(pad, 0)
			for _, s := range rw.right {
				w := ansi.StringWidth(s.text)
				if s.zone != views.ZoneNone {
					v.spans[r] = append(v.spans[r], span{x0: x, x1: x + w, zone: s.zone})
				}
				role := s.role
				if cursor && s.zone == views.ZoneNone {
					role = cursorRole(c.Focused)
				}
				line.WriteString(tk.Render(role, s.text))
				x += w
			}
		} else if cursor && x < c.W {
			line.WriteString(tk.Render(cursorRole(c.Focused), strings.Repeat(" ", c.W-x)))
		}
		b.WriteString(line.String())
	}
	if dh > 0 {
		v.renderDrawer(&b, c, v.cur.Drawer, c.H, dh)
	}
	return b.String()
}

// filterLine draws the filter row as the Evidence panel draws its own:
// "/ filter" until something is typed, then the text, the typing cursor
// while it is edited, and how many rules are listed.
func (v *View) filterLine(b *strings.Builder, tk *theme.Tokens, w int) {
	if v.filter == "" && !v.filterEdit {
		b.WriteString(tk.Render(theme.Dim, ansi.Truncate(" / filter: type to list only the rules that hold the text (name, tags, author, the rule's text)", w, "…")))
		return
	}
	count := fmt.Sprintf(" %s of %s", views.Commas(v.shown+v.shownProg), views.Commas(len(v.cur.Entries)+len(v.cur.InProgress)))
	text := v.filter
	if v.filterEdit {
		text += "▏"
	}
	room := max(w-3-ansi.StringWidth(count), 4)
	if ansi.StringWidth(text) > room { // keep the end, where the typing is
		r := []rune(text)
		text = "…" + string(r[max(len(r)-room+1, 0):])
	}
	role := theme.TabActive
	if v.filterEdit {
		role = theme.TitleFocus
	}
	b.WriteString(tk.Render(theme.StatusKey, " / "))
	b.WriteString(tk.Render(role, text))
	b.WriteString(tk.Render(theme.Dim, ansi.Truncate(count, max(w-3-ansi.StringWidth(text), 0), "")))
}

// minText is the text a row keeps before its chips are dropped.
const minText = 32

func cursorRole(focused bool) theme.Role {
	if focused {
		return theme.Cursor
	}
	return theme.Selection
}
