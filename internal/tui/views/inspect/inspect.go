// Package inspect is the first part of the Inspector pane
// (views/sidepane has the pivot list under it): the selected
// evidence's key, full prevalence, meta, and its match list
// (YARA-X pattern spans, string occurrences, FLOSS stack/tight/decoded
// sites), with the current match marked. Clicking a match goes to it, as
// Tab does.
package inspect

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// Match is one located span of the selected evidence: its own spans and
// its children's (pattern matches, occurrences), sorted by offset.
type Match struct {
	Span  evidence.Span
	Label string // "$s1", "ascii", "stack in 0x401000"
	// Target marks a jump target that is not a span of the evidence: a
	// FLOSS decoded string's GLOBAL address that maps into the file (it may
	// be decoded in place). It is never highlighted as evidence.
	Target bool
}

// Matches lists e's spans in buf, its children's included, ordered by
// offset, then length, then label. Spans outside the buffer are left out:
// they cannot be shown in Hex.
func Matches(e *evidence.Evidence, buf evidence.BufferID, size int64) []Match {
	var out []Match
	var walk func(x *evidence.Evidence, label string)
	walk = func(x *evidence.Evidence, label string) {
		for _, sp := range x.Spans {
			if sp.BufferID != buf || !sp.Valid(size) {
				continue
			}
			out = append(out, Match{Span: sp, Label: cmp.Or(sp.Label, label)})
		}
		if off, ok := addressOffset(x); ok && off < size {
			out = append(out, Match{Span: evidence.Span{BufferID: buf, Offset: off, Length: 1},
				Label: "global " + x.Meta["address"] + " (in place?)", Target: true})
		}
		for i := range x.Children {
			walk(&x.Children[i], x.Children[i].Value)
		}
	}
	walk(e, "")
	slices.SortStableFunc(out, func(a, b Match) int {
		return cmp.Or(cmp.Compare(a.Span.Offset, b.Span.Offset), cmp.Compare(a.Span.Length, b.Span.Length), cmp.Compare(a.Label, b.Label))
	})
	return out
}

// addressOffset is the file offset of a FLOSS decoded string's GLOBAL
// address, when the adapter mapped it (Meta "address_offset").
func addressOffset(x *evidence.Evidence) (int64, bool) {
	h, ok := strings.CutPrefix(x.Meta["address_offset"], "0x")
	if !ok {
		return 0, false
	}
	off, err := strconv.ParseInt(h, 16, 64)
	return off, err == nil && off >= 0
}

// State is what the shell shows: the selected entry and where Tab is.
type State struct {
	Entry   *session.Entry // nil: nothing selected
	Matches []Match
	Cur     int // current match, -1 before the first Tab or jump
	// GoodOS is the selected evidence's goodware split by folder.
	GoodOS     GoodOS
	Prevalence bool // an index is open
	Chaff      bool // a chaff build is loaded
	// Time is the selected timestamp's pivot counts.
	Time TimeFacts
	// Items are the cart's items on the selected key, one line each
	// ("F-0003 · C2 config"); CartVer changes with them.
	Items   []string
	CartVer uint64
	// Agent is the kept agent answer's summary for the selected key, one
	// line each ("✦ string_table: …"); AgentVer changes with it.
	Agent    []string
	AgentVer uint64
	// About says what file the analyst is looking at and where it is on
	// disk: the open file, or the corpus sample under
	// the cursor of a sample list.
	About About
	// Row is the whole text of the row the analyst selected when it is
	// no evidence (a Structure part): shown when Entry is nil.
	Row *views.RowText
	// FLOSS is the FLOSS run on this file, shown under a string;
	// zero when FLOSS did not run.
	FLOSS FLOSSRun
}

// FLOSSRun is what FLOSS said of its run on the file: its install,
// version, dialect and timings as facts, its decoding-routine
// candidates, and a note (why a cached run has no timings).
type FLOSSRun struct {
	Facts    []Fact
	Decoders []FLOSSDecoder
	Note     string
}

// FLOSSDecoder is one of FLOSS's decoding-routine candidates. Its row is
// a place: g F disassembles the function there.
type FLOSSDecoder struct {
	VA     uint64
	Offset int64 // -1: not in the file
	Score  float64
	Xrefs  int
}

func (r FLOSSRun) ver() string {
	var b strings.Builder
	b.WriteString(r.Note)
	for _, f := range r.Facts {
		b.WriteString("\x00" + f.Label + "\x00" + f.Value)
	}
	fmt.Fprintf(&b, "\x00%d", len(r.Decoders))
	if len(r.Decoders) > 0 {
		fmt.Fprintf(&b, ":%x", r.Decoders[0].VA)
	}
	return b.String()
}

// About is the Inspector's file section: a heading and facts, each a
// label and a value. A value longer than the panel wraps; nothing of a
// path is cut off.
type About struct {
	Title string // "this file", "sample under the cursor"
	Facts []Fact
	// First draws the section above the selected evidence (a sample list
	// has the focus); otherwise it follows it.
	First bool
	// Focus keeps the section in view: the analyst's cursor is on this
	// file (a row of a sample list), so the panel shows it from its top
	// instead of following the selected evidence's current match.
	Focus bool
}

// GoodOS is the Inspector's "goodware by folder" section: how many of
// the evidence's goodware files are in each top-level folder of the
// goodware corpus, out of the folder's own (Totals, nil until counted).
type GoodOS struct {
	// State: "" (not shown: no index, no goodware files, or goodware in
	// one folder or none), "loading",
	// "ready", "common" (a key the index keeps no files for), or
	// "error: …".
	State  string
	Split  []evidence.OSCount
	Totals []evidence.OSCount
	Ver    uint64 // changes with every answer
}

// Fact is one line of About.
type Fact struct{ Label, Value string }

func (a About) ver() string {
	var b strings.Builder
	b.WriteString(a.Title)
	if a.First {
		b.WriteByte(1)
	}
	for _, f := range a.Facts {
		b.WriteString(f.Label + "\x00" + f.Value + "\x00")
	}
	return b.String()
}

// XrefList is what the Xrefs view lists (the Inspector had a section of
// it once): references to the selected string,
// import or offset, and references from the function the Dis tab shows.
type XrefList struct {
	// State: "" (no section), "scanning", "ready", or a message.
	State string
	// Subject names what To lists references to: `"krnl32.dll"`, "@0x1a10".
	Subject string
	// Picked is set when the subject is not the selected evidence (g x, a
	// data hit): it is drawn under the heading.
	Picked bool
	To     []XrefRow
	// ToMore counts references to the subject not listed (a cap).
	ToMore int
	// FromTitle names the function From lists references from; "" for
	// none.
	FromTitle string
	From      []XrefRow
	FromMore  int
	// Ver changes whenever the lists do.
	Ver uint64
}

// XrefRow is one listed reference: "sub_180002610 +0x1a" or
// `"krnl32.dll" str`, tagged "=" exact or "~" pattern.
type XrefRow struct {
	Text string
	Tag  string
}

// TimeFacts is what the index says of the selected timestamp's first
// time: how many samples its exact and ±24h pivots would list. The
// times themselves, and why one is junk, the view reads from the entry.
type TimeFacts struct {
	Has bool // the entry is a timestamp
	// State: "" (no index, or a junk time: nothing asked), "loading",
	// "ready", or an error message.
	State      string
	Exact, Day int
	Common     bool // the exact second is on too many samples to list
}

type rowKind uint8

const (
	rowText rowKind = iota
	rowMatch
	rowDecoder // a FLOSS decoding-routine candidate (match: its index)
)

type row struct {
	kind rowKind
	// text is the row as plain text (a sample's hidden characters as
	// escapes): what the cursor's row draws, in one role.
	text string
	role theme.Role
	// styled is the row drawn in more than one role (a label and its
	// value, a heading and its rule), made when the row is built; "" for a
	// row that is text in role.
	styled string
	match  int
}

// seg is a piece of a row and the role it is drawn in.
type seg struct {
	role theme.Role
	text string
}

// paint is RenderEsc with the tokens the rows are built with; before the
// first draw there are none and the text is left plain.
func (v *View) paint(role theme.Role, s string) string {
	if v.tk == nil {
		return s
	}
	return v.tk.RenderEsc(role, s)
}

// segs appends one row of pieces, each in its role. The pieces' text is
// already safe to draw (this view's words, or a sample's through Esc).
func (v *View) segs(ss ...seg) {
	var plain, styled strings.Builder
	for _, s := range ss {
		plain.WriteString(s.text)
		styled.WriteString(v.paint(s.role, s.text))
	}
	v.rows = append(v.rows, row{text: plain.String(), styled: styled.String()})
}

// head appends a section's heading: its name, and a rule to the edge.
func (v *View) head(name string) {
	w := max(v.w, 12)
	v.rows = append(v.rows, row{text: views.SectionText(name, w), styled: views.SectionHead(v.tk, name, w)})
}

// labelMax is the widest a section's label column gets, and labelRoom the
// narrowest panel that has one: under it a value follows its label.
const (
	labelMax  = 10
	labelRoom = 30
)

// fact is one row of a block of labelled values: a label and its value
// in a role, or (label "") a line of its own.
type fact struct {
	label, value string
	role         theme.Role
	// vals is the value in more than one role (a string's tags), in place
	// of value.
	vals []seg
	// spaces draws the value's spaces as centre dots (valueLines): the
	// evidence's own value, where a space at either end has to be seen.
	spaces bool
	// counted adds the value's length to a label that stands alone.
	counted bool
}

// facts appends a block of labelled values with the labels in one column,
// as wide as the longest (labelMax at most; none in a narrow panel). A
// value that does not fit beside its label is whole on the rows under it.
func (v *View) facts(fs []fact) {
	lw := 0
	if max(v.w, 12) >= labelRoom {
		for _, f := range fs {
			if n := ansi.StringWidth(f.label); n <= labelMax {
				lw = max(lw, n)
			}
		}
	}
	for _, f := range fs {
		switch {
		case f.label == "":
			v.rows = append(v.rows, row{text: f.value, role: f.role})
		case f.vals != nil:
			v.segs(append([]seg{{theme.Dim, padLabel(f.label, lw) + " "}}, f.vals...)...)
		default:
			v.valueRows(padLabel(f.label, lw), f.value, f.counted, f.spaces, f.role)
		}
	}
}

func padLabel(l string, w int) string {
	return l + strings.Repeat(" ", max(w-ansi.StringWidth(l), 0))
}

// View is the Inspector.
type View struct {
	state func() State

	rows []row
	nav  views.ListNav
	// What rows were built from.
	key       string
	entry     *session.Entry
	nmatch    int
	nmeta     int
	nkids     int
	cur       int
	gosVer    uint64
	gosSt     string
	prev      *evidence.Prevalence
	chaffOn   bool
	resolved  bool
	timeFacts TimeFacts
	cartVer   uint64
	agentVer  uint64
	flossVer  string
	aboutVer  string
	row       *views.RowText
	w         int // the width rows were wrapped to
	// tk is the last draw's tokens: a sample's hidden characters are
	// written as escapes in its Hidden role when the rows are built;
	// built is the tokens they were built with.
	tk, built *theme.Tokens
}

// New makes the Inspector over the shell's selection.
func New(state func() State) *View {
	v := &View{state: state, cur: -2}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Inspector" }

func (v *View) sync() State {
	s := v.state()
	e := s.Entry
	aboutVer := fmt.Sprintf("%d %p %s", v.w, v.tk, s.About.ver())
	aboutSame := aboutVer == v.aboutVer
	v.aboutVer = aboutVer
	if e == nil {
		if v.entry != nil || v.rows == nil || !aboutSame || s.Row != v.row || v.built != v.tk {
			if s.Row != v.row {
				v.nav.Cur, v.nav.Top = 0, 0
			}
			v.entry, v.key, v.rows, v.row, v.built = nil, "", v.rows[:0], s.Row, v.tk
			v.aboutRows(s.About)
			if s.Row != nil {
				v.rowRows(*s.Row)
			} else {
				v.head("EVIDENCE")
				v.rows = append(v.rows, row{text: "none selected: click a", role: theme.Dim},
					row{text: "row in Evidence, or n", role: theme.Dim})
			}
			v.nav = views.ListNav{Vis: v.nav.Vis, N: len(v.rows), Cur: min(v.nav.Cur, max(len(v.rows)-1, 0)), Top: v.nav.Top}
			v.nav.EnsureVisible()
		}
		return s
	}
	if aboutSame && e == v.entry && e.Key == v.key && len(s.Matches) == v.nmatch && len(e.Meta) == v.nmeta &&
		len(e.Children) == v.nkids && s.Cur == v.cur && s.GoodOS.State == v.gosSt && s.GoodOS.Ver == v.gosVer && e.Prevalence == v.prev &&
		(e.Chaff != nil) == v.chaffOn && e.Resolved == v.resolved &&
		s.CartVer == v.cartVer && s.AgentVer == v.agentVer && v.built == v.tk && s.FLOSS.ver() == v.flossVer && s.Time == v.timeFacts {
		return s
	}
	v.flossVer = s.FLOSS.ver()
	v.built = v.tk
	v.timeFacts = s.Time
	if e.Key != v.key {
		v.nav.Cur, v.nav.Top = 0, 0
	}
	v.entry, v.key, v.nmatch, v.nmeta, v.nkids, v.cur = e, e.Key, len(s.Matches), len(e.Meta), len(e.Children), s.Cur
	v.prev, v.chaffOn, v.resolved = e.Prevalence, e.Chaff != nil, e.Resolved
	v.gosSt, v.gosVer = s.GoodOS.State, s.GoodOS.Ver
	v.cartVer, v.agentVer = s.CartVer, s.AgentVer
	v.build(s)
	if s.About.Focus {
		v.nav.Cur, v.nav.Top = 0, 0
	} else if s.Cur >= 0 {
		for i, r := range v.rows {
			if r.kind == rowMatch && r.match == s.Cur {
				v.nav.Cur = i
				v.nav.EnsureVisible()
				break
			}
		}
	}
	return s
}

func (v *View) build(s State) {
	e := s.Entry
	v.rows = v.rows[:0]
	text := func(role theme.Role, f string, a ...any) {
		// The evidence's text is the sample's: its hidden characters are
		// shown as escapes. The formats are this view's own.
		v.rows = append(v.rows, row{text: views.Esc(v.tk, fmt.Sprintf(f, a...)), role: role})
	}
	esc := func(s string) string { return views.Esc(v.tk, s) }
	if s.About.First {
		v.aboutRows(s.About)
		v.head("EVIDENCE")
	}
	// What it is: its kind as a tag in the kind's colour, and who says so.
	tag, desc := seg{views.KindRole(e.Kind), " " + kindWord(e.Kind) + " "}, []seg{{theme.Dim, " " + esc(e.Source)}}
	switch e.Kind {
	case evidence.KindYaraRule:
		desc = []seg{{theme.Text, " " + esc(e.Value)}, {theme.Dim, " · " + esc(e.Source)}}
	case evidence.KindFeature:
		if p := e.Meta["path"]; p != "" {
			desc = append(desc, seg{theme.Dim, " · " + esc(p)})
		}
	case evidence.KindString:
		// Every way it was found: "static, stack" for a string in the
		// file that a stack string also builds.
		d := " " + cmp.Or(e.Meta["encoding"], "?") + " · " + strings.Join(e.Found().Names(), ", ")
		if src := e.Sources(); len(src) > 1 {
			d += " · " + strings.Join(src, ", ")
		}
		desc = []seg{{theme.Dim, esc(d)}}
	}
	v.segs(append([]seg{tag}, desc...)...)
	text(theme.Title, "%s", e.Key)
	var id []fact
	if e.Kind == evidence.KindFeature || e.Kind == evidence.KindString {
		role := theme.Text
		if e.Kind == evidence.KindString {
			role = theme.SynLiteral
		}
		id = append(id, fact{label: "value", value: e.Value, role: role, counted: true, spaces: true})
	}
	id = v.stampFacts(e, id)
	if e.Kind == evidence.KindString {
		id = v.flossStringFacts(e, id)
	}
	if len(e.Slots) > 1 {
		id = append(id, fact{label: "from", value: strings.Join(e.Slots, ", "), role: theme.Text})
	}
	v.facts(id)
	if e.Kind == evidence.KindString {
		if how := howLines(&e.Evidence); len(how) > 0 {
			v.head(HowHeading)
			for _, l := range how {
				v.howRow(l) // sentences: wrapped, not cut
			}
		}
	}
	v.head(PrevalenceHeading)
	switch {
	case e.Kind == evidence.KindString:
		switch {
		case !s.Chaff:
			text(theme.Dim, "chaff: no build (staticbench chaff build)")
		case e.Chaff == nil:
			text(theme.Dim, "chaff: scoring…")
		default:
			role := theme.Rare
			if e.Chaff.Chaff() {
				role = theme.Common
			}
			text(role, "%s", e.Chaff.String())
			if e.Chaff.Chaff() && !e.Noise() {
				text(theme.KindStack, "%s", KeptBuilt)
			}
		}
	case e.Kind == evidence.KindRegion:
		text(theme.Dim, "not indexed")
	case !s.Prevalence:
		text(theme.Dim, "no index")
	case !e.Resolved || e.Prevalence == nil:
		text(theme.Dim, "resolving…")
	default:
		p := e.Prevalence
		_, _, stale := views.Badge(p)
		if views.Unique(p) { // the two counts would be zeros
			text(theme.Unique, "unique: in no file of any corpus")
		} else {
			mal, good := views.PrevalenceCounts(p)
			count := func(label, n string, zero bool, total int, role theme.Role) {
				if zero {
					role = theme.Dim
				}
				v.segs(seg{theme.Dim, label}, seg{role, n}, seg{theme.Dim, " / " + views.Commas(total)})
			}
			count("mal  ", mal, p.MalFiles == 0, p.MalTotal, theme.CountMal)
			count("good ", good, p.GoodFiles == 0, p.GoodTotal, theme.CountGood)
		}
		if stale {
			text(theme.Dim, "~ rule changed since its last reindex")
		}
	}
	v.goodOSRows(s.GoodOS, text)
	v.timePivotRows(e, s.Time, text)
	v.head("MATCHES " + views.Commas(len(s.Matches)))
	if len(s.Matches) == 0 {
		text(theme.Dim, "file-level: no bytes to show")
	}
	for i := range s.Matches {
		v.rows = append(v.rows, row{kind: rowMatch, match: i})
	}
	if len(s.Items) > 0 {
		v.head(fmt.Sprintf("CART %d", len(s.Items)))
		for _, f := range s.Items {
			text(theme.Text, "%s", f)
		}
	}
	if len(s.Agent) > 0 {
		v.head("AGENT ✦ KEPT ANSWER")
		for _, l := range s.Agent {
			text(theme.Text, "%s", l)
		}
	}
	if len(e.Meta) > 0 {
		v.head("META")
		for _, k := range slices.Sorted(maps.Keys(e.Meta)) {
			val := strings.ReplaceAll(e.Meta[k], "\n", `\n`)
			// A string's type is the one every view shows; the strings
			// slot's own word stays beside it when they differ.
			if t := e.StringType(); k == "type" && e.Kind == evidence.KindString && t != e.Meta[k] {
				v.segs(seg{theme.Dim, esc(k) + "="}, seg{theme.Text, esc(t)}, seg{theme.Dim, esc(" (the strings slot said " + e.Meta[k] + ")")})
				continue
			}
			v.segs(seg{theme.Dim, esc(k) + "="}, seg{theme.Text, esc(val)})
		}
	}
	// Children without a span in the file (a FLOSS VA outside it, an
	// unmatched pattern) are listed so they are not lost.
	for i := range e.Children {
		c := &e.Children[i]
		if len(c.Spans) == 0 && c.Value != evidence.Unplaced { // "how it was found" says that one
			where := "not in file"
			if va := c.Meta["va"]; va != "" {
				where = "at " + va + ", not in file"
			}
			text(theme.Dim, "%s %s", cmp.Or(c.Value, "child"), where)
		}
	}
	if e.Kind == evidence.KindString {
		v.flossRunRows(s.FLOSS, text)
	}
	if !s.About.First {
		v.aboutRows(s.About)
	}
	v.nav.N = len(v.rows)
	v.nav.EnsureVisible()
}

// The headings this view draws that other code names.
const (
	// PrevalenceHeading is over the corpus counts of the selected evidence.
	PrevalenceHeading = "PREVALENCE"
	// HowHeading is over how a string that is not just text of the file
	// came to be listed.
	HowHeading = "HOW IT WAS FOUND"
)

// kindWord is the kind as the Inspector's tag says it.
func kindWord(k evidence.Kind) string {
	switch k {
	case evidence.KindYaraRule:
		return "yara"
	case evidence.KindCapaRule:
		return "capa"
	case evidence.KindFeature:
		return "feature"
	case evidence.KindString:
		return "string"
	case evidence.KindRegion:
		return "region"
	}
	return k.String()
}

// howWords are the words a line of "how it was found" starts with.
var howWords = []string{howUnplaced, howEncoded, howCopied, howJoined, howPartOf, howSeen, howBuilt}

// howRow appends a line of "how it was found", wrapped: an observation
// with its first word in the keyword colour, and what it means dim under
// it, indented.
func (v *View) howRow(l howLine) {
	w := max(v.w, 12)
	s, indent, lead := views.Esc(v.tk, l.text), "", 0
	if strings.HasPrefix(l.text, howMeans) {
		indent = " "
	} else {
		for _, hw := range howWords {
			if strings.HasPrefix(l.text, hw+" ") {
				lead = len(hw)
				break
			}
		}
	}
	for i, ln := range strings.Split(ansi.Wrap(s, w-1-len(indent), ""), "\n") {
		switch {
		case i == 0 && lead > 0 && lead <= len(ln) && l.role == theme.Text:
			v.segs(seg{theme.SynKeyword, ln[:lead]}, seg{l.role, ln[lead:]})
		case i == 0:
			v.rows = append(v.rows, row{text: indent + ln, role: l.role})
		default:
			v.rows = append(v.rows, row{text: indent + " " + ln, role: l.role})
		}
	}
}

// aboutRows appends the file section: the heading, then each fact as its
// label and its value under it, the value wrapped to the panel so that a
// path is whole.
func (v *View) aboutRows(a About) {
	if len(a.Facts) == 0 {
		return
	}
	v.head(strings.ToUpper(a.Title))
	fs := make([]fact, 0, len(a.Facts))
	for _, f := range a.Facts {
		if f.Value != "" {
			fs = append(fs, fact{label: f.Label, value: f.Value, role: theme.Text})
		}
	}
	v.facts(fs)
}

// rowRows appends a selected row's own text (a Structure part): its
// label, then each field as valueRows draws it.
func (v *View) rowRows(r views.RowText) {
	v.head(RowHeading)
	lines, _ := valueLines(v.tk, r.Title, max(v.w, 12), false)
	for _, l := range lines {
		v.rows = append(v.rows, row{text: l, role: theme.Title})
	}
	fs := make([]fact, 0, len(r.Fields))
	for _, f := range r.Fields {
		fs = append(fs, fact{label: f.Label, value: f.Value, role: theme.Text})
	}
	v.facts(fs)
	v.rows = append(v.rows, row{text: "I copies it", role: theme.Dim})
}

// RowHeading is the heading over a selected row's own text.
const RowHeading = "ROW"

// KeptBuilt is the line under a chaff verdict on a string a
// deobfuscation built: the verdict hides and dims nothing.
const KeptBuilt = "kept: a built string is never chaff"

// valueRows appends a value under its label, whole: on
// the label's row when it fits there, else on the rows under it, wrapped
// to the panel, its hidden characters as escapes and each run of one as
// its escape and count. counted adds the length to the label ("value ·
// 1,558 chars"). Past ValueCap the last row says how much is left out.
func (v *View) valueRows(label, s string, counted, spaces bool, role theme.Role) {
	w := max(v.w, 12)
	if !strings.Contains(s, "\n") && ansi.StringWidth(label)+1+len(s) <= 4*w { // a short value: on its label's row if it fits there
		if lines, _ := valueLines(v.tk, s, w, spaces); len(lines) == 1 && ansi.StringWidth(label+" "+lines[0]) <= w {
			v.segs(seg{theme.Dim, label + " "}, seg{role, lines[0]})
			return
		}
	}
	head := strings.TrimRight(label, " ")
	if counted {
		head += " · " + views.Commas(utf8.RuneCountInString(s)) + " chars"
	}
	v.rows = append(v.rows, row{text: head, role: theme.Dim})
	lines, more := valueLines(v.tk, s, w-1, spaces)
	for _, l := range lines {
		v.rows = append(v.rows, row{text: " " + l, role: role})
	}
	if more > 0 {
		v.rows = append(v.rows, row{text: "… " + views.Commas(more) + " more bytes · I copies it all", role: theme.Dim})
	}
}

// maxTimeRows is how many of a key's other exact times are listed.
const maxTimeRows = 8

// stampFacts are a timestamp's own rows, under its value: the time in
// full, its unix seconds in decimal and hex, every other exact time the
// sample has under the key's month, and why a junk time is not one.
func (v *View) stampFacts(e *session.Entry, fs []fact) []fact {
	ts := e.Times()
	if len(ts) == 0 {
		return fs
	}
	at, ok := evidence.ParseStamp(e.Value) // a document's time keeps its fraction
	if !ok {
		at = time.Unix(ts[0], 0)
	}
	// Never cut: a time too long for its label's row has the row under it.
	fs = append(fs, fact{label: "time", value: evidence.StampTime(at), role: theme.Text},
		fact{label: "unix", value: fmt.Sprintf("%d · %#x", ts[0], ts[0]), role: theme.SynNumber})
	if junk, why := evidence.JunkTime(ts[0]); junk {
		fs = append(fs, fact{value: "not a time: " + why, role: theme.Rare})
	}
	if more := ts[1:]; len(more) > 0 {
		fs = append(fs, fact{value: views.Commas(len(more)) + " more in " + evidence.Month(ts[0]), role: theme.Dim})
		for i, t := range more {
			if i == maxTimeRows {
				fs = append(fs, fact{value: " … " + views.Commas(len(more)-i) + " more", role: theme.Dim})
				break
			}
			// Longer than a label: it keeps its own width, out of the column.
			fs = append(fs, fact{label: " " + evidence.Stamp(t), value: strconv.FormatInt(t, 10), role: theme.SynNumber})
		}
	}
	return fs
}

// timePivotRows are the three pivots of a timestamp with how many
// samples each would list: the exact second and ±24h from the index's
// exact times, the same month from the key's prevalence.
func (v *View) timePivotRows(e *session.Entry, f TimeFacts, text func(theme.Role, string, ...any)) {
	if !f.Has {
		return
	}
	v.head("TIME PIVOTS (p)")
	var fs []fact
	ts := e.Times()
	if junk, _ := evidence.JunkTime(ts[0]); junk {
		text(theme.Dim, "exact, ±24h: never (not a time)")
	} else {
		switch f.State {
		case "":
			text(theme.Dim, "exact, ±24h: no index")
		case "loading":
			text(theme.Dim, "exact, ±24h: counting…")
		case "ready":
			if f.Common {
				fs = append(fs, fact{label: "exact", value: views.Commas(f.Exact) + ": too common", role: theme.Common})
			} else {
				fs = append(fs, fact{label: "exact", value: samples(f.Exact), role: theme.Text})
			}
			fs = append(fs, fact{label: "±24h", value: samples(f.Day), role: theme.Text})
		default:
			text(theme.Rare, "%s", f.State)
		}
	}
	if e.Resolved && e.Prevalence != nil {
		fs = append(fs, fact{label: "same month", value: samples(e.Prevalence.MalFiles + e.Prevalence.GoodFiles), role: theme.Text})
	}
	v.facts(fs)
}

// samples is "1 sample", "1,204 samples".
func samples(n int) string {
	if n == 1 {
		return "1 sample"
	}
	return views.Commas(n) + " samples"
}

// --- navigation ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok || p.X < 0 {
		return views.ZoneNone
	}
	if v.rows[r].kind == rowMatch {
		return views.ZoneMatch
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// MatchAt implements views.MatchPicker; it moves the cursor there.
func (v *View) MatchAt(p views.Point) (int, bool) {
	if !v.MoveTo(p) {
		return 0, false
	}
	return v.CursorMatch()
}

// CursorMatch implements views.MatchPicker.
func (v *View) CursorMatch() (int, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].kind == rowMatch {
		return v.rows[v.nav.Cur].match, true
	}
	return 0, false
}

// CursorSpan implements views.Locator (copy offset on a match row; a
// FLOSS decoder row is its function's first byte, for g F).
func (v *View) CursorSpan() (off, length int64, ok bool) {
	s := v.sync()
	if i, ok := v.CursorMatch(); ok && i < len(s.Matches) {
		sp := s.Matches[i].Span
		return sp.Offset, sp.Length, true
	}
	if v.nav.Cur < len(v.rows) {
		return decoderSpan(s, v.rows[v.nav.Cur])
	}
	return 0, 0, false
}

func decoderSpan(s State, r row) (off, length int64, ok bool) {
	if r.kind != rowDecoder || r.match >= len(s.FLOSS.Decoders) || s.FLOSS.Decoders[r.match].Offset < 0 {
		return 0, 0, false
	}
	return s.FLOSS.Decoders[r.match].Offset, 1, true
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	s := v.sync()
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return 0, 0, false
	}
	if v.rows[r].kind == rowDecoder {
		return decoderSpan(s, v.rows[r])
	}
	if v.rows[r].kind != rowMatch || v.rows[r].match >= len(s.Matches) {
		return 0, 0, false
	}
	sp := s.Matches[v.rows[r].match].Span
	return sp.Offset, sp.Length, true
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
	if _, ok := v.CursorMatch(); ok {
		return views.ObjMatch
	}
	if v.state().Entry != nil {
		return views.ObjEvidence
	}
	return views.ObjNone
}

// --- rendering ---

// Need is how many rows the panel has to show at w cells wide (the
// Inspector pane shares its height by it).
func (v *View) Need(w int, tk *theme.Tokens) int {
	v.w, v.tk = w, tk
	v.sync()
	return len(v.rows)
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.w, v.tk = c.W, c.Tokens
	s := v.sync()
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	for r := v.nav.Top; r < len(v.rows) && r < v.nav.Top+c.H; r++ {
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		rw := &v.rows[r]
		line, role, styled := rw.text, rw.role, rw.styled
		on := r == v.nav.Cur && c.Focused // the cursor's row: one block
		if rw.kind == rowMatch && rw.match < len(s.Matches) {
			m := s.Matches[rw.match]
			lead := " "
			if rw.match == s.Cur {
				lead = "▸"
			}
			nth := " " + views.Commas(rw.match+1) + "/" + views.Commas(len(s.Matches))
			name, at, size := lead+views.Esc(tk, m.Label), fmt.Sprintf(" @%#x", m.Span.Offset), fmt.Sprintf(" +%d", m.Span.Length)
			if m.Target { // the label is long; the status bar shows it on a jump
				name, at, nth, size = lead+"global", fmt.Sprintf(" →%#x", m.Span.Offset), "", nth
			}
			line, role = name+nth+at+size, theme.Text
			if !on {
				styled = tk.RenderEsc(theme.Text, name) + tk.Render(theme.Dim, nth) + tk.Render(theme.SynNumber, at) + tk.Render(theme.Dim, size)
			}
		}
		if rw.kind == rowDecoder && rw.match < len(s.FLOSS.Decoders) {
			d := s.FLOSS.Decoders[rw.match]
			lead := " "
			if r == v.nav.Cur {
				lead = "▸"
			}
			where := fmt.Sprintf("@%#x", d.Offset)
			role = theme.Text
			if d.Offset < 0 {
				where, role = "not in file", theme.Dim
			}
			va, score := fmt.Sprintf("%s%#x", lead, d.VA), fmt.Sprintf(" %.2f ×%d ", d.Score, d.Xrefs)
			line = va + score + where
			if !on && d.Offset >= 0 {
				styled = tk.Render(theme.SynNumber, va) + tk.Render(theme.Text, score) + tk.Render(theme.SynNumber, where)
			}
		}
		if on {
			line = ansi.Truncate(line, c.W, "…")
			b.WriteString(tk.RenderEsc(theme.Cursor, line+strings.Repeat(" ", max(c.W-ansi.StringWidth(line), 0))))
			continue
		}
		if styled != "" {
			b.WriteString(ansi.Truncate(styled, c.W, "…"))
			continue
		}
		b.WriteString(tk.RenderEsc(role, ansi.Truncate(line, c.W, "…")))
	}
	return b.String()
}

// goodOSRows is the "goodware by folder" section: a row a folder with
// files, its count out of the folder's goodware once the totals are in,
// then the folders with none.
func (v *View) goodOSRows(g GoodOS, text func(theme.Role, string, ...any)) {
	head := func() { v.head("GOODWARE BY FOLDER") }
	switch g.State {
	case "":
		return
	case "loading":
		head()
		text(theme.Dim, "counting…")
		return
	case "common":
		head()
		text(theme.Dim, "not kept: on more than 10,000 samples")
		return
	case "ready":
	default:
		head()
		text(theme.Rare, "%s", g.State)
		return
	}
	head()
	if len(g.Split) == 0 {
		text(theme.Dim, "in no folder of the goodware corpus")
		return
	}
	// "w11-vm       1,302/147k": the names in a column, the count, and
	// the folder's total short, so a row fits the panel's 24 cells.
	nameW, lines := 0, make([][3]string, len(g.Split))
	for i, c := range g.Split {
		lines[i] = [3]string{views.OSLabel(c.OS), views.Commas(c.Files)}
		if t := views.OSTotal(g.Totals, c.OS); t > 0 {
			lines[i][2] = "/" + views.Count(t)
		}
		nameW = max(nameW, ansi.StringWidth(lines[i][0]))
	}
	for _, l := range lines {
		gap := nameW - ansi.StringWidth(l[0])
		if nameW+1+ansi.StringWidth(l[1]+l[2]) > max(v.w, 12)-1 {
			v.wrapped(theme.CountGood, l[0]+" "+l[1]+l[2]) // no room for the column
			continue
		}
		v.segs(seg{theme.Text, l[0] + strings.Repeat(" ", gap) + " "}, seg{theme.CountGood, l[1]}, seg{theme.Dim, l[2]})
	}
	if none := views.OSNone(g.Split, g.Totals); len(none) > 0 {
		v.wrapped(theme.Dim, "none in "+strings.Join(none, ", "))
	}
}

// wrapped appends s (this view's own words around folder names that
// OSLabel escaped) as rows, wrapped at the panel's width, the rows after
// the first indented.
func (v *View) wrapped(role theme.Role, s string) {
	w := max(v.w, 12)
	for i, l := range strings.Split(ansi.Wrap(s, w-1, ""), "\n") {
		if i > 0 {
			l = " " + l
		}
		v.rows = append(v.rows, row{text: l, role: role})
	}
}

// flossStringFacts are FLOSS's words for a string: its tags, each in
// its class's colour, the sections and structures it is in, and the
// language of a Go or Rust string.
func (v *View) flossStringFacts(e *session.Entry, fs []fact) []fact {
	if t := e.Tags(); len(t) > 0 {
		vals := make([]seg, 0, 2*len(t))
		for i, tag := range t {
			if i > 0 {
				vals = append(vals, seg{theme.Dim, " "})
			}
			vals = append(vals, seg{views.TagRole(tag), views.Esc(v.tk, tag)})
		}
		fs = append(fs, fact{label: "tags", vals: vals})
	}
	if s := e.Sections(); len(s) > 0 {
		// A section's name is the sample's: quoted, so "header" does not
		// read as part of the label.
		q := make([]string, len(s))
		for i, n := range s {
			q[i] = strconv.Quote(n)
		}
		fs = append(fs, fact{label: "section", value: strings.Join(q, ", "), role: theme.Text})
	}
	if s := e.Structures(); len(s) > 0 {
		fs = append(fs, fact{label: "structure", value: strings.Join(s, ", "), role: theme.Text})
	}
	if l := e.Meta["language"]; l != "" {
		fs = append(fs, fact{label: "language", value: l, role: theme.Text})
	}
	return fs
}

// flossRunRows is the FLOSS run's section: its facts, then its
// decoding-routine candidates, best first, each a row g F opens.
func (v *View) flossRunRows(r FLOSSRun, text func(theme.Role, string, ...any)) {
	if len(r.Facts) == 0 {
		return
	}
	v.head("FLOSS RUN")
	fs := make([]fact, 0, len(r.Facts))
	for _, f := range r.Facts {
		if f.Value != "" {
			fs = append(fs, fact{label: f.Label, value: f.Value, role: theme.Text})
		}
	}
	v.facts(fs)
	if r.Note != "" {
		text(theme.Dim, "%s", r.Note)
	}
	if len(r.Decoders) == 0 {
		return
	}
	v.head(fmt.Sprintf("DECODERS %d", len(r.Decoders)))
	for i := range r.Decoders {
		v.rows = append(v.rows, row{kind: rowDecoder, match: i})
	}
	text(theme.Dim, "va score ×xrefs · g F disassembles")
}
