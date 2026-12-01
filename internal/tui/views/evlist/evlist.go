// Package evlist is the Evidence panel:
// one list of every engine's evidence for the open sample, in
// sections by kind (YARA-X, CAPA, FEATURES, STRINGS), each row
// with its prevalence badge, and each section with its engine's gap and
// error lines.
//
// A filter profile (profile.Lens) decides which entries each
// section shows and in what order (YARA-X, CAPA and FEATURES each have
// their own, the one chip on its heading), and each section's last row says how many entries
// the profile hides ("+8 more · 23 hidden"), which a click (or H)
// reveals, dimmed.
//
// Rows are rebuilt only when the store gains entries, is reset, the lens,
// prevalence, chaff verdicts or cart items move, or a section is folded; a
// frame formats only visible rows.
package evlist

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// section is one block of the panel. Sections branch on evidence Kind
// (presentation), and name the engine slot whose gaps they show.
type section struct {
	kind  evidence.Kind
	title string
	slot  string
	limit int // rows shown before "+N more"; 0 = folded by default
	// more is the prefix of the other slots whose evidence is of this
	// kind, and whose gaps and failures the section shows too: the
	// engine plugins' ("plugin.<name>"), which emit features.
	more string
}

// others are the statuses of the section's other slots, in the order
// they were first heard from.
func (sec section) others(st *session.Store) []session.EngineStatus {
	if sec.more == "" {
		return nil
	}
	var out []session.EngineStatus
	for _, es := range st.Statuses() {
		if strings.HasPrefix(es.Slot, sec.more) {
			out = append(out, es)
		}
	}
	return out
}

// failText is the row of a slot that failed. A plugin's failure is a
// sentence that names it already.
func failText(slot string, err error) string {
	if strings.HasPrefix(err.Error(), "plugin ") {
		return err.Error()
	}
	return slot + ": failed: " + err.Error()
}

// sections in panel order.
var sections = sectionsArr[:]

var sectionsArr = [...]section{
	{kind: evidence.KindYaraRule, title: "YARA-X", slot: "yara-x", limit: 50},
	{kind: evidence.KindCapaRule, title: "CAPA", slot: "capa", limit: 50},
	{kind: evidence.KindFeature, title: "FEATURES", slot: "features", limit: 12, more: "plugin."},
	{kind: evidence.KindString, title: "STRINGS", slot: "strings", limit: 8, more: "floss."},
	// Regions are not here: byte ranges have no prevalence to
	// rank by, and their one home is the Structure view (a format's as
	// its rows, the rest under "Found in the bytes").
}

type rowKind uint8

const (
	rowHeader rowKind = iota
	rowEntry
	rowGap
	rowMore
	rowGroup   // a derived buffer's header
	rowDerived // evidence found in a derived buffer
	rowPath    // an expanded FEATURES section's path, its values under it
)

// Group is one derived buffer of the open sample, shown as a section
// after the sample's own (results merge into the
// Evidence panel under a buffer group). Its rows are not the sample's
// evidence: they have no key in the sample's store, so the cursor on one
// is CursorDerived, not CursorKey.
type Group struct {
	Buffer evidence.BufferID
	Title  string // "DERIVED 9b71…c2e0 · slice(0x13600,0x400)"
	Note   string // the row under the header: "3 rules · 1 not in the parent", "closed · enter opens it"
	// Entries are the derived buffer's rules and capabilities, in its
	// store's order. New marks those the parent sample does not have.
	Entries []*session.Entry
	New     map[string]bool
}

type row struct {
	kind   rowKind
	sec    int
	entry  *session.Entry
	text   string // header title, gap text, "+N more · 23 hidden"
	role   theme.Role
	count  int  // header: entries the profile shows
	more   int  // rowMore: entries cut by the section limit
	hidden int  // rowMore: entries the profile hides
	hideX  int  // rowMore: the column where the "N hidden" part starts (-1: none)
	inert  bool // rowMore: a click on the "+N more" part lists no more (the cap)
	dim    bool // rowEntry: hidden by the profile, shown because revealed
	// rowGroup, rowDerived: the derived buffer, and for rowDerived its
	// entry (entry stays nil: it is not the sample's evidence).
	group evidence.BufferID
	dent  *session.Entry
	fresh bool // rowDerived: the parent sample does not have this key
	// rowPath: text is the feature path and count its values; in marks
	// a rowEntry listed under its path's row, which draws the value only.
	in bool
}

// Options say which prevalence the panel can expect.
type Options struct {
	// Prevalence: an index is open, so rules and features get badges
	// ("…" until resolved). Without one they show none.
	Prevalence bool
	// Chaff: a chaff build is loaded, so strings get their verdict.
	Chaff bool
	// Carted reports whether a key is in the case's cart; carted rows
	// lead with "●" in the Flag role. Nil: an empty cart.
	Carted func(key string) bool
	// CartVer moves when the case's cart changes (a "carted" clause
	// then refilters). Nil: never.
	CartVer func() uint64
	// Lens is the filter profile and chips of a section's kind (shared by
	// every tab): YARA-X, CAPA and FEATURES have one each, and the
	// strings' only orders them; nil
	// shows everything in kind order.
	Lens func(evidence.Kind) *profile.Lens
	// Env is what the profile's queries read besides the entry.
	Env func() *profile.Env
	// Derived lists the sample's derived buffers and a version that moves
	// whenever the list or their evidence changes. Nil: none.
	Derived func() ([]Group, uint64)
	// Idle, when it returns text, is what the panel says while it has no
	// rows, in place of "waiting for engines…": no engine runs for this
	// buffer (a rule tab).
	Idle func() string
	// Async runs work off the UI goroutine and then its result on it: the
	// STRINGS section's rebuild of a large buffer after the lens, the
	// flags or the typed filter changed. Nil runs it in
	// place. FrozenEnv is Env as a copy work may read (the case's cart items
	// as they are now); nil uses Env.
	Async     views.Async
	FrozenEnv func() *profile.Env
	// Job is what a section waiting on its engine's job says beside its
	// heading ("running 31 %"), "" when no job of the slot is
	// running. JobsVer moves when that may have changed. Nil: nothing.
	Job     func(slot string) string
	JobsVer func() uint64
	// Strings are the STRINGS section's two filters (one setting for
	// every tab, as the lens is). Nil: the default.
	Strings func() views.StringFilters
}

// CancelledText is the row of a section whose run the analyst cancelled
// (what it found until then is listed; the glossary says how to run it
// again).
const CancelledText = "cancelled part way"

// View is the Evidence panel.
type View struct {
	store func() *session.Store
	opts  Options

	rows []row
	nav  views.ListNav

	// What the rows were built from.
	built    *session.Store
	changes  session.Changes
	seen     int // store.Len() at the last build
	statuses int // status batches seen, to pick up gaps and Done
	jobsVer  uint64
	lensAt   lensStamp
	cartVer  uint64
	// reveal: a section's hidden entries are shown, dimmed. hiddenBy is
	// how many entries each section's profile hides. Both are a
	// section's own.
	reveal   [len(sectionsArr)]bool
	hiddenBy [len(sectionsArr)]int
	folded   [8]bool
	expanded [8]bool // "+N more" opened
	// openPath are the paths of an expanded FEATURES section whose values
	// are listed under them.
	openPath  map[string]bool
	dirty     bool
	focusedAt string // key under the cursor, kept across rebuilds
	drawnStr  int    // string rows drawn in the last frame
	builtVis  int    // panel height the rows were built for
	builtW    int    // panel width the control rows were laid out for
	groups    []Group
	groupsVer uint64
	width     int       // content width of the last frame, for badge hits
	cols      badgeCols // the badge columns of the last frame
	// short are the groups of feature paths written in short words, as
	// of shortAt; gen counts the rebuilds of rows (shortGroups).
	short   map[string]bool
	shortAt shortStamp
	gen     uint64
	// sticky is the section header drawn on the list's first row in the
	// last frame, over the row it covers (-1: none); rail is the sections
	// below the screen, named on its last row.
	sticky int
	rail   []railSpan
	// filter is the search: the whole panel lists only the
	// entries whose text holds it, in any case. It is the one thing here
	// that is every section's: a filter is a section's own. filterEdit
	// draws the typing cursor. shown and total count the entries listed
	// and the profiles'.
	filter       string
	filterEdit   bool
	shown, total int
	// The STRINGS heading's chips and the filter row's [clear], where the
	// last frame drew them: strChipsY is the
	// heading's row (-1: not on screen), rowY the row being drawn.
	// strPin is the string a jump put the cursor on (SelectKey): the
	// STRINGS section lists it whatever its filters and its cut say.
	strPin           string
	headChips        []headChip
	rowY             int
	clearX0, clearX1 int
	// marks are the marked rows, by evidence key (marks.go); bar is the
	// marks bar's buttons when the last frame drew it in the search
	// row's place (barOn), and rowMarked the row being drawn.
	marks     map[string]struct{}
	rr        views.RowRange[string]
	bar       []barSpan
	barOn     bool
	rowMarked bool

	// ss is the STRINGS section, kept as strings land (strsec.go); ns is
	// the other sections' entries, kept until what they read moves.
	ss    strSec
	ns    [len(sectionsArr)]part
	nsKey nsKey
}

// part is a section's entries in display order: those the lens keeps and
// those it hides, and how many of each (a string section lists only its
// first ones).
type part struct {
	kept, hidden []*session.Entry
	nk, nh       int
	total        int // kept before the typed filter
}

// nsKey is what the other sections' entries are built from.
type nsKey struct {
	st                      *session.Store
	n, resets, merges, prev int
	lens                    lensStamp
	fver                    uint64
	filter                  string
	ok                      bool
}

// lensStamp is the sections' lenses as they are: it moves when one is
// replaced or changes.
type lensStamp struct {
	l   [len(sectionsArr)]*profile.Lens
	ver int
	any bool
}

func (v *View) lensStamp() lensStamp {
	var s lensStamp
	for i, sec := range sections {
		if l := v.lensFor(sec.kind); l != nil {
			s.l[i], s.any = l, true
			s.ver += l.Ver()
		}
	}
	return s
}

// SetFilter implements views.Filterer.
func (v *View) SetFilter(text string, editing bool) {
	if text != v.filter {
		v.filter, v.dirty = text, true
		v.nav.Cur, v.nav.Top, v.focusedAt = 0, 0, ""
	}
	v.filterEdit = editing
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.filter }

// matches reports whether e passes the typed filter: its row text or its
// key holds every word typed, in any case.
func (v *View) matches(e *session.Entry) bool { return matchFilter(e, v.filter) }

// matchFilter reports whether e's row text or key holds every word of
// filter, in any case. A word tag:, section: or structure: asks for
// FLOSS's word for a string instead: tag:winapi is a
// string FLOSS tagged #winapi, section:.text one it found in .text (or
// a section whose name starts so: section:authenticode), structure:import
// one in an import table (a part of the name). In a section or structure
// "-" and "_" stand for spaces, as FLOSS's --structure has them.
func matchFilter(e *session.Entry, filter string) bool {
	if filter == "" {
		return true
	}
	hay := strings.ToLower(label(e) + " " + e.Key)
	for _, w := range views.SearchWords(filter) {
		if ok, term := matchTerm(e, w); term {
			if !ok {
				return false
			}
			continue
		}
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// matchTerm matches one tag:, section: or structure: word (term false
// for any other word). w is lower case.
func matchTerm(e *session.Entry, w string) (ok, term bool) {
	field, want, found := strings.Cut(w, ":")
	if !found || want == "" {
		return false, false
	}
	var have []string
	switch field {
	case "tag":
		want = "#" + strings.TrimLeft(want, "#")
		have = e.Tags()
	case "section":
		have = e.Sections()
	case "structure":
		have = e.Structures()
	default:
		return false, false
	}
	spaced := strings.NewReplacer("-", " ", "_", " ").Replace(want)
	for _, h := range have {
		h = strings.ToLower(h)
		switch {
		case h == want:
			return true, true
		case field == "structure" && strings.Contains(h, spaced),
			field == "section" && strings.HasPrefix(h, spaced):
			return true, true
		}
	}
	return false, true
}

// chipRows is the rows above the list: the search. Nothing above the
// first heading filters: a section's filters are on its own rows.
const chipRows = 1

// DrawnStrings is the number of STRINGS rows drawn in the last frame.
func (v *View) DrawnStrings() int { return v.drawnStr }

// New makes the panel over the store store returns (nil while a
// provisional sample is still being hashed).
func New(store func() *session.Store, opts Options) *View {
	v := &View{store: store, opts: opts, dirty: true, sticky: -1}
	v.nav.Vis = 16
	for i, s := range sections {
		v.folded[i] = s.limit == 0
	}
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Evidence" }

// Rows is the number of panel rows (headers, entries, gap lines).
func (v *View) Rows() int { v.sync(); return len(v.rows) }

// sync rebuilds the rows when the store changed shape.
func (v *View) sync() {
	st := v.store()
	if st == nil {
		if v.built != nil || len(v.rows) > 0 {
			v.rows, v.built = nil, nil
			v.nav.N = 0
		}
		return
	}
	ch := st.Changes()
	nstat := 0
	for _, es := range st.Statuses() {
		nstat += es.Batches + len(es.Gaps)
		if es.Done {
			nstat++
		}
		if es.Cancelled {
			nstat += 1 << 20
		}
	}
	lens := v.lensStamp()
	var fver uint64
	if v.opts.CartVer != nil {
		fver = v.opts.CartVer()
	}
	var jver uint64
	if v.opts.JobsVer != nil {
		jver = v.opts.JobsVer()
	}
	if jver != v.jobsVer {
		v.jobsVer, v.dirty = jver, true
	}
	// Prevalence and chaff verdicts reorder and refilter only with a lens:
	// without one the order is by name and nothing hides.
	// Chaff verdicts and merges into strings reach only the STRINGS
	// section, which keeps itself (strSec).
	moved := lens.any && (ch.Prevalence != v.changes.Prevalence || fver != v.cartVer)
	if v.ss.sync(v, st) {
		moved = true
	}
	var groups []Group
	var gver uint64
	if v.opts.Derived != nil {
		groups, gver = v.opts.Derived()
	}
	if gver != v.groupsVer || len(groups) != len(v.groups) {
		v.dirty = true
	}
	v.groups, v.groupsVer = groups, gver
	if !v.dirty && !moved && st == v.built && v.builtVis == v.nav.Vis && v.builtW == v.width && ch.Resets == v.changes.Resets && ch.Merges == v.changes.Merges &&
		st.Len() == v.seen && nstat == v.statuses && lens == v.lensAt {
		return
	}
	if st != v.built {
		v.nav.Cur, v.nav.Top, v.focusedAt = 0, 0, ""
	}
	v.built, v.changes, v.seen, v.statuses, v.dirty, v.builtVis, v.builtW = st, ch, st.Len(), nstat, false, v.nav.Vis, v.width
	v.lensAt, v.cartVer = lens, fver
	v.rebuild(st)
}

// jobNote is what the section of slot says of its running job.
func (v *View) jobNote(slot string) string {
	if v.opts.Job == nil {
		return ""
	}
	return v.opts.Job(slot)
}

// lensFor is the lens of a section's kind.
func (v *View) lensFor(k evidence.Kind) *profile.Lens {
	if v.opts.Lens == nil {
		return nil
	}
	return v.opts.Lens(k)
}

// lens is the strings' lens: it orders the STRINGS section and filters
// nothing there.
func (v *View) lens() *profile.Lens { return v.lensFor(evidence.KindString) }

func (v *View) env() *profile.Env {
	if v.opts.Env == nil {
		return &profile.Env{}
	}
	return v.opts.Env()
}

// split is a section's entries in display order: those the lens keeps
// and those it hides.
func (v *View) split(k evidence.Kind, ents []*session.Entry) (kept, hidden []*session.Entry) {
	sorted := sortEntries(k, ents)
	if l := v.lensFor(k); l != nil {
		kept, hidden = l.Apply(sorted, v.env())
	} else {
		kept = sorted
	}
	if v.filter != "" { // the typed filter narrows both
		keep := func(in []*session.Entry) []*session.Entry {
			out := make([]*session.Entry, 0, len(in))
			for _, e := range in {
				if v.matches(e) {
					out = append(out, e)
				}
			}
			return out
		}
		kept, hidden = keep(kept), keep(hidden)
	}
	return kept, hidden
}

// strSection is the STRINGS section's index.
var strSection = slices.IndexFunc(sections, func(s section) bool { return s.kind == evidence.KindString })

// count is how many entries of kind k the store holds.
func (v *View) count(st *session.Store, k evidence.Kind) int {
	if k == evidence.KindString {
		return st.NumStrings()
	}
	return len(st.Kind(k))
}

// strPart is the STRINGS section's first n rows. The section has no
// hidden rows: what its filters leave out is not the profile's to
// reveal (the chips on its heading say what they do). Folded (n is the
// section's limit), the strings a deobfuscation built come first:
// FLOSS's and the stack strings arrive last and would never show.
func (v *View) strPart(n int) part {
	s := &v.ss
	return part{nk: s.nKept, total: s.nLens, kept: s.first(n, n < strCap)}
}

// strFilters are the STRINGS section's filters as they are now.
func (v *View) strFilters() views.StringFilters {
	if v.opts.Strings == nil {
		return views.StringFilters{}
	}
	return v.opts.Strings()
}

// parts are every section's entries: the others' kept until what they
// read moves, the strings' first rows from strSec.
func (v *View) parts(st *session.Store) []part {
	ch := st.Changes()
	k := nsKey{st: st, n: len(st.All()), resets: ch.Resets, merges: ch.Merges, prev: ch.Prevalence, lens: v.lensStamp(), filter: v.filter, ok: true}
	if k.lens.any {
		if v.opts.CartVer != nil {
			k.fver = v.opts.CartVer()
		}
	}
	if k != v.nsKey {
		for si, sec := range sections {
			if si == strSection {
				continue
			}
			kept, hidden := v.split(sec.kind, st.Kind(sec.kind))
			total := len(kept)
			if v.filter != "" {
				all, _ := v.splitLens(sec.kind, st.Kind(sec.kind))
				total = all
			}
			v.ns[si] = part{kept: kept, hidden: hidden, nk: len(kept), nh: len(hidden), total: total}
		}
		v.nsKey = k
	}
	out := make([]part, len(sections))
	copy(out, v.ns[:])
	limit := sections[strSection].limit
	out[strSection] = v.strPart(limit)
	return out
}

// splitLens counts the entries the lens keeps, before the typed filter.
func (v *View) splitLens(k evidence.Kind, ents []*session.Entry) (int, int) {
	if l := v.lensFor(k); l != nil {
		kept, hidden := l.Apply(ents, v.env())
		return len(kept), len(hidden)
	}
	return len(ents), 0
}

func (v *View) rebuild(st *session.Store) {
	keep := v.focusedAt
	if keep == "" && v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].entry != nil {
		keep = v.rows[v.nav.Cur].entry.Key
	}
	curRow := v.nav.Cur
	// The cursor stays in its section: on its heading or its last row
	// when a control row comes or goes above it, and, when a checkbox
	// hides the row it was on, never in the section below (the next key
	// would then filter that one).
	// A cursor on the first row is at the top, not in a section: it stays
	// the top while the sections above land (an open in progress).
	keepKind, keepSec := rowEntry, -1
	if curRow > 0 && curRow < len(v.rows) {
		switch r := v.rows[curRow]; r.kind {
		case rowGroup, rowDerived:
		default:
			keepKind, keepSec = r.kind, r.sec
		}
	}
	v.rows = v.rows[:0]
	v.gen++
	parts := v.parts(st)
	v.shown, v.total = 0, 0
	v.hiddenBy = [len(sectionsArr)]int{}
	// When every row fits in the panel, no section is cut to "+N more".
	full := 0
	for si, sec := range sections {
		es, heard := st.Status(sec.slot)
		others := sec.others(st)
		if v.count(st, sec.kind) == 0 && !heard && len(others) == 0 && v.jobNote(sec.slot) == "" {
			continue
		}
		for _, o := range others {
			full += len(o.Gaps)
			if o.Err != nil {
				full++
			}
		}
		p := parts[si]
		v.hiddenBy[si] = p.nh
		v.total += p.total
		v.shown += p.nk
		full++
		if !v.folded[si] {
			full += p.nk
			if v.reveal[si] {
				full += p.nh
			}
		}
		if p.nh > 0 {
			full++
		}
		if heard {
			full += len(es.Gaps) + 1
			if es.Cancelled {
				full++
			}
		}
	}
	fits := full <= v.nav.Vis || v.filter != "" // a filtered list is never cut to "+N more"
	if fits && v.filter == "" && full <= v.nav.Vis {
		// Every row fits: the string section lists them all.
		parts[strSection] = v.strPart(full)
	}
	for si, sec := range sections {
		ents := st.Kind(sec.kind)
		es, heard := st.Status(sec.slot)
		others := sec.others(st)
		nents := v.count(st, sec.kind)
		note := v.jobNote(sec.slot)
		if nents == 0 && !heard && len(others) == 0 && note == "" {
			continue
		}
		p := parts[si]
		kept, hidden := p.kept, p.hidden
		if si == strSection && (v.expanded[si] || v.filter != "") {
			p = v.strPart(strCap)
			kept, hidden = p.kept, p.hidden
		}
		if v.filter != "" {
			// A filtered list is only what matched: a section with
			// nothing left is not listed, nor are the engines' notes.
			if p.nk+p.nh == 0 {
				continue
			}
			heard, others = false, nil
		}
		title := sec.title
		// capa's rules say where they are from; YARA-X has one rule
		// set, so its heading names none.
		if sec.kind == evidence.KindCapaRule {
			if srcs := sources(ents); srcs != "" {
				title += " (" + srcs + ")"
			}
		}
		switch {
		case heard && es.Cancelled:
			title += " · cancelled"
		case note != "":
			title += " · " + note + " …" // which job it waits on, and how far
		case heard && !es.Done || slices.ContainsFunc(others, func(o session.EngineStatus) bool { return !o.Ended() }) || si == strSection && v.ss.stale:
			title += " …"
		}
		v.rows = append(v.rows, row{kind: rowHeader, sec: si, text: title, count: p.nk})
		if heard {
			for _, g := range es.Gaps {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: g.String(), role: theme.Dim})
			}
			if es.Err != nil {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: failText(sec.slot, es.Err), role: theme.Rare})
			}
			if es.Cancelled {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: CancelledText, role: theme.Dim})
			}
		}
		for _, o := range others {
			for _, g := range o.Gaps {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: g.String(), role: theme.Dim})
			}
			if o.Err != nil {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: failText(o.Slot, o.Err), role: theme.Rare})
			}
			if o.Cancelled && !o.Done {
				v.rows = append(v.rows, row{kind: rowGap, sec: si, text: o.Slot + ": " + CancelledText, role: theme.Dim})
			}
		}
		if v.folded[si] {
			if p.nh > 0 {
				v.rows = append(v.rows, tailRow(si, 0, p.nh, v.reveal[si]))
			}
			continue
		}
		list := kept
		if v.reveal[si] && len(hidden) > 0 {
			list = append(append(make([]*session.Entry, 0, len(kept)+len(hidden)), kept...), hidden...)
		}
		all := p.nk // what the section could list
		if v.reveal[si] {
			all += p.nh
		}
		n := len(list)
		if !v.expanded[si] && !fits && n > sec.limit {
			n = sec.limit
		}
		if v.grouped(si) {
			v.pathRows(si, list[:n], len(kept), v.focusedAt)
		} else {
			for i, e := range list[:n] {
				v.rows = append(v.rows, row{kind: rowEntry, sec: si, entry: e, dim: i >= len(kept)})
			}
		}
		if si == strSection && v.strPin != "" && !slices.ContainsFunc(list[:n], func(e *session.Entry) bool { return e.Key == v.strPin }) {
			// A jump to a string past the section's rows, or one its
			// filters leave out, lists it too, until the next jump or
			// [clear]: a batch that lands must not take it away.
			if e, ok := st.Key(v.strPin); ok && e.Kind == sec.kind {
				keeps := v.Keeps(e)
				v.rows = append(v.rows, row{kind: rowEntry, sec: si, entry: e, dim: !keeps})
				if keeps {
					n++ // one of the section's own, listed out of turn
				}
			}
		}
		rest := all - n
		if rest > 0 || p.nh > 0 {
			tr := tailRow(si, max(rest, 0), p.nh, v.reveal[si])
			if si == strSection && v.expanded[si] && rest > 0 {
				tr.text = "+" + views.Commas(rest) + " more · Strings lists all"
				tr.hideX, tr.inert = -1, true
				if p.nh > 0 {
					tr.hideX = 1 + ansi.StringWidth(tr.text+" · ")
					word := " hidden"
					if v.reveal[si] {
						word = " dimmed"
					}
					tr.text += " · " + views.Commas(p.nh) + word
				}
			}
			v.rows = append(v.rows, tr)
		}
		if heard && es.Done && nents == 0 && len(es.Gaps) == 0 && es.Err == nil {
			v.rows = append(v.rows, row{kind: rowGap, sec: si, text: "no matches", role: theme.Dim})
		}
	}
	for _, g := range v.groups {
		if v.filter != "" {
			break // derived buffers' evidence is not filtered: it is left out
		}
		v.rows = append(v.rows, row{kind: rowGroup, text: g.Title, count: len(g.Entries), group: g.Buffer})
		if g.Note != "" {
			v.rows = append(v.rows, row{kind: rowDerived, text: g.Note, role: theme.Dim, group: g.Buffer})
		}
		for _, e := range g.Entries {
			v.rows = append(v.rows, row{kind: rowDerived, group: g.Buffer, dent: e, fresh: g.New[e.Key]})
		}
	}
	v.nav.N = len(v.rows)
	v.focusedAt = ""
	if keep != "" {
		for i, r := range v.rows {
			if r.entry != nil && r.entry.Key == keep {
				v.nav.Cur = i
				v.nav.EnsureVisible()
				return
			}
		}
	}
	if keepSec >= 0 {
		in := func(i int) bool {
			if i >= len(v.rows) {
				return false
			}
			k := v.rows[i].kind
			return v.rows[i].sec == keepSec && k != rowGroup && k != rowDerived
		}
		head := -1
		for i, r := range v.rows {
			if r.kind == rowHeader && r.sec == keepSec {
				head = i
			}
			if (keepKind == rowHeader || keepKind == rowMore) && r.kind == keepKind && r.sec == keepSec {
				v.nav.Cur = i
				v.nav.EnsureVisible()
				return
			}
		}
		if !in(curRow) && head >= 0 {
			v.nav.Cur = head // its row is gone and the row there now is another section's
			v.nav.EnsureVisible()
			return
		}
	}
	v.nav.Cur = min(curRow, max(len(v.rows)-1, 0))
	v.nav.EnsureVisible()
}

// grouped reports whether section si lists its rows by path: FEATURES
// once its "+N more" is opened (the folded section keeps the profile's
// first rows), and not while a typed filter narrows it.
func (v *View) grouped(si int) bool {
	return sections[si].kind == evidence.KindFeature && v.expanded[si] && v.filter == ""
}

// pathRows lists a FEATURES section by path: a path
// with one value is its row, as in the flat list; a path with more is a
// row of its own ("classes.methods.name  43 ▸") with its values under
// it while it is open. The paths are in the order of their first value
// in list (the profile's order), and so are the values under one. Rows
// past kept are the revealed hidden ones (dimmed). It reports whether
// focus was listed.
func (v *View) pathRows(si int, list []*session.Entry, kept int, focus string) bool {
	type group struct {
		path string
		at   []int // indexes into list
	}
	var groups []*group
	byPath := map[string]*group{}
	for i, e := range list {
		p := featurePath(e)
		g := byPath[p]
		if g == nil {
			g = &group{path: p}
			byPath[p] = g
			groups = append(groups, g)
		}
		g.at = append(g.at, i)
	}
	listed := false
	for _, g := range groups {
		if len(g.at) == 1 {
			i := g.at[0]
			v.rows = append(v.rows, row{kind: rowEntry, sec: si, entry: list[i], dim: i >= kept})
			listed = listed || list[i].Key == focus
			continue
		}
		dim := true
		for _, i := range g.at {
			dim = dim && i >= kept
		}
		v.rows = append(v.rows, row{kind: rowPath, sec: si, text: g.path, count: len(g.at), dim: dim})
		if !v.openPath[g.path] {
			continue
		}
		for _, i := range g.at {
			v.rows = append(v.rows, row{kind: rowEntry, sec: si, entry: list[i], dim: i >= kept, in: true})
			listed = listed || list[i].Key == focus
		}
	}
	return listed
}

// togglePath opens or closes a path's values (Fold on its row).
func (v *View) togglePath(p string) {
	if v.openPath == nil {
		v.openPath = map[string]bool{}
	}
	v.openPath[p] = !v.openPath[p]
}

// tailRow is a section's last row: "+8 more · 23 hidden", "23 hidden",
// or with hidden entries revealed "23 dimmed".
func tailRow(sec, more, hidden int, reveal bool) row {
	r := row{kind: rowMore, sec: sec, more: more, hidden: hidden, hideX: -1, role: theme.Dim}
	if more > 0 {
		r.text = "+" + views.Commas(more) + " more"
	}
	if hidden > 0 {
		if r.text != "" {
			r.text += " · "
		}
		r.hideX = 1 + ansi.StringWidth(r.text) // the row is drawn after a space
		word := " hidden"
		if reveal {
			word = " dimmed"
		}
		r.text += views.Commas(hidden) + word
	}
	return r
}

// sources lists the distinct rule sets of rule entries ("prod").
func sources(ents []*session.Entry) string {
	var out []string
	for _, e := range ents {
		if !slices.Contains(out, e.Source) {
			out = append(out, e.Source)
			if len(out) == 3 {
				break
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// sortEntries is a section's base order: rules by name, features by path
// then value, strings and regions as they arrived (strings in file
// order). The lens's sort keys (stable) rank on top of it, so ties keep
// this order.
func sortEntries(k evidence.Kind, ents []*session.Entry) []*session.Entry {
	switch k {
	case evidence.KindYaraRule, evidence.KindCapaRule:
		out := slices.Clone(ents)
		slices.SortStableFunc(out, func(a, b *session.Entry) int {
			return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Key, b.Key))
		})
		return out
	case evidence.KindFeature:
		out := slices.Clone(ents)
		slices.SortStableFunc(out, func(a, b *session.Entry) int {
			return cmp.Or(cmp.Compare(featurePath(a), featurePath(b)), cmp.Compare(a.Value, b.Value), cmp.Compare(a.Key, b.Key))
		})
		return out
	}
	return ents
}

// featurePath is the dotted path of a feature key ("pe.imphash").
func featurePath(e *session.Entry) string {
	p, _, _ := strings.Cut(strings.TrimPrefix(e.Key, "feature:"), "=")
	return p
}

// --- navigation (views.Navigator) ---

func (v *View) Scroll(rows int) { v.sync(); v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.sync(); v.nav.PageHalves(halves) }
func (v *View) Top()            { v.sync(); v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.sync(); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }
func (v *View) Move(_, dy int)  { v.sync(); v.nav.MoveRows(dy) }

func (v *View) MoveTo(p views.Point) bool {
	v.sync()
	if v.onRail(p.Y) {
		h, ok := v.railAt(p.X)
		if ok {
			v.toHeader(h)
		}
		return ok
	}
	if v.sticky >= 0 && p.Y == chipRows {
		v.toHeader(v.sticky)
		return true
	}
	r, ok := v.nav.RowAt(p.Y, chipRows)
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

// toHeader puts the cursor on header row h, with h at the top of the list.
func (v *View) toHeader(h int) {
	v.nav.Cur, v.nav.Top = h, h
	v.nav.Clamp()
}

// onRail reports whether content row y is the rail of the last frame.
func (v *View) onRail(y int) bool {
	return len(v.rail) > 0 && y == chipRows+v.nav.Vis-1
}

// railAt is the header named at column x of the rail.
func (v *View) railAt(x int) (int, bool) {
	for _, s := range v.rail {
		if x >= s.x0 && x < s.x1 {
			return s.row, true
		}
	}
	return 0, false
}

// railSpan is one section named on the rail: its columns and its header.
type railSpan struct{ x0, x1, row int }

// isHead reports whether row i is a section's header (the sample's
// sections and the derived buffers' groups).
func (v *View) isHead(i int) bool {
	k := v.rows[i].kind
	return k == rowHeader || k == rowGroup
}

// stickyFor is the header of the section row top is in, when top is not
// that header itself (-1).
func (v *View) stickyFor(top int) int {
	if top <= 0 || top >= len(v.rows) || v.isHead(top) {
		return -1
	}
	for i := top - 1; i >= 0; i-- {
		if v.isHead(i) {
			return i
		}
	}
	return -1
}

// railFrom reports whether the list has a rail when last is its last
// row on screen: some rows are below the screen, and a section starts at
// last or after it.
func (v *View) railFrom(last int) bool {
	return last+1 < len(v.rows) && v.below(last) >= 0
}

// below is the first header at or after row i (-1: none).
func (v *View) below(i int) int {
	for ; i < len(v.rows); i++ {
		if v.isHead(i) {
			return i
		}
	}
	return -1
}

// pin keeps the cursor out from under the sticky header and the rail:
// the list scrolls a row, as it does when the cursor reaches its edge.
// Only a list of five rows or more has them.
func (v *View) pin() {
	if v.nav.Vis < 5 {
		return
	}
	for range 3 {
		last := v.nav.Top + v.nav.Vis - 1
		switch {
		case v.stickyFor(v.nav.Top) >= 0 && v.nav.Cur == v.nav.Top:
			v.nav.Top--
		case v.railFrom(last) && v.nav.Cur == last:
			v.nav.Top++
		default:
			return
		}
	}
}

// SectionStep puts the cursor on the next (dir > 0) or previous section's
// header, wrapping, with the header at the top of the list ("] h", "[ h").
// It returns the section's title.
func (v *View) SectionStep(dir int) (string, bool) {
	v.sync()
	n := len(v.rows)
	d := 1
	if dir < 0 {
		d = -1
	}
	for i := 1; i <= n; i++ {
		j := ((v.nav.Cur+d*i)%n + n) % n
		if v.isHead(j) {
			v.toHeader(j)
			return v.rows[j].text, true
		}
	}
	return "", false
}

// OpenSection unfolds the section whose header the cursor is on, when it
// is folded: a jump to a section shows its rows (the Status page's
// feature counts). It reports whether it unfolded one.
func (v *View) OpenSection() bool {
	v.sync()
	if v.nav.Cur >= len(v.rows) {
		return false
	}
	r := v.rows[v.nav.Cur]
	if r.kind != rowHeader || !v.folded[r.sec] {
		return false
	}
	v.folded[r.sec] = false
	v.dirty = true
	v.sync()
	return true
}

// FoldAll folds every section, or unfolds them all when none is open
// ("g -"). It reports whether they are now folded.
func (v *View) FoldAll() bool {
	v.sync()
	open := false
	for _, r := range v.rows {
		if r.kind == rowHeader && !v.folded[r.sec] {
			open = true
		}
	}
	for i := range sections {
		v.folded[i] = open
	}
	v.dirty = true
	v.sync()
	if open {
		v.nav.Cur, v.nav.Top = 0, 0
	}
	return open
}

func (v *View) Hit(p views.Point) views.Zone {
	v.sync()
	if p.Y == 0 && v.barOn {
		for _, s := range v.bar {
			if p.X >= s.x0 && p.X < s.x1 {
				return s.zone
			}
		}
		return views.ZoneNone
	}
	if p.Y == 0 {
		if p.X >= v.clearX0 && p.X < v.clearX1 {
			return views.ZoneSearchClear
		}
		return views.ZoneFilter
	}
	for _, c := range v.headChips {
		if p.Y == c.y && p.X >= c.x0 && p.X < c.x1 {
			return c.zone
		}
	}
	if v.onRail(p.Y) {
		if _, ok := v.railAt(p.X); ok {
			return views.ZoneData // a click goes to the section (MoveTo)
		}
		return views.ZoneNone
	}
	if v.sticky >= 0 && p.Y == chipRows {
		return views.ZoneFold // the section's header: a click folds it
	}
	r, ok := v.nav.RowAt(p.Y, chipRows)
	if !ok || p.X < 0 {
		return views.ZoneNone
	}
	switch row := v.rows[r]; row.kind {
	case rowMore:
		if row.hideX >= 0 && p.X >= row.hideX {
			return views.ZoneHidden
		}
		if row.more == 0 {
			return views.ZoneHidden
		}
		return views.ZoneFold
	case rowHeader, rowPath:
		return views.ZoneFold
	case rowGap:
		return views.ZoneNone
	}
	if p.X == 0 && v.markable(r) != nil {
		return views.ZoneMark // the row's first cell: a click marks it
	}
	if e := v.rows[r].entry; e != nil && session.Indexed(e.Kind) && v.width > 0 {
		// The badge columns are as wide on every row:
		// the click zone is the whole right edge, not the row's own badge.
		if badge, _ := v.badge(e); badge != "" && badge != "…" && p.X >= v.width-v.cols.w {
			return views.ZoneBadge
		}
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// --- evidence (views.EvidenceStepper, views.Inspectable) ---

// CursorKey is the evidence under the cursor.
func (v *View) CursorKey() (string, bool) {
	v.sync()
	if v.nav.Cur < len(v.rows) && v.rows[v.nav.Cur].entry != nil {
		return v.rows[v.nav.Cur].entry.Key, true
	}
	return "", false
}

// CursorDerived is the derived-buffer row under the cursor: the buffer,
// and the evidence key in that buffer ("" on the group's header or note).
func (v *View) CursorDerived() (buf evidence.BufferID, key string, ok bool) {
	v.sync()
	if v.nav.Cur >= len(v.rows) {
		return buf, "", false
	}
	r := v.rows[v.nav.Cur]
	if r.kind != rowGroup && r.kind != rowDerived {
		return buf, "", false
	}
	if r.dent != nil {
		key = r.dent.Key
	}
	return r.group, key, true
}

// InspectKey implements views.Inspectable.
func (v *View) InspectKey() (string, bool) { return v.CursorKey() }

// Step moves to the next or previous evidence row, wrapping.
func (v *View) Step(dir int) (string, bool) {
	v.sync()
	n := len(v.rows)
	if n == 0 {
		return "", false
	}
	d := 1
	if dir < 0 {
		d = -1
	}
	for i, r := 1, v.nav.Cur; i <= n; i++ {
		j := ((r+d*i)%n + n) % n
		if v.rows[j].entry != nil {
			v.nav.Cur = j
			v.nav.EnsureVisible()
			return v.rows[j].entry.Key, true
		}
	}
	return "", false
}

// SelectKey puts the cursor on key, unfolding or expanding its section.
func (v *View) SelectKey(key string) bool {
	v.sync()
	if v.find(key) {
		return true
	}
	st := v.store()
	e, ok := st.Key(key)
	if !ok {
		return false
	}
	for si, sec := range sections {
		if sec.kind == e.Kind {
			v.folded[si], v.expanded[si] = false, true
		}
	}
	if e.Kind == evidence.KindFeature { // its values are listed under its path's row
		if v.openPath == nil {
			v.openPath = map[string]bool{}
		}
		v.openPath[featurePath(e)] = true
	}
	v.strPin = ""
	switch {
	case e.Kind == evidence.KindString:
		v.strPin = key // listed, dim, though the section's filters leave it out
	case !v.Keeps(e):
		// A jump to evidence its section's profile hides shows that
		// section's hidden rows, dimmed.
		if si := slices.IndexFunc(sections, func(s section) bool { return s.kind == e.Kind }); si >= 0 {
			v.reveal[si] = true
		}
	}
	v.focusedAt, v.dirty = key, true
	v.sync()
	return v.find(key)
}

// Keeps reports whether the panel lists e without being asked to: a
// string by the STRINGS section's filters, anything else by the profile.
func (v *View) Keeps(e *session.Entry) bool {
	if e.Kind == evidence.KindString {
		return v.ss.sf.Keep(e, v.ss.taggers)
	}
	l := v.lensFor(e.Kind)
	return l == nil || l.Keep(e, v.env())
}

// cursorSec is the section the cursor is in: none on a derived
// buffer's rows.
func (v *View) cursorSec() (int, bool) {
	if v.nav.Cur >= len(v.rows) {
		return 0, false
	}
	switch r := v.rows[v.nav.Cur]; r.kind {
	case rowGroup, rowDerived:
		return 0, false
	default:
		return r.sec, true
	}
}

// CursorKind is the kind of the section the cursor is in: a filter
// command is that section's and no other's.
func (v *View) CursorKind() (evidence.Kind, bool) {
	v.sync()
	si, ok := v.cursorSec()
	if !ok {
		return 0, false
	}
	return sections[si].kind, true
}

// Hidden is how many entries the profile of the cursor's section hides,
// and whether they are revealed.
func (v *View) Hidden() (n int, revealed bool) {
	v.sync()
	si, ok := v.cursorSec()
	if !ok {
		return 0, false
	}
	return v.hiddenBy[si], v.reveal[si]
}

// ToggleReveal shows the entries the profile of the cursor's section
// hides, dimmed, or hides them again (H, a click on "N hidden"). The
// other sections stay as they are.
func (v *View) ToggleReveal() (hidden int, revealed bool) {
	v.sync()
	si, ok := v.cursorSec()
	if !ok {
		return 0, false
	}
	if v.hiddenBy[si] == 0 && !v.reveal[si] {
		return 0, false // nothing to show: the section stays as it is, with no [clear]
	}
	v.reveal[si] = !v.reveal[si]
	v.dirty = true
	v.sync()
	return v.hiddenBy[si], v.reveal[si]
}

// sectionFiltered reports whether section si has something for
// evidence.clear (\ \) to clear: a :filter that is not its profile's,
// its hidden rows shown, or for the strings a hide that is not the default.
func (v *View) sectionFiltered(si int) bool {
	if v.reveal[si] {
		return true
	}
	if si == strSection {
		return v.strFilters() != (views.StringFilters{})
	}
	l := v.lensFor(sections[si].kind)
	return l != nil && l.Modified()
}

// ProfiledKinds() are the sections that have a filter profile, each its
// own, picked on its heading: the one filter control of those sections.
// STRINGS's chip (views.StringsLens) steps its Hide choices instead.
func ProfiledKinds() []evidence.Kind {
	return []evidence.Kind{evidence.KindYaraRule, evidence.KindCapaRule, evidence.KindFeature}
}

// lensNames name a profiled section's lens for the shell.
var lensNames = map[evidence.Kind]string{
	evidence.KindYaraRule: "evidence.yara",
	evidence.KindCapaRule: "evidence.capa",
	evidence.KindFeature:  "evidence.features",
}

// LensNameOf is the name of kind k's lens ("evidence.features"), "" for
// a kind with no profile.
func LensNameOf(k evidence.Kind) string { return lensNames[k] }

// SectionTitle is the heading of kind k's section ("FEATURES").
func SectionTitle(k evidence.Kind) string {
	for _, sec := range sections {
		if sec.kind == k {
			return sec.title
		}
	}
	return ""
}

// ProfileAt is the lens of the profile chip at p, on a section's
// heading.
func (v *View) ProfileAt(p views.Point) (string, bool) {
	for _, c := range v.headChips {
		if c.zone == views.ZoneEvProfile && p.Y == c.y && p.X >= c.x0 && p.X < c.x1 {
			if c.kind == evidence.KindString {
				return views.StringsLens, true
			}
			return lensNames[c.kind], true
		}
	}
	return "", false
}

func (v *View) find(key string) bool {
	for i, r := range v.rows {
		if r.entry != nil && r.entry.Key == key {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// Fold toggles the section under the cursor (or at p): a header folds or
// unfolds it, "+N more" shows the rest.
func (v *View) Fold(p *views.Point) bool {
	v.sync()
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	if v.nav.Cur >= len(v.rows) {
		return false
	}
	r := v.rows[v.nav.Cur]
	switch r.kind {
	case rowHeader:
		v.folded[r.sec] = !v.folded[r.sec]
	case rowPath:
		v.togglePath(r.text)
	case rowMore:
		if r.more == 0 {
			v.reveal[r.sec] = !v.reveal[r.sec]
		} else {
			v.expanded[r.sec] = true
		}
	case rowEntry:
		if r.in {
			// A value under its path's row folds the path, and the
			// cursor goes up to it.
			for i := v.nav.Cur; i >= 0; i-- {
				if v.rows[i].kind == rowPath {
					v.togglePath(v.rows[i].text)
					v.nav.Cur = i
					break
				}
			}
			break
		}
		// Folding from inside a section folds it and leaves the cursor on
		// its header.
		v.folded[r.sec] = true
		for i := v.nav.Cur; i >= 0; i-- {
			if v.rows[i].kind == rowHeader {
				v.nav.Cur = i
				break
			}
		}
	default:
		return false
	}
	v.dirty = true
	v.sync()
	return true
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
	if v.nav.Cur >= len(v.rows) {
		return views.ObjNone
	}
	r := v.rows[v.nav.Cur]
	switch r.kind {
	case rowHeader, rowMore, rowPath:
		return views.ObjFold
	case rowGroup, rowDerived:
		return views.ObjDerived
	case rowEntry:
		if r.entry.Kind == evidence.KindString {
			return views.ObjString
		}
		return views.ObjEvidence
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	v.sync()
	if k, ok := v.CursorKey(); ok {
		return ansi.Truncate(k, 48, "…")
	}
	if v.store() == nil {
		return "hashing…"
	}
	return "evidence"
}

// --- rendering ---

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.width = c.W // the control rows are laid out for it (sync)
	v.sync()
	v.drawnStr = 0
	tk := c.Tokens
	if v.store() == nil {
		return tk.Render(theme.Dim, "hashing…")
	}
	v.nav.Vis = max(c.H-chipRows, 1)
	v.nav.EnsureVisible()
	v.pin()
	v.sticky, v.rail = -1, v.rail[:0]
	v.headChips = v.headChips[:0]
	var b strings.Builder
	b.Grow(c.H * (c.W + 48))
	// The marks bar takes the search row while rows are marked; typing
	// a search (/) has the row back.
	if v.barOn = len(v.marks) > 0 && !v.filterEdit; v.barOn {
		v.clearX0, v.clearX1 = 0, 0
		v.markBar(&b, tk, c.W)
	} else {
		v.filterLine(&b, tk, c.W)
	}
	if len(v.rows) == 0 && v.filter != "" {
		b.WriteByte('\n')
		b.WriteString(tk.Render(theme.Dim, ansi.Truncate(views.NothingFound, c.W, "…")))
		return b.String()
	}
	if len(v.rows) == 0 {
		b.WriteByte('\n')
		msg := "waiting for engines…"
		if v.opts.Idle != nil {
			if s := v.opts.Idle(); s != "" {
				msg = s // no engine runs here, and why
			}
		}
		for i, l := range strings.Split(ansi.Wordwrap(msg, max(c.W, 8), ""), "\n") {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(tk.Render(theme.Dim, l))
		}
		return b.String()
	}
	v.cols = v.measure(v.nav.Top, min(len(v.rows), v.nav.Top+v.nav.Vis))
	v.shortGroups(tk.Esc, c.W)
	end := v.nav.Top + v.nav.Vis
	if v.nav.Vis >= 5 {
		v.sticky = v.stickyFor(v.nav.Top)
		if last := end - 1; v.railFrom(last) {
			end = last // the rail takes the last row
		}
	}
	for r := v.nav.Top; r < len(v.rows) && r < end; r++ {
		b.WriteByte('\n')
		v.rowY = chipRows + r - v.nav.Top
		if r == v.nav.Top && v.sticky >= 0 {
			v.renderRow(&b, tk, &v.rows[v.sticky], c.W, false, c.Focused)
			continue
		}
		v.renderRow(&b, tk, &v.rows[r], c.W, r == v.nav.Cur, c.Focused)
		if e := v.rows[r].entry; e != nil && e.Kind == evidence.KindString {
			v.drawnStr++
		}
	}
	if end < v.nav.Top+v.nav.Vis && end < len(v.rows) {
		b.WriteByte('\n')
		v.railLine(&b, tk, end, c.W)
	}
	return b.String()
}

// railLine draws the rail: "↓ STRINGS 13 · REGIONS 10", the sections
// that start at row from or below it, each a click away (MoveTo).
func (v *View) railLine(b *strings.Builder, tk *theme.Tokens, from, w int) {
	const lead = "↓ "
	x := ansi.StringWidth(lead)
	b.WriteString(tk.Render(theme.Dim, lead))
	for i := from; i < len(v.rows); i++ {
		if !v.isHead(i) {
			continue
		}
		r := v.rows[i]
		name, _, _ := strings.Cut(r.text, " · ")
		if r.kind == rowGroup {
			name, _, _ = strings.Cut(name, " ")
		}
		item := name + " " + views.Commas(r.count)
		sep := ""
		if len(v.rail) > 0 {
			sep = " · "
		}
		if x+ansi.StringWidth(sep+item) > w {
			if x+1 <= w {
				b.WriteString(tk.Render(theme.Dim, "…"))
				x++
			}
			break
		}
		b.WriteString(tk.Render(theme.Dim, sep))
		x += ansi.StringWidth(sep)
		b.WriteString(tk.Render(theme.Title, item))
		v.rail = append(v.rail, railSpan{x, x + ansi.StringWidth(item), i})
		x += ansi.StringWidth(item)
	}
	b.WriteString(strings.Repeat(" ", max(w-x, 0)))
}

// ClearLabel is the button of the search row while it holds text, and
// SearchHint the row with nothing typed: the Analysis page's search row
// has the same (views.SearchLine).
const (
	ClearLabel      = views.ClearLabel
	SearchHint      = views.SearchHint
	SearchHintShort = views.SearchHintShort
)

// filterLine draws the search row: "/ search" until something is typed,
// then the text, the typing cursor while it is edited, and how many of
// the entries are listed. The search is the whole panel's and filters
// nothing by itself: a section's filters are on its own rows. While it
// holds text, [clear] at its right empties it, and only it.
func (v *View) filterLine(b *strings.Builder, tk *theme.Tokens, w int) {
	v.clearX0, v.clearX1 = views.SearchLine(b, tk, w, "", v.filter, v.filterEdit, fmt.Sprintf("%d of %d", v.shown, v.total))
}

// Filtered reports whether the [clear] of the cursor's section has
// something to clear.
func (v *View) Filtered() bool {
	v.sync()
	si, ok := v.cursorSec()
	return ok && v.sectionFiltered(si)
}

// ClearOwn hides again what the profile of the cursor's section hides:
// the part of that section's [clear] that is the view's (the lens and
// the STRINGS filters are every tab's, and the App's to reset). The
// search and the other sections stay as they are.
func (v *View) ClearOwn() {
	si, ok := v.cursorSec()
	if !ok {
		return
	}
	v.reveal[si], v.dirty = false, true
	if si == strSection {
		v.strPin = ""
	}
}

// ClearSearch empties the search, and nothing else.
func (v *View) ClearSearch() {
	v.filter, v.filterEdit, v.dirty = "", false, true
}

// headChip is a chip on a section's heading, where the last frame drew
// it: the STRINGS heading's hide, and a profiled section's profile.
type headChip struct {
	y, x0, x1 int
	zone      views.Zone
	kind      evidence.Kind
}

// profHeader draws the heading of a section with a profile: its title,
// the profile as a chip (a click steps to the next one) and the count.
// The chip is lit when the profile is not the default one or was changed
// ("rare-mal*").
func (v *View) profHeader(b *strings.Builder, tk *theme.Tokens, l *profile.Lens, k evidence.Kind, title, right string, w int, cur, focused bool) {
	lit := l.Profile().ID != profile.DefaultID || l.Modified()
	v.chipHeader(b, tk, tk.Clean(l.LabelFor(k)), lit, k, title, right, w, cur, focused)
}

// chipHeader draws a section's heading with its one filter as a chip,
// the same on every section: the title, the
// chip (lit when it is not the section's default) and the count. The
// chip is cut when the heading has no room for it whole, and left out
// when the cut leaves under four cells: the keys, the menu and the
// palette still step it.
func (v *View) chipHeader(b *strings.Builder, tk *theme.Tokens, chip string, lit bool, k evidence.Kind, title, right string, w int, cur, focused bool) {
	// The chip is a block, "[all]": its two ends are cells of its own.
	// In the side panel the gap before it goes first, then the block's
	// ends (the chip is its name alone, as wide as it was before it was
	// a block), and only then is the name cut.
	room := w - ansi.StringWidth(right) - 1
	tw, cw := ansi.StringWidth(title), ansi.StringWidth(chip)
	sep, block, cut := "  ", true, false
	for sep != "" && tw+len(sep)+cw+2 > room {
		sep = sep[1:]
	}
	if tw+cw+2 > room {
		sep, block = " ", false
		if over := tw + 1 + cw - room; over > 0 {
			chip, cut = ansi.Truncate(chip, max(cw-over, 0), "…"), true
		}
	}
	if chip == "" || cut && ansi.StringWidth(chip) < 4 {
		writeLR(b, tk, ansi.Truncate(title, max(room, 1), "…"), right, w, theme.Link, cur, focused)
		return
	}
	if block {
		chip = "[" + chip + "]"
	}
	x := ansi.StringWidth(title) + len(sep)
	v.headChips = append(v.headChips, headChip{v.rowY, x, x + ansi.StringWidth(chip), views.ZoneEvProfile, k})
	x += ansi.StringWidth(chip)
	pad := strings.Repeat(" ", max(w-x-ansi.StringWidth(right), 0))
	if cur {
		role := theme.Selection
		if focused {
			role = theme.Cursor
		}
		// The chip keeps its block on the cursor's row.
		b.WriteString(tk.Render(role, title+sep) + tk.Render(views.ChipRole(lit), chip) + tk.Render(role, pad+right))
		return
	}
	b.WriteString(tk.Render(theme.Link, title))
	b.WriteString(sep + tk.Render(views.ChipRole(lit), chip))
	b.WriteString(pad)
	b.WriteString(foldRight(tk, right))
}

// The widths from which a string's row has its kind cell and its FLOSS
// tags: the side panel zoomed or dragged wide. Under them the row is the
// string alone, in its kind's colour.
const (
	strKindCols = 56
	strTagCols  = 96
	strKindW    = 6  // "stack+", "dotnet"
	strTagW     = 22 // the Strings view's tags column
)

// strRow draws a string's row as the Strings view draws it
// (views.StrKindRole, views.TagRole): the string in its kind's colour
// when it is not plain file text, with its kind in a cell before it and
// FLOSS's tags after it on a wide panel. Chaff, listed because the chip
// includes it, is dim; so is a string the filters leave out that a jump
// listed. A string a deobfuscation built is never chaff.
func (v *View) strRow(b *strings.Builder, tk *theme.Tokens, e *session.Entry, carted, dim bool, w int, cur, focused bool) {
	dim = dim || views.Chaff(e, v.ss.taggers)
	badge, brole := v.badge(e)
	right, bw := "", 0
	if badge != "" {
		right, bw = v.cols.plain(v, e), v.cols.w
	}
	room := w - 1
	if bw > 0 {
		room = w - bw - 2
	}
	kind := views.RowKind(e)
	role := views.StrKindRole(kind)
	kindCell := ""
	if w >= strKindCols {
		kindCell = kind + strings.Repeat(" ", strKindW-len(kind)+1)
		room -= len(kindCell)
	}
	tagsPlain, tagsStyled := "", ""
	if w >= strTagCols {
		tagsPlain, tagsStyled = views.TagCell(tk, e, strTagW)
		if tagsStyled == "" {
			tagsPlain = strings.Repeat(" ", strTagW) // no dash: most strings have no tag
		}
		room -= strTagW + 1
	}
	label := cutLabel(e, labelWith(tk.Esc, e), max(room, 1), false) // hidden characters in their role
	lead := " "
	used := 1 + len(kindCell) + ansi.StringWidth(label) + bw
	if tagsPlain != "" {
		used += strTagW + 1
	}
	pad := strings.Repeat(" ", max(w-used, 0))
	tagGap := ""
	if tagsPlain != "" {
		tagGap = " "
	}
	if cur || dim {
		switch {
		case carted && cur:
			lead = "●"
		case cur && v.rowMarked:
			lead = MarkGlyph
		}
		line := lead + kindCell + label + pad + tagGap + tagsPlain
		switch {
		case cur && focused:
			b.WriteString(tk.RenderEsc(theme.Cursor, line+right))
		case cur:
			b.WriteString(tk.RenderEsc(theme.Selection, line+right))
		case carted:
			b.WriteString(tk.Render(theme.Flag, "●"))
			b.WriteString(tk.RenderEsc(theme.Dim, line[len(lead):]+right))
		default:
			b.WriteString(tk.RenderEsc(theme.Dim, line+right))
		}
		return
	}
	if carted {
		b.WriteString(tk.Render(theme.Flag, "●"))
	} else {
		b.WriteString(lead)
	}
	if kindCell != "" {
		b.WriteString(tk.Render(role, kind))
		b.WriteString(kindCell[len(kind):])
	}
	b.WriteString(tk.RenderEsc(role, label))
	b.WriteString(pad)
	if tagsStyled != "" {
		b.WriteString(tagGap + tagsStyled)
	} else {
		b.WriteString(tagGap + tagsPlain)
	}
	if bw > 0 {
		b.WriteString(tk.Render(brole, right))
	}
}

func (v *View) renderRow(b *strings.Builder, tk *theme.Tokens, r *row, w int, cur, focused bool) {
	v.rowMarked = false
	switch r.kind {
	case rowHeader:
		// A click on the heading folds the section or opens it: its
		// title is in the link colour, and so is a folded one's ▸. An
		// open one has no ▾: the side panel has no two cells for it.
		right := views.Commas(r.count)
		if v.folded[r.sec] {
			right += " " + PathFolded
		}
		if r.sec == strSection {
			h := v.strFilters().Hide
			v.chipHeader(b, tk, h.Label(), h != views.ShowAll, evidence.KindString, r.text, right, w, cur, focused)
			return
		}
		if l := v.lensFor(sections[r.sec].kind); l != nil {
			v.profHeader(b, tk, l, sections[r.sec].kind, r.text, right, w, cur, focused)
			return
		}
		writeLR(b, tk, ansi.Truncate(r.text, max(w-ansi.StringWidth(right)-1, 1), "…"), right, w, theme.Link, cur, focused)
		return
	case rowMore:
		// A click on "+8 more" lists the rest and one on "23 hidden"
		// shows them: each is drawn as a link, and the words between
		// them, or a part a click does nothing on, stay dim.
		text := " " + ansi.Truncate(r.text, max(w-1, 1), "…")
		more, hid := theme.Link, ""
		if r.inert {
			more = theme.Dim
		}
		if r.hideX > 0 && r.hideX < ansi.StringWidth(text) {
			head := ansi.Truncate(text, r.hideX, "")
			text, hid = head, text[len(head):]
		}
		if cur || hid == "" {
			writeLR(b, tk, text+hid, "", w, more, cur, focused)
			return
		}
		sep := ""
		if t, ok := strings.CutSuffix(text, " · "); ok {
			text, sep = t, " · "
		}
		b.WriteString(tk.Render(more, text) + tk.Render(theme.Dim, sep) + tk.Render(theme.Link, hid))
		b.WriteString(strings.Repeat(" ", max(w-ansi.StringWidth(text+sep+hid), 0)))
		return
	case rowGap:
		writeLR(b, tk, " "+ansi.Truncate(r.text, max(w-1, 1), "…"), "", w, r.role, cur, focused)
		return
	case rowPath:
		right := views.Commas(r.count) + " " + PathFolded
		if v.openPath[r.text] {
			right = views.Commas(r.count) + " " + PathOpen
		}
		room := max(w-ansi.StringWidth(right)-2, 1)
		p := dropModule(r.text)
		p = fitPath(p, 0, room, v.short[pathGroup(p)])
		role := theme.Text
		if r.dim {
			role = theme.Dim
		}
		writeLR(b, tk, " "+p, right, w, role, cur, focused)
		return
	case rowGroup:
		right := views.Commas(r.count)
		writeLR(b, tk, ansi.Truncate(r.text, max(w-ansi.StringWidth(right)-1, 1), "…"), right, w, theme.Title, cur, focused)
		return
	case rowDerived:
		if r.dent == nil {
			writeLR(b, tk, " "+ansi.Truncate(r.text, max(w-1, 1), "…"), "", w, r.role, cur, focused)
			return
		}
		mark, role := " ", theme.Dim
		if r.fresh { // the parent does not have it: this is what the derived buffer added
			mark, role = "+", theme.Text
		}
		v.entryRow(b, tk, r.dent, mark, role, false, false, false, w, cur, focused)
		return
	}
	e := r.entry
	// A marked row is drawn as the cursor's row is in a panel without
	// the keys, with the mark in its first cell (the cart's ● stays).
	if v.rowMarked = r.kind == rowEntry && v.markedKey(e.Key); v.rowMarked && !cur {
		cur, focused = true, false
	}
	if e.Kind == evidence.KindString {
		v.strRow(b, tk, e, v.opts.Carted != nil && v.opts.Carted(e.Key), r.dim, w, cur, focused)
		return
	}
	textRole := theme.Text
	if r.dim {
		textRole = theme.Dim
	}
	carted := v.opts.Carted != nil && v.opts.Carted(e.Key)
	v.entryRow(b, tk, e, " ", textRole, carted, r.dim, r.in, w, cur, focused)
}

// The marks at the right of a path's row in an expanded FEATURES
// section: its values are listed under it (open) or not.
const (
	PathFolded = "▸"
	PathOpen   = "▾"
)

// entryRow draws one evidence row: lead (one cell: " ", or a derived
// row's "+") and the label on the left, the badge in the frame's badge
// columns on the right, so every label is cut at the same column and the
// counts of one row are under those of the row above.
func (v *View) entryRow(b *strings.Builder, tk *theme.Tokens, e *session.Entry, lead string, textRole theme.Role, carted, dim, in bool, w int, cur, focused bool) {
	badge, role := v.badge(e)
	if dim {
		role = theme.Dim
	}
	right, bw := "", 0
	if badge != "" {
		right, bw = v.cols.plain(v, e), v.cols.w
	}
	room := w - 1
	if bw > 0 {
		room = w - bw - 2
	}
	var text string
	if in { // under its path's row: the value alone, indented
		text = lead + "  " + cutValue(tk.Esc(e.Value), max(room-2, 1))
	} else {
		short := e.Kind == evidence.KindFeature && v.short[pathGroup(dropModule(featurePath(e)))]
		text = lead + cutLabel(e, labelWith(tk.Esc, e), max(room, 1), short) // hidden characters in their role
	}
	pad := strings.Repeat(" ", max(w-ansi.StringWidth(text)-bw, 0))
	if cur {
		switch {
		case carted:
			text = "●" + text[len(lead):]
		case v.rowMarked && lead == " ":
			text = MarkGlyph + text[len(lead):]
		}
		curRole := theme.Selection
		if focused {
			curRole = theme.Cursor
		}
		b.WriteString(tk.RenderEsc(curRole, text+pad+right))
		return
	}
	if carted {
		b.WriteString(tk.Render(theme.Flag, "●"))
		text = text[len(lead):]
	}
	b.WriteString(tk.RenderEsc(textRole, text))
	b.WriteString(pad)
	if bw == 0 {
		return
	}
	if !dim && v.counted(e) {
		b.WriteString(strings.Repeat(" ", max(bw-v.cols.counts(), 0)))
		b.WriteString(views.BadgeColumnsW(tk, e.Prevalence, v.cols.wm, v.cols.wg))
		return
	}
	b.WriteString(tk.Render(role, right))
}

// badgeCols is where the badges are in one frame (as
// the Structures view's rightCols): the two count columns, measured
// over the rows on screen only, and w, the width of the whole right edge,
// which a badge that is not counts ("…", a string's "12gw") is set
// against the right of.
type badgeCols struct {
	wm, wg int // the count columns; both zero when no row has counts
	w      int // the right edge; zero when no row has a badge
}

// counts is the width of the count columns with the space between.
func (c badgeCols) counts() int {
	if c.wm == 0 {
		return 0
	}
	return c.wm + c.wg + 1
}

// counted reports whether e's badge is drawn as the counts.
func (v *View) counted(e *session.Entry) bool {
	return v.opts.Prevalence && session.Indexed(e.Kind) && e.Resolved && e.Prevalence != nil
}

// countParts is e's two counts, with a stale "~" in front of the
// malware files (counted(e) holds).
func countParts(e *session.Entry) (m, g string) {
	m, g = views.BadgeParts(e.Prevalence)
	if e.Prevalence.Stale {
		m = "~" + m
	}
	return m, g
}

// measure is the badge columns of rows [from, to).
func (v *View) measure(from, to int) badgeCols {
	var c badgeCols
	other := 0
	for i := from; i < to; i++ {
		e := v.rows[i].entry
		if v.rows[i].kind == rowDerived {
			e = v.rows[i].dent
		}
		if e == nil {
			continue
		}
		if v.counted(e) {
			m, g := countParts(e)
			c.wm, c.wg = max(c.wm, ansi.StringWidth(m)), max(c.wg, ansi.StringWidth(g))
			continue
		}
		if badge, _ := v.badge(e); badge != "" {
			other = max(other, ansi.StringWidth(badge))
		}
	}
	c.w = max(c.counts(), other)
	return c
}

// plain is e's badge as plain text, c.w cells wide: the counts in their
// columns, or the badge against the right edge.
func (c badgeCols) plain(v *View, e *session.Entry) string {
	if v.counted(e) {
		m, g := countParts(e)
		s := cell(m, c.wm) + " " + cell(g, c.wg)
		return cell(s, c.w)
	}
	badge, _ := v.badge(e)
	return cell(badge, c.w)
}

// cell is s against the right edge of a column w wide.
func cell(s string, w int) string {
	return strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)) + s
}

// badge is an entry's prevalence badge: corpus counts for indexed kinds,
// the chaff verdict for strings, none for regions.
func (v *View) badge(e *session.Entry) (string, theme.Role) {
	switch {
	case e.Kind == evidence.KindString:
		if !v.opts.Chaff {
			return "", theme.Dim
		}
		if e.Chaff == nil {
			return "…", theme.Dim
		}
		if e.Chaff.Chaff() {
			return e.Chaff.Column() + "gw", theme.Common
		}
		return e.Chaff.Column() + "gw", theme.Rare
	case session.Indexed(e.Kind):
		if !v.opts.Prevalence {
			return "", theme.Dim
		}
		if !e.Resolved {
			return "…", theme.Dim
		}
		text, role, _ := views.BadgeIn(e.Prevalence, v.thresholds(e.Kind))
		return text, role
	}
	return "", theme.Dim
}

func (v *View) thresholds(k evidence.Kind) profile.Thresholds {
	if l := v.lensFor(k); l != nil {
		return l.Thresholds()
	}
	return profile.DefaultThresholds
}

// label is an entry's row text: the rule name, "path value" for a
// feature (module prefix dropped), the quoted string, a region's kind and
// name.
func label(e *session.Entry) string { return labelWith(termsafe.Line, e) }

// cutLabel fits a row's label into w columns. Rows of one section share
// a prefix and differ at the end ("sb.pe.sections.m…" twice),
// so a feature keeps what tells them apart: its path
// whole, else in short words, which no two paths of a module share
// (abbrevPath: "asm_refs.name"), else their end ("…refs.name"), and the
// value the cells left, cut in the middle so both its ends show
// ("imports kern…Sleep"). Hovering the row says the whole path; the
// Inspector has the whole key and value. Anything else is cut at the
// right. short says a row of the feature's group has no room for its
// path whole, so this one is in short words too, room or not.
func cutLabel(e *session.Entry, s string, w int, short bool) string {
	n := ansi.StringWidth(s)
	short = short && e.Kind == evidence.KindFeature
	if n <= w && !short {
		return s
	}
	if n > w && (e.Kind != evidence.KindFeature || w < 8) {
		return ansi.Truncate(s, w, "…")
	}
	path, value, _ := strings.Cut(s, " ")
	if _, ok := e.TimeText(); ok {
		// A time is read from its left (the date, then the time): cut
		// at the right, never in the middle. The path gives way until
		// the date (10 cells) has room.
		p := fitPath(path, min(ansi.StringWidth(value), 10), w, short)
		if room := w - 12; ansi.StringWidth(p) > room && room >= 3 && len(value) > 4 && value[4] == '-' { // the date and its …
			p = ansi.Truncate(p, room, "…")
		}
		return p + " " + ansi.Truncate(value, max(w-ansi.StringWidth(p)-1, 1), "…")
	}
	p := fitPath(path, ansi.StringWidth(value), w, short)
	return p + " " + cutValue(value, max(w-ansi.StringWidth(p)-1, 1))
}

// dropModule is a feature path without its module (pe.) or a native
// path's sb.<format>.: every row of the section has one.
func dropModule(p string) string {
	if rest, ok := strings.CutPrefix(p, "sb."); ok {
		if _, tail, ok := strings.Cut(rest, "."); ok {
			return tail
		}
		return p
	}
	if i := strings.IndexByte(p, '.'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// labelWith is label with the sample's text written by esc: termsafe.Line
// for text to search and copy, Tokens.Esc to draw.
func labelWith(oneLine func(string) string, e *session.Entry) string {
	switch e.Kind {
	case evidence.KindFeature:
		if at, ok := e.TimeText(); ok { // a time in full, not its bare seconds
			return dropModule(featurePath(e)) + " " + at
		}
		return dropModule(featurePath(e)) + " " + oneLine(e.Value)
	case evidence.KindString:
		return `"` + oneLine(e.Value) + `"`
	case evidence.KindRegion:
		kind, _, _ := strings.Cut(strings.TrimPrefix(e.Key, "region:"), ":")
		if e.Value == "" || e.Value == kind {
			return kind
		}
		return kind + " " + oneLine(e.Value)
	}
	return oneLine(e.Value)
}

// oneLine escapes control characters so a value never breaks a row, and
// the C1 and bidi controls so a sample's value cannot act on the terminal
// or reorder the row (termsafe.Line).
func oneLine(s string) string { return termsafe.Line(s) }

// writeLR writes left and right text padded to w, the right dim, in one
// role when the row is the cursor.
func writeLR(b *strings.Builder, tk *theme.Tokens, left, right string, w int, lrole theme.Role, cur, focused bool) {
	pad := strings.Repeat(" ", max(w-ansi.StringWidth(left)-ansi.StringWidth(right), 0))
	if cur {
		role := theme.Selection
		if focused {
			role = theme.Cursor
		}
		b.WriteString(tk.Render(role, left+pad+right))
		return
	}
	b.WriteString(tk.Render(lrole, left))
	b.WriteString(pad)
	b.WriteString(foldRight(tk, right))
}

// foldRight draws a row's right edge: dim, and a fold's mark at its end
// in the link colour.
func foldRight(tk *theme.Tokens, right string) string {
	for _, m := range [...]string{PathOpen, PathFolded} {
		if s, ok := strings.CutSuffix(right, m); ok {
			return tk.Render(theme.Dim, s) + tk.Render(theme.Link, m)
		}
	}
	return tk.Render(theme.Dim, right)
}

// LensName implements views.Profiled: the lens of the section the
// cursor is in: views.StringsLens in STRINGS (its chip is no profile), "" in
// a derived buffer's rows.
func (v *View) LensName() string {
	v.sync()
	if v.nav.Cur >= len(v.rows) {
		return ""
	}
	switch r := v.rows[v.nav.Cur]; r.kind {
	case rowGroup, rowDerived:
		return ""
	default:
		if r.sec == strSection {
			return views.StringsLens
		}
		return lensNames[sections[r.sec].kind]
	}
}

// --- copy as CSV (views.Tabler) ---

// Columns implements views.Tabler.
func (v *View) Columns() []string {
	return []string{"section", "kind", "value", "key", "source", "offset", "mal_files", "good_files", "goodware"}
}

// FieldsAt implements views.Tabler: an entry row's evidence, whole. A
// derived buffer's row is its entry; headings, gaps and "more" rows are
// not records.
func (v *View) FieldsAt(p views.Point) ([]string, bool) {
	v.sync()
	if p.Y < chipRows {
		return nil, false
	}
	if v.onRail(p.Y) || (v.sticky >= 0 && p.Y == chipRows) {
		return nil, false
	}
	r, ok := v.nav.RowAt(p.Y, chipRows)
	if !ok {
		return nil, false
	}
	row := v.rows[r]
	e := row.entry
	if row.kind == rowDerived {
		e = row.dent
	}
	if e == nil || (row.kind != rowEntry && row.kind != rowDerived) {
		return nil, false
	}
	sec := ""
	for i := r; i >= 0; i-- {
		if k := v.rows[i].kind; k == rowHeader || k == rowGroup {
			sec = v.rows[i].text
			break
		}
	}
	offset := ""
	if len(e.Spans) > 0 {
		offset = fmt.Sprintf("0x%x", e.Spans[0].Offset)
	}
	var mal, good, gw string
	if p := e.Prevalence; p != nil && e.Resolved {
		mal, good = fmt.Sprint(p.MalFiles), fmt.Sprint(p.GoodFiles)
		if p.Common { // counts frozen past the cap: lower bounds
			mal, good = mal+"+", good+"+"
		}
	}
	if e.Chaff != nil {
		gw = e.Chaff.String()
	}
	val := label(e)
	if e.Kind == evidence.KindString {
		val = oneLine(e.Value) // the string, not the row's quoted form
	}
	return []string{sec, e.Kind.String(), val, e.Key, e.Source, offset, mal, good, gw}, true
}
