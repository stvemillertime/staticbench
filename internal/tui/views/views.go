// Package views defines what a panel's view implements. Views draw with
// theme roles only (TestNoHardCodedColours) and render only the rows they
// are given.
//
// A view is driven through small capability interfaces. The shell's
// commands (keys, mouse and palette alike) type-assert the target view to
// the capability they need, so a view opts into an action by implementing
// it, and a command on a view without it reports "not available".
package views

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
)

// Async runs work off the UI goroutine, then the func it returns on the
// UI goroutine (from Update). A view gives it work over a copy of what it
// reads, never the store itself; the shell may drop the result when the
// sample's tab closes first.
type Async func(name string, work func() (apply func()))

// Context is everything a view needs to draw one frame.
type Context struct {
	W, H    int // content area inside the panel border
	Focused bool
	Tokens  *theme.Tokens
}

// View is one tab of a panel.
type View interface {
	// Name is the tab label, e.g. "Hex".
	Name() string
	// Render draws at most c.H lines of at most c.W cells. The shell pads
	// and truncates, so a view may return less. Views remember the size
	// they last drew at; navigation pages by it.
	Render(c Context) string
}

// Point is a cell in a view's content area (0,0 is the top-left cell
// inside the border).
type Point struct{ X, Y int }

// Zone classifies what is under a Point, so the shell can pick the mouse
// command for it.
type Zone int

const (
	ZoneNone    Zone = iota // padding, headers without an action
	ZoneData                // bytes or rows: click moves the cursor
	ZoneAddress             // an offset or address: click copies it
	ZoneSort                // a sort chip, or a column heading that sorts
	ZoneKind                // the kind-filter chip
	ZoneMinLen              // the minimum-length chip
	ZoneFold                // a section header or tree branch: click folds it
	ZoneMatch               // a match row in the Inspector: click goes to it
	ZoneBadge               // a prevalence badge: click pivots on its evidence
	ZoneHidden              // "N hidden": click reveals the entries the profile hides
	// The rule wizard's chips: a click runs the chip's command.
	ZoneWizTemplate // the template chip: next template
	ZoneWizSlot     // a cart item's clause chip, in the Cart: next clause
	ZoneWizMod      // a string modifier chip, in the Cart: toggle it
	ZoneWizGuard    // the file-type guard chip: next guard
	ZoneWizSize     // the filesize chip: next bound
	ZoneWizN        // the "N of" chip: one more (wraps)
	ZoneWizInCode   // code-pattern's "in code" chip: toggle
	ZoneWizEdit     // a metadata value, the name or the condition: edit it
	ZoneWizSave     // [S save draft]
	// The wizard's test half.
	ZoneWizTest // [T run test] / [T cancel]: run or cancel the test
	ZoneWizRef  // [+ref], [+no_match], [× ref]: add or remove a reference
	ZoneWizOpen // [open]: open the row's sample in a new tab
	// A/B variants.
	ZoneWizVariant // a variant's [A] chip: edit that variant
	ZoneWizFork    // [+ fork]: fork the active variant
	ZoneWizPick    // [keep B]: pick the active variant as the winner
	ZoneWizDrop    // [× drop B]: drop the active variant
	// Publishing and the detection library.
	ZoneWizPublish  // [P publish]: save, test, commit to prod, index
	ZoneLibGroup    // the library's grouping chip: next grouping
	ZoneLibTest     // [R test all]: test every published rule
	ZoneLibOpen     // [open]: open the entry's reference binary in a new tab
	ZoneLibToggle   // [disable] / [enable]: switch the rule off or on (it stays in the Library)
	ZoneLibText     // the drawer's rule text: a click types there
	ZoneLibVersion  // a version chip of the drawer: show that version's text
	ZoneLibSave     // [save as vN]: the drawer's text as the rule's next version, a draft
	ZoneLibUpdate   // [update vN]: the drawer's text over the published version, same number
	ZoneLibPublish  // [publish vN]: test the draft and publish it
	ZoneLibRuleTest // [T test]: test the drawer's text
	ZoneLibWizard   // [open in wizard]: the rule in a rule tab, with hit lists and A/B
	ZoneLibNew      // [+ new rule]: a blank rule in a tab of its own
	ZoneLibMutate   // [+ mutations]: the mutation picker, for a rule from strings
	ZoneLibHandle   // the drawer's rule line: dragged, the drawer is taller or shorter
	// Code analysis.
	ZoneXref // an xref row in the Inspector: click opens the referencing function
	// The Dis tab.
	ZoneBranch // a branch or call target: click follows it
	// Masked code signatures.
	ZoneBlock // a block separator in the function view: click marks or unmarks the block
	// Editing the rule text by hand.
	ZoneWizText   // [edit rule text], or a rule line: open the rule text editor
	ZoneWizUnhand // [× back to generated]: drop the hand edit
	// Pivot composition and the commonality finder.
	ZoneSplit // a polarity chip of a sample list (all, mal, good): show that side
	ZonePin   // the pivot list's pin chip: follow the selection, or stay on this key
	// Diff mode.
	ZoneDiffCommon // the Diff view's [both → finder] chip: hand the two samples to the finder
	// The overfit hint of a cluster rule's test.
	ZoneWizWiden  // [w + add them to the selection]: the near-misses join the finder's selection
	ZoneWizLoosen // [w l leave out imphash]: the build conditions leave the rule
	// ZoneFilter is a list's filter row: a click starts
	// typing in it.
	ZoneFilter
	// ZoneSettings is a button of the Settings view: a
	// click runs its action.
	ZoneSettings
	// The buttons over a list with marked rows: each acts
	// on every marked row.
	ZoneMark      // a row's mark gutter: mark or unmark the row
	ZoneMarkCart  // [cart]: put every marked row in the detection cart
	ZoneMarkCopy  // [copy]: copy the marked rows' text
	ZoneMarkYara  // [YARA-X]: copy the marked rows as YARA-X
	ZoneMarkClear // [clear]: unmark them all
	// The Cart's buttons.
	ZoneCartAdd   // [+ add to rule]: the marked items into the rule shown
	ZoneCartClear // [× clear]: every item out of the cart
	// String mutations.
	ZoneMarkMutate // [mutate]: the mutation picker over the marked rows
	ZoneMarkUncart // [uncart]: take the marked rows that are in the cart out of it
	ZoneWizMutate  // [+ mutations]: the mutation picker, beside a hand-written rule
	ZoneRuleClear  // [clear]: the rule text starts over (rule.clear)
	// A plugin's view.
	ZonePlugin       // a region of the plugin's grid: a click does what it does
	ZonePluginRedraw // [draw again]: ask the plugin for its rows again
	// ZoneWelcome is a first step of the empty workbench: a
	// click does it.
	ZoneWelcome
	// ZoneLibProfile is the Library's [B profile] / [B cancel]: time every
	// published rule alone.
	ZoneLibProfile
	// ZoneLibImport is the Rules page's [+ import…]: rules from a file
	// or folder come into prod.
	ZoneLibImport
	// The Queue page's: [Open folder…], [stop] / [again],
	// and a show chip (all, new, known, hits, not triaged).
	ZoneQueueFolder
	ZoneQueueStop
	ZoneQueueShow
	// ZoneDeob is the Strings view's [FLOSS changed · rerun] chip:
	// the strings slot's deobfuscator has not run on this file, or ran
	// with an install or settings since changed.
	ZoneDeob
	// The Strings view's FLOSS chips: a click steps
	// the chip.
	ZoneFLOSSSource
	ZoneFLOSSTags
	ZoneFLOSSSection
	ZoneFLOSSStructure
	// ZoneSearchClear is [clear] on the Evidence panel's search row: it
	// empties the search and nothing else.
	ZoneSearchClear
	// ZoneEvProfile is the filter chip on a section's heading (YARA-X,
	// CAPA and FEATURES's profile, STRINGS's Hide): a click steps to the
	// next choice.
	ZoneEvProfile
	// ZoneWizRuleClose is [× close] on a rule in progress (its row in
	// the Rules list, the wizard's first row): the rule is closed.
	ZoneWizRuleClose
	// ZoneCartWizard is the cart's [W new rule from the cart].
	ZoneCartWizard
	// ZoneStrWrap is the Strings view's [wrap lines] switch, on its search row: a
	// click turns the wrapping of long strings on or off.
	ZoneStrWrap
	// ZoneStrClear is the Strings view's [clear all], on its search row:
	// a click empties the search and puts every chip back on its default.
	ZoneStrClear
)

// Scoped is a view whose glossary entries are not under its name: a
// plugin's view, whose words are its plugin's. The
// hover box and Explain look the scopes up in order.
type Scoped interface {
	GlossScopes() []string
}

// Revealer is a list that hides entries by profile and can show them,
// dimmed.
type Revealer interface {
	View
	ToggleReveal() (hidden int, revealed bool)
}

// Profiled is a view with filters of its own that profile.use steps: the
// Evidence panel's lenses, one for each of its YARA-X, CAPA and FEATURES
// sections, and the strings' filter (StringsLens: the panel's STRINGS
// section and the Strings view). LensName is the one the keys step now.
type Profiled interface {
	View
	LensName() string
}

// ProfileChips is a view that draws a profile's chip itself, on a
// section's heading: ProfileAt is the lens of the chip at p.
type ProfileChips interface {
	View
	ProfileAt(p Point) (lens string, ok bool)
}

// Shorter is a view whose name has a short form ("Str" for "Strings"),
// drawn in the tab strip of a panel too narrow for the names in full.
type Shorter interface {
	Short() string
}

// Composite is a view made of parts that are views themselves (the
// Rules page, the Inspector pane): one part has the keys, and a point of
// the view is on one of them. The shell hands keys, clicks and commands
// to the part, so each is found by its type as if it were a panel's own.
type Composite interface {
	View
	// Focused is the view of the part that has the keys.
	Focused() View
	// ViewAt is the part's view a point is on, and the point in it.
	ViewAt(pt Point) (View, Point)
	// FocusSpan is the rows of the part with the keys as last drawn.
	FocusSpan() (top, n int)
}

// Navigator is a view with a cursor and a scrolling viewport.
type Navigator interface {
	View
	// Scroll moves the viewport by rows, dragging the cursor along only when
	// it would leave the viewport (vim Ctrl-E/Ctrl-Y, the mouse wheel).
	Scroll(rows int)
	// Page moves cursor and viewport by halves of a page (Ctrl-D is +1,
	// PgDn is +2).
	Page(halves int)
	Top()
	Bottom()
	// Move moves the cursor by dx cells and dy rows.
	Move(dx, dy int)
	// MoveTo puts the cursor on the item under p; false if nothing is there.
	MoveTo(p Point) bool
	// Hit says what is under p.
	Hit(p Point) Zone
}

// PointScroller is a view with more than one part that scrolls (the
// wizard's two columns): the wheel scrolls the part under the pointer.
type PointScroller interface {
	Navigator
	ScrollAt(p Point, rows int)
}

// Selecter is a view with a byte selection.
type Selecter interface {
	View
	// ToggleSelect starts a selection anchored at the cursor, or clears one.
	ToggleSelect()
	// Extend moves the cursor, starting a selection at the old cursor
	// position if none is active.
	Extend(dx, dy int)
	// ExtendTo is Extend to the item under p (mouse drag, shift-click).
	ExtendTo(p Point) bool
	// Selecting reports whether a selection is active.
	Selecting() bool
}

// TextDragger is a Selecter whose drag is still the text selection (the
// Evidence panel: its rows are copied as lines or CSV by a drag). Its
// rows are marked by Space, a click in a row's first cell, shift+click
// and shift+up/down, not by a drag.
type TextDragger interface {
	Selecter
	DragSelectsText()
}

// Locator maps the cursor, or a point, to a byte span in the buffer. It is
// what jump-to and copy-offset read.
type Locator interface {
	View
	CursorSpan() (off, length int64, ok bool)
	SpanAt(p Point) (off, length int64, ok bool)
}

// BuildUnknown is what the status line says after a jump to a stack,
// tight or decoded string only FLOSS located: FLOSS names the
// instruction it saw the string at, one byte, not the ones that build it.
const BuildUnknown = "FLOSS saw it at this instruction; the bytes that build it are not known"

// SpanNoter is a Locator that has something to say about the span a
// jump shows: "" for nothing.
type SpanNoter interface {
	SpanNote(p *Point) string
}

// Seeker shows a byte span: the hex view is the jump target.
type Seeker interface {
	View
	// Show puts the cursor on off, selects [off, off+length) when length > 1,
	// and scrolls it into view. It reports false when off is out of range.
	Show(off, length int64) bool
}

// Sorter is a list whose sort order cycles (s): the Strings and Pivot
// views.
type Sorter interface {
	View
	CycleSort()
}

// SortClicker is a Sorter with clickable column titles: SortAt sorts by
// the column at p, and reports false when p is not on one.
type SortClicker interface {
	Sorter
	SortAt(p Point) bool
}

// SortReverser is a Sorter whose order can be reversed from the keyboard
// too (the Strings view): what a second click on a heading does.
type SortReverser interface {
	Sorter
	ReverseSort()
	SortOrder() string
}

// SamplePicker is a list of corpus samples (the pivot list of the
// Inspector pane): Enter opens the sample under the cursor in
// place, O or a middle click in a new sample tab.
type SamplePicker interface {
	View
	CursorSample() (evidence.BufferID, bool)
	// SampleAt is the sample on the row at p; it moves the cursor there.
	SampleAt(p Point) (evidence.BufferID, bool)
}

// RowPicker is a sample list whose rows are picked for the commonality
// finder (the pivot list): Space or a click on a row's
// checkbox picks it, a picks every row shown. The shell owns the set, so
// it is one selection whatever key the list is on.
type RowPicker interface {
	SamplePicker
	// Samples are the samples of the rows shown, in display order.
	Samples() []evidence.BufferID
}

// Marker is a list whose own rows are marked (the Common view): Space or
// a click on a row's checkbox marks it, a marks them all.
type Marker interface {
	View
	// ToggleMark marks or unmarks the row at p, or under the cursor when
	// p is nil; false when there is no row there.
	ToggleMark(p *Point) bool
	// MarkAll marks every row, or unmarks them when all are marked, and
	// returns how many are marked now.
	MarkAll() int
}

// KeyMarker is a Marker whose rows are evidence (the Strings view):
// the marked rows are what f, c, y and K act on, all at
// once. Marks are by evidence key, so they hold while the list is sorted
// or filtered.
type KeyMarker interface {
	Marker
	// MarkedKeys are the marked rows' evidence keys, in the list's order
	// (rows a filter hides come last); MarkedText is their text, one a row.
	MarkedKeys() []string
	MarkedText() []string
	// MarkedAt reports whether a command run at p acts on the marks: p is
	// on a marked row, or on the bar of buttons over the list.
	MarkedAt(p Point) bool
	ClearMarks()
}

// Tabler is a list whose rows are records (the Evidence panel): a text
// selection copied as CSV takes the fields of the rows
// it covers, whole, in place of the cells the screen drew, which may be
// cut. A view that is not a Tabler is copied as CSV by splitting its
// drawn lines on runs of blanks.
type Tabler interface {
	View
	// Columns are the CSV's heading.
	Columns() []string
	// FieldsAt is the record drawn at p.Y of the last frame, one field a
	// column; false when that row is not a record (a heading, a gap).
	FieldsAt(p Point) ([]string, bool)
}

// SampleKeyer is a SamplePicker whose samples open with an evidence key
// selected (the library: a reference binary opens with its rule's
// matches highlighted).
type SampleKeyer interface {
	SamplePicker
	SampleKey() string
}

// Lister is a list with sort and filter chips (the strings view).
type Lister interface {
	Sorter
	StepKind(n int)
	StepMinLen(n int)
}

// FLOSSChipper is a view with FLOSS's chips (Strings):
// source, tags, section and structure. StepFLOSS is false when the view
// holds nothing of FLOSS's, so the chips are not drawn.
type FLOSSChipper interface {
	StepFLOSS(chip string, n int) bool
}

// Describer reports the view's position for the status bar ("0x1a40",
// "sel 0x1a40+10").
type Describer interface {
	Where() string
}

// Scroller reports the viewport for the panel's scrollbar, in rows.
type Scroller interface {
	ScrollPos() (top, visible, total int)
}

// Inspectable is a view whose cursor can sit on an evidence key; the
// Inspector follows it (Evidence panel, Strings, Structure).
type Inspectable interface {
	InspectKey() (key string, ok bool)
}

// RowText is a row's own text, whole: what the Inspector shows for a row
// that is no evidence (a Structure part, a heading), whose label or note
// the row cut with "…".
type RowText struct {
	Title  string // the row's label
	Fields []RowField
}

// RowField is one labelled value of a RowText: "offset 0x400", "note
// (X opens it)".
type RowField struct{ Label, Value string }

// String is the row's text as lines, for the clipboard.
func (r RowText) String() string {
	var b strings.Builder
	b.WriteString(r.Title)
	for _, f := range r.Fields {
		b.WriteString("\n" + f.Label + ": " + f.Value)
	}
	return b.String()
}

// RowInspector is a view whose cursor can sit on a row that is no
// evidence: its whole text, which the Inspector shows when InspectKey
// has nothing.
type RowInspector interface {
	InspectRow() (RowText, bool)
}

// Tipper is a view that explains what is at a point itself, before the
// glossary is asked: a row whose text it cut (the Evidence panel's
// shortened feature path).
type Tipper interface {
	TipAt(p Point) (title, text string, ok bool)
}

// KeyPointer is a list of evidence that says which key's row is at a
// point, without moving its cursor: the hover box of a goodware count
// adds that key's split by folder.
type KeyPointer interface {
	KeyAt(p Point) (key string, ok bool)
}

// EvidenceCursor is a list of evidence: Enter (jump-to) on a row jumps to
// the evidence's first match and highlights its spans with its theme
// role, instead of selecting bytes.
type EvidenceCursor interface {
	View
	CursorKey() (key string, ok bool)
}

// EvidenceStepper is the Evidence panel: n/N step its cursor through the
// evidence rows, skipping headers and gap lines.
type EvidenceStepper interface {
	EvidenceCursor
	// Step moves the cursor to the next (dir > 0) or previous evidence row,
	// wrapping, and returns its key.
	Step(dir int) (key string, ok bool)
	// SelectKey puts the cursor on key's row, unfolding its section; false
	// when the panel does not list it.
	SelectKey(key string) bool
}

// Folder is a view with foldable rows (sections, tree branches).
type Folder interface {
	View
	// Fold toggles the row at p, or under the cursor when p is nil, moving
	// the cursor there. It reports false when that row does not fold.
	Fold(p *Point) bool
}

// MatchPicker is the Inspector's match list.
type MatchPicker interface {
	View
	// MatchAt is the match index on the row at p.
	MatchAt(p Point) (int, bool)
	// CursorMatch is the match index under the cursor.
	CursorMatch() (int, bool)
}

// XrefPicker is the Inspector's xref list: Enter or a click on
// a row opens the referencing function.
type XrefPicker interface {
	View
	// CursorXref is the xref row under the cursor, as an index into the
	// list the shell gave the view (xrefs to, then xrefs from).
	CursorXref() (int, bool)
	// XrefAt is the xref row at p; it moves the cursor there.
	XrefAt(p Point) (int, bool)
}

// FuncRef names a function a list row stands for.
type FuncRef struct {
	Slice int    // the fat Mach-O slice, -1 for a thin file
	VA    uint64 // its start
	Off   int64  // the file offset of its start
	Label string
	// Group is set on a collapsed row standing for a group of boilerplate
	// functions: "Go runtime", "C runtime". Opening it shows the
	// group's functions instead of opening one.
	Group string
}

// FuncPicker is a list of functions (the interesting-functions list):
// Enter or a double click opens the function under the cursor,
// and the neighborhood commands act on it.
type FuncPicker interface {
	View
	CursorFunc() (FuncRef, bool)
	// FuncAt is the function on the row at p; it moves the cursor there.
	FuncAt(p Point) (FuncRef, bool)
}

// CartRef names a row of the Cart: the item on it.
type CartRef struct {
	ID evidence.CartID
}

// CartPicker is the Cart: Enter jumps to the item's target; the item
// commands (e, D) act on the item under the cursor.
type CartPicker interface {
	View
	CursorItem() (CartRef, bool)
	// ItemAt is the item on the row at p; it moves the cursor there.
	ItemAt(p Point) (CartRef, bool)
}

// Object is what a right-click (or the menu key) lands on; the shell
// builds the context menu from it.
type Object int

const (
	ObjNone     Object = iota
	ObjBytes           // a hex byte or the hex selection
	ObjEvidence        // an evidence row (rule, feature, region)
	ObjString          // a string row
	ObjFold            // a section header or tree branch
	ObjNode            // a structure leaf with bytes
	ObjMatch           // an Inspector match row
	ObjSample          // a corpus sample (a Pivot row, an Inspector pivot row)

	ObjCartItem   // an item row in the Cart view
	ObjWizRule    // the wizard's template, condition, rule text or lint rows
	ObjWizMeta    // a metadata row (or the rule name) in the wizard
	ObjWizTest    // a test result row: a reference, a TP/FP file, a near-miss, a metric
	ObjWizVariant // the wizard's VARIANTS row
	ObjLibrary    // the library's header
	ObjLibEntry   // a published rule in the library
	ObjInst       // an instruction row in the Dis tab
	ObjXref       // an xref row in the Inspector
	ObjFunc       // a function row in the interesting-functions list
	ObjDerived    // a derived buffer's group or evidence row in the Evidence panel
	ObjCarved     // a carved object, archive member or XOR candidate in the Structure view
	ObjCommon     // a row of the Common view: something the selected samples share
	ObjDiff       // a line of the Diff view: a section, a changed range, or a row one or both samples have
	ObjSettings   // a row of the Settings view
	ObjUse        // a row of the function view's uses list: a string, import or table the function uses
	ObjPlugin     // a row of a plugin's view
	ObjAgent      // a row of the Agent page: an answer, a hypothesis, a button
	ObjQueue      // the Queue page: a file of the queued folder, or its header
	ObjWizRules   // the wizard's RULES row: the rules in progress
	ObjStatus     // a row of the Status page: a step of the ledger, a count, a group
)

// Contexter says what object is at a point or under the cursor. ObjectAt
// also moves the cursor there, as a right-click does in a list.
type Contexter interface {
	View
	ObjectAt(p Point) Object
	CursorObject() Object
}

// BoxOn and BoxOff are a list row's checkbox, ticked and not. They are
// ASCII so that every font draws them differently, and views draw BoxOn in
// theme.TestPass.
const (
	BoxOn  = "[x]"
	BoxOff = "[ ]"
)

// Filterer is a list the analyst can narrow by typing: only
// the rows whose text holds the filter are listed.
type Filterer interface {
	// SetFilter sets the text ("" lists everything); editing draws the
	// typing cursor after it.
	SetFilter(text string, editing bool)
	Filter() string
}

// KindRole is the theme role that highlights spans of evidence kind k.
func KindRole(k evidence.Kind) theme.Role {
	switch k {
	case evidence.KindYaraRule:
		return theme.Yara
	case evidence.KindCapaRule:
		return theme.Capa
	case evidence.KindFeature:
		return theme.Feature
	case evidence.KindString:
		return theme.String
	}
	return theme.Region
}

// Badge is the compact prevalence badge: "5m 0g" (malware files, goodware
// files). Stale is set when the counts may not reflect the current rule
// (the dim "~"). A common key's counts carry a "+": "16.8k+m 2.5k+g".
// Without prevalence (not yet resolved) it is "…". The colour follows the
// default profile thresholds; BadgeIn takes a profile's.
func Badge(p *evidence.Prevalence) (text string, role theme.Role, stale bool) {
	return BadgeIn(p, profile.DefaultThresholds)
}

// BadgeIn is Badge coloured by th: Rare when the key is rare
// under the thresholds (fewer goodware files than rare_good_pct of the
// goodware corpus, at most rare_mal_pct of malware), Uncommon when it is
// only rarer in goodware than the threshold, Common otherwise (dimmed).
func BadgeIn(p *evidence.Prevalence, th profile.Thresholds) (text string, role theme.Role, stale bool) {
	if p == nil {
		return "…", theme.Dim, false
	}
	text = punit(p, p.MalFiles, "m") + " " + punit(p, p.GoodFiles, "g")
	switch {
	case th.Rare(p):
		role = theme.Rare
	case th.RareGood(p):
		role = theme.Uncommon
	default:
		role = theme.Common
	}
	return text, role, p.Stale
}

// BadgeColumns draws Badge's text with each count in the colour of what
// it counts (they were one colour, and the analyst
// could not tell the malware column from the goodware one): malware files
// CountMal, goodware files CountGood, and a count of zero dim. Rarity is still the profile's business (it sorts and hides);
// the badge no longer carries it.
//
// A badge of all zeros (0m 0g) is drawn whole in Unique:
// it was dim zeros, the least visible badge of the list, and it is
// the most telling one, since no file of any corpus has the evidence.
func BadgeColumns(tk *theme.Tokens, p *evidence.Prevalence) string {
	if p == nil {
		return tk.Render(theme.Dim, "…")
	}
	if Unique(p) {
		return tk.Render(theme.Unique, "0m 0g")
	}
	part := func(role theme.Role, n int, s string) string {
		if n == 0 {
			role = theme.Dim
		}
		return tk.Render(role, s)
	}
	return part(theme.CountMal, p.MalFiles, punit(p, p.MalFiles, "m")) + " " +
		part(theme.CountGood, p.GoodFiles, punit(p, p.GoodFiles, "g"))
}

// BadgeParts is Badge's text in its two parts: the malware files and the
// goodware files ("12m", "0g"). p is not nil.
func BadgeParts(p *evidence.Prevalence) (mal, good string) {
	return punit(p, p.MalFiles, "m"), punit(p, p.GoodFiles, "g")
}

// BadgeColumnsW is BadgeColumns for a list that draws the counts as two
// columns (the Structures view): each count is set
// against the right edge of its column, wm and wg cells wide, so the
// counts of one row are under those of the row above. A stale badge has
// its "~" in front of the malware count, inside wm.
func BadgeColumnsW(tk *theme.Tokens, p *evidence.Prevalence, wm, wg int) string {
	m, g := BadgeParts(p)
	if p.Stale {
		m = "~" + m
	}
	lead := func(s string, w int) string { return strings.Repeat(" ", max(w-ansi.StringWidth(s), 0)) + s }
	m, g = lead(m, wm), lead(g, wg)
	if Unique(p) {
		return tk.Render(theme.Unique, m+" "+g)
	}
	part := func(role theme.Role, n int, s string) string {
		if n == 0 {
			role = theme.Dim
		}
		return tk.Render(role, s)
	}
	return part(theme.CountMal, p.MalFiles, m) + " " +
		part(theme.CountGood, p.GoodFiles, g)
}

// Unique reports whether no file of any corpus carries the evidence p
// counts: it is resolved and every count is zero.
func Unique(p *evidence.Prevalence) bool {
	return p != nil && !p.Common && p.MalFiles == 0 && p.GoodFiles == 0
}

// punit is one of p's counts with its unit letter: "5m", "3.1km" once
// the count is abbreviated. It is one token with no space
// ("3.1k m" read as two columns, and the glossary
// could not name the halves). A common key's is "16.8k+m"
// (on more samples than the index tracks, its counts
// frozen when it passed, so each is at least what it says).
func punit(p *evidence.Prevalence, n int, u string) string {
	if p.Common {
		return Count(n) + "+" + u
	}
	return Count(n) + u
}

// atLeast is Commas(n), with a "+" when p is common.
func atLeast(p *evidence.Prevalence, n int) string {
	if p.Common {
		return Commas(n) + "+"
	}
	return Commas(n)
}

// FullPrevalence is the expanded badge: "[5 mal / 0 good · 5/50,000 ·
// 0/50,000]". It comes in two halves, which the Inspector draws on two
// rows as mockup 1 does.
func FullPrevalence(p *evidence.Prevalence) (counts, totals string) {
	if p == nil {
		return "prevalence: resolving…", ""
	}
	return "[" + atLeast(p, p.MalFiles) + " mal / " + atLeast(p, p.GoodFiles) + " good",
		" · " + atLeast(p, p.MalFiles) + "/" + Commas(p.MalTotal) + " · " + atLeast(p, p.GoodFiles) + "/" + Commas(p.GoodTotal) + "]"
}

// Count is a compact count: 412, 3.1k, 19k, 1.2M.
func Count(n int) string {
	switch {
	case n < 1000:
		return strconv.Itoa(n)
	case n < 10_000:
		return strconv.FormatFloat(float64(n)/1000, 'f', 1, 64) + "k"
	case n < 1_000_000:
		return strconv.Itoa(n/1000) + "k"
	}
	return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
}

// Commas formats n with thousands separators.
func Commas(n int) string {
	s := strconv.Itoa(n)
	neg := ""
	if n < 0 {
		neg, s = "-", s[1:]
	}
	if len(s) <= 3 {
		return neg + s
	}
	out := make([]byte, 0, len(s)+len(s)/3)
	pre := len(s) % 3
	if pre > 0 {
		out = append(out, s[:pre]...)
	}
	for i := pre; i < len(s); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return neg + string(out)
}

// EmptyState draws a view's empty-state line in w
// cells and at most h rows: "nothing pivoted yet · press p on …" is cut at
// its first " · ", the part before it in the text role and the how-to
// after it wrapped under it, dim, so a narrow panel still says how to fill
// the view. A line with no " · " is wrapped dim.
func EmptyState(tk *theme.Tokens, msg string, w, h int) string {
	head, rest, ok := strings.Cut(msg, " · ")
	var lines []string
	if ok {
		for _, l := range strings.Split(ansi.Wordwrap(head, max(w-1, 8), ""), "\n") {
			lines = append(lines, tk.Render(theme.Text, ansi.Truncate(" "+l, w, "…")))
		}
	} else {
		rest = msg
	}
	for _, l := range strings.Split(ansi.Wordwrap(rest, max(w-1, 8), ""), "\n") {
		lines = append(lines, tk.Render(theme.Dim, ansi.Truncate(" "+l, w, "…")))
	}
	if h > 0 && len(lines) > h {
		lines = lines[:h]
	}
	return strings.Join(lines, "\n")
}

// Esc is a sample's text as a view draws it: its hidden characters as
// escapes in the Hidden role (theme.Tokens.Esc). With no
// tokens yet (a view's state built before its first draw) it is the
// plain escapes (termsafe.Line).
func Esc(tk *theme.Tokens, s string) string {
	if tk == nil {
		return termsafe.Line(s)
	}
	return tk.Esc(s)
}

// EscSpaces is Esc with the text's spaces as centre dots in the Space
// role (theme.Tokens.EscSpaces): a string's value where its spaces have
// to be seen. With no tokens the dots are plain.
func EscSpaces(tk *theme.Tokens, s string) string {
	if tk == nil {
		return strings.ReplaceAll(termsafe.Line(s), " ", theme.SpaceDot)
	}
	return tk.EscSpaces(s)
}

// SectionText is a section's heading inside a panel as plain text: its
// name, then a rule to the panel's edge ("MATCHES 2 ─────────"). The name
// is the view's own words, never a sample's.
func SectionText(name string, w int) string {
	if n := w - ansi.StringWidth(name) - 1; n > 0 {
		return name + " " + strings.Repeat("─", n)
	}
	return name
}

// SectionHead is SectionText drawn: the name in the Section role and the
// rule in the border's.
func SectionHead(tk *theme.Tokens, name string, w int) string {
	s := SectionText(name, w)
	if tk == nil {
		return s
	}
	return tk.Render(theme.Section, name) + tk.Render(theme.Border, s[len(name):])
}

// PrevalenceCounts are a key's malware and goodware file counts as the
// full badge writes them ("16,800+" for a common key).
func PrevalenceCounts(p *evidence.Prevalence) (mal, good string) {
	return atLeast(p, p.MalFiles), atLeast(p, p.GoodFiles)
}
