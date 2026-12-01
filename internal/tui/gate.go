package tui

import (
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cases"
	"staticbench/internal/code/xref"
	"staticbench/internal/evidence"
	"staticbench/internal/finder"
	"staticbench/internal/ruletest"
	"staticbench/internal/samplediff"
	"staticbench/internal/tui/views/common"
	"staticbench/internal/tui/views/evlist"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/wizard"
)

// Read-only views of the active tab's code analysis for the M3a gate
// (bench/gate_m3a_test.go). They expose
// what the views already draw, so a test outside the package can check
// it; nothing here changes state except OpenXref, which is what Enter on
// an Inspector xref row runs.

// XrefIndex is the active tab's xref index, nil until the xrefs job has
// landed (and for a fat Mach-O, whose slices each have their own).
func (a *App) XrefIndex() *xref.Index {
	t := a.sampleTab
	if t == nil {
		return nil
	}
	return t.xrefs
}

// XrefsDone reports whether the active tab's xrefs job has landed.
func (a *App) XrefsDone() bool {
	t := a.sampleTab
	return t != nil && t.xrefsDone
}

// XrefList is the Inspector's xref section as it is drawn now.
func (a *App) XrefList() inspect.XrefList {
	t := a.sampleTab
	if t == nil {
		return inspect.XrefList{}
	}
	return t.xrefList()
}

// OpenXref opens row i of the xref section (To rows first, then From),
// as Enter or a click on that row does.
func (a *App) OpenXref(i int) tea.Cmd { return a.openXref(i) }

// CodeScanState is a snapshot of the active tab's "find this code
// elsewhere" run (g c).
type CodeScanState struct {
	Rule    string // the masked rule's name
	Func    string // the signed function's label
	Summary string // the counts line the Pivot view and status show
	Rows    int    // matched samples listed in the Pivot view
	Done    bool
	Err     string
	Report  *ruletest.Report
}

// CodeScan is the active tab's code scan; ok is false before g c.
func (a *App) CodeScan() (CodeScanState, bool) {
	t := a.sampleTab
	if t == nil || t.csig.scan == nil {
		return CodeScanState{}, false
	}
	s := t.csig.scan
	rows := len(s.rows)
	if s.rows == nil {
		rows = len(s.hits)
	}
	return CodeScanState{Rule: s.sig.Name, Func: s.sig.Func, Summary: codeSummary(s), Rows: rows, Done: s.done, Err: s.err, Report: s.report}, true
}

// Read-only views of the active tab's derived buffer, selection, finder
// and diff for the M3b gate (bench/gate_m3b_test.go).
// Like the M3a ones above they expose what the views
// already draw and change nothing.

// Buffer is the active tab's buffer (nil with no sample). Its Data is the
// read-only mapping or a recipe's output.
func (a *App) Buffer() *evidence.Buffer { return a.buf }

// DerivedState is what the header and the parent's group say of the
// active tab's derived buffer.
type DerivedState struct {
	Parent  evidence.Span // the source span in the parent
	Recipe  string
	Corpus  string // "in the corpus", "not in the corpus" or ""
	Scanned bool   // every routed engine has finished over it
	Lineage []cases.Derivation
}

// Derived is the active tab's derived buffer; ok is false for a raw file.
func (a *App) Derived() (DerivedState, bool) {
	t := a.sampleTab
	if !t.isDerived() {
		return DerivedState{}, false
	}
	s := DerivedState{Parent: *t.buf.Parent, Corpus: t.der.corpus, Scanned: !t.der.unscanned && a.tabScanned(t),
		Lineage: slices.Clone(t.der.lineage)}
	if t.buf.Lineage != nil {
		s.Recipe = t.buf.Lineage.Recipe
	}
	return s, true
}

// DerivedGroups is the Evidence panel's DERIVED groups of the active tab:
// one per buffer derived from it, with the rules and capabilities found
// there and which of them the tab's own buffer lacks.
func (a *App) DerivedGroups() []evlist.Group {
	t := a.sampleTab
	if t == nil {
		return nil
	}
	g, _ := a.derivedGroups(t)
	return g
}

// Case is a copy of the active tab's case as it would be saved now; nil
// before the case has loaded.
func (a *App) Case() *cases.Case {
	t := a.sampleTab
	if t == nil || t.cs.kase == nil {
		return nil
	}
	return t.cs.kase.Clone()
}

// Selection is the active tab's commonality selection: the open sample
// (while it is in) and the picked samples.
func (a *App) Selection() []evidence.BufferID {
	if a.sampleTab == nil || a.buf == nil {
		return nil
	}
	return a.members()
}

// PivotList is the active tab's pivot list: the second part of the
// Inspector pane (nil with no sample).
func (a *App) PivotList() *pivot.View {
	if a.sampleTab == nil {
		return nil
	}
	return a.pivotView
}

// PivotRows is the pivot list's result as it is drawn now.
func (a *App) PivotRows() pivot.Result {
	if a.sampleTab == nil {
		return pivot.Result{}
	}
	return a.pivotResult(a.sampleTab)
}

// FinderState is a snapshot of the active tab's commonality finder.
type FinderState struct {
	Done     bool // a run for the selection as it is now has landed
	Err      error
	Result   *finder.Result
	Rows     []finder.Item // the Common view's rows
	Took     time.Duration // the run, without the confirming scan
	Missing  int           // picked samples the store could not give
	Scanning bool          // the confirming scan of the goodware corpora is running
	ScanNote string
	Note     string
	Status   string
}

// Finder is the active tab's finder.
func (a *App) Finder() FinderState {
	t := a.sampleTab
	if t == nil || a.buf == nil {
		return FinderState{}
	}
	f := &t.fnd
	key := finderKey{rev: f.rev, gen: a.gen, nkeys: t.selfKeys()}
	return FinderState{Done: f.done && !f.running && f.doneKey == key, Err: f.err, Result: f.res, Rows: f.rows, Took: f.took,
		Missing: f.missing, Scanning: f.scan != nil, ScanNote: f.scanNote, Note: f.note, Status: a.finderStatus(t)}
}

// CommonView is the active tab's Common view, nil before g M.
func (a *App) CommonView() *common.View {
	if a.sampleTab == nil {
		return nil
	}
	return a.fnd.view
}

// FinderLocate is where a Common row sits in the open sample: its
// evidence key (a key row, or a string the sample lists) and its bytes.
func (a *App) FinderLocate(it *finder.Item) (key string, sp *evidence.Span, ok bool) {
	if a.sampleTab == nil {
		return "", nil, false
	}
	return a.finderLocate(a.sampleTab, it)
}

// SampleDiffState is a snapshot of the active tab's diff (d).
type SampleDiffState struct {
	Done   bool
	Err    error
	Result *samplediff.Result
	Took   time.Duration
	Ranges int // the open sample's changed ranges drawn in Hex
	Status string
}

// SampleDiff is the active tab's diff; ok is false before d.
func (a *App) SampleDiff() (SampleDiffState, bool) {
	t := a.sampleTab
	if t == nil || !t.dif.set {
		return SampleDiffState{}, false
	}
	d := &t.dif
	return SampleDiffState{Done: d.done && !d.running, Err: d.err, Result: d.res, Took: d.took, Ranges: len(d.spans), Status: a.diffStatus(t)}, true
}

// Overfit is the active tab's last corpus test read as an overfit of a
// cluster rule: nil when the wizard shows no
// widen hint.
func (a *App) Overfit() *wizard.Overfit {
	o, _ := a.wizOverfit()
	return o
}

// DetectorsDone reports whether the active tab's detectors job has
// landed: with XrefsDone and Settled, everything an open puts in the
// evidence store is there (the CLI parity test waits on the three).
func (a *App) DetectorsDone() bool {
	t := a.sampleTab
	return t != nil && t.det.done
}
