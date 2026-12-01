package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/abdiff"
	"staticbench/internal/addr"
	"staticbench/internal/code/codesig"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/probe"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/scan"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/wizard"
)

// Masked code signatures.
//
// In the function view, g v (or a click on a block separator) marks
// blocks; g c ("Find this code elsewhere") signs the marked blocks, or the
// whole function, as a masked YARA-X rule (codesig.Build) and runs it
// through the wizard's corpus test (ruletest: the sample, then malware,
// then goodware, guarded, stopped at the probes' common threshold) with
// the background probes held. The matched samples stream into the Pivot
// view, which then reads them from the index with TLSH. g C adds the
// code (or a hex selection) to the cart as disasm-masked hex, g y copies
// the rule, ] m / [ m cycles the masking level, and g L takes the
// function to the wizard: the code goes to the cart and the draft's
// description is pre-filled. Nothing is decoded or scanned on
// the UI goroutine beyond masking at most codesig.MaxBytes of code.

// codeState is a tab's code-signature state.
type codeState struct {
	level codesig.Level
	scan  *codeScan
	// hint is what the wizard pre-fills for g L when its draft is made.
	hint *labelHint
}

type labelHint struct {
	desc string
	// suffix ends the automatic rule name (Code_<function>), so the
	// rule does not take the name of the sample's other rules.
	suffix string
	// only is g L's masked code cart item, put alone in the rule once the
	// draft holds it (0 when done).
	only evidence.CartID
}

// codeScan is one "find this code elsewhere" run.
type codeScan struct {
	id      uint64
	sig     *codesig.Sig
	cancel  context.CancelFunc
	release func()
	started time.Time
	report  *ruletest.Report
	hits    []index.PivotRow // as they stream in (no TLSH or first-seen yet)
	rows    []index.PivotRow // from the index once done
	done    bool
	err     string
}

// codeIndex is what the code pivot reads from the index (*index.DB).
type codeIndex interface {
	PivotSamples(ctx context.Context, ids []int64) ([]index.PivotRow, error)
}

type codeProgressMsg struct {
	ID     uint64
	Report *ruletest.Report
	Hits   []index.PivotRow
}

type codeDoneMsg struct {
	ID     uint64
	Report *ruletest.Report
	Err    error
	Hits   []index.PivotRow
	Rows   []index.PivotRow // nil without an index
}

// codeBatch carries a run's messages when there is no bus.
type codeBatch struct{ msgs []tea.Msg }

// maxCodeHits caps the matched samples a code pivot lists.
const maxCodeHits = index.DefaultPivotLimit

// --- the normalizer for a tab ---

// sliceFile is the parse and xref index of fat slice (-1: the thin file).
func (t *sampleTab) sliceFile(slice int) (*obj.File, *xref.Index) {
	f, x := t.file, t.xrefs
	if slice >= 0 && f != nil && slice < len(f.Slices) {
		f, x = f.Slices[slice], nil
		if slice < len(t.xrefSlices) {
			x = t.xrefSlices[slice]
		}
	}
	return f, x
}

// normalizer is the instruction normalizer for code of f.
func normalizer(arch string, lvl codesig.Level, sp *addr.Space, x *xref.Index) codesig.Normalizer {
	return codesig.Normalizer{Arch: arch, Level: lvl, Refs: codesig.RefsFrom(x), IsAddr: func(v uint64) bool {
		_, st := sp.Resolve(v)
		return st != addr.Unmapped
	}}
}

// codeSig signs the function the tab's Dis view shows: its marked blocks,
// or all of them.
func (a *App) codeSig(t *sampleTab) (*codesig.Sig, error) {
	v := t.dis.view
	if v == nil || v.Function() == nil || !t.dis.landed {
		return nil, errors.New("no function shown: g F on a hit opens one (the code signature signs the function view)")
	}
	g, l := v.Function(), v.Listing()
	f, x := t.sliceFile(t.dis.want.slice)
	if f == nil {
		return nil, errors.New("no native parse")
	}
	sp := f.Space()
	in := codesig.Input{Graph: g, Listing: l, Blocks: v.Marked(), Norm: normalizer(l.Arch, t.csig.level, sp, x),
		Sample: t.buf.ID, Format: t.buf.Format.Format}
	if h := v.HitSpan(); h.Len > 0 {
		in.Hit, _ = sp.OffsetToVA(h.Off)
	}
	return codesig.Build(in)
}

// maskSpan writes code of the sample as disasm-masked hex (the cart's
// Masked hook): one span, or several in file order as one pattern with
// a bounded jump over what lies between two of them (codesig.Join).
func (a *App) maskSpan(t *sampleTab) func([]evidence.Span, string) (string, string, bool) {
	data := t.buf.Data
	return func(spans []evidence.Span, level string) (string, string, bool) {
		lvl, err := codesig.ParseLevel(level)
		if err != nil {
			return "", err.Error(), false
		}
		ps, gaps := make([]codesig.Pattern, 0, len(spans)), make([]int, 0, len(spans))
		total, jumps, end := 0, 0, int64(0)
		for i, s := range spans {
			if !s.Valid(int64(len(data))) {
				return "", "the span is outside the sample", false
			}
			if i > 0 && (s.Offset < end || s.Offset-end > codesig.MaxBytes) {
				return "", fmt.Sprintf("@%#x is not within %d bytes after the span before it", s.Offset, codesig.MaxBytes), false
			}
			d, sp, err := disasm.ForFile(t.file, s.Offset)
			if err != nil {
				return "", err.Error(), false
			}
			_, f, slice := t.modelFor(s.Offset)
			if _, isCode := funcmap.ExecSpan(f, s.Offset); !isCode {
				return "", fmt.Sprintf("@%#x is not in executable code (%s)", s.Offset, cmp.Or(sectionName(f, s.Offset), "no section")), false
			}
			va, ok := sp.OffsetToVA(s.Offset)
			if !ok {
				return "", fmt.Sprintf("@%#x is not loaded", s.Offset), false
			}
			_, x := t.sliceFile(slice)
			n := normalizer(d.Arch(), lvl, sp, x)
			var p codesig.Pattern
			if lvl == codesig.MaskFrame {
				// The instructions that build a stack string (cart.builtItem).
				p, _ = n.BuildPattern(data[s.Offset:s.End()], va)
			} else {
				p, _ = n.Linear(data[s.Offset:s.End()], va)
			}
			gap := 0
			if i > 0 && s.Offset > end {
				gap = int(s.Offset - end) //nolint:gosec // <= MaxBytes
				jumps++
			}
			ps, gaps = append(ps, p), append(gaps, gap)
			total, end = total+p.Len(), s.End()
		}
		hex, _, fixed, atom := codesig.Join(ps, gaps)
		if fixed < codesig.MinFixed || atom < codesig.MinAtom {
			return "", fmt.Sprintf("too little fixed code: %d fixed bytes once masked", fixed), false
		}
		note := fmt.Sprintf("%d of %d bytes wildcarded", total-fixed, total)
		if jumps > 0 {
			note += ", " + plural(jumps, "jump")
		}
		return "{ " + hex + " }", note, true
	}
}

// --- commands ---

// inFunction: the target view is a function view (menus).
func inFunction(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*dis.View)
	return ok && v.Function() != nil
}

// hasCodeSig: there is a code signature to copy (menus).
func hasCodeSig(a *App, id layout.ID) bool {
	return inFunction(a, id) || (a.csig.scan != nil && isCodePivot(a, id))
}

func isCodePivot(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*pivot.View)
	return ok && v == a.pivotView && a.pivotCode
}

func (a *App) cmdCodeMark(args Args) tea.Cmd {
	v, ok := a.panels[a.target(args)].view().(*dis.View)
	if !ok || v.Function() == nil {
		a.status = "g v marks a block of the function view (g F opens one)"
		return nil
	}
	if args.Point && !v.MoveTo(views.Point{X: args.X, Y: args.Y}) {
		return nil
	}
	b, on, ok := v.ToggleMark()
	if !ok {
		return nil
	}
	n := len(v.Marked())
	if on {
		a.status = fmt.Sprintf("block %#x marked (%d marked): g c finds the marked blocks elsewhere, g C adds them to the cart", b.Start, n)
	} else {
		a.status = fmt.Sprintf("block %#x unmarked (%d marked)", b.Start, n)
	}
	return nil
}

func (a *App) cmdCodeMask(args Args) tea.Cmd {
	t := a.sampleTab
	t.csig.level = t.csig.level.Next(cmpStep(args.Step))
	a.status = "masking: " + levelHelp(t.csig.level)
	return nil
}

func levelHelp(l codesig.Level) string {
	if l == codesig.MaskAddresses {
		return "addresses only (branch targets, RIP offsets, absolute and relocated addresses): a stricter pattern"
	}
	return "operands (displacements, immediates, branch targets, RIP offsets, relocated addresses): opcodes and registers kept"
}

func (a *App) cmdCodeCopy(args Args) tea.Cmd {
	t := a.sampleTab
	sig := (*codesig.Sig)(nil)
	if _, isDis := a.panels[a.target(args)].view().(*dis.View); !isDis && t.csig.scan != nil {
		sig = t.csig.scan.sig // the Pivot view's code scan
	} else {
		s, err := a.codeSig(t)
		if err != nil {
			a.status = "no code rule: " + err.Error()
			return nil
		}
		sig = s
	}
	a.status = "copied " + sig.Name + ": " + sig.Summary()
	return a.clip(sig.Rule)
}

func (a *App) cmdCodeCart(args Args) tea.Cmd {
	if !a.caseReady() {
		return nil
	}
	t := a.sampleTab
	var span *evidence.Span
	var parts []evidence.Span
	var what string
	if v, isDis := a.panels[a.target(args)].view().(*dis.View); isDis && v.Function() != nil {
		sig, err := a.codeSig(t)
		if err != nil {
			a.status = "cannot add the code: " + err.Error()
			return nil
		}
		span = &evidence.Span{BufferID: t.buf.ID, Offset: sig.Off, Length: int64(sig.Hi - sig.Lo), Label: "fn " + sig.Func} //nolint:gosec // <= MaxBytes
		if sig.Blocks < sig.Of {
			span.Label = fmt.Sprintf("fn %s, %d of %d blocks", sig.Func, sig.Blocks, sig.Of)
		}
		what, parts = span.Label, sigParts(t, sig)
	} else {
		_, sp, ok := a.cursorTarget(args)
		if !ok || sp == nil || sp.Length <= 0 {
			a.status = "g C adds code bytes as masked hex: select them in Hex, or open a function (g F)"
			return nil
		}
		if sp.BufferID != t.buf.ID {
			a.status = "a sample is not detection content"
			return nil
		}
		span = &evidence.Span{BufferID: sp.BufferID, Offset: sp.Offset, Length: sp.Length, Label: "masked code"}
		what = fmt.Sprintf("@%#x+%d", sp.Offset, sp.Length)
	}
	return a.addMasked(t, span, parts, what)
}

// sigParts are a signature's blocks as the parts of its cart item: nil
// when they are the whole of its span (one stretch of code).
func sigParts(t *sampleTab, sig *codesig.Sig) []evidence.Span {
	if len(sig.Parts) < 2 {
		return nil
	}
	out := make([]evidence.Span, len(sig.Parts))
	for i, p := range sig.Parts {
		out[i] = evidence.Span{BufferID: t.buf.ID, Offset: p.Off, Length: p.Len, Label: "fn " + sig.Func}
	}
	return out
}

// sameMasked: cart item f is the masked code of span and parts at lvl.
func sameMasked(f *evidence.CartItem, span *evidence.Span, parts []evidence.Span, lvl string) bool {
	return f.Mask == lvl && f.Span != nil && f.Span.Offset == span.Offset && f.Span.Length == span.Length &&
		slices.Equal(f.Parts, parts)
}

// addMasked puts a disasm-masked item over span in the cart: all of it,
// or its parts (a function's blocks).
func (a *App) addMasked(t *sampleTab, span *evidence.Span, parts []evidence.Span, what string) tea.Cmd {
	lvl := t.csig.level.String()
	c := t.cs.kase
	for i := range c.Items {
		f := &c.Items[i]
		if sameMasked(f, span, parts, lvl) {
			a.status = fmt.Sprintf("%v: %s is in the cart as masked hex (C lists it)", f.ID, what)
			return nil
		}
	}
	f := c.Add(evidence.CartItem{Span: span, Mask: lvl, Parts: parts}, a.now())
	a.caseChanged(t)
	a.status = fmt.Sprintf("%v added to the cart as disasm-masked hex (%s masked): %s", f.ID, lvl, what)
	return nil
}

// cmdCodeFind is g c: find this code elsewhere.
func (a *App) cmdCodeFind(Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	sig, err := a.codeSig(t)
	if err != nil {
		a.status = "cannot sign this code: " + err.Error()
		return nil
	}
	if s := t.csig.scan; s != nil && !s.done {
		s.cancel()
		s.release()
	}
	a.startCodeScan(t, sig)
	a.showCodePivot(t)
	a.status = "finding " + sig.Summary() + " — this sample, then malware, then goodware"
	return nil
}

func (a *App) startCodeScan(t *sampleTab, sig *codesig.Sig) {
	id := ruletest.NewID()
	ctx, cancel := context.WithCancel(ctxOf(t))
	s := &codeScan{id: id, sig: sig, cancel: cancel, release: a.HoldProbes(), started: a.now()}
	t.csig.scan = s
	var tester RuleTester = abdiff.NewTester(&ruletest.Tester{})
	if a.wizTester != nil {
		tester = a.wizTester
	}
	home, cx := a.wizHome, codeIndexOf(a)
	buf := t.buf
	rule := sig.Name
	job := func(ctx context.Context, publish func(tea.Msg)) {
		prelude := rulesets.DefaultPrelude
		if home != nil {
			if st, err := home.Setup(ctx, buf.ID); err == nil && st.Prelude != "" {
				prelude = st.Prelude
			}
		}
		var mu sync.Mutex
		var hits []index.PivotRow
		var ids []int64
		snapshot := func() []index.PivotRow {
			mu.Lock()
			defer mu.Unlock()
			return append([]index.PivotRow(nil), hits...)
		}
		req := ruletest.Request{ID: id, Prelude: prelude, Source: sig.Rule, Rules: []string{rule},
			Specs:  map[string]ruletest.Spec{rule: {Goals: []string{fmt.Sprintf("fp_files < %d", probe.DefaultCommonGood)}}},
			Sample: &ruletest.Sample{SHA256: buf.ID, Data: buf.Data, Format: buf.Format.Format},
			OnHit: func(h scan.FileHit) {
				if !matched(h.Matches, rule) {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				if len(hits) >= maxCodeHits {
					return
				}
				tg := h.Target
				hits = append(hits, index.PivotRow{SHA256: tg.SHA256, Size: tg.Size, Format: tg.Format,
					Mal: tg.Mal, Good: tg.Good, Corpora: []string{}})
				ids = append(ids, tg.ID)
			}}
		rep, err := tester.Run(ctx, req, func(m tea.Msg) {
			if p, ok := m.(ruletest.Progress); ok {
				publish(codeProgressMsg{ID: id, Report: p.Report, Hits: snapshot()})
			}
		})
		done := codeDoneMsg{ID: id, Report: rep, Err: err, Hits: snapshot()}
		mu.Lock()
		idl := append([]int64(nil), ids...)
		mu.Unlock()
		if cx != nil && len(idl) > 0 {
			qctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			if rows, qerr := cx.PivotSamples(qctx, idl); qerr == nil {
				done.Rows = rows
			}
			cancel()
		}
		publish(done)
	}
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "codesig", func(bctx context.Context, publish func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			job(jctx, publish)
			return nil
		})
		return
	}
	a.queued = append(a.queued, func() tea.Msg {
		var b codeBatch
		job(ctx, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	})
}

// matched reports whether rule (not its near-miss shadow) is among ms.
func matched(ms []rulesets.Match, rule string) bool {
	for _, m := range ms {
		if m.Rule == rule {
			return true
		}
	}
	return false
}

// codeIndexOf is the index the code pivot reads, when there is one.
func codeIndexOf(a *App) codeIndex {
	if a.pivotDB == nil {
		return nil
	}
	cx, _ := a.pivotDB.(codeIndex)
	return cx
}

// codeTab is the tab whose code scan is run id.
func (a *App) codeTab(id uint64) *sampleTab {
	for _, t := range a.allTabs() {
		if s := t.csig.scan; s != nil && s.id == id {
			return t
		}
	}
	return nil
}

func (a *App) applyCodeProgress(m codeProgressMsg) {
	t := a.codeTab(m.ID)
	if t == nil || t.csig.scan.done {
		return
	}
	s := t.csig.scan
	s.report, s.hits = m.Report, m.Hits
	if t == a.sampleTab {
		a.status = "code " + s.sig.Name + ": " + codeSummary(s)
	}
}

func (a *App) applyCodeDone(m codeDoneMsg) {
	t := a.codeTab(m.ID)
	if t == nil || t.csig.scan.done {
		return
	}
	s := t.csig.scan
	s.done = true
	s.release()
	s.cancel()
	s.report, s.hits, s.rows = m.Report, m.Hits, m.Rows
	switch {
	case errors.Is(m.Err, context.Canceled):
		s.err = "cancelled: the counts are partial"
	case m.Err != nil:
		s.err = m.Err.Error()
	}
	if t == a.sampleTab {
		a.status = "code " + s.sig.Name + ": " + codeSummary(s)
	}
}

// codeSummary is the scan's counts: "3 mal / 0 good · malware 41%".
func codeSummary(s *codeScan) string {
	r := s.report
	if r == nil {
		return "compiling…"
	}
	rr := r.Rule(s.sig.Name)
	if rr == nil {
		if len(r.Notes) > 0 {
			return r.Notes[0]
		}
		return "compiling…"
	}
	m := rr.Metrics
	out := fmt.Sprintf("%s mal / %s good", views.Commas(m.TPFiles), views.Commas(m.FPFiles))
	if r.Stopped == scan.StopGoodLimit {
		out = fmt.Sprintf("%s mal / %d+ good (common: the scan stopped)", views.Commas(m.TPFiles), m.FPFiles)
	}
	if rr.Sample != nil && !rr.Sample.Matched {
		out += " · ✗ not even this sample"
	}
	switch {
	case s.err != "":
		out += " · " + s.err
	case !s.done:
		planned, done := 0, 0
		for _, p := range r.Phases {
			planned += p.Planned - p.GuardSkipped
			done += p.Done
		}
		if planned > 0 {
			out += fmt.Sprintf(" · %d%% scanned", min(100, 100*done/planned))
		} else {
			out += " · " + string(r.Stage) + "…"
		}
	case !r.Corpus:
		out += " · this sample only (no index or store)"
	default:
		out += fmt.Sprintf(" · %s", r.Elapsed.Round(time.Millisecond))
	}
	return out
}

// showCodePivot pins the pivot list on the tab's code scan.
func (a *App) showCodePivot(t *sampleTab) {
	a.showPivot("")
	t.pivotKey = ""
	t.pivotCode = true
}

// codePivotResult is the Pivot view's content for a code scan.
func codePivotResult(s *codeScan) pivot.Result {
	r := pivot.Result{Key: "code:" + s.sig.Name, Title: "find code: " + s.sig.Summary(), Summary: codeSummary(s)}
	rows := s.rows
	if rows == nil {
		rows = s.hits
	}
	r.Res = index.PivotResult{Key: r.Key, Total: len(rows), Rows: rows}
	r.Loading = !s.done && len(rows) == 0
	return r
}

// cmdCodeLabel is g L: a new rule from the function's code. Its masked hex
// goes in the cart and the wizard opens with only that item in the rule
// (every other cart item left out, a hand edit dropped). The description
// names the function.
func (a *App) cmdCodeLabel(Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	s := t.csig.scan
	sig, err := a.codeSig(t)
	if err != nil {
		if s == nil {
			a.status = "g L makes a rule from a function's code: open one first (g F, or ctrl+g fn:<name>)"
			return nil
		}
		sig = s.sig // the Pivot view of an earlier scan
	}
	if !a.caseReady() {
		return nil
	}
	span := &evidence.Span{BufferID: t.buf.ID, Offset: sig.Off, Length: int64(sig.Hi - sig.Lo), Label: "fn " + sig.Func} //nolint:gosec // <= MaxBytes
	if sig.Blocks < sig.Of {
		span.Label = fmt.Sprintf("fn %s, %d of %d blocks", sig.Func, sig.Blocks, sig.Of)
	}
	parts := sigParts(t, sig)
	a.addMasked(t, span, parts, span.Label)
	h := &labelHint{desc: "code of " + sig.Func, suffix: wizard.CodeSuffix(sig.Func), only: maskedItem(t, span, parts, t.csig.level.String())}
	if len(h.desc) > 200 {
		h.desc = h.desc[:197] + "..."
	}
	t.csig.hint = h
	if w := &t.wiz; w.draft != nil {
		for _, v := range w.variants {
			v.draft.ClearHand()
		}
		applyHint(w.draft, h)
		w.changed()
	}
	a.showWizard()
	a.focus = PanelCenter
	a.wizStart(t)
	a.applyOnly(t)
	a.status = "new rule from " + sig.Func + ": only its masked code is in the rule · w e edits the text · T tests · P publishes"
	return nil
}

// maskedItem is the cart item addMasked keeps for span at level lvl.
func maskedItem(t *sampleTab, span *evidence.Span, parts []evidence.Span, lvl string) evidence.CartID {
	for i := range t.cs.kase.Items {
		if f := &t.cs.kase.Items[i]; sameMasked(f, span, parts, lvl) {
			return f.ID
		}
	}
	return 0
}

// applyOnly puts g L's code alone in the rule once the draft holds it:
// right away, when the draft is made, or when the cart change reaches it.
func (a *App) applyOnly(t *sampleTab) {
	h, w := t.csig.hint, &t.wiz
	if h == nil || h.only == 0 || w.draft == nil {
		return
	}
	for _, it := range w.draft.Items {
		if it.ID == h.only {
			if it.Pending != "" {
				return // its bytes are still coming: the next cart change
			}
			if _, err := w.draft.Only(h.only); err == nil {
				w.changed()
			}
			h.only = 0
			return
		}
	}
}

// applyHint pre-fills a draft for g L.
func applyHint(d *wizard.Draft, h *labelHint) {
	if h == nil {
		return
	}
	if h.suffix != "" {
		d.SetSuffix(h.suffix)
	}
	if h.desc != "" {
		d.Meta.Set("description", h.desc)
	}
}

// codeCommands are the code-signature commands.
func codeCommands() []Command {
	return []Command{
		{
			ID: "code.find", Title: "Find this code elsewhere",
			Bindings: []Binding{{Keys: []string{"g c"}, Title: "Find this code elsewhere: scan both corpora with the function's (or marked blocks') masked rule, samples in Pivot"}},
			Run:      (*App).cmdCodeFind,
		},
		{
			ID: "code.cart", Title: "Add as masked hex",
			Bindings: []Binding{{Keys: []string{"g C"}, Short: "Add as masked hex", Title: "Add the function, marked blocks or selected code to the cart as disasm-masked hex"}},
			Run:      (*App).cmdCodeCart,
		},
		{
			ID: "code.copy", Title: "Copy masked code rule",
			Bindings: []Binding{{Keys: []string{"g y"}, Short: "Copy masked code rule", Title: "Copy the function's (or marked blocks') masked YARA-X rule"}},
			Run:      (*App).cmdCodeCopy,
		},
		{
			ID: "code.mark", Title: "Mark block",
			Bindings: []Binding{{Keys: []string{"g v"}, Short: "Mark or unmark block", Title: "Mark or unmark the block under the cursor for the code signature"}},
			Run:      (*App).cmdCodeMark,
		},
		{
			ID: "code.mask", Title: "Masking level",
			Bindings: []Binding{
				{Keys: []string{"] m"}, Args: Args{Step: 1}, Title: "Code signature: next masking level (operands, addresses)"},
				{Keys: []string{"[ m"}, Args: Args{Step: -1}, Title: "Code signature: previous masking level"},
			},
			Run: (*App).cmdCodeMask,
		},
		{
			ID: "code.label", Title: "New rule from this function's code",
			Bindings: []Binding{{Keys: []string{"g L"}, Short: "New rule from this function", Title: "New rule from this function's masked code (alone in the wizard)"}},
			Run:      (*App).cmdCodeLabel,
		},
	}
}
