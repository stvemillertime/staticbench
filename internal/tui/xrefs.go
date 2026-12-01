package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/hood"
	"staticbench/internal/code/rustmeta"
	"staticbench/internal/code/xref"
	"staticbench/internal/deadline"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
	"staticbench/internal/tui/views/inspect"
	xrefview "staticbench/internal/tui/views/xrefs"
)

// Cross-references.
//
// The xrefs job scans the sample once, in the background, after the
// function map lands: RIP-relative and absolute operands, the PE .reloc
// pointer map, import calls through IAT/GOT slots and thunks, and data
// tables. The index lives on the tab (never in index.db). Code pointers
// it finds in data join the function map's seeds.
//
// The Xrefs view, a view of the Analysis page that g x
// opens, lists the same references at the center panel's width: the
// address, where it is, how the reference is made and the referencing
// instruction. Both are drawn from one list (xrefList), so a row's number
// is the same in either.
//
// The Inspector's xref section lists references to the selected
// evidence's bytes (a string, an import's IAT slot, a table) or to an
// offset picked with g x, and references from the function the Dis tab
// shows, each tagged = exact or ~ pattern. Enter, a click or g r on a row
// opens the referencing function with the referencing instruction under
// the cursor. The function view names strings and imports inline, and
// "Disassemble function" on a data hit (a string in .rdata) lists the
// functions that reference it.

// xrefMsg carries buffer ID's xref index (one per fat slice in Slices).
type xrefMsg struct {
	ID evidence.BufferID
	triage.Xrefs
}

// startXrefs scans the sample for references as its own job, after the
// funcmap job has published the map it reads (import slots, PLT stubs,
// labels).
func startXrefs(ctx context.Context, b *bus.Bus, fm funcMapMsg, data []byte, file *obj.File) {
	b.Go(ctx, "xrefs", func(jctx context.Context, publish func(tea.Msg)) error {
		sctx, cancel := deadline.Sample(jctx, 0) // An Err the views show
		defer cancel()
		xm := scanXrefs(sctx, fm, data, file)
		if err := jctx.Err(); err != nil {
			return err
		}
		publish(xm)
		startDetectors(ctx, b, fm, xm, data, file)
		return nil
	})
}

// scanXrefs is the xrefs job's work (triage.ScanXrefs): the index of file
// (or of each fat slice) over the map fm carries, the crate labels, the
// neighborhoods and the table Evidence.
func scanXrefs(ctx context.Context, fm funcMapMsg, data []byte, file *obj.File) xrefMsg {
	return xrefMsg{ID: fm.ID, Xrefs: triage.ScanXrefs(ctx, fm.ID, fm.FuncMaps, data, file)}
}

// applyXrefs installs an index on its tab and merges the code pointers
// found in data into the function map's seeds, as a new model (a descent
// job may still be reading the old one).
func (a *App) applyXrefs(m xrefMsg) {
	t := a.tabOf(m.ID)
	if t == nil {
		return
	}
	t.xrefs, t.xrefErr, t.xrefSlices = m.Index, m.Err, m.Slices
	t.xrefsDone = true
	xm := m.Xrefs
	t.led.xrefs = &xm
	t.code = triage.WithCrates(t.code.WithSeeds(triage.XrefSeeds(m.Index, t.file, t.code)), m.Rust)
	for i, x := range m.Slices {
		if i < len(t.codeSlices) && t.file != nil && i < len(t.file.Slices) {
			var r *rustmeta.Result
			if i < len(m.RustSlices) {
				r = m.RustSlices[i]
			}
			t.codeSlices[i] = triage.WithCrates(t.codeSlices[i].WithSeeds(triage.XrefSeeds(x, t.file.Slices[i], t.codeSlices[i])), r)
		}
	}
	t.xc = xrefCache{}
	a.applyHoods(t, m)
	if t == a.sampleTab && m.Index != nil && a.status == "" {
		a.status = m.Index.Summary()
	}
}

// xrefsAt is the index, parse and slice for the code or data at file
// offset off (a fat slice has its own).
func (t *sampleTab) xrefsAt(off int64) (*xref.Index, *obj.File, int) {
	_, f, slice := t.modelFor(off)
	if slice < 0 {
		return t.xrefs, f, -1
	}
	if slice < len(t.xrefSlices) {
		return t.xrefSlices[slice], f, slice
	}
	return nil, f, slice
}

// importName is the symbol an ELF or Mach-O import feature names
// (sb.elf.dynsym.name, elf.dynsym.name, sb.macho.imports,
// macho.imports), or false.
func importName(key string) (string, bool) {
	if !strings.HasPrefix(key, "feature:") {
		return "", false
	}
	k, err := evidence.ParseKey(key)
	if err != nil || k.Kind != evidence.KindFeature || k.Value == "" {
		return "", false
	}
	switch strings.TrimPrefix(k.Path, "sb.") {
	case "elf.dynsym.name", "macho.imports":
		return k.Value, true
	}
	return "", false
}

// xrefsOf is slice's index (-1: the thin file).
func (t *sampleTab) xrefsOf(slice int) *xref.Index {
	if slice < 0 {
		return t.xrefs
	}
	if slice < len(t.xrefSlices) {
		return t.xrefSlices[slice]
	}
	return nil
}

// annotate is the function view's Annotator: what line ln references,
// named by the xref scanners. It does lookups only (no I/O).
func (t *sampleTab) annotate(ln disasm.Line) dis.Note {
	if !ln.Mapped {
		return dis.Note{}
	}
	x, _, slice := t.xrefsAt(ln.Off)
	if x == nil {
		return dis.Note{}
	}
	for _, r := range x.From(ln.Addr, ln.Addr+uint64(max(ln.Len, 1))) { //nolint:gosec // Len >= 1
		if d := x.Describe(r.To); d != "" {
			return t.noteAt(slice, r.To, d)
		}
	}
	for _, o := range ln.Operands {
		if o.Kind == disasm.OpMem && o.HasRef {
			if d := x.Describe(o.Ref); d != "" {
				return t.noteAt(slice, o.Ref, d)
			}
			return dis.Note{}
		}
	}
	return dis.Note{}
}

// noteAt is the note for a reference to va that the xref index describes
// as text: whether va is a string, by the neighborhoods when they are
// built (else by the quoted text), and whether that string is rare (not
// seen in goodware), which is what the Functions list counts.
func (t *sampleTab) noteAt(slice int, va uint64, text string) dis.Note {
	n := dis.Note{Text: text, Str: strings.HasPrefix(text, `"`)}
	if s := t.hoodsOf(slice); s != nil {
		if i, ok := s.ObjContaining(va); ok {
			o := &s.Objs[i]
			n.Str = o.Kind == hood.KString
			n.Rare = n.Str && t.verdict(o) == hood.Unseen
		}
	}
	return n
}

// xrefSubject is what "xrefs to" lists references to when the analyst
// picked it (g x, or Disassemble function on a data hit) rather than the
// selected evidence. It holds while the selection it was picked under
// does.
type xrefSubject struct {
	set    bool
	selKey string
	slice  int
	lo, hi uint64 // VAs
	label  string
}

// xrefTarget is where a listed xref row goes: the referencing function
// (code) or the referencing bytes in Hex (data).
type xrefTarget struct {
	off    int64
	from   uint64
	length int64 // bytes of the referencing instruction drawn as the hit
	code   bool
	label  string
	// What the Xrefs view draws of the row beside the Inspector's text.
	tag, text, how string
}

// xrefCache is the last xref section built, and what it was built from.
type xrefCache struct {
	key  xrefCacheKey
	list inspect.XrefList
	rows []xrefTarget
	ver  uint64
	// tab is the Xrefs view's state built from list (tabVer, tabNote say
	// which).
	tab     xrefview.State
	tabVer  uint64
	tabNote string
	tabOK   bool
}

type xrefCacheKey struct {
	x      *xref.Index
	m      *code.Model
	selKey string
	nmatch int
	sub    xrefSubject
	fn     uint64
	fnSet  bool
	graphs int
}

// maxXrefRows caps each list; the rest are counted.
const maxXrefRows = 500

// xrefList is the Inspector's xref section, rebuilt only when what it
// lists changes.
func (t *sampleTab) xrefList() inspect.XrefList {
	if t.file == nil {
		return inspect.XrefList{}
	}
	if !t.xrefsDone {
		if t.code != nil || t.codeSlices != nil {
			return inspect.XrefList{State: "scanning"}
		}
		return inspect.XrefList{}
	}
	if t.xrefs == nil && t.xrefSlices == nil {
		if t.xrefErr != nil && !errors.Is(t.xrefErr, xref.ErrNoParse) {
			return inspect.XrefList{State: "no xrefs: " + t.xrefErr.Error()}
		}
		return inspect.XrefList{}
	}
	k := xrefCacheKey{x: t.xrefs, m: t.code, selKey: t.sel.key, sub: t.xsub}
	if !k.sub.set || k.sub.selKey != t.sel.key {
		k.sub = xrefSubject{}
		k.nmatch = len(t.selMatches())
	}
	g := t.shownFunc()
	if g != nil {
		k.fn, k.fnSet = g.Func.Start, true
		k.graphs = t.graphs(t.dis.want.slice).Len()
	}
	if t.xc.key == k && t.xc.ver != 0 {
		return t.xc.list
	}
	ver := t.xc.ver + 1
	t.xc = xrefCache{key: k, ver: ver}
	l := inspect.XrefList{State: "ready", Ver: ver}
	// References to the subject.
	type span struct {
		slice  int
		lo, hi uint64
	}
	var spans []span
	switch {
	case k.sub.set:
		l.Subject, l.Picked = k.sub.label, true
		spans = append(spans, span{k.sub.slice, k.sub.lo, k.sub.hi})
	case t.sel.key != "":
		ms := t.selMatches()
		for i, mt := range ms {
			if i == 256 {
				break
			}
			_, f, slice := t.xrefsAt(mt.Span.Offset)
			if f == nil {
				continue
			}
			va, ok := f.Space().OffsetToVA(mt.Span.Offset)
			if !ok {
				continue
			}
			spans = append(spans, span{slice, va, va + uint64(max(mt.Span.Length, 1))}) //nolint:gosec // >= 1
		}
		// An ELF or Mach-O import's evidence spans its symbol entry, not
		// its slot (a PE import's spans the IAT slot): find its GOT /
		// __got slots by name, so it lists its callers too.
		if name, ok := importName(t.sel.key); ok {
			for slice := -1; slice < len(t.codeSlices); slice++ {
				m := t.modelOf(slice)
				if m == nil {
					continue
				}
				for _, sl := range m.Slots {
					if sl.Name == name {
						spans = append(spans, span{slice, sl.VA, sl.VA + 1})
					}
				}
			}
		}
		if len(spans) > 0 {
			l.Subject = t.sel.key
			if e := t.selEntry(); e != nil {
				l.Subject = evidenceCrumb(e)
			}
		}
	}
	seen := map[[2]uint64]bool{}
	for _, sp := range spans {
		x := t.xrefsOf(sp.slice)
		for _, r := range x.To(sp.lo, sp.hi) {
			if seen[[2]uint64{r.At, r.To}] {
				continue
			}
			seen[[2]uint64{r.At, r.To}] = true
			if len(l.To) == maxXrefRows {
				l.ToMore++
				continue
			}
			row, tg := t.refRow(sp.slice, x, r, false)
			l.To = append(l.To, row)
			t.xc.rows = append(t.xc.rows, tg)
		}
	}
	// References from the function shown.
	if g != nil {
		slice := t.dis.want.slice
		x := t.xrefsOf(slice)
		l.FromTitle = "fn " + g.Func.Label()
		rs := [][2]uint64{{g.Func.Start, g.Func.End}}
		for _, c := range g.Func.Chunks {
			rs = append(rs, [2]uint64{c.Start, c.End})
		}
		for _, r := range x.FromRanges(rs...) {
			if len(l.From) == maxXrefRows {
				l.FromMore++
				continue
			}
			row, tg := t.refRow(slice, x, r, true)
			l.From = append(l.From, row)
			t.xc.rows = append(t.xc.rows, tg)
		}
	}
	t.xc.list = l
	return l
}

// shownFunc is the function the Dis tab shows, when it is the active
// center view, or when the Xrefs view is: g x from the function leaves
// its "xrefs from" listed.
func (t *sampleTab) shownFunc() *code.Graph {
	v := t.dis.view
	if v == nil || !t.dis.landed {
		return nil
	}
	p := t.panels[PanelCenter]
	if p == nil {
		return nil
	}
	if cur := p.view(); cur != views.View(v) && (t.xview == nil || cur != views.View(t.xview)) {
		return nil
	}
	return v.Function()
}

// xrefsView is the tab's Xrefs view, made on first use.
func (a *App) xrefsView(t *sampleTab) *xrefview.View {
	if t.xview == nil {
		t.xview = xrefview.New(t.xrefTab)
	}
	return t.xview
}

// showXrefs makes the Xrefs view the center panel's active one.
func (a *App) showXrefs(t *sampleTab) *xrefview.View {
	v := a.xrefsView(t)
	if p := t.panels[PanelCenter]; p != nil {
		p.show(v)
	}
	return v
}

// xrefTab is the Xrefs view's state: the Inspector's list with, for each
// row, its address, how the reference is made and the referencing
// instruction. It is rebuilt only when the list changes; an instruction
// is decoded from the mapping (at most maxXrefRows of them a list).
func (t *sampleTab) xrefTab() xrefview.State {
	l := t.xrefList()
	note := ""
	switch {
	case t.file != nil && t.file.Managed != nil:
		note = managedXrefs
	case t.file == nil:
		note = "no xrefs: this file has no native parse (PE, ELF, Mach-O)"
	case l.State == "scanning":
		note = "scanning…"
	case l.State == "":
		note = "no xrefs for this sample"
	case l.State != "ready":
		note = l.State
	}
	if t.xc.tabOK && t.xc.tabVer == l.Ver && t.xc.tabNote == note {
		return t.xc.tab
	}
	st := xrefview.State{Ver: l.Ver, Note: note, Subject: l.Subject, ToMore: l.ToMore, FromTitle: l.FromTitle, FromMore: l.FromMore}
	if note == "" && len(t.xc.rows) == len(l.To)+len(l.From) {
		for i, tg := range t.xc.rows {
			r := xrefview.Row{Tag: tg.tag, Addr: tg.from, Where: tg.text, How: tg.how, Ins: t.insAt(tg)}
			if i < len(l.To) {
				st.To = append(st.To, r)
			} else {
				st.From = append(st.From, r)
			}
		}
	}
	t.xc.tab, t.xc.tabVer, t.xc.tabNote, t.xc.tabOK = st, l.Ver, note, true
	return st
}

// insAt is the text of the instruction a reference is made from ("" for
// a reference from data, or bytes that do not decode).
func (t *sampleTab) insAt(tg xrefTarget) string {
	if !tg.code || tg.off < 0 || t.buf == nil {
		return ""
	}
	d, _, err := disasm.ForFile(t.file, tg.off) // a fat slice is found by the offset
	if err != nil {
		return ""
	}
	data := t.buf.Data
	if tg.off >= int64(len(data)) {
		return ""
	}
	end := min(tg.off+int64(d.MaxLen()), int64(len(data)))
	text := ""
	if gerr := buffer.Guard(func() {
		if in, derr := d.Decode(data[tg.off:end], tg.from); derr == nil {
			text = in.Text()
		}
	}); gerr != nil {
		return "" // a truncated mapping
	}
	return text
}

// refRow is one listed reference: for "xrefs to", where it comes from
// ("sub_180002610 +0x1a", "vtable[3] +0x8"); for "xrefs from", what it
// lands on (`"krnl32.dll" str`, "VirtualAlloc iat").
func (t *sampleTab) refRow(slice int, x *xref.Index, r xref.Xref, from bool) (inspect.XrefRow, xrefTarget) {
	f := t.file
	m := t.modelOf(slice)
	if slice >= 0 && f != nil && slice < len(f.Slices) {
		f = f.Slices[slice]
	}
	tg := xrefTarget{off: -1, from: r.From, length: int64(r.At-r.From) + 4} //nolint:gosec // At-From < 15
	tg.tag, tg.how = r.Conf.Tag(), r.Kind.String()+" "+r.Op.String()
	if off, ok := f.Space().VAToOffset(r.From); ok {
		tg.off = off
		_, tg.code = funcmap.ExecSpan(f, off)
	}
	where := t.fromLabel(slice, m, x, f, r, tg)
	tg.label = where
	row := inspect.XrefRow{Tag: r.Conf.Tag(), Text: where}
	if from {
		what := fmt.Sprintf("%#x data", r.To)
		if o, ok := x.ObjAt(r.To); ok {
			what = o.Short()
		}
		row.Text = what
	}
	tg.text = row.Text
	if r.Kind == xref.KindImport && !from {
		row.Text += " " + r.Op.String()
	}
	return row, tg
}

// fromLabel names where a reference comes from: the function holding it
// and the offset in it, a table entry, or the address and section.
func (t *sampleTab) fromLabel(slice int, m *code.Model, x *xref.Index, f *obj.File, r xref.Xref, tg xrefTarget) string {
	if tg.code {
		if fn, ok := m.FuncAt(r.From); ok {
			return fmt.Sprintf("%s +%#x", fn.Label(), r.From-fn.Start)
		}
		if g, ok := t.graphs(slice).At(r.From); ok {
			return fmt.Sprintf("%s +%#x", g.Func.Label(), r.From-g.Func.Start)
		}
		return fmt.Sprintf("%#x (fn?)", r.From)
	}
	if o, ok := x.ObjContaining(r.From); ok && o.Kind == xref.TTable {
		return fmt.Sprintf("%s +%#x", o.Text, r.From-o.VA)
	}
	where := ""
	if tg.off >= 0 {
		if s, ok := f.SectionAt(tg.off); ok {
			where = " " + s.Name
		}
	}
	return fmt.Sprintf("%#x%s", r.From, where)
}

// cmdXrefOpen is xref.open: open the function holding the reference
// under the Inspector's cursor (or the pointer), with the referencing
// instruction under the cursor; a reference from data goes to its bytes
// in Hex.
func (a *App) cmdXrefOpen(args Args) tea.Cmd {
	xp, ok := viewOf[views.XrefPicker](a, args)
	if !ok {
		return nil
	}
	var i int
	if args.Point {
		i, ok = xp.XrefAt(views.Point{X: args.X, Y: args.Y})
	} else {
		i, ok = xp.CursorXref()
	}
	if !ok {
		a.status = "no xref under the cursor"
		return nil
	}
	return a.openXref(i)
}

// openXref opens listed xref row i.
func (a *App) openXref(i int) tea.Cmd {
	t := a.sampleTab
	t.xrefList() // the rows the view was given
	if i < 0 || i >= len(t.xc.rows) {
		return nil
	}
	tg := t.xc.rows[i]
	if tg.off < 0 {
		a.status = fmt.Sprintf("%#x is not in the file", tg.from)
		return nil
	}
	if !tg.code {
		a.jumpHex(tg.off, max(tg.length-4, int64(t.ptrSize())))
		a.status = "→ " + tg.label + " (a reference from data)"
		return nil
	}
	hit := dis.Hit{Off: tg.off, Len: max(tg.length, 1), Role: theme.Selection, Label: "xref " + tg.label}
	return a.openFunction(t, fnRequest{off: tg.off, va: tg.from, cur: tg.from, hit: hit})
}

func (t *sampleTab) ptrSize() int {
	if t.file != nil && t.file.Bits == 32 {
		return 4
	}
	return 8
}

// cmdXrefList is xref.list (g x): list the references to what is under
// the target view's cursor: the address a Dis instruction references (or
// the instruction itself), the hex cursor or selection, a string
// occurrence, a Structure node.
func (a *App) cmdXrefList(args Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil || t.file == nil {
		a.status = "open a file with a native parse to list xrefs"
		return nil
	}
	v := a.panels[a.target(args)].view()
	loc, ok := v.(views.Locator)
	if !ok {
		a.status = "not available in " + a.title(a.target(args))
		return nil
	}
	var off, n int64
	if args.Point {
		off, n, ok = loc.SpanAt(views.Point{X: args.X, Y: args.Y})
	} else {
		off, n, ok = loc.CursorSpan()
	}
	if !ok {
		a.status = "nothing under the cursor"
		return nil
	}
	if dv, isDis := v.(*dis.View); isDis {
		if ln, has := dv.Cursor(); has && ln.Mapped {
			if to, ok := t.lineTarget(ln); ok {
				return a.listXrefsTo(t, ln.Off, to, to+1, true)
			}
			return a.listXrefsTo(t, ln.Off, ln.Addr, ln.Addr+uint64(max(ln.Len, 1)), false) //nolint:gosec // Len >= 1
		}
	}
	_, f, _ := t.xrefsAt(off)
	if f == nil {
		a.status = fmt.Sprintf("@%#x is not in a slice", off)
		return nil
	}
	va, ok := f.Space().OffsetToVA(off)
	if !ok {
		a.status = fmt.Sprintf("@%#x is not loaded: nothing references it", off)
		return nil
	}
	return a.listXrefsTo(t, off, va, va+uint64(max(n, 1)), true) //nolint:gosec // >= 1
}

// lineTarget is the address a Dis line references: a reference the
// scanners found in its bytes, or a fixed memory operand.
func (t *sampleTab) lineTarget(ln disasm.Line) (uint64, bool) {
	if x, _, _ := t.xrefsAt(ln.Off); x != nil {
		if rs := x.From(ln.Addr, ln.Addr+uint64(max(ln.Len, 1))); len(rs) > 0 { //nolint:gosec // Len >= 1
			return rs[0].To, true
		}
	}
	for _, o := range ln.Operands {
		if o.HasRef && o.Kind == disasm.OpMem {
			return o.Ref, true
		}
	}
	return 0, false
}

// listXrefsTo makes [lo, hi) the "xrefs to" subject (widened to the
// object holding lo when nothing references the range itself), says how
// many references it has, and opens the Xrefs view with the cursor on the
// first (the Inspector's section lists them too).
func (a *App) listXrefsTo(t *sampleTab, off int64, lo, hi uint64, widen bool) tea.Cmd {
	x, _, slice := t.xrefsAt(off)
	if !t.xrefsDone {
		a.status = "the xref scan is still running; try again in a moment"
		return nil
	}
	if x == nil {
		a.status = "no xrefs for this sample"
		return nil
	}
	label := fmt.Sprintf("%#x", lo)
	if o, ok := x.ObjContaining(lo); ok && widen && len(x.To(lo, hi)) == 0 {
		lo, hi = o.VA, o.VA+o.Len
	}
	if o, ok := x.ObjAt(lo); ok && o.Kind != xref.TData {
		label = o.Short()
	}
	t.xsub = xrefSubject{set: true, selKey: t.sel.key, slice: slice, lo: lo, hi: hi, label: label}
	l := t.xrefList()
	n := len(l.To) + l.ToMore
	if n == 0 {
		a.status = "no references to " + label
		return nil
	}
	a.showXrefs(t).Seek()
	a.focus = PanelCenter
	a.status = fmt.Sprintf("%s: %s (↵ opens the referencing function)", label, plural(n, "xref"))
	return nil
}

// dataHit is dis.func on bytes outside executable code (a string in
// .rdata): it lists the functions that reference them instead.
func (a *App) dataHit(t *sampleTab, off, n int64, va uint64, f *obj.File) tea.Cmd {
	where := "data"
	if s, ok := f.SectionAt(off); ok {
		where = s.Name
	}
	if !t.xrefsDone {
		a.status = fmt.Sprintf("@%#x is in %s, not code; the xref scan is still running", off, where)
		return nil
	}
	cmd := a.listXrefsTo(t, off, va, va+uint64(max(n, 1)), true) //nolint:gosec // >= 1
	l := t.xrefList()
	if len(l.To)+l.ToMore == 0 {
		a.status = fmt.Sprintf("@%#x is in %s, not code, and nothing references it", off, where)
		return cmd
	}
	fns := map[string]bool{}
	for _, r := range t.xc.rows[:len(l.To)] {
		if r.code {
			name, _, _ := strings.Cut(r.label, " ")
			fns[name] = true
		}
	}
	a.status = fmt.Sprintf("%s is in %s: referenced by %s (%s) — ↵ opens one",
		l.Subject, where, plural(len(fns), "function"), plural(len(l.To)+l.ToMore, "xref"))
	return cmd
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// pluralIrr is "1 corpus" or "1,204 corpora": the count with its
// thousands marked and the word's own plural.
func pluralIrr(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return views.Commas(n) + " " + many
}

// humanEvery says a period as people do: "5 minutes", "1 hour", "90
// seconds", never Go's "5m0s".
func humanEvery(d time.Duration) string {
	switch {
	case d <= 0:
		return "never"
	case d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	case d%time.Minute == 0:
		return plural(int(d/time.Minute), "minute")
	case d%time.Second == 0:
		return plural(int(d/time.Second), "second")
	}
	return d.Round(time.Millisecond).String()
}

// hasXrefs: the tab has an xref index (menus).
func hasXrefs(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && (a.xrefs != nil || a.xrefSlices != nil)
}

// xrefCommands are the xref commands.
func xrefCommands() []Command {
	return []Command{
		{
			ID: "xref.list", Title: "List xrefs to here",
			Bindings: []Binding{{Keys: []string{"g x"}, Short: "List xrefs to here", Title: "List xrefs to the string, import, address or bytes under the cursor (the Xrefs view)"}},
			Run:      (*App).cmdXrefList,
		},
		{
			ID: "xref.open", Title: "Open referencing function",
			Bindings: []Binding{{Keys: []string{"g r"}, Short: "Open the xref's function", Title: "Open the function holding the xref under the cursor (the Xrefs view, the Inspector)"}},
			Run:      (*App).cmdXrefOpen, Jump: true,
		},
	}
}
