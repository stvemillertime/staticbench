package tui

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/cases"
	"staticbench/internal/code/region"
	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/derive/brute"
	"staticbench/internal/derive/carve"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/hex"
	"staticbench/internal/tui/views/pivot"
	"staticbench/internal/tui/views/structure"
)

// Carving in the shell.
//
// The carve job runs after the structure parse of every sample and every
// derived buffer: carve.Scan finds the embedded files, the overlay and
// the resources; each whole file is hashed and looked up in the corpus
// index; each encrypted ZIP is tried against the password list; and the
// whole-file XOR scan (g Z's) runs too, so its carving candidates are
// there without being asked for, and after it the scan for XOR-encoded
// addresses (xorc2.go). Nothing is decoded but the smallest
// member of an encrypted archive (to test a password), and nothing is
// run or written.
//
// The Structure view lists what was found as a "carved" branch: offset,
// size, type and the corpus lookup, an archive's members under it, the
// XOR candidates among them. X on a row opens it as a derived buffer;
// g K (or a double-click on a payload row of the hex view's Map strip)
// does the same for the object under the hex cursor, which is the
// payload hand-off; ] e and [ e step through the objects. g E expands a
// ZIP archive into child buffers, and g P sets the password of one the
// list did not open.

const (
	// carveHashMax is how many bytes of carved files are hashed for the
	// corpus lookup when a sample opens, and carveLookups how many are
	// looked up.
	carveHashMax = 64 << 20
	carveLookups = 32
	// carveXorMax: buffers up to this size get the whole-file XOR scan
	// from the carve job; a larger one waits for g Z.
	carveXorMax = 64 << 20
	// carvePwLimit caps what testing a password may extract, and
	// carvePwArchives how many archives the list is tried on.
	carvePwLimit    = 32 << 20
	carvePwArchives = 16
	// carveMembers is how many members an archive's row lists.
	carveMembers = 256
	// An expand opens the first expandOpen members as tabs and records up
	// to expandMax (or expandBytes of output) as derived buffers.
	expandOpen  = 8
	expandMax   = 64
	expandBytes = 256 << 20
)

// carveDeps is what the carve job needs from the App.
type carveDeps struct {
	lookup    sampleLookup
	passwords [][]byte
}

func (a *App) carveDeps() carveDeps {
	d := carveDeps{passwords: slices.Clone(a.passwords)}
	d.lookup, _ = a.pivotDB.(sampleLookup)
	return d
}

// carveNote is what the job learned about one object beyond its span.
type carveNote struct {
	id     evidence.BufferID
	hashed bool
	corpus string // "in the corpus", "not in the corpus", or "" (not looked up)
}

// carveRow says what a carved row of the Structure view stands for: an
// object, a member of an object's archive, an XOR candidate, or (from
// the Map strip only) a payload region.
type carveRow struct {
	obj, member, hit int // -1: not this
	off, n           int64
	region           bool
}

// carveState is a tab's carved objects.
type carveState struct {
	res   *carve.Result
	done  bool
	notes []carveNote // one per object
	// pw holds the password that opens each encrypted archive, by the
	// archive's offset: from the list, or typed (g P).
	pw   map[int64][]byte
	rows []carveRow // the Structure rows; a row's Ref is its index + 1
}

// carvePending is what waits for a password: the row to open or the
// archive to expand once one is accepted.
type carvePending struct {
	tab    evidence.BufferID
	obj    int
	member int // -1: no member
	expand bool
}

type carveMsg struct {
	ID    evidence.BufferID
	res   *carve.Result
	notes []carveNote
	pw    map[int64][]byte
	hits  []brute.Hit
	xor   bool // the XOR scan ran
	// c2 are the XOR-encoded addresses (xorc2.go).
	c2 []brute.C2Hit
	// xa is how that scan ended and xaTook how long it took, for the
	// ledger.
	xa     triage.XorFacts
	xaTook time.Duration
	err    error
}

type carvePwMsg struct {
	parent evidence.BufferID
	off    int64
	pw     []byte
	ok     bool
}

// expandChild is one member an expand made.
type expandChild struct {
	node    derive.Node
	buf     *evidence.Buffer // nil: recorded, not opened
	kase    *cases.Case
	caseErr error
	corpus  string
}

type expandMsg struct {
	parent   evidence.BufferID
	off      int64
	children []expandChild
	failed   int
	firstErr error
	stopped  bool // the output cap or the member cap ended it early
	total    int
}

// --- the job ---

// startCarve carves the sample as its own job, started by the structure
// job once the parse is known.
func startCarve(ctx context.Context, b *bus.Bus, id evidence.BufferID, data []byte, file *obj.File, d carveDeps) {
	b.Go(ctx, "carve", func(jctx context.Context, publish func(tea.Msg)) error {
		sctx, cancel := deadline.Sample(jctx, 0) // What was found by then
		defer cancel()
		m := runCarve(sctx, id, data, file, d)
		if err := jctx.Err(); err != nil {
			return err
		}
		publish(m)
		return nil
	})
}

func runCarve(ctx context.Context, id evidence.BufferID, data []byte, file *obj.File, d carveDeps) carveMsg {
	m := carveMsg{ID: id}
	m.err = buffer.Guard(func() {
		m.res = carve.Scan(ctx, data, file)
		m.notes = make([]carveNote, len(m.res.Objects))
		var hashed int64
		archives := 0
		for i := range m.res.Objects {
			if ctx.Err() != nil { // the tab closed (ADR 0001): between objects
				return
			}
			o := &m.res.Objects[i]
			if o.File() && !o.Self && hashed+o.Length <= carveHashMax {
				m.notes[i].id, m.notes[i].hashed = sha256.Sum256(data[o.Offset:o.End()]), true
				hashed += o.Length
			}
			if o.Zip != nil && o.Zip.Encrypted() && archives < carvePwArchives && len(d.passwords) > 0 {
				archives++
				if pw, ok := o.Zip.FindPassword(data[o.Offset:o.End()], d.passwords, carvePwLimit); ok {
					if m.pw == nil {
						m.pw = map[int64][]byte{}
					}
					m.pw[o.Offset] = pw
				}
			}
		}
		if len(data) <= carveXorMax && ctx.Err() == nil {
			if hits, err := brute.Scan(ctx, data); err == nil {
				m.hits, m.xor = hits, true
			}
		}
	})
	switch {
	case m.err != nil:
		m.xa = triage.XorFacts{Done: true, Err: m.err}
	case ctx.Err() == nil:
		start := time.Now()
		m.c2, m.xa = triage.ScanXorFacts(ctx, data)
		m.xaTook = time.Since(start)
	}
	if m.err != nil || d.lookup == nil {
		return m
	}
	looked := 0
	for i := range m.notes {
		if ctx.Err() != nil {
			break
		}
		if m.notes[i].hashed && looked < carveLookups {
			m.notes[i].corpus = corpusNote(d.lookup, m.notes[i].id)
			looked++
		}
	}
	return m
}

func (a *App) applyCarve(m carveMsg) {
	t := a.tabOf(m.ID)
	if t == nil {
		return
	}
	t.cv.done = true
	t.xa.hits, t.xa.facts = m.c2, m.xa
	t.led.took(triage.StepXor, m.xaTook)
	defer a.startHidden(t) // it waited for the encoded addresses (xorc2.go)
	if m.err != nil || m.res == nil {
		return
	}
	t.cv.res, t.cv.notes = m.res, m.notes
	for off, pw := range m.pw {
		t.setCarvePassword(off, pw)
	}
	if m.xor && !t.xs.scanned {
		t.xs.scanned, t.xs.hits = true, m.hits
		if a.xor != nil && a.xor.scan && a.xor.running && a.xor.parent == t.buf.ID && t == a.sampleTab {
			t.xs.scanning = false
			a.showXorHits(t) // g Z was waiting for the same scan
		}
	}
	a.refreshCarved(t)
	if t == a.sampleTab && a.status == "" {
		if n := t.carvedCount(); n > 0 {
			a.status = "carved: " + plural(n, "object") + " (the Structures view lists them; ] e steps through them)"
		}
	}
}

func (t *sampleTab) setCarvePassword(off int64, pw []byte) {
	if t.cv.pw == nil {
		t.cv.pw = map[int64][]byte{}
	}
	t.cv.pw[off] = pw
}

// carvedCount is how many carved objects and XOR candidates t has.
func (t *sampleTab) carvedCount() int {
	n := len(t.xs.hits)
	if t.cv.res != nil {
		n += len(t.cv.res.Objects)
	}
	return n
}

// --- the Structure rows ---

// refreshCarved rebuilds t's carved branch from its objects, passwords
// and XOR candidates and hands it to the Structure view.
func (a *App) refreshCarved(t *sampleTab) {
	if t.structView == nil {
		return
	}
	t.cv.rows = t.cv.rows[:0]
	ref := func(r carveRow) int {
		t.cv.rows = append(t.cv.rows, r)
		return len(t.cv.rows)
	}
	var kids []*structure.Node
	if t.cv.res != nil {
		for i := range t.cv.res.Objects {
			o := &t.cv.res.Objects[i]
			n := &structure.Node{Label: o.Name(), Off: o.Offset, Len: o.Length,
				Ref: ref(carveRow{obj: i, member: -1, hit: -1, off: o.Offset, n: o.Length})}
			// The offset and the size are the group's two columns; what
			// else there is to say follows them.
			n.Cells = []string{fmt.Sprintf("%#x", o.Offset), humanSize(o.Length)}
			if o.Self {
				n.Label += " (this file)"
				n.Cells[0] = ""
			}
			var more []string
			if o.Detail != "" {
				more = append(more, o.Detail)
			}
			if o.Cut {
				more = append(more, "cut short")
			}
			if o.Zip != nil {
				pw, unlocked := t.cv.pw[o.Offset]
				switch {
				case !o.Zip.Encrypted():
				case unlocked:
					more = append(more, "password "+derive.Quote(pw))
				default:
					more = append(more, "no password yet (g P)")
				}
				n.Right = []bool{true, false, true, false} // the members: packed → size scheme
				listed := 0
				for k := range o.Zip.Entries {
					e := &o.Zip.Entries[k]
					if e.Dir {
						continue
					}
					if listed == carveMembers {
						n.Children = append(n.Children, &structure.Node{Label: fmt.Sprintf("… %d more members (g E expands the archive)", o.Zip.Files()-listed)})
						break
					}
					listed++
					off := o.Offset + e.Header
					span := min(30+int64(len(e.Name))+max(e.Packed, 0), o.End()-off)
					size := "?"
					if e.Size >= 0 {
						size = humanSize(e.Size)
					}
					n.Children = append(n.Children, &structure.Node{
						Label: memberName(e.Text()), Cells: []string{humanSize(e.Packed), "→", size, e.Scheme()},
						Off: off, Len: max(span, 1), Ref: ref(carveRow{obj: i, member: k, hit: -1, off: off, n: max(span, 1)}),
					})
				}
				n.Open = listed <= 16
			}
			if i < len(t.cv.notes) && t.cv.notes[i].hashed {
				note := t.cv.notes[i]
				more = append(more, pivot.ShortHash(note.id))
				n.Note, n.Hot = note.corpus, strings.HasPrefix(note.corpus, "in the corpus")
			}
			n.Detail = strings.Join(more, " · ")
			kids = append(kids, n)
		}
	}
	for i := range t.xs.hits {
		h := &t.xs.hits[i]
		label := "XOR-encoded PE"
		if h.Kind == brute.KindStub {
			label = "XOR-encoded DOS stub message"
		}
		kids = append(kids, &structure.Node{Label: label, Cells: []string{fmt.Sprintf("%#x", h.Offset), humanSize(h.Length)}, Detail: "key " + keyHex(h.Key),
			Off: h.Offset, Len: h.Length, Ref: ref(carveRow{obj: -1, member: -1, hit: i, off: h.Offset, n: h.Length})})
	}
	if len(kids) == 0 {
		t.structView.SetCarved(nil)
		return
	}
	slices.SortStableFunc(kids, func(x, y *structure.Node) int { return cmp.Compare(x.Off, y.Off) })
	head := &structure.Node{Label: fmt.Sprintf("carved (%d)", len(kids)), Detail: "not indexed · X opens one as a derived buffer", Open: true, Children: kids,
		Heads: []string{structure.HeadOffset, structure.HeadSize}, Right: []bool{true, true}}
	if t.cv.res != nil && t.cv.res.Capped {
		head.Detail += fmt.Sprintf(" · stopped at %d", carve.MaxObjects)
	}
	if t.cv.res != nil && t.cv.res.Stopped {
		head.Detail += " · stopped at the sample deadline"
	}
	t.structView.SetCarved(head)
}

// memberName is an archive member's name on one line.
func memberName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '·'
		}
		return r
	}, strings.ToValidUTF8(s, "·"))
	if r := []rune(s); len(r) > 80 {
		s = "…" + string(r[len(r)-79:])
	}
	return cmp.Or(s, "(no name)")
}

// --- what is under the cursor ---

// carvedTarget is the carved row a command acts on: the Structure row
// under the cursor or pointer; in another view the smallest carved
// object or XOR candidate that holds the cursor's offset (or, with
// HasOffset, the first that starts in or holds [Offset, Offset+Length));
// failing those, the payload region of the Map strip there.
func (a *App) carvedTarget(args Args) (carveRow, bool) {
	t := a.sampleTab
	if t == nil || t.buf == nil {
		return carveRow{}, false
	}
	p := a.panels[a.target(args)]
	if p != nil && !args.HasOffset {
		if sv, ok := p.view().(*structure.View); ok {
			var ref int
			var hit bool
			if args.Point {
				ref, hit = sv.CarvedAt(views.Point{X: args.X, Y: args.Y})
			} else {
				ref, hit = sv.CursorCarved()
			}
			if !hit || ref > len(t.cv.rows) {
				return carveRow{}, false
			}
			return t.cv.rows[ref-1], true
		}
	}
	var lo, hi int64
	switch {
	case args.HasOffset:
		lo, hi = args.Offset, args.Offset+max(args.Length, 1)
	case p != nil:
		loc, ok := p.view().(views.Locator)
		if !ok {
			return carveRow{}, false
		}
		off, _, ok := loc.CursorSpan()
		if !ok {
			return carveRow{}, false
		}
		lo, hi = off, off+1
	default:
		return carveRow{}, false
	}
	return t.carvedIn(lo, hi)
}

// carvedIn is the smallest carved thing that holds lo or starts inside
// [lo, hi): an object, an XOR candidate, or a payload region.
func (t *sampleTab) carvedIn(lo, hi int64) (carveRow, bool) {
	best := carveRow{obj: -1, member: -1, hit: -1}
	found := false
	take := func(r carveRow) {
		if (r.off <= lo && lo < r.off+r.n || lo <= r.off && r.off < hi) && (!found || r.n < best.n) {
			best, found = r, true
		}
	}
	if t.cv.res != nil {
		for i := range t.cv.res.Objects {
			o := &t.cv.res.Objects[i]
			if !o.Self {
				take(carveRow{obj: i, member: -1, hit: -1, off: o.Offset, n: o.Length})
			}
		}
	}
	for i := range t.xs.hits {
		take(carveRow{obj: -1, member: -1, hit: i, off: t.xs.hits[i].Offset, n: t.xs.hits[i].Length})
	}
	if !found && t.det.regions != nil {
		for _, r := range t.det.regions.Regions {
			if r.Class == region.Payload {
				take(carveRow{obj: -1, member: -1, hit: -1, off: r.Off, n: r.Len(), region: true})
			}
		}
	}
	return best, found
}

// carveRecipe is the recipe that opens row r as a derived buffer, or why
// there is none; locked says the reason is a missing password.
func (t *sampleTab) carveRecipe(r carveRow) (recipe, why string, locked bool) {
	switch {
	case r.hit >= 0 && r.hit < len(t.xs.hits):
		return t.xs.hits[r.hit].Recipe(), "", false
	case r.region:
		return derive.SliceRecipe(r.off, r.n), "", false
	case t.cv.res == nil || r.obj < 0 || r.obj >= len(t.cv.res.Objects):
		return "", "that row is gone: the carver ran again", false
	}
	o := &t.cv.res.Objects[r.obj]
	if r.member >= 0 {
		if o.Zip == nil || r.member >= len(o.Zip.Entries) {
			return "", "no such member", false
		}
		var pw []byte
		if o.Zip.Entries[r.member].Encrypted {
			p, ok := t.cv.pw[o.Offset]
			if !ok {
				return "", "the archive needs a password: g P sets one", true
			}
			pw = p
			if pw == nil {
				pw = []byte{}
			}
		}
		return o.MemberRecipe(r.member, pw), "", false
	}
	if o.Self {
		return "", "this archive is the open file: X on a member opens it, g E expands the archive", false
	}
	return o.Recipe(), "", false
}

// carveLabel names row r for the status line.
func (t *sampleTab) carveLabel(r carveRow) string {
	switch {
	case r.hit >= 0:
		return fmt.Sprintf("XOR-encoded PE @%#x", r.off)
	case r.region:
		return fmt.Sprintf("payload region @%#x", r.off)
	case t.cv.res == nil || r.obj < 0 || r.obj >= len(t.cv.res.Objects):
		return "carved object"
	}
	o := &t.cv.res.Objects[r.obj]
	if r.member >= 0 && o.Zip != nil && r.member < len(o.Zip.Entries) {
		return "member " + memberName(o.Zip.Entries[r.member].Text())
	}
	return fmt.Sprintf("%s @%#x", o.Name(), o.Offset)
}

// --- opening ---

// openCarved opens row r of t as a derived buffer. A member of an
// archive with no password yet asks for one first.
func (a *App) openCarved(t *sampleTab, r carveRow) tea.Cmd {
	recipe, why, locked := t.carveRecipe(r)
	if locked {
		a.pending = &carvePending{tab: t.buf.ID, obj: r.obj, member: r.member}
		a.openPalette(":password ")
		a.status = "the archive is encrypted and no password of the list opens it: type one"
		return nil
	}
	if recipe == "" {
		a.status = why
		return nil
	}
	return a.deriveRecipe(t, recipe, "", false)
}

// cmdCarveOpen is carve.open (g K): the carved object, XOR candidate or
// payload region under the cursor as a derived buffer.
func (a *App) cmdCarveOpen(args Args) tea.Cmd {
	if ok, why := canCarveOpen(a, args); !ok {
		a.status = why
		return nil
	}
	r, _ := a.carvedTarget(args)
	return a.openCarved(a.sampleTab, r)
}

func canCarveOpen(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	}
	r, ok := a.carvedTarget(args)
	if !ok {
		if !a.cv.done {
			return false, "the carver is still running"
		}
		if a.carvedCount() == 0 {
			return false, "nothing was carved from this file"
		}
		return false, "no carved object here (] e goes to the next one; the Structures view lists them)"
	}
	if _, why, locked := a.carveRecipe(r); why != "" && !locked {
		return false, why
	}
	return true, ""
}

// canCarvedRow is derive.open's check when the target is a carved row of
// the Structure view; ok is false when it is not one.
func canCarvedRow(a *App, args Args) (can bool, why string, ok bool) {
	if a.sampleTab == nil || a.buf == nil || args.HasOffset {
		return false, "", false
	}
	p := a.panels[a.target(args)]
	if p == nil {
		return false, "", false
	}
	if _, isStruct := p.view().(*structure.View); !isStruct {
		return false, "", false
	}
	r, hit := a.carvedTarget(args)
	if !hit {
		return false, "", false
	}
	if _, why, locked := a.carveRecipe(r); why != "" && !locked {
		return false, why, true
	}
	return true, "", true
}

// stripCarve is a double-click on the hex view's Map strip: the payload
// or carved file the row shows opens as a derived buffer.
func (a *App) stripCarve(args Args) (tea.Cmd, bool) {
	p := a.panels[a.target(args)]
	if p == nil || !args.Point {
		return nil, false
	}
	hv, ok := p.view().(*hex.View)
	if !ok {
		return nil, false
	}
	lo, hi, ok := hv.MapRowAt(views.Point{X: args.X, Y: args.Y})
	if !ok {
		return nil, false
	}
	t := a.sampleTab
	r, ok := t.carvedIn(lo, hi)
	if !ok {
		return nil, false
	}
	if !r.region && r.hit < 0 && !t.cv.res.Objects[r.obj].File() {
		return nil, false // a certificate or a data overlay: the click only goes there
	}
	a.jumpHex(r.off, 1)
	return a.openCarved(t, r), true
}

// cmdCarveStep is carve.step (] e / [ e): the hex cursor goes to the
// next or previous carved object.
func (a *App) cmdCarveStep(args Args) tea.Cmd {
	t := a.sampleTab
	if t == nil || t.buf == nil {
		a.status = noSample
		return nil
	}
	var rows []carveRow
	if t.cv.res != nil {
		for i := range t.cv.res.Objects {
			if o := &t.cv.res.Objects[i]; !o.Self {
				rows = append(rows, carveRow{obj: i, member: -1, hit: -1, off: o.Offset, n: o.Length})
			}
		}
	}
	for i := range t.xs.hits {
		rows = append(rows, carveRow{obj: -1, member: -1, hit: i, off: t.xs.hits[i].Offset, n: t.xs.hits[i].Length})
	}
	if len(rows) == 0 {
		a.status = "nothing was carved from this file"
		if !t.cv.done {
			a.status = "the carver is still running"
		}
		return nil
	}
	slices.SortStableFunc(rows, func(x, y carveRow) int { return cmp.Compare(x.off, y.off) })
	off := int64(0)
	if t.hexView != nil {
		off = int64(t.hexView.Cursor())
	}
	if loc, ok := a.panels[a.target(args)].view().(views.Locator); ok {
		if o, _, ok := loc.CursorSpan(); ok {
			off = o
		}
	}
	k := -1
	if args.Step < 0 {
		for i := len(rows) - 1; i >= 0; i-- {
			if rows[i].off < off {
				k = i
				break
			}
		}
	} else {
		k = slices.IndexFunc(rows, func(r carveRow) bool { return r.off > off })
	}
	if k < 0 {
		a.status = "carved: no more objects that way"
		return nil
	}
	a.jumpHex(rows[k].off, 1)
	a.focusHex()
	a.status = fmt.Sprintf("carved %d of %d: %s, %s (g K opens it as a derived buffer)", k+1, len(rows), t.carveLabel(rows[k]), humanSize(rows[k].n))
	return nil
}

func hasCarved(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && a.buf != nil && a.carvedCount() > 0
}

// carvedHere: the cursor is on something carve.open opens (menus).
func carvedHere(a *App, id layout.ID) bool {
	if a.sampleTab == nil || a.buf == nil {
		return false
	}
	_, ok := a.carvedTarget(Args{Panel: id})
	return ok
}

// --- archives ---

// archiveTarget is the ZIP archive a command acts on: the one of the
// carved row or the hex cursor, or the tab's only one.
func (a *App) archiveTarget(args Args) (int, bool) {
	t := a.sampleTab
	if t == nil || t.buf == nil || t.cv.res == nil {
		return 0, false
	}
	if r, ok := a.carvedTarget(args); ok && r.obj >= 0 && r.obj < len(t.cv.res.Objects) && t.cv.res.Objects[r.obj].Zip != nil {
		return r.obj, true
	}
	only := -1
	for i := range t.cv.res.Objects {
		if t.cv.res.Objects[i].Zip != nil {
			if only >= 0 {
				return 0, false
			}
			only = i
		}
	}
	return only, only >= 0
}

func archiveHere(a *App, id layout.ID) bool {
	_, ok := a.archiveTarget(Args{Panel: id})
	return ok
}

func lockedArchiveHere(a *App, id layout.ID) bool {
	i, ok := a.archiveTarget(Args{Panel: id})
	return ok && a.cv.res.Objects[i].Zip.Encrypted()
}

func canArchive(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	case !a.cv.done:
		return false, "the carver is still running"
	}
	if _, ok := a.archiveTarget(args); !ok {
		return false, "no ZIP archive here (the Structures view lists the carved archives)"
	}
	return true, ""
}

func canCarvePassword(a *App, args Args) (bool, string) {
	if a.pending != nil && args.Name != "" {
		return canSample(a, args)
	}
	if ok, why := canArchive(a, args); !ok {
		return false, why
	}
	if i, _ := a.archiveTarget(args); !a.cv.res.Objects[i].Zip.Encrypted() {
		return false, "that archive is not encrypted"
	}
	return true, ""
}

// cmdCarvePassword is carve.password (g P, ":password <text>"): with no
// text it asks for one; with one it tests it on the archive and, when it
// fits, keeps it and carries on with what was waiting for it.
func (a *App) cmdCarvePassword(args Args) tea.Cmd {
	if ok, why := canCarvePassword(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	pend := a.pending
	if pend != nil && (pend.tab != t.buf.ID || t.cv.res == nil || pend.obj >= len(t.cv.res.Objects)) {
		pend, a.pending = nil, nil
	}
	i := -1
	if pend != nil {
		i = pend.obj
	} else if k, ok := a.archiveTarget(args); ok {
		i = k
	}
	if i < 0 {
		a.status = "no ZIP archive here (the Structures view lists the carved archives)"
		return nil
	}
	if args.Name == "" {
		if pend == nil {
			a.pending = &carvePending{tab: t.buf.ID, obj: i, member: -1}
		}
		a.openPalette(":password ")
		return nil
	}
	o := t.cv.res.Objects[i]
	parent, pw := t.buf, []byte(args.Name)
	a.status = fmt.Sprintf("trying the password on the %s @%#x…", o.Name(), o.Offset)
	return tabCmd(ctxOf(t), "carve", func(context.Context) tea.Msg {
		m := carvePwMsg{parent: parent.ID, off: o.Offset, pw: pw}
		_ = buffer.Guard(func() { m.ok = o.Zip.Accepts(parent.Data[o.Offset:o.End()], pw, carvePwLimit) })
		return m
	}, nil)
}

func (a *App) applyCarvePassword(m carvePwMsg) tea.Cmd {
	t := a.tabWith(m.parent)
	if t == nil {
		return nil
	}
	if !m.ok {
		a.status = fmt.Sprintf("wrong password for the archive @%#x (g P tries another)", m.off)
		return nil
	}
	t.setCarvePassword(m.off, m.pw)
	if !slices.ContainsFunc(a.passwords, func(p []byte) bool { return string(p) == string(m.pw) }) {
		a.passwords = append(a.passwords, m.pw) // later archives of this session try it too
	}
	a.refreshCarved(t)
	a.status = fmt.Sprintf("password accepted for the archive @%#x", m.off)
	pend := a.pending
	a.pending = nil
	if pend == nil || pend.tab != m.parent || t != a.sampleTab || t.cv.res == nil || pend.obj >= len(t.cv.res.Objects) ||
		t.cv.res.Objects[pend.obj].Offset != m.off {
		return nil
	}
	switch {
	case pend.expand:
		return a.expandArchive(t, pend.obj)
	case pend.member >= 0:
		o := &t.cv.res.Objects[pend.obj]
		return a.openCarved(t, carveRow{obj: pend.obj, member: pend.member, hit: -1, off: o.Offset, n: o.Length})
	}
	return nil
}

// passwordItems resolves the palette's ":password <text>".
func (a *App) passwordItems(rest string) []paletteItem {
	if a.buf == nil {
		return []paletteItem{hintItem("password: " + noSample)}
	}
	if rest == "" {
		return []paletteItem{hintItem("password <text>: the password of the encrypted archive under the cursor")}
	}
	title := "Try the password " + derive.Quote([]byte(rest)) + " on the archive"
	return []paletteItem{{PaletteEntry: PaletteEntry{Command: "carve.password", Title: title, Args: Args{Name: rest}}, runnable: true}}
}

// cmdCarveExpand is carve.expand (g E): every member of the ZIP archive
// as a child buffer.
func (a *App) cmdCarveExpand(args Args) tea.Cmd {
	if ok, why := canArchive(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	i, _ := a.archiveTarget(args)
	o := &t.cv.res.Objects[i]
	if _, ok := t.cv.pw[o.Offset]; o.Zip.Encrypted() && !ok {
		a.pending = &carvePending{tab: t.buf.ID, obj: i, member: -1, expand: true}
		a.openPalette(":password ")
		a.status = "the archive is encrypted and no password of the list opens it: type one"
		return nil
	}
	return a.expandArchive(t, i)
}

// expandArchive makes each member of t's archive object i a derived
// buffer in a tea.Cmd: the first expandOpen open in tabs and are
// scanned, the rest are recorded under the parent and open on Enter.
func (a *App) expandArchive(t *sampleTab, i int) tea.Cmd {
	o := t.cv.res.Objects[i]
	if a.expanding[t.buf.ID] {
		a.status = "already expanding an archive of this sample"
		return nil
	}
	var recipes []string
	for k := range o.Zip.Entries {
		if o.Zip.Entries[k].Dir {
			continue
		}
		recipe, _, _ := t.carveRecipe(carveRow{obj: i, member: k, hit: -1})
		if recipe != "" {
			recipes = append(recipes, recipe)
		}
	}
	if len(recipes) == 0 {
		a.status = "the archive has no members to open"
		return nil
	}
	a.expanding[t.buf.ID] = true
	parent, store, kases, now := t.buf, a.derived, a.cases, a.now()
	lookup, _ := a.pivotDB.(sampleLookup)
	a.status = fmt.Sprintf("expanding the %s @%#x: %s…", o.Name(), o.Offset, plural(len(recipes), "member"))
	return tabCmd(ctxOf(t), "expand archive", func(ctx context.Context) tea.Msg {
		m := expandMsg{parent: parent.ID, off: o.Offset, total: len(recipes)}
		var bytesOut int64
		for k, recipe := range recipes {
			if k >= expandMax || bytesOut >= expandBytes {
				m.stopped = true
				break
			}
			if err := ctx.Err(); err != nil { // the sample's deadline
				m.stopped, m.failed = true, m.failed+len(recipes)-k
				m.firstErr = cmp.Or(m.firstErr, deadline.Name(err))
				break
			}
			b, err := derive.Run(ctx, parent, recipe)
			if err != nil {
				m.failed++
				if m.firstErr == nil {
					m.firstErr = deadline.Name(err)
				}
				continue
			}
			bytesOut += b.Size
			c := expandChild{node: derive.NodeOf(b, now)}
			if store != nil {
				_, _ = store.Add(c.node) // a sidecar that cannot be written only costs the list next session
			}
			if len(m.children)-countRecorded(m.children) < expandOpen {
				c.buf = b
				c.kase, c.caseErr = loadCase(kases, b.ID)
				if lookup != nil && derive.Complete(b.Format) {
					c.corpus = corpusNote(lookup, b.ID)
				}
			}
			m.children = append(m.children, c)
		}
		return m
	}, func(err error) tea.Msg {
		return expandMsg{parent: parent.ID, off: o.Offset, total: len(recipes), failed: len(recipes), firstErr: err}
	})
}

// countRecorded counts the children that were recorded but not opened.
func countRecorded(cs []expandChild) int {
	n := 0
	for i := range cs {
		if cs[i].buf == nil {
			n++
		}
	}
	return n
}

func (a *App) applyExpand(m expandMsg) tea.Cmd {
	delete(a.expanding, m.parent)
	parent := a.tabWith(m.parent)
	if parent == nil {
		a.status = "expand: the parent sample was closed"
		return nil
	}
	home := slices.Index(a.samples, parent)
	opened, listed := 0, 0
	for i := range m.children {
		c := &m.children[i]
		parent.addKnown(c.node)
		if c.buf == nil || a.tabHolding(c.buf.ID) >= 0 {
			listed++
			continue
		}
		a.addDerivedTab(parent, c.buf, c.kase, c.caseErr, c.corpus, false)
		opened++
	}
	if home >= 0 && a.cur != home {
		a.switchTab(home) // the analyst stays on the archive; gt goes to the children
	}
	var parts []string
	if opened > 0 {
		parts = append(parts, fmt.Sprintf("%d opened and scanned (gt goes to them)", opened))
	}
	if listed > 0 {
		parts = append(parts, fmt.Sprintf("%d listed in Evidence (enter opens one)", listed))
	}
	if m.failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed (%v)", m.failed, m.firstErr))
	}
	if m.stopped {
		parts = append(parts, fmt.Sprintf("stopped at %d members or %s", expandMax, humanSize(expandBytes)))
	}
	a.status = fmt.Sprintf("expanded the archive @%#x: %s: %s", m.off, plural(m.total, "member"), strings.Join(parts, ", "))
	return nil
}

func carveCommands() []Command {
	return []Command{
		{
			ID: "carve.open", Title: "Carve the object here",
			Bindings: []Binding{{Keys: []string{"g K"}, Short: "Carve the object here", Title: "Carve: open the embedded file, payload or XOR candidate under the cursor as a derived buffer"}},
			Run:      (*App).cmdCarveOpen,
		},
		{
			ID: "carve.step", Title: "Carved object",
			Bindings: []Binding{
				{Keys: []string{"] e"}, Args: Args{Step: 1}, Title: "Next carved object: the next embedded file, archive, certificate or XOR candidate"},
				{Keys: []string{"[ e"}, Args: Args{Step: -1}, Title: "Previous carved object"},
			},
			Run: (*App).cmdCarveStep, Keep: true,
		},
		{
			ID: "carve.expand", Title: "Expand archive",
			Bindings: []Binding{{Keys: []string{"g E"}, Short: "Expand archive", Title: "Carve: expand the ZIP archive here into child buffers (each member a derived buffer)"}},
			Run:      (*App).cmdCarveExpand,
		},
		{
			ID: "carve.password", Title: "Set archive password…",
			Bindings: []Binding{{Keys: []string{"g P"}, Short: "Archive password…", Title: "Carve: set the password of the encrypted archive here… (:password <text>)"}},
			Run:      (*App).cmdCarvePassword,
		},
	}
}
