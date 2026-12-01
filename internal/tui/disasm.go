package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/addr"
	"staticbench/internal/buffer"
	"staticbench/internal/code"
	"staticbench/internal/code/descent"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/dis"
)

// Linear disassembly: g d, "Disassemble selection" in the bytes and Structure
// menus, or the palette, decodes the bytes under the target view's cursor
// (the hex selection, a Structure section, the instruction under the Dis
// cursor onward) into the center Dis tab, which is added on first use.
// The decoder and address space come from the native parse through the
// disasm registry, so x86, x64 and ARM64 take the same path. Decoding is
// a bus job: it copies the range out of the mapping under buffer.Guard and
// sweeps the copy; the view only draws the listing.
//
// g b, a click on a branch target, or "Follow branch target" moves the
// cursor to the target when the listing holds it, and otherwise decodes a
// new window at the target.

// disWindow is how much is decoded from a lone cursor (no selection):
// up to the end of its section, at most this many bytes.
const disWindow = 4096

// disMsg carries a listing for buffer ID. Seq drops results that a newer
// request overtook.
type disMsg struct {
	ID      evidence.BufferID
	Seq     int
	Listing *disasm.Listing
	Where   string
	Cur     int64 // the file offset to put the cursor on
	Err     error
}

// disState is a tab's Dis view and its last request.
type disState struct {
	view *dis.View
	seq  int

	// The function view (functions.go): the location asked for, whether
	// its result has landed, and the descent results by function, with
	// graphs for a tab with no function map.
	want   disLoc
	landed bool
	cached map[cacheKey]*descent.Result
	graphs map[int]*code.Graphs
}

// showDis makes the tab's Dis view the center panel's active one.
func (a *App) showDis(t *sampleTab) *dis.View {
	v := t.disView()
	if p := t.panels[PanelCenter]; p != nil {
		p.show(v)
	}
	return v
}

// disView is t's Dis view, made on first use (newTab makes it).
func (t *sampleTab) disView() *dis.View {
	if t.dis.view == nil {
		t.dis.view = dis.New()
		t.dis.view.SetAnnotator(t.annotate)
	}
	return t.dis.view
}

// cmdDisasm is dis.range: disassemble the target view's span.
func (a *App) cmdDisasm(args Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "open a file to disassemble"
		return nil
	}
	if t.file == nil && t.der.rawArch == "" {
		a.status = "no architecture: there is no native parse (" + t.structView.Where() + "); A reads the bytes as x86, x86-64 or ARM64"
		if !t.structView.Ready() {
			a.status = "still parsing; try again in a moment"
		}
		return nil
	}
	off, n, ok := int64(t.hexView.Cursor()), int64(1), false
	if loc, isLoc := a.panels[a.target(args)].view().(views.Locator); isLoc {
		if args.Point {
			off, n, ok = loc.SpanAt(views.Point{X: args.X, Y: args.Y})
		} else {
			off, n, ok = loc.CursorSpan()
		}
		if _, fromDis := loc.(*dis.View); fromDis && ok {
			n = 1 // from the instruction under the cursor onward
		}
	}
	if !ok {
		off, n = int64(t.hexView.Cursor()), 1
	}
	return a.disasmAt(t, off, n, "")
}

// disasmAt decodes [off, off+n) of t, or a window from off when n <= 1,
// into the Dis view. where labels the range ("" = the section's name).
func (a *App) disasmAt(t *sampleTab, off, n int64, where string) tea.Cmd {
	size := int64(len(t.buf.Data))
	if off < 0 || off >= size {
		a.status = fmt.Sprintf("offset %#x is past the end of the file", off)
		return nil
	}
	sec, inSec := sectionAt(t.file, off)
	if where == "" {
		where = "@" + fmt.Sprintf("%#x", off)
		if inSec {
			where = sec.Name
		}
	}
	if n <= 1 {
		n = min(disWindow, size-off)
		if inSec {
			n = min(n, sec.Offset+sec.Size-off)
		}
	}
	n = min(n, size-off)
	capped := n > disasm.MaxRange
	n = min(n, disasm.MaxRange)
	d, sp, err := t.decoderAt(off)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	t.dis.seq++
	seq := t.dis.seq
	t.dis.want, t.dis.landed = disLoc{}, true // a linear listing is not a function location
	v := a.showDis(t)
	v.SetPending(fmt.Sprintf("decoding %s @%#x+%#x…", d.Arch(), off, n))
	a.focus = PanelCenter
	a.status = fmt.Sprintf("disassembling %s @%#x+%#x", d.Arch(), off, n)
	if capped {
		a.status += fmt.Sprintf(" (first %d KiB)", disasm.MaxRange>>10)
	}
	job := disasmJob(t.buf.ID, t.buf.Data, d, sp, off, n, where, seq)
	if a.bus != nil {
		a.bus.Go(ctxOf(t), "disasm", func(jctx context.Context, publish func(tea.Msg)) error {
			if m := job(); jctx.Err() == nil {
				publish(m)
			}
			return jctx.Err()
		})
		return nil
	}
	return func() tea.Msg { return job() } // no bus (tests): a Bubble Tea command, still off the UI goroutine
}

// disasmJob copies the range out of the mapping and sweeps it.
func disasmJob(id evidence.BufferID, data []byte, d disasm.Decoder, sp *addr.Space, off, n int64, where string, seq int) func() disMsg {
	return func() disMsg {
		chunk := make([]byte, n)
		if err := buffer.Guard(func() { copy(chunk, data[off:off+n]) }); err != nil {
			return disMsg{ID: id, Seq: seq, Err: err}
		}
		l := disasm.Sweep(d, chunk, off, sp, 0)
		return disMsg{ID: id, Seq: seq, Listing: &l, Where: where, Cur: off}
	}
}

// applyDis installs a listing in its tab's Dis view.
func (a *App) applyDis(m disMsg) {
	t := a.tabOf(m.ID)
	if t == nil || t.dis.view == nil || m.Seq != t.dis.seq {
		return
	}
	if m.Err != nil {
		t.dis.view.SetError("not disassembled: " + m.Err.Error())
		return
	}
	t.dis.view.SetListing(m.Listing, m.Where, m.Cur)
	if t == a.sampleTab {
		msg := fmt.Sprintf("%s: %d instructions", m.Listing.Arch, len(m.Listing.Lines))
		if m.Listing.Truncated {
			msg += fmt.Sprintf(" (stopped at %d)", disasm.MaxLines)
		}
		a.status = msg
	}
}

// cmdDisFollow is dis.follow: go to the branch target under the cursor
// (or the pointer).
func (a *App) cmdDisFollow(args Args) tea.Cmd {
	v, ok := viewOf[*dis.View](a, args)
	if !ok {
		return nil
	}
	var p *views.Point
	if args.Point {
		p = &views.Point{X: args.X, Y: args.Y}
	}
	target, ok := v.Target(p)
	if !ok {
		a.status = "no branch target under the cursor"
		return nil
	}
	if v.Function() != nil {
		return a.followInFunction(v, target)
	}
	if v.Seek(target) {
		a.status = fmt.Sprintf("→ %#x", target)
		return nil
	}
	t := a.sampleTab
	_, sp, err := t.decoderAt(v.Listing().Off)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	off, st := sp.Resolve(target)
	if st != addr.InFile {
		a.status = fmt.Sprintf("target %#x is %s", target, st)
		return nil
	}
	return a.disasmAt(t, off, 1, "")
}

// sectionAt is the section holding off, in a fat binary's slice too.
func sectionAt(f *obj.File, off int64) (obj.Section, bool) {
	if f == nil {
		return obj.Section{}, false
	}
	if s, ok := f.SectionAt(off); ok {
		return s, true
	}
	for _, sl := range f.Slices {
		if s, ok := sl.SectionAt(off); ok {
			return s, true
		}
	}
	return obj.Section{}, false
}

// hasBranch: the Dis cursor is on a branch with a target (menu).
func hasBranch(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(*dis.View)
	if !ok {
		return false
	}
	_, ok = v.Target(nil)
	return ok
}

// canDisasm: the tab has a native parse with a registered decoder (menu).
func canDisasm(a *App, _ layout.ID) bool {
	if a.sampleTab == nil || a.file == nil {
		return false
	}
	if _, ok := disasm.For(disasm.Key(a.file.Arch, a.file.Endian)); ok {
		return true
	}
	for _, sl := range a.file.Slices {
		if _, ok := disasm.For(sl.Arch); ok {
			return true
		}
	}
	return false
}

// disCommands are the Dis tab's commands.
func disCommands() []Command {
	return []Command{
		{
			ID: "dis.range", Title: "Disassemble selection",
			Bindings: []Binding{{Keys: []string{"g d"}, Short: "Disassemble selection", Title: "Disassemble: the selection, section or bytes under the cursor (linear, Dis tab)"}},
			Run:      (*App).cmdDisasm,
		},
		{
			ID: "dis.follow", Title: "Follow branch target",
			Bindings: []Binding{{Keys: []string{"g b"}, Short: "Follow branch target", Title: "Dis: follow the branch or call target under the cursor"}},
			Run:      (*App).cmdDisFollow, Jump: true,
		},
		{
			ID: "dis.use", Title: "Dis: step through the strings the code uses",
			Bindings: []Binding{
				{Keys: []string{"] u"}, Args: Args{Step: 1}, Short: "Next string used", Title: "Dis: next instruction that uses a string"},
				{Keys: []string{"[ u"}, Args: Args{Step: -1}, Short: "Previous string used", Title: "Dis: previous instruction that uses a string"},
				{Keys: []string{"] U"}, Args: Args{Step: 1, Name: "rare"}, Short: "Next rare string used", Title: "Dis: next instruction that uses a rare string (★)"},
				{Keys: []string{"[ U"}, Args: Args{Step: -1, Name: "rare"}, Short: "Previous rare string used", Title: "Dis: previous instruction that uses a rare string (★)"},
			},
			Run: (*App).cmdDisUse, Jump: true,
		},
	}
}

// DisView is the active tab's Dis view, or nil before the first
// disassembly (benchmarks).
func (a *App) DisView() *dis.View { return a.dis.view }

// CodeModel is the current sample's function map and seeds, nil until the
// funcmap job lands (tests, benchmarks).
func (a *App) CodeModel() *code.Model {
	return a.code
}
