package tui

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/strs"
)

// hexCell is the screen cell of byte off in the center hex view at its
// current scroll (column ascii=false: the hex digits, true: the ASCII cell).
func hexCell(t *testing.T, a *App, off int, ascii bool) (x, y int) {
	t.Helper()
	r, _ := a.Layout().Rect(PanelCenter)
	h := a.Hex()
	per := 8
	if r.W-2 >= 75 {
		per = 16
	}
	row := off/per - h.TopOffset()/per
	col := off % per
	x = r.X + 1 + 9 + col*3 + col/8
	if ascii {
		x = r.X + 1 + 9 + per*3 + (per-1)/8 + 1 + col
	}
	return x, r.Y + a.bodyTop(PanelCenter) + 1 + row // + the hex column header
}

func strsView(a *App, id layout.ID) *strs.View {
	return a.Panel(id).view().(*strs.View)
}

func wantCursor(t *testing.T, a *App, want int) {
	t.Helper()
	if got := a.Hex().Cursor(); got != want {
		t.Errorf("cursor %#x, want %#x", got, want)
	}
}

func TestHexKeys(t *testing.T) {
	data := fixtureSample()
	a := newSampleApp(t, data, 98, 22, nil)
	press(a, "j")
	wantCursor(t, a, 8)
	press(a, "l", "l", "h")
	wantCursor(t, a, 9)
	press(a, "k", "k", "left")
	wantCursor(t, a, 0) // k at the top stays put; left then clamps at 0
	press(a, "G")
	wantCursor(t, a, len(data)-1)
	press(a, "g")
	if !strings.Contains(plain(a)[21], "g …") {
		t.Errorf("pending g not shown: %q", plain(a)[21])
	}
	press(a, "g")
	wantCursor(t, a, 0)
	// At 98×22 the breadcrumbs and the hint line take a row each: a
	// half page is 6 rows of 8 bytes, a page 12.
	press(a, "ctrl+d")
	wantCursor(t, a, 0x30)
	press(a, "ctrl+u")
	wantCursor(t, a, 0)
	press(a, "pgdown")
	wantCursor(t, a, 0x60)
	press(a, "end")
	wantCursor(t, a, len(data)-1)
	press(a, "home")
	wantCursor(t, a, 0)
	// Ctrl-E scrolls the view; the cursor is dragged along once it leaves.
	press(a, "ctrl+e")
	if a.Hex().TopOffset() != 8 {
		t.Errorf("ctrl+e: top %#x", a.Hex().TopOffset())
	}
	wantCursor(t, a, 8)
	press(a, "ctrl+y")
	if a.Hex().TopOffset() != 0 {
		t.Errorf("ctrl+y: top %#x", a.Hex().TopOffset())
	}

	// Selection: v starts it at the cursor, moves extend it, v clears it.
	press(a, "v", "l", "l")
	if lo, hi, ok := a.Hex().Selection(); !ok || lo != 8 || hi != 10 {
		t.Errorf("v l l: selection %d..%d %v", lo, hi, ok)
	}
	if s := plain(a)[21]; !strings.HasPrefix(s, " VISUAL ") || !strings.Contains(s, "sel 0x8+3") {
		t.Errorf("status %q", s)
	}
	press(a, "v")
	if a.Hex().Selecting() {
		t.Error("second v did not clear")
	}
	press(a, "shift+right", "shift+down")
	if lo, hi, ok := a.Hex().Selection(); !ok || lo != 10 || hi != 19 {
		t.Errorf("shift+right shift+down: selection %d..%d %v", lo, hi, ok)
	}

	// Copy offset copies the selection start.
	_, cmd := a.Update(keyMsg("Y"))
	if cmd == nil || a.Status() != "copied 0xa" {
		t.Errorf("Y: cmd %v status %q", cmd != nil, a.Status())
	}
}

func TestJumpTo(t *testing.T) {
	data := fixtureSample()
	a := newSampleApp(t, data, 98, 22, nil)
	// "g o" opens the palette in goto mode; so do Ctrl-G and ":".
	for _, keys := range [][]string{{"g", "o"}, {"ctrl+g"}, {":"}} {
		press(a, keys...)
		if !a.PaletteOpen() || a.palette.query != ":" {
			t.Fatalf("%v: palette %v", keys, a.palette)
		}
		press(a, "esc")
		if a.PaletteOpen() {
			t.Fatalf("%v: esc did not close", keys)
		}
	}
	press(a, "g", "o", "1", "0", "2", "4", "enter")
	wantCursor(t, a, 1024)
	if a.PaletteOpen() {
		t.Error("palette stayed open after a jump")
	}
	press(a, ":", "0", "x", "4", "1", "6", "enter")
	wantCursor(t, a, 0x416)
	// Not an offset or a typed target: the palette stays open with a hint.
	press(a, ":", "z", "z", "enter")
	if !a.PaletteOpen() || !strings.Contains(a.palette.items[0].Title, "not an offset") {
		t.Errorf("bad goto: %+v", a.palette.items)
	}
	// flag: is no goto kind any more.
	press(a, "ctrl+u", ":", "f", "l", "a", "g", ":", "1")
	if it := a.palette.items[0]; it.runnable || !strings.Contains(it.Title, "not an offset or a typed target") {
		t.Errorf("flag goto: %+v", a.palette.items)
	}
	press(a, "esc", ":", "0", "x", "f", "f", "f", "f", "f", "f", "enter")
	wantCursor(t, a, 0x416)
	if !strings.Contains(a.Status(), "past the end") {
		t.Errorf("status %q", a.Status())
	}
	// Enter in hex is a no-op.
	press(a, "enter")
	wantCursor(t, a, 0x416)
}

func TestStringsKeys(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	total := sv.Rows()
	if total != 13 {
		t.Fatalf("%d strings", total)
	}
	press(a, "j", "j", "j", "enter")
	if a.Panel(PanelCenter).Active != 0 {
		t.Fatal("enter did not switch to hex")
	}
	wantCursor(t, a, 0x408)
	// An evidence jump highlights the string with its role; it does not
	// select bytes.
	a.Render()
	if a.Hex().Selecting() {
		t.Error("evidence jump selected bytes")
	}
	for off := 0x409; off < 0x408+10; off++ {
		if r, ok := a.Hex().Mark(off); !ok || r != theme.String {
			t.Errorf("byte %#x: mark %v %v, want the string role", off, r, ok)
		}
	}
	if _, ok := a.Hex().Mark(0x408 + 10); ok {
		t.Error("mark runs past the string")
	}
	press(a, "2", "s", "s") // s steps through the headings: kind, then len
	if !strings.Contains(a.Status(), "sorted by len, longest first") {
		t.Errorf("status after s s: %q", a.Status())
	}
	if off, n, _ := sv.CursorSpan(); off != 0x408 || n != 10 {
		t.Errorf("sort keeps the cursor on its string: %#x+%d", off, n)
	}
	press(a, "g", "g")
	if _, n, _ := sv.CursorSpan(); n != 27 {
		t.Errorf("length sort: first string is %d bytes", n)
	}
	press(a, "s", "]", "k")
	if sv.Rows() != 11 {
		t.Errorf("ascii only: %d rows", sv.Rows())
	}
	press(a, "]", "k")
	if sv.Rows() != 2 {
		t.Errorf("wide only: %d rows", sv.Rows())
	}
	press(a, "[", "k", "[", "k", "+")
	if sv.Rows() != 12 { // ".text" (5) is gone at len≥6
		t.Errorf("len≥6: %d rows", sv.Rows())
	}
	press(a, "_")
	if sv.Rows() != total {
		t.Errorf("len≥5 again: %d rows", sv.Rows())
	}
	press(a, "_")                                                   // wraps to the top rung
	if sv.Rows() != 0 || !strings.Contains(plain(a)[5], "len≥32") { // under the crumbs and the search row
		t.Errorf("len≥32: %d rows, %q", sv.Rows(), plain(a)[5])
	}
	press(a, "+")

	// The Evidence panel's STRINGS rows jump too, and keep focus (header,
	// then .text, .rdata, .idata, krnl32.dll, GetProcAddress).
	press(a, "ctrl+w", "h", "j", "j", "j", "j", "j", "enter")
	if a.Focus() != PanelEvidence || a.Panel(PanelCenter).Active != 0 {
		t.Errorf("focus %s, center tab %d", a.Focus(), a.Panel(PanelCenter).Active)
	}
	wantCursor(t, a, 0x416)

	// v in Evidence marks the cursor's row, and again drops the marks
	// (it was a Hex-only command there).
	press(a, "v")
	if !strings.Contains(a.Status(), "1 row marked") {
		t.Errorf("v in Evidence: %q", a.Status())
	}
	press(a, "v")
	press(a, "ctrl+w", "l", "ctrl+w", "l", "v")
	if !strings.Contains(a.Status(), "not available in Inspector") {
		t.Errorf("v in inspector: %q", a.Status())
	}
}

func TestMouseViews(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 98, 22, c)
	tick := func() { c.t = c.t.Add(time.Second) }

	press(a, "ctrl+w", "h")
	x, y := hexCell(t, a, 0x12, false)
	click(a, x, y)
	wantCursor(t, a, 0x12)
	if a.Focus() != PanelCenter {
		t.Errorf("click did not focus hex: %s", a.Focus())
	}
	tick()
	x, y = hexCell(t, a, 0x15, true)
	click(a, x, y)
	wantCursor(t, a, 0x15)

	// Drag across bytes selects; release ends the drag.
	tick()
	x0, y0 := hexCell(t, a, 0x10, false)
	x1, y1 := hexCell(t, a, 0x1c, true)
	a.Update(tea.MouseClickMsg{X: x0, Y: y0, Button: tea.MouseLeft})
	a.Update(tea.MouseMotionMsg{X: x1, Y: y1, Button: tea.MouseLeft})
	a.Update(tea.MouseReleaseMsg{X: x1, Y: y1, Button: tea.MouseLeft})
	if lo, hi, ok := a.Hex().Selection(); !ok || lo != 0x10 || hi != 0x1c {
		t.Errorf("drag: selection %#x..%#x %v", lo, hi, ok)
	}
	a.Update(tea.MouseMotionMsg{X: x0, Y: y0})
	if _, hi, _ := a.Hex().Selection(); hi != 0x1c {
		t.Error("motion after release changed the selection")
	}
	// Shift-click extends; a plain click clears.
	tick()
	sx, sy := hexCell(t, a, 0x22, false)
	a.Update(tea.MouseClickMsg{X: sx, Y: sy, Button: tea.MouseLeft, Mod: tea.ModShift})
	a.Update(tea.MouseReleaseMsg{X: sx, Y: sy, Button: tea.MouseLeft})
	if lo, hi, ok := a.Hex().Selection(); !ok || lo != 0x10 || hi != 0x22 {
		t.Errorf("shift-click: selection %#x..%#x %v", lo, hi, ok)
	}
	tick()
	click(a, sx, sy)
	if a.Hex().Selecting() {
		t.Error("plain click kept the selection")
	}

	// Clicking an address copies it.
	tick()
	r, _ := a.Layout().Rect(PanelCenter)
	a.Update(tea.MouseClickMsg{X: r.X + 3, Y: r.Y + a.bodyTop(PanelCenter) + 3, Button: tea.MouseLeft})
	if a.Status() != "copied 0x10" {
		t.Errorf("address click: %q", a.Status())
	}

	// The wheel scrolls the panel under the pointer, without focusing it.
	a.Update(tea.MouseWheelMsg{X: r.X + 5, Y: r.Y + 5, Button: tea.MouseWheelDown})
	if a.Hex().TopOffset() != 3*8 {
		t.Errorf("wheel: top %#x", a.Hex().TopOffset())
	}
	a.Update(tea.MouseWheelMsg{X: r.X + 5, Y: r.Y + 5, Button: tea.MouseWheelUp})
	if a.Hex().TopOffset() != 0 {
		t.Errorf("wheel up: top %#x", a.Hex().TopOffset())
	}

	// Scrollbar in the right border: last cell → bottom, first → top,
	// track below the thumb → page down.
	a.Render()
	right := r.X + r.W - 1
	tick()
	click(a, right, r.Y+r.H-2)
	wantCursor(t, a, len(fixtureSample())-1)
	tick()
	click(a, right, r.Y+a.bodyTop(PanelCenter))
	wantCursor(t, a, 0)
	tick()
	click(a, right, r.Y+8)
	wantCursor(t, a, 0x60)

	// Double-click a string in the Evidence list jumps hex to it.
	tick()
	er, _ := a.Layout().Rect(PanelEvidence)
	click(a, er.X+4, er.Y+2+4) // the search row, header, then the fourth string
	c.t = c.t.Add(100 * time.Millisecond)
	click(a, er.X+4, er.Y+2+4)
	wantCursor(t, a, 0x408)
	if a.Focus() != PanelEvidence {
		t.Errorf("focus after evidence double-click: %s", a.Focus())
	}
}

func TestMouseStringsChips(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 98, 22, c)
	press(a, "2")
	sv := strsView(a, PanelCenter)
	r, _ := a.Layout().Rect(PanelCenter)
	chipRow := r.Y + a.bodyTop(PanelCenter)
	line := []rune(plain(a)[chipRow])
	col := func(s string) int {
		i := strings.Index(string(line), s)
		if i < 0 {
			t.Fatalf("chip %q not in %q", s, string(line))
		}
		return len([]rune(string(line)[:i]))
	}
	lenX, kindX := col("len≥"), col("kinds:")
	// The headings are under the option row (one at this width: wrap is
	// on the search row): a click on one sorts by it, a second click reverses it,
	// and so does ctrl+w r.
	headRow := -1
	for y, l := range plain(a) {
		if strings.Contains(l, "offset▾") {
			headRow = y
		}
	}
	if headRow != chipRow+1 {
		t.Fatalf("the headings are on row %d, the options start on %d:\n%s", headRow, chipRow, strings.Join(plain(a), "\n"))
	}
	line = []rune(plain(a)[headRow])
	sortX := col(" len ") + 1
	for _, want := range []string{"len▾", "len▴"} {
		click(a, sortX, headRow)
		if !strings.Contains(plain(a)[headRow], want) {
			t.Errorf("heading click: %q lacks %q", plain(a)[headRow], want)
		}
		c.t = c.t.Add(time.Second)
	}
	if !strings.Contains(a.Status(), "sorted by len, shortest first") {
		t.Errorf("status %q", a.Status())
	}
	press(a, "ctrl+w", "r")
	if !strings.Contains(plain(a)[headRow], "len▾") {
		t.Errorf("ctrl+w r: %q", plain(a)[headRow])
	}
	if ok, why := a.Can("strs.reverse", Args{}); !ok {
		t.Errorf("the palette cannot reverse the sort: %s", why)
	}
	line = []rune(plain(a)[chipRow])
	c.t = c.t.Add(time.Second)
	click(a, kindX, chipRow)
	if sv.Rows() != 11 {
		t.Errorf("kind chip: %d rows", sv.Rows())
	}
	c.t = c.t.Add(time.Second)
	click(a, lenX, chipRow)
	if !strings.Contains(plain(a)[chipRow], "len≥6") {
		t.Errorf("len chip: %q", plain(a)[chipRow])
	}
	// The offset column copies; a double-click on a row jumps.
	c.t = c.t.Add(time.Second)
	row := headRow + 1 // below the option rows and the column headings
	click(a, r.X+2, row)
	if !strings.HasPrefix(a.Status(), "copied 0x") {
		t.Errorf("offset click: %q", a.Status())
	}
	c.t = c.t.Add(time.Second)
	click(a, r.X+20, row)
	c.t = c.t.Add(50 * time.Millisecond)
	click(a, r.X+20, row)
	if a.Panel(PanelCenter).Active != 0 {
		t.Error("double-click on a string row did not jump to hex")
	}
}

func TestPaletteMouseAndFuzzy(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := newSampleApp(t, fixtureSample(), 98, 22, c)
	// The tray button opens it.
	tray := plain(a)[20]
	bx := strings.Index(tray, a.paletteButton())
	click(a, len([]rune(tray[:bx]))+1, 20)
	if !a.PaletteOpen() || a.palette.query != "" {
		t.Fatal("tray button did not open the palette")
	}
	// A click outside closes it.
	click(a, 1, 21)
	if a.PaletteOpen() {
		t.Fatal("click outside did not close the palette")
	}
	press(a, "ctrl+p", "b", "o", "t", "t", "o", "m")
	if it := a.palette.items[0]; it.Command != "view.bottom" {
		t.Fatalf("fuzzy 'bottom' ranks %+v first", it)
	}
	pr := a.palette.rect
	click(a, pr.X+4, pr.Y+2)
	if a.PaletteOpen() {
		t.Error("clicking an entry did not close the palette")
	}
	wantCursor(t, a, len(fixtureSample())-1)
	// Arrow keys move the selection and Enter runs it; the wheel moves too.
	press(a, "ctrl+p", "t", "o", "p")
	press(a, "down", "up", "enter")
	wantCursor(t, a, 0)
	press(a, "ctrl+p")
	a.Update(tea.MouseWheelMsg{X: 50, Y: 10, Button: tea.MouseWheelDown})
	if a.palette.sel != 1 {
		t.Errorf("wheel in palette: sel %d", a.palette.sel)
	}
	press(a, "z", "z", "z", "q", "q")
	if len(a.palette.items) != 0 || !strings.Contains(ansiPlain(a), "no matching command") {
		t.Error("no-match state not shown")
	}
	press(a, "backspace", "backspace", "backspace", "backspace", "backspace")
	if a.palette.query != "" || len(a.palette.items) != len(a.Registry().Palette())+len(a.profileEntries()) {
		t.Errorf("backspace: query %q, %d items", a.palette.query, len(a.palette.items))
	}
}

func ansiPlain(a *App) string { return strings.Join(plain(a), "\n") }

func TestFuzzyScoring(t *testing.T) {
	for _, tc := range []struct {
		q, better, worse string
	}{
		{"pd", "Page down", "Copied pad"},
		{"top", "Go to top", "Strings: cycle sort option"},
		{"jump", "Jump to offset…", "Join up multiple panes"},
	} {
		b, ok1 := fuzzy(tc.q, tc.better)
		w, ok2 := fuzzy(tc.q, tc.worse)
		if !ok1 || !ok2 || b <= w {
			t.Errorf("%q: %q=%d (%v) should beat %q=%d (%v)", tc.q, tc.better, b, ok1, tc.worse, w, ok2)
		}
	}
	if _, ok := fuzzy("xyz", "Page down"); ok {
		t.Error("non-subsequence matched")
	}
	for _, s := range []string{"0x1A40", "6720", "0x1_a40"} {
		if v, err := parseOffset(s); err != nil || (v != 0x1a40 && v != 6720) {
			t.Errorf("parseOffset(%q) = %d, %v", s, v, err)
		}
	}
}

// TestHighlightStyles checks what golden frames strip: the cursor and the
// selection are drawn with their theme roles.
func TestHighlightStyles(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	tk := theme.Resolve(theme.MonoTheme())
	cur, _ := tk.SGR(theme.Cursor)
	sel, _ := tk.SGR(theme.Selection)
	if cur == "" || sel == "" || cur == sel {
		t.Fatalf("mono cursor %q selection %q", cur, sel)
	}
	// The compositor re-encodes SGR, so look at the view's own output.
	ctx := views.Context{W: 42, H: 17, Focused: true, Tokens: tk}
	if out := a.Hex().Render(ctx); !strings.Contains(out, cur+"4d") || !strings.Contains(out, cur+"M") {
		t.Error("cursor byte not highlighted in hex and ASCII")
	}
	press(a, "v", "l", "l")
	out := a.Hex().Render(ctx)
	// Bytes 0 and 1 are selected, the gaps between them too; byte 2 is the
	// cursor.
	if !strings.Contains(out, sel+"4d 5a ") || !strings.Contains(out, cur+"00") {
		t.Errorf("selection not drawn: %q", strings.Split(out, "\n")[3])
	}
}

func TestProvisionalID(t *testing.T) {
	data := fixtureSample()
	buf, closeFn := memBuffer(data)
	defer closeFn()
	real := buf.ID
	buf.ID[0] ^= 0xff // a provisional ID
	prov := buf.ID
	a, err := New(Options{WizardView: unfoldedWizard, Theme: theme.MonoTheme(), Buffer: buf, Provisional: true})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	if !strings.Contains(plain(a)[0], "hashing…") {
		t.Errorf("header %q", plain(a)[0])
	}
	a.Update(bus.DigestsMsg{DigestResult: buffer.DigestResult{ID: prov, Digests: buffer.Digests{SHA256: real}}})
	if buf.ID != real || strings.Contains(plain(a)[0], "hashing") || !strings.Contains(plain(a)[0], real.String()[:4]+"…") {
		t.Errorf("after digests: id %x header %q", buf.ID, plain(a)[0])
	}
	if _, ok := a.Digests(); !ok {
		t.Error("digests not kept")
	}
	// The store is keyed by the real sha256 once it lands (the engines
	// start then); a batch under the provisional ID is a stale job's.
	if a.Evidence() == nil || a.Evidence().Buffer() != real {
		t.Fatal("no store under the real ID")
	}
	a.Update(stringBatch(real, "from the engines"))
	a.Update(stringBatch(prov, "stale job"))
	if n := len(a.Evidence().StringEntries()); n != 1 {
		t.Errorf("%d strings", n)
	}
}

// TestOpenSample drives the real open path: the jobs' messages, delivered
// through the bus, fill the views.
func TestOpenSample(t *testing.T) {
	data := fixtureSample()
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !bytes.Equal(s.Buffer.Data, data) || s.App.Hex() == nil {
		t.Fatal("buffer not wired")
	}
	ch := make(chan tea.Msg, 256)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 98, Height: 22})
	pump(t, s.App, ch, s.App.Settled)
	s.App.Render()
	if s.App.hexView.Drawn() == 0 || s.App.evPanel.DrawnStrings() == 0 {
		t.Error("first frame lacks hex or string rows")
	}
	// Without engines, the strings slot runs strx and the rest say so.
	frame := strings.Join(plain(s.App), "\n")
	for _, want := range []string{"yara-x: not enabled", "capa: not enabled"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	if !s.App.StructureReady() {
		t.Error("no structure tree")
	}
	if _, ok := s.App.Digests(); !ok {
		t.Error("no digests")
	}
	if v := s.App.View(); !strings.Contains(v.WindowTitle, "s.dll") {
		t.Errorf("window title %q", v.WindowTitle)
	}
}

// TestOpenSampleChaff opens a sample with a chaff build: the strings
// batches are scored by bus jobs, the gw column fills in, and the
// hide-chaff chip works by key, palette and mouse.
func TestOpenSampleChaff(t *testing.T) {
	dir := t.TempDir()
	// Goodware holding two of the fixture's strings, in two files so their
	// windows reach min-df, and a third (VirtualAlloc) in one file only, so
	// it lands in rare.fuse.
	var sources []chaff.Source
	for i := range 2 {
		p := filepath.Join(dir, fmt.Sprintf("good%d", i))
		data := "\x00GetProcAddress\x00krnl32.dll\x00"
		if i == 0 {
			data += "VirtualAlloc\x00"
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, chaff.Source{Path: p, OS: []string{"win11"}})
	}
	res, err := chaff.Build(context.Background(), sources, filepath.Join(dir, "chaff"), chaff.BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := chaff.OpenBuild(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Chaff: f})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	pump(t, a, ch, a.Settled)
	press(a, "2", "z") // the Str tab, zoomed so rows are the table's alone
	v := strsView(a, PanelCenter)
	all := v.Rows()
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "filter: all") || !strings.Contains(frame, " gw ") {
		t.Fatalf("no filter chip or gw column:\n%s", frame)
	}
	var gpa, va string
	for _, l := range plain(a) {
		if strings.Contains(l, `"GetProcAddress"`) {
			gpa = l
		}
		if strings.Contains(l, `"VirtualAlloc"`) {
			va = l
		}
	}
	if !strings.Contains(gpa, "    2  ") {
		t.Errorf("GetProcAddress row %q: want an exact count of 2", gpa)
	}
	if !strings.Contains(va, "   <2  ") {
		t.Errorf("VirtualAlloc row %q: want a rare hit, <2", va)
	}

	// ] P steps the strings' filter, as in the Evidence panel's STRINGS
	// section: uncommon leaves chaff out.
	press(a, "]", "P")
	if a.strFilt.Hide != views.Uncommon || v.Rows() != all-3 { // GetProcAddress, krnl32.dll, VirtualAlloc
		t.Errorf("] P: %s, %d of %d rows", a.strFilt.Hide.Label(), v.Rows(), all)
	}
	// The chip is clickable: the next choice.
	for y, l := range plain(a) {
		if x := strings.Index(l, "filter: uncommon"); x >= 0 {
			click(a, len([]rune(l[:x]))+2, y)
			break
		}
	}
	if a.strFilt.Hide != views.NoGoodware || v.Rows() > all-3 {
		t.Errorf("click: %s, %d rows", a.strFilt.Hide.Label(), v.Rows())
	}
	// And its choices are in the % palette.
	press(a, "%")
	var titles []string
	for _, it := range a.palette.items {
		titles = append(titles, it.Title)
	}
	for _, h := range views.Hides() {
		if !slices.ContainsFunc(titles, func(s string) bool { return strings.HasPrefix(s, "Filter for STRINGS: "+h.Label()) }) {
			t.Errorf("%% does not list %q: %q", h.Label(), titles)
		}
	}
	press(a, "esc")
	a.Run("profile.use", Args{Name: views.ShowAll.ID(), Lens: views.StringsLens})
	if v.Rows() != all || !strings.Contains(strings.Join(plain(a), "\n"), "filter: all") {
		t.Errorf("all: %d of %d rows", v.Rows(), all)
	}
	// x toggled chaff once: the chip is the one control now.
	if _, ok := a.reg.Get("strs.chaff"); ok {
		t.Error("strs.chaff is still registered")
	}
}

// Without a chaff build the chip steps past "no goodware" (it would
// list nothing), and naming it says why.
func TestStringsFilterWithoutBuild(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 98, 22, nil)
	press(a, "2")
	for range 4 {
		press(a, "]", "P")
		if a.strFilt.Hide == views.NoGoodware {
			t.Fatal("stepped to no goodware without a chaff build")
		}
	}
	a.Run("profile.use", Args{Name: views.NoGoodware.ID(), Lens: views.StringsLens})
	if a.strFilt.Hide == views.NoGoodware || !strings.Contains(a.Status(), "chaff") {
		t.Errorf("no-goodware by name: %s %q", a.strFilt.Hide.Label(), a.Status())
	}
}

type chanSender chan tea.Msg

func (c chanSender) Send(m tea.Msg) { c <- m }

// Every view command is reachable by mouse too (CLAUDE.md "TUI
// conventions"); only quit is keyboard-only.
func TestViewCommandsHaveMouse(t *testing.T) {
	a := newApp(t, 98, 22)
	for _, c := range a.Registry().All() {
		if c.ID == "app.quit" {
			continue
		}
		found := false
		for _, mb := range mouseBindings {
			if mb.Command == c.ID {
				found = true
			}
		}
		// A context-menu item is a mouse gesture too
		// (cart item is "context menu").
		for _, items := range menuTable {
			for _, it := range items {
				if it.Command == c.ID {
					found = true
				}
			}
		}
		for _, it := range append(append(append(append([]menuSpec(nil), panelMenu...), profileMenu...), searchMenu...), selectionMenu...) {
			if it.Command == c.ID {
				found = true
			}
		}
		if !found {
			t.Errorf("%s has no mouse binding or menu item", c.ID)
		}
	}
	// The zone constants a view can return all route somewhere on click.
	for _, z := range []views.Zone{views.ZoneData, views.ZoneAddress, views.ZoneSort, views.ZoneKind, views.ZoneMinLen, views.ZoneStrWrap, views.ZoneEvProfile, views.ZoneFold, views.ZoneMatch} {
		if mouseCommandZone(Click, TargetContent, z) == "" {
			t.Errorf("zone %d has no click command", z)
		}
	}
}
