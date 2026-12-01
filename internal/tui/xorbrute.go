package tui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/derive/brute"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// XOR brute force in the shell.
//
// g B (or "XOR brute force…" in the bytes and Structure menus, or the
// palette) tries every one-byte key and the proposed keys of 2 to 16
// bytes over the span under the target view's cursor, scans the best
// outputs with YARA-X and lists the ten best keys with their score, what
// was found in the output and a preview. Enter opens the selected key's
// output as a derived buffer whose recipe is "slice(off,len) |
// xor(key=0x…)"; e loads that recipe into the recipe editor, to add
// steps after it; Tab switches between all keys, one-byte keys and keys
// of 2 to 16 bytes.
//
// g Z ("Scan for XOR-encoded PEs") is the whole-file mode: it looks
// through the open buffer for PE headers and DOS stub messages under an
// XOR key and lists each as a carving candidate, with its offset, length
// and key. Enter opens one decoded as a derived buffer. The tab keeps
// the candidates (for the carver), so g Z lists them again
// without scanning.
//
// Both run in a tea.Cmd under buffer.Guard: they read the sample, and
// only compute over it (nothing is executed or emulated, and no bytes
// are written anywhere).

const (
	// xorRuleMax is how much of a candidate's output is scanned with
	// YARA-X for the score, and xorRuleTimeout how long one such scan may
	// take.
	xorRuleMax     = 8 << 20
	xorRuleTimeout = 10 * time.Second
)

// xorState is a tab's whole-file XOR scan: its carving candidates.
type xorState struct {
	scanning bool
	scanned  bool
	hits     []brute.Hit
}

// Brute-force list modes: which keys are listed.
const (
	xorAll = iota
	xorSingle
	xorMulti
	xorModes
)

var xorModeNames = [xorModes]string{"all keys", "1-byte keys", "2–16 byte keys"}

// xorList is the overlay both commands show: the brute force's best keys
// over a span, or (scan) the whole-file scan's carving candidates.
type xorList struct {
	parent evidence.BufferID
	scan   bool
	off, n int64 // the brute-forced span

	running bool
	res     *brute.Result
	rules   bool // the outputs were scanned with YARA-X
	mode    int
	hits    []brute.Hit
	cur     int

	rect  layout.Rect
	rowY  int // the screen row of the first list row
	shown int // list rows drawn
	btns  []editorHit
}

// Button codes in xorList.btns.
const (
	xorBtnOpen = -1 - iota
	xorBtnClose
	xorBtnEdit
	xorBtnMode
)

type xorBruteMsg struct {
	parent evidence.BufferID
	off, n int64
	res    *brute.Result
	rules  bool
	err    error
}

type xorScanMsg struct {
	parent evidence.BufferID
	hits   []brute.Hit
	err    error
}

// XORList reports whether the XOR list is showing, and how many rows it
// has.
func (a *App) XORList() (rows int, open bool) {
	if a.xor == nil {
		return 0, false
	}
	return a.xor.len(), true
}

// candidates are the brute-force rows of the list's mode.
func (l *xorList) candidates() []brute.Candidate {
	if l.res == nil {
		return nil
	}
	switch l.mode {
	case xorSingle:
		return l.res.Single
	case xorMulti:
		return l.res.Multi
	}
	return l.res.All()
}

func (l *xorList) len() int {
	if l.scan {
		return len(l.hits)
	}
	return len(l.candidates())
}

// recipe is the selected row's recipe ("" without a row): the span's
// slice and the key's xor step, in the canonical text a derived buffer
// records.
func (l *xorList) recipe() string {
	var text string
	switch {
	case l.cur < 0 || l.cur >= l.len():
		return ""
	case l.scan:
		text = l.hits[l.cur].Recipe()
	default:
		text = derive.Join(l.off, l.n, l.candidates()[l.cur].Step())
	}
	r, err := derive.Parse(text)
	if err != nil {
		return ""
	}
	return r.String()
}

// --- commands ---

func canXorScan(a *App, _ Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	case a.xs.scanning:
		return false, "the XOR scan is still running"
	}
	return true, ""
}

// ruleScanner returns a function that names the YARA-X rules matching a
// decoded output, or nil without a YARA-X engine. The function scans, so
// it is for a job: it calls the adapter directly, since these outputs are
// candidates and not buffers, and nothing about them is cached.
func (a *App) ruleScanner() func(out []byte) []string {
	if a.eng == nil {
		return nil
	}
	rt := a.eng
	return func(out []byte) []string {
		fi := format.Sniff(out)
		r, ok := rt.pipe.Router.Route(adapters.SlotYara, fi)
		if !ok || r.Engine == nil {
			return nil
		}
		buf := evidence.NewBuffer(sha256.Sum256(out), out, nil)
		buf.Format = fi
		ctx, cancel := context.WithTimeout(rt.ctx, xorRuleTimeout)
		defer cancel()
		var names []string
		_ = r.Engine.Run(ctx, buf, engine.Hints{Format: fi}, func(b engine.Batch) error { // a failed scan only costs the score its rules
			for i := range b.Evidence {
				names = append(names, b.Evidence[i].Value)
			}
			return nil
		})
		slices.Sort(names)
		return slices.Compact(names)
	}
}

// cmdXorBrute is xor.brute: the brute force over the target span, shown
// in the list.
func (a *App) cmdXorBrute(args Args) tea.Cmd {
	if ok, why := canSpan(a, args); !ok {
		a.status = why
		return nil
	}
	off, n, _ := a.targetSpan(args)
	parent := a.buf
	if off < 0 || n <= 0 || off+n > int64(len(parent.Data)) {
		a.status = "that span is not inside the buffer"
		return nil
	}
	a.keys.Reset()
	a.menu, a.palette = nil, nil
	a.xor = &xorList{parent: parent.ID, off: off, n: n, running: true}
	a.status = fmt.Sprintf("XOR brute force over @%#x+%#x…", off, n)
	scan := a.ruleScanner()
	return tabCmd(ctxOf(a.sampleTab), "xor brute", func(ctx context.Context) tea.Msg {
		m := xorBruteMsg{parent: parent.ID, off: off, n: n, rules: scan != nil}
		var err error
		m.err = buffer.Guard(func() {
			span := parent.Data[off : off+n]
			if m.res, err = brute.Run(ctx, span); err != nil {
				return
			}
			if scan == nil {
				return
			}
			head := span[:min(len(span), xorRuleMax)]
			for _, list := range [][]brute.Candidate{m.res.Single, m.res.Multi} {
				for i := range list {
					list[i].AddRules(scan(brute.Decode(head, list[i].Key)))
				}
				brute.Sort(list)
			}
		})
		if m.err == nil && err != nil {
			m.res, m.err = nil, deadline.Name(err)
		}
		return m
	}, func(err error) tea.Msg {
		return xorBruteMsg{parent: parent.ID, off: off, n: n, rules: scan != nil, err: err}
	})
}

func (a *App) applyXorBrute(m xorBruteMsg) {
	l := a.xor
	if l == nil || l.scan || l.parent != m.parent || l.off != m.off || l.n != m.n {
		return // the list was closed, or is another span's
	}
	l.running = false
	if m.err != nil || m.res == nil {
		a.xor = nil
		a.status = fmt.Sprintf("XOR brute force: %v", m.err)
		return
	}
	l.res, l.rules, l.cur = m.res, m.rules, 0
	cs := l.candidates()
	if len(cs) == 0 {
		a.xor = nil
		a.status = "XOR brute force: no key to try"
		return
	}
	a.status = fmt.Sprintf("XOR brute force: best key %s (score %.1f) · enter opens it as a derived buffer", keyHex(cs[0].Key), cs[0].Score)
}

// cmdXorScan is xor.scan: the whole-file scan for XOR-encoded PEs, or
// its candidates again when the tab has been scanned.
func (a *App) cmdXorScan(args Args) tea.Cmd {
	if ok, why := canXorScan(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	a.keys.Reset()
	a.menu, a.palette = nil, nil
	if t.xs.scanned {
		a.showXorHits(t)
		return nil
	}
	t.xs.scanning = true
	parent := t.buf
	a.xor = &xorList{parent: parent.ID, scan: true, running: true}
	a.status = "scanning " + shortID(t) + " for XOR-encoded PEs…"
	return tabCmd(ctxOf(t), "xor scan", func(ctx context.Context) tea.Msg {
		m := xorScanMsg{parent: parent.ID}
		var err error
		m.err = buffer.Guard(func() { m.hits, err = brute.Scan(ctx, parent.Data) })
		if m.err == nil && err != nil {
			m.hits, m.err = nil, deadline.Name(err)
		}
		return m
	}, func(err error) tea.Msg {
		return xorScanMsg{parent: parent.ID, err: err}
	})
}

func (a *App) applyXorScan(m xorScanMsg) {
	t := a.tabWith(m.parent)
	if t == nil {
		return
	}
	t.xs.scanning = false
	listed := a.xor != nil && a.xor.scan && a.xor.parent == m.parent
	if m.err != nil {
		if listed {
			a.xor = nil
		}
		a.status = fmt.Sprintf("XOR scan: %v", m.err)
		return
	}
	t.xs.scanned, t.xs.hits = true, m.hits
	a.refreshCarved(t) // the candidates are carved rows of the Structure view
	if listed && t == a.sampleTab {
		a.showXorHits(t)
		return
	}
	if listed {
		a.xor = nil
	}
	if t == a.sampleTab {
		a.status = xorScanStatus(t) + " (g Z lists them)"
	}
}

// showXorHits lists t's carving candidates, or says there are none.
func (a *App) showXorHits(t *sampleTab) {
	a.status = xorScanStatus(t)
	if len(t.xs.hits) == 0 {
		a.xor = nil
		return
	}
	a.xor = &xorList{parent: t.buf.ID, scan: true, hits: t.xs.hits}
}

func xorScanStatus(t *sampleTab) string {
	hits := t.xs.hits
	if len(hits) == 0 {
		return "XOR scan: no XOR-encoded PE in " + shortID(t) + " (keys of 1 to 16 bytes)"
	}
	h := hits[0]
	what := "PE"
	if h.Kind == brute.KindStub {
		what = "DOS stub message"
	}
	s := fmt.Sprintf("XOR scan: %s, the first a %s at %#x with key %s", plural(len(hits), "carving candidate"), what, h.Offset, keyHex(h.Key))
	if len(hits) == brute.MaxHits {
		s += fmt.Sprintf(" (stopped at %d)", brute.MaxHits)
	}
	return s
}

func keyHex(key []byte) string { return fmt.Sprintf("0x%x", key) }

// openXor is Enter: the selected row's output as a derived buffer, with
// the XOR recipe recorded as its lineage.
func (a *App) openXor() tea.Cmd {
	l := a.xor
	recipe := l.recipe()
	t := a.tabWith(l.parent)
	if recipe == "" || t == nil {
		return nil
	}
	if !l.scan {
		// g . applies the same key to another span.
		if r, err := derive.Parse(recipe); err == nil {
			a.recipes.last = lastRecipe{tail: r.Tail()}
		}
	}
	a.xor = nil
	return a.deriveRecipe(t, recipe, "", false)
}

// editXor is e: the recipe editor on the row's span, loaded with its xor
// step, so more steps can follow it.
func (a *App) editXor() tea.Cmd {
	l := a.xor
	r, err := derive.Parse(l.recipe())
	if err != nil {
		return nil
	}
	off, n, err := r.Lead(a.buf.Size)
	if err != nil {
		a.status = err.Error()
		return nil
	}
	a.xor = nil
	a.recipeEd = &recipeEditor{parent: l.parent, off: off, n: n, scan: true, text: r.Tail()}
	a.recipeEd.cur = len(a.recipeEd.text)
	return a.recipeChanged()
}

func (a *App) closeXor() {
	a.xor = nil
	a.status = "XOR list closed"
}

func (l *xorList) move(d int) {
	if n := l.len(); n > 0 {
		l.cur = min(max(l.cur+d, 0), n-1)
	}
}

func (l *xorList) nextMode() {
	if l.scan || l.res == nil {
		return
	}
	for range xorModes {
		l.mode = (l.mode + 1) % xorModes
		if l.len() > 0 {
			break
		}
	}
	l.cur = 0
}

func (a *App) xorKey(m tea.KeyPressMsg) tea.Cmd {
	l := a.xor
	switch m.String() {
	case "esc", "q":
		a.closeXor()
	case "enter":
		return a.openXor()
	case "e":
		return a.editXor()
	case "tab":
		l.nextMode()
	case "j", "down", "ctrl+n":
		l.move(1)
	case "k", "up", "ctrl+p":
		l.move(-1)
	case "g", "home":
		l.cur = 0
	case "G", "end":
		l.move(l.len())
	}
	return nil
}

// xorPress: a click on a row selects it, a click on the selected row or
// on a button acts, and a click outside closes the list.
func (a *App) xorPress(m tea.Mouse) tea.Cmd {
	l := a.xor
	if !l.rect.Contains(m.X, m.Y) {
		a.closeXor()
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for _, h := range l.btns {
		if m.Y != h.y || m.X < h.x0 || m.X >= h.x1 {
			continue
		}
		switch h.field {
		case xorBtnOpen:
			return a.openXor()
		case xorBtnClose:
			a.closeXor()
		case xorBtnEdit:
			return a.editXor()
		case xorBtnMode:
			l.nextMode()
		}
		return nil
	}
	if row := m.Y - l.rowY; row >= 0 && row < l.shown && row < l.len() {
		if row == l.cur {
			return a.openXor()
		}
		l.cur = row
	}
	return nil
}

func xorCommands() []Command {
	return []Command{
		{
			ID: "xor.brute", Title: "XOR brute force…",
			Bindings: []Binding{{Keys: []string{"g B"}, Short: "XOR brute force…", Title: "XOR: brute-force the key of the selection, section or match (1 to 16 bytes)"}},
			Run:      (*App).cmdXorBrute,
		},
		{
			ID: "xor.scan", Title: "Scan for XOR-encoded PEs",
			Bindings: []Binding{{Keys: []string{"g Z"}, Short: "Scan for XOR-encoded PEs", Title: "XOR: find XOR-encoded PE images in this buffer (carving candidates)"}},
			Run:      (*App).cmdXorScan,
		},
	}
}

// --- drawing ---

// xorFound is what a candidate's output has going for it: its magic,
// the rules that match it and its known strings. The row form names one
// rule and counts the rest; full spells everything out.
func xorFound(c *brute.Candidate, full bool) string {
	var parts []string
	if c.Magic != "" {
		parts = append(parts, c.Magic)
	}
	if full {
		if len(c.Known) > 0 {
			parts = append(parts, strings.Join(c.Known, ", "))
		}
		if len(c.Rules) > 0 {
			parts = append(parts, "rules: "+strings.Join(c.Rules, ", "))
		}
		return strings.Join(parts, " · ")
	}
	switch {
	case len(c.Rules) == 1:
		parts = append(parts, "+"+c.Rules[0])
	case len(c.Rules) > 1:
		parts = append(parts, plural(len(c.Rules), "rule"))
	}
	if len(c.Known) > 0 {
		parts = append(parts, plural(len(c.Known), "known string"))
	}
	return strings.Join(parts, " · ")
}

func asciiDots(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = '.'
		if c >= 0x20 && c < 0x7f {
			out[i] = c
		}
	}
	return string(out)
}

// xorLayer draws the list as an overlay near the top, like the recipe
// editor: a header, the rows, what the selected row is, and the buttons.
func (a *App) xorLayer() *layer {
	l := a.xor
	tk := a.tk
	w := min(100, a.w-2)
	inner := max(w-2, 4)
	x, y := (a.w-w)/2, a.headRows()+1
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }

	t := a.tabWith(l.parent)
	title := " XOR-encoded PEs · " + shortID(t) + " "
	if !l.scan {
		title = fmt.Sprintf(" XOR brute force · %s @%#x+%#x · %s ", shortID(t), l.off, l.n, xorModeNames[l.mode])
	}
	title = ansi.Truncate(title, max(inner-1, 0), "…")
	var b strings.Builder
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, title) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐"))

	type seg struct {
		role theme.Role
		text string
		btn  int // a button code, or 0
	}
	l.btns = l.btns[:0]
	var body []string
	line := func(segs ...seg) {
		var s strings.Builder
		col := 0
		for _, sg := range segs {
			txt := ansi.Truncate(sg.text, max(inner-col, 0), "")
			if txt == "" {
				continue
			}
			if sg.btn != 0 {
				l.btns = append(l.btns, editorHit{y: y + 1 + len(body), x0: x + 1 + col, x1: x + 1 + col + ansi.StringWidth(txt), field: sg.btn})
			}
			s.WriteString(tk.Render(sg.role, txt))
			col += ansi.StringWidth(txt)
		}
		body = append(body, border("│")+s.String()+tk.Render(theme.Text, strings.Repeat(" ", max(inner-col, 0)))+border("│"))
	}
	rule := func() { body = append(body, border("├"+strings.Repeat("─", inner)+"┤")) }
	mark := func(i int) (string, theme.Role) {
		if i == l.cur {
			return "▸", theme.Cursor
		}
		return " ", theme.Text
	}

	// The rows the screen has room for: the header, the rows, a rule,
	// three detail lines, a rule and the buttons, inside the borders.
	const fixed = 9
	room := max(a.h-y-fixed, 1)
	n := l.len()
	l.shown = min(n, room)
	l.cur = min(max(l.cur, 0), max(n-1, 0))
	l.rowY = y + 2

	switch {
	case l.running && l.scan:
		line(seg{role: theme.Dim, text: "  scanning for PE headers and DOS stub messages under keys of 1 to 16 bytes…"})
		l.rowY, l.shown = 0, 0
	case l.running:
		line(seg{role: theme.Dim, text: "  trying 255 one-byte keys and keys of 2 to 16 bytes…"})
		l.rowY, l.shown = 0, 0
	case l.scan:
		kw := 6
		for i := range l.hits {
			kw = max(kw, 2+2*len(l.hits[i].Key))
		}
		line(seg{role: theme.Dim, text: fmt.Sprintf("  %3s %-12s %12s  %-*s  %s", "#", "offset", "length", kw, "key", "found")})
		for i := range l.shown {
			h := &l.hits[i]
			m, role := mark(i)
			what := "PE image: the DOS and PE headers decode"
			if h.Kind == brute.KindStub {
				what = "DOS stub message only, no header before it"
			}
			line(seg{role: role, text: " " + m}, seg{role: role, text: fmt.Sprintf("%3d %-12s %12s  %-*s  %s", i+1, fmt.Sprintf("%#x", h.Offset), views.Commas(int(h.Length))+" B", kw, keyHex(h.Key), what)})
		}
		rule()
		h := &l.hits[l.cur]
		line(seg{role: theme.Text, text: "  " + l.recipe()})
		note := fmt.Sprintf("  the stub message is at %#x; the image's length is the end of its last section", h.Stub)
		switch {
		case h.Kind == brute.KindStub:
			note = "  no MZ header decodes before the message: the span runs from it to the end of the buffer"
		case h.Stub < 0:
			note = "  found by its headers (no stub message); the image's length is the end of its last section"
		}
		line(seg{role: theme.Dim, text: note})
		line(seg{role: theme.Dim, text: "  a carving candidate: enter opens it decoded as a derived buffer"})
	default:
		cs := l.candidates()
		kw := 6 // the key column: as wide as the longest key listed
		for i := range cs {
			kw = max(kw, 2+2*len(cs[i].Key))
		}
		line(seg{role: theme.Dim, text: fmt.Sprintf("  %3s %-*s %5s %6s %5s  %s", "#", kw, "key", "bytes", "score", "text", "found in the output")})
		for i := range l.shown {
			c := &cs[i]
			m, role := mark(i)
			line(seg{role: role, text: " " + m},
				seg{role: role, text: fmt.Sprintf("%3d %-*s %5d %6.1f %4.0f%%  ", i+1, kw, keyHex(c.Key), len(c.Key), c.Score, c.Printable*100)},
				seg{role: theme.String, text: xorFound(c, false)})
		}
		rule()
		c := &cs[l.cur]
		found := xorFound(c, true)
		if found == "" {
			found = "nothing recognized in the output"
			if !l.rules {
				found += " (no YARA-X engine: the outputs were not scanned)"
			}
		}
		line(seg{role: theme.Text, text: "  " + c.Step() + " · "}, seg{role: theme.Dim, text: ansi.Truncate(found, max(inner-len(c.Step())-5, 0), "…")})
		line(seg{role: theme.Dim, text: "  "}, seg{role: theme.String, text: asciiDots(c.Preview)})
		line(seg{role: theme.Dim, text: fmt.Sprintf("  % x", c.Preview[:min(len(c.Preview), 30)])})
	}
	rule()
	btns := []seg{{role: theme.Text, text: "  "}}
	if !l.running {
		btns = append(btns,
			seg{role: theme.StatusKey, text: "[enter] open as derived buffer", btn: xorBtnOpen}, seg{role: theme.Text, text: "  "},
			seg{role: theme.StatusKey, text: "[e] edit recipe", btn: xorBtnEdit}, seg{role: theme.Text, text: "  "})
		if !l.scan {
			btns = append(btns, seg{role: theme.StatusKey, text: "[tab] " + xorModeNames[(l.mode+1)%xorModes], btn: xorBtnMode}, seg{role: theme.Text, text: "  "})
		}
	}
	btns = append(btns, seg{role: theme.StatusKey, text: "[esc] close", btn: xorBtnClose})
	if !l.scan && l.res != nil && int64(l.res.Sampled) < l.n {
		btns = append(btns, seg{role: theme.Dim, text: fmt.Sprintf("  scored on the first %s", humanSize(int64(l.res.Sampled)))})
	}
	line(btns...)

	if keep := max(a.h-y-2, 1); len(body) > keep {
		body = body[:keep]
		l.btns = slices.DeleteFunc(l.btns, func(h editorHit) bool { return h.y > y+keep })
	}
	l.rect = layout.Rect{X: x, Y: y, W: w, H: len(body) + 2}
	b.WriteString("\n" + strings.Join(body, "\n"))
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(30).ID("xor-list")
}
