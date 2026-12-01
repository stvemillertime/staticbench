package status

import (
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// The Detail pane: everything the ledger holds
// about the Status page's cursor row, in the Inspector panel while the
// page shows. The page has one line for a step and cuts it at the
// panel's edge; here the same step is told whole: what it is, what it
// found, the whole reason, what ran and for how long, its parts.
//
// The shell builds the paragraphs (the view never reads the ledger); the
// view wraps them at the pane's width, scrolls, and draws only the
// lines that fit.

// Para is one paragraph: an optional heading on a line of its own, and
// the text under it, wrapped. Segs with Sample set are the sample's or a
// program's own text; a "\n" in a segment starts a line, and the blanks
// a line starts with are its indent.
type Para struct {
	Head string
	Segs []Seg
	// Copy is what a copy of any of the paragraph's lines gives: the
	// paragraph whole, not the piece of it the pane's width made a line.
	Copy string
}

// DetailState is the pane. Subject names what it is about: when it
// changes the pane starts from its top again.
type DetailState struct {
	Ver     uint64
	Subject string
	Paras   []Para
	// Where is the pane's line in the status bar.
	Where string
}

type dline struct {
	segs []Seg // the line's pieces, already escaped and cut to fit
	head bool
	para int // the paragraph it is of, -1 for a gap
}

// Detail is the Detail view.
type Detail struct {
	state   func() DetailState
	tk      *theme.Tokens
	ver     uint64
	subject string
	w       int
	built   bool
	paras   []Para
	where   string
	lines   []dline
	nav     views.ListNav
}

// NewDetail makes the pane over state.
func NewDetail(state func() DetailState) *Detail { return &Detail{state: state} }

// Name implements views.View: the pane's title.
func (v *Detail) Name() string { return "Detail" }

// GlossScopes implements views.Scoped: the pane's own words, then the
// Status page's (its marks and states mean here what they mean there).
func (v *Detail) GlossScopes() []string { return []string{"Detail", "Status"} }

// sync takes the shell's paragraphs and wraps them at w columns. With
// no tk (a key between frames) the last frame's tokens and width are
// used; before the first frame there are no lines yet.
func (v *Detail) sync(tk *theme.Tokens, w int) {
	if tk == nil {
		tk, w = v.tk, v.w
	}
	st := v.state()
	if v.built && st.Ver == v.ver && st.Subject == v.subject && w == v.w {
		return
	}
	if st.Subject != v.subject {
		v.nav.Cur, v.nav.Top = 0, 0
	}
	v.paras, v.where, v.ver, v.subject = st.Paras, st.Where, st.Ver, st.Subject
	if tk == nil {
		return
	}
	v.tk, v.w, v.built = tk, w, true
	v.lines = v.lines[:0]
	for i, p := range v.paras {
		if i > 0 {
			v.lines = append(v.lines, dline{para: -1})
		}
		if p.Head != "" {
			v.lines = append(v.lines, dline{segs: []Seg{{Text: p.Head, Role: theme.Section}}, head: true, para: i})
		}
		for _, l := range wrap(tk, p.Segs, max(w, 1)) {
			v.lines = append(v.lines, dline{segs: l, para: i})
		}
	}
	v.nav.N = len(v.lines)
	v.nav.Clamp()
}

// wrap breaks segs into lines of at most w columns, at blanks where
// there are any; a word longer than a line is cut. A "\n" in a segment
// starts a line, and only such a line (or the first) keeps the blanks it
// starts with. tk shows a sample's hidden characters as escapes before
// anything is measured.
func wrap(tk *theme.Tokens, segs []Seg, w int) [][]Seg {
	var out [][]Seg
	var line []Seg
	x, fresh := 0, true // fresh: the line was not made by wrapping
	flush := func() {
		// A line does not end in blanks.
		for len(line) > 0 && strings.TrimSpace(line[len(line)-1].Text) == "" {
			line = line[:len(line)-1]
		}
		out = append(out, line)
		line, x = nil, 0
	}
	put := func(s Seg, text string) {
		if text == "" {
			return
		}
		s.Text = text
		line = append(line, s)
		x += ansi.StringWidth(text)
	}
	for _, s := range segs {
		text := s.Text
		for pi, part := range strings.Split(text, "\n") {
			if pi > 0 {
				flush()
				fresh = true
			}
			if s.Sample && tk != nil {
				part = tk.Esc(part)
			}
			for part != "" {
				// The next token: a run of blanks, or a word.
				n := strings.IndexFunc(part, func(r rune) bool { return r != ' ' })
				blank := n != 0
				if n == 0 {
					if n = strings.IndexByte(part, ' '); n < 0 {
						n = len(part)
					}
				} else if n < 0 {
					n = len(part)
				}
				tok := part[:n]
				part = part[n:]
				tw := ansi.StringWidth(tok)
				switch {
				case blank && x == 0 && !fresh:
					// no blanks at the start of a wrapped line
				case blank && x+tw >= w:
					flush()
					fresh = false
				case blank:
					put(s, tok)
				case x+tw <= w:
					put(s, tok)
				default:
					if x > 0 { // a word starts its own line before it is cut
						flush()
						fresh = false
					}
					if tw <= w {
						put(s, tok)
						break
					}
					for tok != "" { // longer than a line: cut it
						room := w - x
						if room <= 0 {
							flush()
							fresh = false
							room = w
						}
						head := ansi.Truncate(tok, room, "")
						if head == "" { // a cell wider than the room left
							if x > 0 {
								flush()
								fresh = false
								continue
							}
							head = tok
						}
						put(s, head)
						tok = tok[len(head):]
					}
				}
			}
		}
	}
	if len(line) > 0 || len(out) == 0 {
		flush()
	}
	return out
}

// Scroll implements views.Navigator.
func (v *Detail) Scroll(rows int) { v.sync(nil, 0); v.nav.ScrollRows(rows) }

// Page implements views.Navigator.
func (v *Detail) Page(halves int) { v.sync(nil, 0); v.nav.PageHalves(halves) }

// Top implements views.Navigator.
func (v *Detail) Top() { v.sync(nil, 0); v.nav.Cur, v.nav.Top = 0, 0 }

// Bottom implements views.Navigator.
func (v *Detail) Bottom() { v.sync(nil, 0); v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }

// Move implements views.Navigator.
func (v *Detail) Move(_, dy int) { v.sync(nil, 0); v.nav.MoveRows(dy) }

// MoveTo implements views.Navigator.
func (v *Detail) MoveTo(p views.Point) bool {
	v.sync(nil, 0)
	r, ok := v.nav.RowAt(p.Y, 0)
	if !ok {
		return false
	}
	v.nav.Cur = r
	return true
}

// Hit implements views.Navigator.
func (v *Detail) Hit(p views.Point) views.Zone {
	if _, ok := v.nav.RowAt(p.Y, 0); ok {
		return views.ZoneData
	}
	return views.ZoneNone
}

// ScrollPos implements views.Scroller.
func (v *Detail) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// Where implements views.Describer.
func (v *Detail) Where() string {
	v.sync(nil, 0)
	if v.where != "" {
		return v.where
	}
	return "detail"
}

// CursorPara is the paragraph under the cursor, whole: what a copy of
// its line gives. False on a gap or a paragraph with nothing to copy.
func (v *Detail) CursorPara() (string, bool) {
	v.sync(nil, 0)
	if v.nav.Cur < 0 || v.nav.Cur >= len(v.lines) {
		return "", false
	}
	l := v.lines[v.nav.Cur]
	if l.para < 0 || l.para >= len(v.paras) {
		return "", false
	}
	p := v.paras[l.para]
	if p.Copy != "" {
		return p.Copy, true
	}
	var b strings.Builder
	for _, s := range p.Segs {
		b.WriteString(s.Text)
	}
	text := strings.TrimSpace(b.String())
	return text, text != ""
}

// Lines is how many lines the pane has at the width it was last drawn.
func (v *Detail) Lines() int { v.sync(nil, 0); return len(v.lines) }

// Render implements views.View.
func (v *Detail) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	tk := c.Tokens
	v.sync(tk, c.W)
	v.nav.Vis = c.H
	v.nav.EnsureVisible()
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	for r := v.nav.Top; r < len(v.lines) && r < v.nav.Top+c.H; r++ {
		if r > v.nav.Top {
			b.WriteByte('\n')
		}
		l := v.lines[r]
		cursor := c.Focused && r == v.nav.Cur
		x := 0
		for _, s := range l.segs {
			t := ansi.Truncate(s.Text, max(c.W-x, 0), "…")
			if t == "" {
				continue
			}
			role := s.Role
			if cursor {
				role = theme.Cursor
			}
			if s.Sample {
				b.WriteString(tk.RenderEsc(role, t))
			} else {
				b.WriteString(tk.Render(role, t))
			}
			x += ansi.StringWidth(t)
		}
		if cursor && x < c.W {
			b.WriteString(tk.Render(theme.Cursor, strings.Repeat(" ", c.W-x)))
		}
	}
	return b.String()
}
