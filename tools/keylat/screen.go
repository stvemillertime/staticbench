package main

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// screen is a small terminal emulator: enough of VT100 and xterm (cursor
// moves, erases, insert and delete, scroll regions, repeat) to read the
// text of a Bubble Tea frame for the scenario's markers, and the colours
// and attributes of each cell for the R5 frame images (svg.go). OSC and DCS
// strings are skipped.
type screen struct {
	w, h     int
	cells    [][]cell
	pen      cellAttr
	x, y     int
	top, bot int // scroll region, inclusive
	sx, sy   int
	last     rune
	pend     []byte // an escape sequence or rune cut by a read
	inStr    bool   // inside an OSC, DCS, APC or PM string
	strEsc   bool
}

func newScreen(w, h int) *screen {
	s := &screen{w: w, h: h, bot: h - 1}
	s.cells = make([][]cell, h)
	for i := range s.cells {
		s.cells[i] = blankRow(w, cellAttr{})
	}
	return s
}

// cell is one character cell: its rune and the pen it was drawn with.
type cell struct {
	r rune
	a cellAttr
}

// cellAttr is an SGR pen. A colour is "" for the terminal's default.
type cellAttr struct {
	fg, bg               string
	bold, faint, ul, rev bool
	italic, strike       bool
}

func blankRow(w int, a cellAttr) []cell {
	r := make([]cell, w)
	for i := range r {
		r[i] = cell{' ', cellAttr{bg: a.bg}}
	}
	return r
}

// blank is an erased run, which takes the pen's background (xterm's
// back-colour erase).
func (s *screen) blank(w int) []cell { return blankRow(w, s.pen) }

func (s *screen) text() string {
	var b strings.Builder
	for _, row := range s.cells {
		rs := make([]rune, len(row))
		for i, c := range row {
			rs[i] = c.r
		}
		b.WriteString(strings.TrimRight(string(rs), " "))
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *screen) clampCursor() {
	s.x = min(max(s.x, 0), s.w-1)
	s.y = min(max(s.y, 0), s.h-1)
}

func (s *screen) scrollUp(n int) {
	for range n {
		copy(s.cells[s.top:s.bot], s.cells[s.top+1:s.bot+1])
		s.cells[s.bot] = s.blank(s.w)
	}
}

func (s *screen) scrollDown(n int) {
	for range n {
		copy(s.cells[s.top+1:s.bot+1], s.cells[s.top:s.bot])
		s.cells[s.top] = s.blank(s.w)
	}
}

func (s *screen) put(r rune) {
	if s.x >= s.w {
		s.x = 0
		s.lf()
	}
	s.cells[s.y][s.x] = cell{r, s.pen}
	s.x++
	s.last = r
}

func (s *screen) lf() {
	if s.y == s.bot {
		s.scrollUp(1)
	} else if s.y < s.h-1 {
		s.y++
	}
}

func (s *screen) write(p []byte) {
	b := append(s.pend, p...) //nolint:gocritic // pend is cleared and refilled from b
	s.pend = nil
	for i := 0; i < len(b); {
		c := b[i]
		if s.inStr {
			// Ends at BEL or ST (ESC \).
			switch {
			case c == 0x07:
				s.inStr = false
			case s.strEsc && c == '\\':
				s.inStr = false
			}
			s.strEsc = c == 0x1b
			i++
			continue
		}
		switch {
		case c == 0x1b:
			n := s.escape(b[i:])
			if n == 0 {
				s.pend = append([]byte(nil), b[i:]...)
				return
			}
			i += n
		case c == '\r':
			s.x = 0
			i++
		case c == '\n':
			s.lf()
			i++
		case c == '\b':
			s.x = max(s.x-1, 0)
			i++
		case c == '\t':
			s.x = min((s.x/8+1)*8, s.w-1)
			i++
		case c < 0x20 || c == 0x7f:
			i++
		default:
			if !utf8.FullRune(b[i:]) {
				s.pend = append([]byte(nil), b[i:]...)
				return
			}
			r, n := utf8.DecodeRune(b[i:])
			s.put(r)
			i += n
		}
	}
}

// escape handles the sequence at the start of b and returns its length,
// or 0 if b holds only part of it.
func (s *screen) escape(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	switch b[1] {
	case '[':
		return s.csi(b)
	case ']', 'P', '_', '^':
		s.inStr, s.strEsc = true, false
		return 2
	case '7':
		s.sx, s.sy = s.x, s.y
	case '8':
		s.x, s.y = s.sx, s.sy
	case 'M': // reverse index
		if s.y == s.top {
			s.scrollDown(1)
		} else {
			s.y = max(s.y-1, 0)
		}
	case 'D':
		s.lf()
	case 'E':
		s.x = 0
		s.lf()
	case '(', ')', '*', '+', '#', ' ':
		if len(b) < 3 {
			return 0
		}
		return 3
	}
	return 2
}

func (s *screen) csi(b []byte) int {
	j := 2
	for j < len(b) && (b[j] < 0x40 || b[j] > 0x7e) {
		j++
	}
	if j >= len(b) {
		return 0
	}
	final := b[j]
	body := string(b[2:j])
	private := strings.ContainsAny(body, "?<>=")
	body = strings.TrimLeft(body, "?<>=")
	var args []int
	for _, f := range strings.Split(body, ";") {
		f, _, _ = strings.Cut(f, ":")
		n, _ := strconv.Atoi(f)
		args = append(args, n)
	}
	arg := func(i, d int) int {
		if i < len(args) && args[i] != 0 {
			return args[i]
		}
		return d
	}
	if private {
		return j + 1
	}
	if final == 'm' {
		s.sgr(body)
		return j + 1
	}
	switch final {
	case 'A':
		s.y -= arg(0, 1)
	case 'B', 'e':
		s.y += arg(0, 1)
	case 'C', 'a':
		s.x += arg(0, 1)
	case 'D':
		s.x -= arg(0, 1)
	case 'E':
		s.y += arg(0, 1)
		s.x = 0
	case 'F':
		s.y -= arg(0, 1)
		s.x = 0
	case 'G', '`':
		s.x = arg(0, 1) - 1
	case 'd':
		s.y = arg(0, 1) - 1
	case 'H', 'f':
		s.y, s.x = arg(0, 1)-1, arg(1, 1)-1
	case 'J':
		s.clampCursor()
		switch arg(0, 0) {
		case 0:
			copy(s.cells[s.y][s.x:], s.blank(s.w-s.x))
			for y := s.y + 1; y < s.h; y++ {
				s.cells[y] = s.blank(s.w)
			}
		case 1:
			for y := 0; y < s.y; y++ {
				s.cells[y] = s.blank(s.w)
			}
			copy(s.cells[s.y][:s.x+1], s.blank(s.x+1))
		default:
			for y := range s.cells {
				s.cells[y] = s.blank(s.w)
			}
		}
	case 'K':
		s.clampCursor()
		row := s.cells[s.y]
		switch arg(0, 0) {
		case 0:
			copy(row[s.x:], s.blank(s.w-s.x))
		case 1:
			copy(row[:s.x+1], s.blank(s.x+1))
		default:
			s.cells[s.y] = s.blank(s.w)
		}
	case 'X':
		s.clampCursor()
		n := min(arg(0, 1), s.w-s.x)
		copy(s.cells[s.y][s.x:s.x+n], s.blank(n))
	case '@':
		s.clampCursor()
		n := min(arg(0, 1), s.w-s.x)
		row := s.cells[s.y]
		copy(row[s.x+n:], row[s.x:s.w-n])
		copy(row[s.x:s.x+n], s.blank(n))
	case 'P':
		s.clampCursor()
		n := min(arg(0, 1), s.w-s.x)
		row := s.cells[s.y]
		copy(row[s.x:], row[s.x+n:])
		copy(row[s.w-n:], s.blank(n))
	case 'L':
		if s.y >= s.top && s.y <= s.bot {
			t := s.top
			s.top = s.y
			s.scrollDown(arg(0, 1))
			s.top = t
		}
	case 'M':
		if s.y >= s.top && s.y <= s.bot {
			t := s.top
			s.top = s.y
			s.scrollUp(arg(0, 1))
			s.top = t
		}
	case 'S':
		s.scrollUp(arg(0, 1))
	case 'T':
		s.scrollDown(arg(0, 1))
	case 'r':
		s.top, s.bot = arg(0, 1)-1, arg(1, s.h)-1
		s.top, s.bot = min(max(s.top, 0), s.h-1), min(max(s.bot, 0), s.h-1)
		if s.top >= s.bot {
			s.top, s.bot = 0, s.h-1
		}
		s.x, s.y = 0, 0
	case 'b':
		for range arg(0, 1) {
			s.put(s.last)
		}
	case 's':
		s.sx, s.sy = s.x, s.y
	case 'u':
		s.x, s.y = s.sx, s.sy
	}
	if final != 'b' {
		s.clampCursor()
	}
	return j + 1
}

// find is the cell of the first match of re on the screen, row by row.
func (s *screen) find(re *regexp.Regexp) (x, y int, ok bool) {
	for y, row := range s.cells {
		rs := make([]rune, len(row))
		for i, c := range row {
			rs[i] = c.r
		}
		if loc := re.FindStringIndex(string(rs)); loc != nil {
			return utf8.RuneCountInString(string(rs)[:loc[0]]), y, true
		}
	}
	return 0, 0, false
}
