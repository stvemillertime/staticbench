package main

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

// The R5 frame images: the screen's cells, with
// their colours, as an SVG that qlmanage or a browser turns into a PNG.

// defaultFG and defaultBG stand in for the terminal's own colours.
const defaultFG, defaultBG = "#c8c8c8", "#121212"

// sgr applies one Select Graphic Rendition sequence's parameters to the pen.
func (s *screen) sgr(body string) {
	if body == "" {
		s.pen = cellAttr{}
		return
	}
	var ps []int
	for _, f := range strings.FieldsFunc(body, func(r rune) bool { return r == ';' || r == ':' }) {
		n, _ := strconv.Atoi(f)
		ps = append(ps, n)
	}
	for i := 0; i < len(ps); i++ {
		p := ps[i]
		switch {
		case p == 0:
			s.pen = cellAttr{}
		case p == 1:
			s.pen.bold = true
		case p == 2:
			s.pen.faint = true
		case p == 3:
			s.pen.italic = true
		case p == 4:
			s.pen.ul = true
		case p == 7:
			s.pen.rev = true
		case p == 9:
			s.pen.strike = true
		case p == 22:
			s.pen.bold, s.pen.faint = false, false
		case p == 23:
			s.pen.italic = false
		case p == 24:
			s.pen.ul = false
		case p == 27:
			s.pen.rev = false
		case p == 29:
			s.pen.strike = false
		case p >= 30 && p <= 37:
			s.pen.fg = ansi16(p - 30)
		case p >= 90 && p <= 97:
			s.pen.fg = ansi16(p - 90 + 8)
		case p >= 40 && p <= 47:
			s.pen.bg = ansi16(p - 40)
		case p >= 100 && p <= 107:
			s.pen.bg = ansi16(p - 100 + 8)
		case p == 39:
			s.pen.fg = ""
		case p == 49:
			s.pen.bg = ""
		case p == 38 || p == 48 || p == 58:
			var c string
			if i+1 < len(ps) && ps[i+1] == 5 && i+2 < len(ps) {
				c = ansi256(ps[i+2])
				i += 2
			} else if i+1 < len(ps) && ps[i+1] == 2 && i+4 < len(ps) {
				c = fmt.Sprintf("#%02x%02x%02x", ps[i+2]&255, ps[i+3]&255, ps[i+4]&255)
				i += 4
			}
			switch p {
			case 38:
				s.pen.fg = c
			case 48:
				s.pen.bg = c
			}
		}
	}
}

var base16 = []string{"#000000", "#cd0000", "#00cd00", "#cdcd00", "#0000ee", "#cd00cd", "#00cdcd", "#e5e5e5",
	"#7f7f7f", "#ff0000", "#00ff00", "#ffff00", "#5c5cff", "#ff00ff", "#00ffff", "#ffffff"}

func ansi16(n int) string { return base16[n&15] }

func ansi256(n int) string {
	switch {
	case n < 16:
		return ansi16(n)
	case n < 232:
		n -= 16
		lv := func(v int) int {
			if v == 0 {
				return 0
			}
			return 55 + v*40
		}
		return fmt.Sprintf("#%02x%02x%02x", lv(n/36), lv(n/6%6), lv(n%6))
	default:
		g := 8 + (n-232)*10
		return fmt.Sprintf("#%02x%02x%02x", g, g, g)
	}
}

// svg draws the screen: a rect per run of one background, a text per run
// of one pen.
func (s *screen) svg() string {
	const cw, ch = 8, 17
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" font-family="Menlo, monospace" font-size="14">`, s.w*cw, s.h*ch)
	fmt.Fprintf(&b, `<rect width="100%%" height="100%%" fill="%s"/>`, defaultBG)
	colours := func(a cellAttr) (fg, bg string) {
		fg, bg = a.fg, a.bg
		if fg == "" {
			fg = defaultFG
		}
		if bg == "" {
			bg = defaultBG
		}
		if a.rev {
			fg, bg = bg, fg
		}
		return fg, bg
	}
	for y, row := range s.cells {
		for x := 0; x < len(row); {
			_, bg := colours(row[x].a)
			e := x
			for e < len(row) {
				if _, b2 := colours(row[e].a); b2 != bg {
					break
				}
				e++
			}
			if bg != defaultBG {
				fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" fill="%s"/>`, x*cw, y*ch, (e-x)*cw, ch, bg)
			}
			x = e
		}
		for x := 0; x < len(row); x++ {
			c := row[x]
			if c.r == ' ' || c.r == 0 {
				continue
			}
			fg, _ := colours(c.a)
			attr := ""
			if c.a.bold {
				attr += ` font-weight="bold"`
			}
			if c.a.faint {
				attr += ` opacity="0.6"`
			}
			if c.a.italic {
				attr += ` font-style="italic"`
			}
			if c.a.ul || c.a.strike {
				d := "underline"
				if c.a.strike {
					d = "line-through"
				}
				attr += ` text-decoration="` + d + `"`
			}
			fmt.Fprintf(&b, `<text x="%d" y="%d" fill="%s"%s>%s</text>`, x*cw, y*ch+13, fg, attr, html.EscapeString(string(c.r)))
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}
