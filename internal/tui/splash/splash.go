// Package splash is the opening animation: a cat on a
// bench press, seen from the front, with four plates on each side of the
// bar. The cat unracks the bar, holds it at lockout (an
// isometric hold: the arms, the bar and the plates shake) and racks it
// again. The analyst asked for it to be "quick, but not too quick"; it
// runs Length and Settings switches it off (ui.toml's splash = false).
//
// The package only draws: At gives the frame for a time since the start,
// as runs of text with the theme role each is drawn in. The App owns the
// clock (a tick), the layer and the keys that skip it.
package splash

import (
	"time"

	"staticbench/internal/theme"
)

// W and H are the animation's size in cells; a screen smaller than that
// gets no animation (Fits).
const (
	W = 62
	H = 22
)

// Tick is how often a frame is drawn while the animation runs.
const Tick = 60 * time.Millisecond

// The timeline. The hold is the longest part: long enough to see the
// shaking, short enough that the app is in front of the analyst in about
// four seconds.
const (
	racked  = 450 * time.Millisecond  // still, on the hooks
	liftOff = 150 * time.Millisecond  // off the hooks, arms straight
	moveOut = 300 * time.Millisecond  // out over the chest, two steps
	hold    = 2200 * time.Millisecond // the isometric hold
	moveIn  = 300 * time.Millisecond  // back over the hooks
	setDown = 150 * time.Millisecond  // down onto them
	relief  = 450 * time.Millisecond  // racked, stay stronk
	// Length is the whole animation.
	Length = racked + liftOff + moveOut + hold + moveIn + setDown + relief
)

// Seg is a run of one line drawn in one role.
type Seg struct {
	Text string
	Role theme.Role
}

// The roles the parts are drawn in, from the theme like every color.
const (
	rolePlate = theme.CountMal
	roleBar   = theme.Text
	roleRack  = theme.Border
	roleBody  = theme.TitleFocus
	roleFace  = theme.Title
	roleSweat = theme.SynLiteral
	roleShake = theme.LintWarning
	roleBench = theme.Dim
	roleText  = theme.Dim
)

// Holding is the cat's words over the bar during the hold, each letter
// shaking; Relieved is what it says once the bar is racked.
const (
	Holding  = "isometric hoooollddd"
	Relieved = "~ stay stronk ~"
)

// Caption is the line under the floor; the glossary explains it.
const Caption = "staticbench · any key or click skips"

// pose is what a frame shows.
type pose struct {
	bar    int  // the bar's row
	dx     int  // the bar's and the arms' shift, a column either way
	dropL  int  // the left plates' drop in rows (0 or 1): the bar wobbles
	dropR  int  // the right plates'
	strain int  // 0 calm, 1 bracing, 2 straining, 3 relieved
	shake  bool // vibration marks around the plates and the arms
	sweat  int  // the sweat drop's row below the brow, -1: none
	bend   bool // the arms bow out a little
	tick   int  // the hold's tick from 1, 0 outside the hold: the words over it shake
}

// The rows and columns of the scene. The picture is symmetric: what is
// drawn on the left is drawn mirrored on the right (sym).
const (
	rackRow     = 4           // the bar on the hooks
	liftRow     = 3           // the bar lifted off them
	holdRow     = 5           // the bar out over the chest (nearer, so lower)
	hookRow     = 5           // the J-hooks, under the racked bar
	headRow     = 7           // the cat's ears
	padRow      = 14          // the bench pad, under the cat
	padLeft     = 18          // the pad's left end
	shoulderRow = headRow + 2 // where the arms meet the cat
	wordsRow    = 1           // what the cat says, over the bar
	catMid      = 30          // the cat's middle column: its odd-width parts center here
	floorRow    = 20
	leftPost    = 13 // the rack's left post, two columns
	fist        = 20 // the left fist's first column
)

// body is the cat from the shoulders down to the top of the pad, a row
// each, centered on catMid.
var body = []string{
	`_/     \_`,
	`/         \`,
	`/           \`,
	`( (  )   (  ) )`,
	`_(_(uu)___(uu)_)_`,
}

// mirrored swaps the characters that point one way for the ones that
// point the other.
var mirrored = map[rune]rune{'(': ')', ')': '(', '/': '\\', '\\': '/', '[': ']', ']': '[', '<': '>', '>': '<'}

// At is the frame t after the start; at or past Length it is the last.
func At(t time.Duration) [][]Seg {
	return draw(poseAt(t))
}

func poseAt(t time.Duration) pose {
	p := pose{bar: rackRow, sweat: -1}
	step := func(d time.Duration, n int) int { // which of n equal steps of d t is in
		return min(int(t*time.Duration(n)/d), n-1)
	}
	switch {
	case t < racked:
		return p
	case t < racked+liftOff:
		p.bar, p.strain = liftRow, 1
		return p
	case t < racked+liftOff+moveOut:
		t -= racked + liftOff
		p.bar, p.strain = holdRow, 1
		return p
	case t < racked+liftOff+moveOut+hold:
		t -= racked + liftOff + moveOut
		return holdPose(t)
	case t < racked+liftOff+moveOut+hold+moveIn:
		t -= racked + liftOff + moveOut + hold
		p.bar, p.strain = []int{rackRow + 1, liftRow}[step(moveIn, 2)], 2
		return p
	case t < racked+liftOff+moveOut+hold+moveIn+setDown:
		p.strain = 1
		return p
	default:
		p.strain = 3
		return p
	}
}

// holdPose is the isometric hold t into it: the shaking grows, as it does
// when a hold goes on. Each tick is its own pseudo-random wobble, the same
// every run.
func holdPose(t time.Duration) pose {
	k := int(t / (80 * time.Millisecond))
	p := pose{bar: holdRow, strain: 1, sweat: -1, tick: k + 1}
	r := wobble(k)
	grown := t > hold/3
	if grown {
		p.strain = 2
	}
	p.shake = k%2 == 0 || (grown && r%3 != 0)
	switch r % 4 {
	case 0:
		p.dx = 1
	case 1:
		p.dx = -1
	}
	if !grown && k%3 != 0 {
		p.dx = 0 // early on the bar is still steady
	}
	if grown {
		p.dropL, p.dropR = int(r>>3)&1, int(r>>4)&1
		p.bend = r&0x20 != 0
	}
	// One drop of sweat runs down from the brow over the hold's second half.
	if t > hold/2 {
		p.sweat = min(int((t-hold/2)/(250*time.Millisecond)), 3)
	}
	return p
}

// wobble is a small hash of a tick.
func wobble(k int) uint32 {
	x := uint32(k&0xffff)*2654435761 + 0x9e3779b9 // a tick count is small
	x ^= x >> 15
	x *= 0x2c1b3c6d
	x ^= x >> 12
	return x
}

type cell struct {
	r    rune
	role theme.Role
}

type canvas [H][W]cell

func (c *canvas) put(x, y int, s string, role theme.Role) {
	if y < 0 || y >= H {
		return
	}
	for _, r := range s {
		if x >= 0 && x < W && r != ' ' {
			c[y][x] = cell{r, role}
		}
		x++
	}
}

// mid puts s centered on catMid, shifted by dx.
func (c *canvas) mid(y, dx int, s string, role theme.Role) {
	c.put(catMid-len([]rune(s))/2+dx, y, s, role)
}

// sym puts s at x and its mirror image at the mirrored column, both
// shifted by dx.
func (c *canvas) sym(x, y, dx int, s string, role theme.Role) {
	c.put(x+dx, y, s, role)
	rs := []rune(s)
	m := make([]rune, len(rs))
	for i, r := range rs {
		if o, ok := mirrored[r]; ok {
			r = o
		}
		m[len(rs)-1-i] = r
	}
	c.put(W-x-len(rs)+dx, y, string(m), role)
}

func draw(p pose) [][]Seg {
	var c canvas
	for y := range H {
		for x := range W {
			c[y][x] = cell{' ', roleText}
		}
	}

	// The floor, the rack's posts with their J-hooks, and the bench seen
	// from the front: a long pad on two legs, a flower under it.
	for x := 1; x < W-1; x++ {
		c.put(x, floorRow, "_", roleBench)
	}
	for y := range floorRow + 1 {
		c.sym(leftPost, y, 0, "||", roleRack)
	}
	c.sym(leftPost+2, hookRow, 0, "_", roleRack)
	for x := padLeft + 1; x < W-padLeft-1; x++ {
		c.put(x, padRow-1, "_", roleBench)
	}
	c.sym(padLeft, padRow, 0, "(____________", roleBench)
	for y := padRow + 1; y < floorRow-1; y++ {
		c.sym(padLeft+2, y, 0, "||", roleBench)
	}
	c.sym(padLeft+1, floorRow-2, 0, "_||_", roleBench)
	c.sym(padLeft, floorRow-1, 0, "(____)", roleBench)
	c.put(catMid, floorRow-1, "✿", roleSweat)

	// The arms, slim, from the paws on the bar down and in to the cat's
	// shoulders, as long as the bar is high. They bow out a column when
	// they shake. The right arm mirrors the left about the cat's middle.
	top, end := fist+1, catMid-6 // the arm's column under the paw, at the shoulder
	for y := p.bar + 1; y <= shoulderRow; y++ {
		n, i := shoulderRow-p.bar-1, y-p.bar-1 // the rows below the bar, this one's
		x, dx := end, 0                        // the column, and the bar's shake, fading to the shoulder
		if n > 0 {
			x = top + ((end-top)*i+n/2)/n
			dx = (p.dx*(n-i) + n/2) / n
		}
		if p.bend && i > 0 && i < n {
			x--
		}
		rx := 2*catMid - x - 1 // the right arm's column
		c.put(x+dx, y, "\\\\", roleBody)
		c.put(rx+dx, y, "//", roleBody)
		if p.shake && i == n/2 {
			c.put(x+dx-2, y, "'", roleShake)
			c.put(rx+dx+3, y, "'", roleShake)
		}
	}

	// The cat: ears, face, chest and tummy on the pad, its hind paws
	// hanging over the front of it and its tail out to the side.
	cx := 0 // the head stays still; the arms and the bar shake
	face := [...]string{"( ˶ᵒ ᴗ ᵒ˶ )", "( ˶ᵒ ᴖ ᵒ˶ )", "( ˶> ᴖ <˶ )", "( ˶ᵔ ᵕ ᵔ˶ )"}[p.strain]
	c.mid(headRow, cx, "∧___∧", roleFace)
	c.mid(headRow+1, cx, face, roleFace)
	// Sitting up on the pad: the shoulders, the tummy between the back
	// legs folded under it, and the hind feet on the pad.
	for i, l := range body {
		c.mid(shoulderRow+i, 0, l, roleBody)
	}
	tail := "~~ʚ"
	if p.shake {
		tail = [...]string{"~~ʚ", "~-ʚ", "-~ʚ"}[wobble(p.dx+2)%3]
	}
	c.put(W-padLeft, padRow, tail, roleBody)
	if p.strain == 2 {
		c.mid(headRow-1, cx-4, "\\", roleShake)
		c.mid(headRow-1, cx+4, "/", roleShake)
	}
	if p.strain == 3 {
		c.mid(wordsRow, 0, Relieved, roleText) // over the racked bar
	}
	if p.tick > 0 {
		// Each letter jumps a row now and then, more of them as the hold
		// goes on, so the words shake as the cat does; still readable.
		every, x := uint32(5), catMid-len([]rune(Holding))/2
		if p.strain == 2 {
			every, x = 3, x+p.dx // and the line shakes with the bar
		}
		for i, r := range Holding {
			dy := 0
			if wobble(p.tick*31+i)%every == 0 {
				dy = 1
			}
			c.put(x+i, wordsRow+dy, string(r), roleText)
		}
	}
	if p.sweat >= 0 {
		c.mid(headRow, cx+5, "'", roleSweat) // by the ear
	}

	// The bar, with four plates and a collar on each end; the posts stand
	// in front of it and the fists grip it.
	y := p.bar
	for x := range W {
		if c[y][x].role != roleRack {
			c.put(x, y, "=", roleBar)
		}
	}
	c.sym(fist, y, p.dx, "(uu)", roleBody)
	plates := func(x, drop int) {
		top := y - 3 + drop
		c.put(x, top, ".-.-.-.-.", rolePlate)
		for r := top + 1; r < top+6; r++ {
			c.put(x, r, "|#|#|#|#|", rolePlate)
		}
		c.put(x, top+6, "'-'-'-'-'", rolePlate)
	}
	plates(2+p.dx, p.dropL)
	plates(W-11+p.dx, p.dropR)
	for r := y - 1; r <= y+1; r++ {
		c.put(11+p.dx, r, "[", roleBar)
		c.put(W-12+p.dx, r, "]", roleBar)
	}
	if p.shake {
		for _, d := range []int{-2, 2} {
			c.put(0+p.dx, y+d, "(", roleShake)
			c.put(W-1+p.dx, y+d, ")", roleShake)
		}
	}

	// The caption, centered under the floor.
	c.put((W-len([]rune(Caption)))/2, H-1, Caption, roleText)

	out := make([][]Seg, H)
	for yy := range H {
		var line []Seg
		for xx := range W {
			ce := c[yy][xx]
			if n := len(line); n > 0 && line[n-1].Role == ce.role {
				line[n-1].Text += string(ce.r)
				continue
			}
			line = append(line, Seg{Text: string(ce.r), Role: ce.role})
		}
		out[yy] = line
	}
	return out
}
