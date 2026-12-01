package tui

import (
	"image"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/charmbracelet/x/ansi"
)

// layer is one part of the frame: a bar, a panel or an overlay, drawn at
// (x, y) over the layers of a lower z (and, at the same z, over the ones
// added before it). It is lipgloss's Layer without the measuring: a
// lipgloss.NewLayer measures its content when it is made, and the
// compositor measured it again, every frame. The frame's
// composer measures a layer only when its content changed.
type layer struct {
	content string
	id      string
	x, y, z int
}

func newLayer(content string) *layer { return &layer{content: content} }

func (l *layer) X(x int) *layer      { l.x = x; return l }
func (l *layer) Y(y int) *layer      { l.y = y; return l }
func (l *layer) Z(z int) *layer      { l.z = z; return l }
func (l *layer) ID(id string) *layer { l.id = id; return l }

func (l *layer) GetX() int { return l.x }
func (l *layer) GetY() int { return l.y }

// Width and Height are the cells the content takes (its widest line, its
// lines).
func (l *layer) Width() int  { return lipgloss.Width(l.content) }
func (l *layer) Height() int { return lipgloss.Height(l.content) }

// composer draws the frame's layers into one cell buffer that is kept
// from frame to frame. A layer whose content
// and place are what they were last frame is not parsed again, unless a
// layer under it was redrawn. A layer whose content changed has only its
// changed lines drawn again, each in its own row, when the lines around
// them end with every style off (as Paint ends each); otherwise it is
// drawn whole. Only the rows something was drawn in are rendered again,
// and a frame in which nothing moved is the last frame's string, so
// Bubble Tea's renderer sees the same view and writes nothing. The frame
// it gives is the one lipgloss's Compositor made for the same layers: the
// same cells, each row rendered and trimmed of trailing spaces as
// Canvas.Render does (TestComposerMatchesLipgloss).
type composer struct {
	buf   *uv.Buffer
	drawn []drawnLayer // last frame's layers, in drawing order
	rows  []string     // each row as rendered, trailing spaces trimmed
	frame string
	full  bool // the next frame redraws everything
}

// drawnLayer is a layer as it was drawn: its content as the layer gave it
// (raw) and as it was drawn (cleaned, and cut into lines with the cells
// each takes), and the cells it covered.
type drawnLayer struct {
	id         string
	x, y, z    int
	raw, clean string
	lines      []string
	widths     []int
	b          image.Rectangle

	// Scratch, for the frame being drawn: how the layer is drawn, the
	// lines that changed (drawPart), and the index of last frame's layer
	// it is (-1 for none).
	how     drawHow
	changed []int
	prev    int
}

// drawHow is how a layer is drawn this frame.
type drawHow int

const (
	drawAll  drawHow = iota // every line
	drawNone                // nothing changed: drawn again only over what was
	drawPart                // the lines that changed, each in its own row
)

// lineReset is how a painted line ends (theme.Tokens.Paint): every style
// off, so the line after it starts from none.
const lineReset = "\x1b[m"

// cellScreen is a Buffer measured as lipgloss's Canvas measures it.
type cellScreen struct{ *uv.Buffer }

func (cellScreen) WidthMethod() uv.WidthMethod { return ansi.GraphemeWidth }

// invalidate makes the next frame redraw every layer and row.
func (c *composer) invalidate() { c.full = true }

// compose draws ls and returns the frame. clean is applied to a layer's
// content when it changed (the screen's last guard); onClean,
// when set, hears of each layer it changed.
func (c *composer) compose(ls []*layer, clean func(string) string, onClean func(id, before string)) string {
	cur := make([]drawnLayer, 0, len(ls))
	for _, l := range ls {
		cur = append(cur, c.measure(l, clean, onClean))
	}
	// Lowest z first; at one z, in the order given (lipgloss sorts the
	// same way, and with no more layers than it sorts stably).
	slices.SortStableFunc(cur, func(a, b drawnLayer) int { return a.z - b.z })

	var bounds image.Rectangle
	for _, d := range cur {
		bounds = bounds.Union(d.b)
	}
	w, h := bounds.Max.X, bounds.Max.Y // the canvas starts at (0, 0), as lipgloss's does
	if c.buf == nil || c.buf.Width() != w || c.buf.Height() != h {
		c.buf = uv.NewBuffer(w, h)
		c.rows = make([]string, h)
		c.full = true
	}
	scr := cellScreen{c.buf}
	area := c.buf.Bounds()
	dirtyRows := make([]bool, h)
	var stale []image.Rectangle // cells to draw again: what moved, and what was redrawn over them
	if c.full {
		c.buf.Clear()
		stale = append(stale, area)
		markRows(dirtyRows, area)
	} else {
		// A layer that went, moved or changed (and is not drawn in part):
		// its old cells are cleared, and whatever covers them is drawn
		// again.
		held := make([]bool, len(c.drawn))
		for _, d := range cur {
			if d.prev >= 0 && d.how != drawAll {
				held[d.prev] = true
			}
		}
		for j, p := range c.drawn {
			if !held[j] {
				r := p.b.Intersect(area)
				c.buf.ClearArea(r)
				stale = append(stale, r)
				markRows(dirtyRows, r)
			}
		}
	}
	for i := range cur {
		d := &cur[i]
		how := d.how
		if c.full {
			how = drawAll
		} else if how != drawAll && overlapsAny(d.b, stale) {
			how = drawAll // what was under it was drawn again
		}
		switch how {
		case drawAll:
			uv.NewStyledString(d.clean).Draw(scr, d.b)
			stale = append(stale, d.b)
			markRows(dirtyRows, d.b.Intersect(area))
		case drawPart:
			for _, k := range d.changed {
				r := image.Rect(d.b.Min.X, d.b.Min.Y+k, d.b.Max.X, d.b.Min.Y+k+1)
				uv.NewStyledString(d.lines[k]).Draw(scr, r)
				stale = append(stale, r)
				markRows(dirtyRows, r.Intersect(area))
			}
		}
	}
	changed := false
	for y, dirty := range dirtyRows {
		if !dirty {
			continue
		}
		row := strings.TrimRight(c.buf.Line(y).Render(), " ")
		if row != c.rows[y] {
			c.rows[y] = row
			changed = true
		}
	}
	if changed || c.full || c.frame == "" {
		c.frame = strings.Join(c.rows, "\n")
	}
	c.full = false
	for i := range cur {
		cur[i].changed, cur[i].prev = nil, -1
	}
	c.drawn = cur
	return c.frame
}

// measure is l as it will be drawn: matched to last frame's layer, cleaned
// and measured where its content changed, and how it is to be drawn.
func (c *composer) measure(l *layer, clean func(string) string, onClean func(id, before string)) drawnLayer {
	d := drawnLayer{id: l.id, x: l.x, y: l.y, z: l.z, raw: l.content, prev: c.find(l)}
	var p *drawnLayer
	if d.prev >= 0 {
		p = &c.drawn[d.prev]
	}
	if p != nil && p.raw == l.content {
		d.clean, d.lines, d.widths = p.clean, p.lines, p.widths
		d.b = p.b.Sub(image.Pt(p.x, p.y)).Add(image.Pt(l.x, l.y))
		d.how = drawAll
		if p.x == l.x && p.y == l.y && p.z == l.z {
			d.how = drawNone
		}
		return d
	}
	d.clean = clean(l.content)
	if onClean != nil && d.clean != l.content {
		onClean(l.id, l.content)
	}
	d.lines = strings.Split(d.clean, "\n")
	d.widths = make([]int, len(d.lines))
	same := p != nil && p.x == l.x && p.y == l.y && p.z == l.z && len(p.lines) == len(d.lines)
	w := 0
	for k, line := range d.lines {
		if same && p.lines[k] == line {
			d.widths[k] = p.widths[k]
		} else {
			d.widths[k] = ansi.StringWidth(line) // lipgloss.Width's measure
			if same {
				d.changed = append(d.changed, k)
			}
		}
		w = max(w, d.widths[k])
	}
	d.b = image.Rect(l.x, l.y, l.x+w, l.y+len(d.lines))
	d.how = drawAll
	if same && d.b == p.b && c.partOK(p, &d) {
		d.how = drawPart
	}
	return d
}

// partOK reports whether d's changed lines can be drawn alone over last
// frame's p: each starts with every style off (it is the first line, or
// the line before it ends with a reset) and ends so, now and before, so
// no line that stays carries a style from one that changed.
func (c *composer) partOK(p, d *drawnLayer) bool {
	for _, k := range d.changed {
		if !strings.HasSuffix(d.lines[k], lineReset) || !strings.HasSuffix(p.lines[k], lineReset) {
			return false
		}
		if k > 0 && !strings.HasSuffix(d.lines[k-1], lineReset) {
			return false
		}
	}
	return true
}

func overlapsAny(b image.Rectangle, rs []image.Rectangle) bool {
	for _, r := range rs {
		if b.Overlaps(r) {
			return true
		}
	}
	return false
}

// find is the index of last frame's layer that l is: the one with its ID,
// or for a layer with none (the bars), the one at its place; -1 for none.
func (c *composer) find(l *layer) int {
	for i := range c.drawn {
		p := &c.drawn[i]
		if p.id != l.id {
			continue
		}
		if l.id != "" || p.x == l.x && p.y == l.y {
			return i
		}
	}
	return -1
}

func markRows(rows []bool, r image.Rectangle) {
	for y := max(r.Min.Y, 0); y < min(r.Max.Y, len(rows)); y++ {
		rows[y] = true
	}
}

// hit is the top-most layer with an ID that covers (x, y) in the last
// frame, and its cells (lipgloss's Compositor.Hit).
func (c *composer) hit(x, y int) (string, image.Rectangle, bool) {
	pt := image.Pt(x, y)
	for i := len(c.drawn) - 1; i >= 0; i-- {
		d := c.drawn[i]
		if d.id != "" && pt.In(d.b) {
			return d.id, d.b, true
		}
	}
	return "", image.Rectangle{}, false
}
