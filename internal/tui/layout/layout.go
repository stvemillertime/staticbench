// Package layout is the tiling engine's geometry:
// a split tree solved into rectangles, hit-testing of split
// borders, geometric focus neighbours and zoom. It does no rendering, so all
// of it is unit-testable.
//
// Every panel draws its own border inside its rectangle, so two panels that
// meet share no cells: the boundary of a split is A's last column (or row)
// and B's first.
package layout

import (
	"maps"
	"math"
)

// ID names a panel.
type ID string

// Rect is a cell rectangle.
type Rect struct{ X, Y, W, H int }

// Contains reports whether the cell (x, y) is inside r.
func (r Rect) Contains(x, y int) bool {
	return x >= r.X && x < r.X+r.W && y >= r.Y && y < r.Y+r.H
}

// Empty reports whether r has no cells.
func (r Rect) Empty() bool { return r.W <= 0 || r.H <= 0 }

// Size is a width and height in cells.
type Size struct{ W, H int }

// Axis is the direction a split divides its rectangle along.
type Axis int

const (
	Horizontal Axis = iota // side by side: A left, B right
	Vertical               // stacked: A above, B below
)

// Side is one child of a split.
type Side int

const (
	SideA Side = iota
	SideB
)

// Node is either a leaf (Panel set) or a split (A and B set).
type Node struct {
	Panel ID
	Min   Size // leaf minimum; the solver honours it while space allows
	Axis  Axis
	// Ratio is the share of the split's length that A gets, when Fixed is 0.
	Ratio float64
	// Fixed > 0 gives FixedSide exactly that many cells (within minimums),
	// and the other side everything else, so a growing terminal widens the
	// other side only. The layout (Triage) fixes the side panels so extra
	// space goes to the center view first.
	Fixed     int
	FixedSide Side
	A, B      *Node
}

// Leaf makes a panel node.
func Leaf(id ID, min Size) *Node { return &Node{Panel: id, Min: min} }

// Split makes a proportional split.
func Split(axis Axis, ratio float64, a, b *Node) *Node {
	return &Node{Axis: axis, Ratio: clampRatio(ratio), A: a, B: b}
}

// SplitFixed makes a split where side gets a fixed number of cells.
func SplitFixed(axis Axis, side Side, cells int, a, b *Node) *Node {
	return &Node{Axis: axis, Ratio: 0.5, Fixed: max(cells, 1), FixedSide: side, A: a, B: b}
}

// IsLeaf reports whether n is a panel.
func (n *Node) IsLeaf() bool { return n.A == nil || n.B == nil }

func clampRatio(r float64) float64 {
	if math.IsNaN(r) {
		return 0.5
	}
	return min(max(r, 0), 1)
}

// folds is the set of folded panels and the cells each gets along its
// split, whatever its minimum: one for a strip beside the center, none
// for a hidden panel (a page the panel has
// nothing to say about does not show it at all).
type folds map[ID]int

func (f folds) leaf(n *Node) bool {
	if n == nil || !n.IsLeaf() {
		return false
	}
	_, ok := f[n.Panel]
	return ok
}

// minSize is the smallest rectangle the subtree can be solved into without
// cutting a panel below its minimum.
func minSize(n *Node) Size { return folds(nil).minSize(n) }

func (f folds) minSize(n *Node) Size {
	if n.IsLeaf() {
		if c, ok := f[n.Panel]; ok {
			return Size{c, c}
		}
		return n.Min
	}
	a, b := f.minSize(n.A), f.minSize(n.B)
	if n.Axis == Horizontal {
		return Size{a.W + b.W, max(a.H, b.H)}
	}
	return Size{max(a.W, b.W), a.H + b.H}
}

func along(axis Axis, s Size) int {
	if axis == Horizontal {
		return s.W
	}
	return s.H
}

func length(axis Axis, r Rect) int {
	if axis == Horizontal {
		return r.W
	}
	return r.H
}

// splitAt is how many cells A gets out of total.
func (f folds) splitAt(n *Node, total int) int {
	switch {
	case total <= 1:
	case f.leaf(n.A) && !f.leaf(n.B):
		return min(f[n.A.Panel], total)
	case f.leaf(n.B) && !f.leaf(n.A):
		return total - min(f[n.B.Panel], total)
	}
	var want int
	switch {
	case n.Fixed > 0 && n.FixedSide == SideA:
		want = n.Fixed
	case n.Fixed > 0:
		want = total - n.Fixed
	default:
		want = int(math.Round(n.Ratio * float64(total)))
	}
	return clampSplit(want, total, along(n.Axis, f.minSize(n.A)), along(n.Axis, f.minSize(n.B)))
}

// clampSplit keeps both sides at their minimums when they fit, and shares
// the space in proportion to the minimums when they do not.
func clampSplit(want, total, minA, minB int) int {
	if total <= 0 {
		return 0
	}
	if minA+minB > total {
		if minA+minB == 0 {
			return total / 2
		}
		return int(math.Round(float64(total) * float64(minA) / float64(minA+minB)))
	}
	return min(max(want, minA), total-minB)
}

func divide(axis Axis, r Rect, a int) (Rect, Rect) {
	if axis == Horizontal {
		return Rect{r.X, r.Y, a, r.H}, Rect{r.X + a, r.Y, r.W - a, r.H}
	}
	return Rect{r.X, r.Y, r.W, a}, Rect{r.X, r.Y + a, r.W, r.H - a}
}

// SplitGeom is one solved split: its rectangle and A's length.
type SplitGeom struct {
	Node  *Node
	Rect  Rect
	ASize int
}

// Solve tiles r with the tree's panels. The rectangles never overlap and
// together cover r exactly (some may be empty when r is very small).
func Solve(root *Node, r Rect) map[ID]Rect {
	out := map[ID]Rect{}
	folds(nil).solve(root, r, out, nil)
	return out
}

func (f folds) solve(n *Node, r Rect, out map[ID]Rect, splits *[]SplitGeom) {
	if n == nil {
		return
	}
	if n.IsLeaf() {
		out[n.Panel] = r
		return
	}
	a := f.splitAt(n, length(n.Axis, r))
	if splits != nil {
		*splits = append(*splits, SplitGeom{Node: n, Rect: r, ASize: a})
	}
	ra, rb := divide(n.Axis, r, a)
	f.solve(n.A, ra, out, splits)
	f.solve(n.B, rb, out, splits)
}

// Layout is a tree plus its last solved geometry and zoom state.
type Layout struct {
	Root   *Node
	zoom   ID
	fold   folds
	area   Rect
	rects  map[ID]Rect
	splits []SplitGeom
}

// New wraps a tree.
func New(root *Node) *Layout { return &Layout{Root: root, rects: map[ID]Rect{}} }

// Solve lays the tree out in area and remembers the geometry for hit tests
// and neighbours. While zoomed, the zoomed panel gets all of area and no
// other panel is present.
func (l *Layout) Solve(area Rect) map[ID]Rect {
	l.area = area
	l.rects = map[ID]Rect{}
	l.splits = l.splits[:0]
	if l.zoom != "" && l.find(l.zoom) != nil {
		l.rects[l.zoom] = area
		return l.rects
	}
	l.zoom = ""
	l.fold.solve(l.Root, area, l.rects, &l.splits)
	return l.rects
}

// SetFolded folds the panels ids and hides the panels hidden (and opens
// the rest), solving again when that changes anything: a folded panel is
// a one-cell strip beside its neighbour (a narrow screen
// keeps its width for the center), a hidden one has no cell at all, so
// it is not Visible, has no border to drag and is nobody's Neighbor. It
// reports whether anything changed.
func (l *Layout) SetFolded(ids, hidden []ID) bool {
	next := folds{}
	for _, id := range ids {
		next[id] = 1
	}
	for _, id := range hidden {
		next[id] = 0
	}
	if maps.Equal(next, l.fold) {
		return false
	}
	l.fold = next
	l.Solve(l.area)
	return true
}

// Folded reports whether panel id is folded to a strip.
func (l *Layout) Folded(id ID) bool { return l.fold[id] == 1 }

// Hidden reports whether panel id is hidden.
func (l *Layout) Hidden(id ID) bool {
	c, ok := l.fold[id]
	return ok && c == 0
}

// Rect is a panel's rectangle from the last Solve.
func (l *Layout) Rect(id ID) (Rect, bool) {
	r, ok := l.rects[id]
	return r, ok
}

// Panels lists the leaves in tree order (left to right, top to bottom).
func (l *Layout) Panels() []ID {
	var ids []ID
	var walk func(*Node)
	walk = func(n *Node) {
		if n == nil {
			return
		}
		if n.IsLeaf() {
			ids = append(ids, n.Panel)
			return
		}
		walk(n.A)
		walk(n.B)
	}
	walk(l.Root)
	return ids
}

// Visible lists the panels with a non-empty rectangle, in tree order.
func (l *Layout) Visible() []ID {
	var ids []ID
	for _, id := range l.Panels() {
		if r, ok := l.rects[id]; ok && !r.Empty() {
			ids = append(ids, id)
		}
	}
	return ids
}

// PanelAt is the panel under the cell (x, y).
func (l *Layout) PanelAt(x, y int) (ID, bool) {
	for id, r := range l.rects {
		if r.Contains(x, y) {
			return id, true
		}
	}
	return "", false
}

// HitBorder finds the split whose boundary is under (x, y): A's last or B's
// first column for a horizontal split, row for a vertical one. Outer splits
// win over inner ones.
func (l *Layout) HitBorder(x, y int) (*Node, bool) {
	for _, g := range l.splits {
		if !g.Rect.Contains(x, y) || g.ASize <= 0 || g.ASize >= length(g.Node.Axis, g.Rect) {
			continue
		}
		pos, edge := x, g.Rect.X+g.ASize
		if g.Node.Axis == Vertical {
			pos, edge = y, g.Rect.Y+g.ASize
		}
		if pos == edge-1 || pos == edge {
			return g.Node, true
		}
	}
	return nil, false
}

// Geom is the last solved geometry of split n.
func (l *Layout) Geom(n *Node) (SplitGeom, bool) {
	for _, g := range l.splits {
		if g.Node == n {
			return g, true
		}
	}
	return SplitGeom{}, false
}

// SetSplit gives A aSize cells (clamped to both sides' minimums) by updating
// the split's Fixed size or Ratio, and re-solves. It is what a border drag
// calls.
func (l *Layout) SetSplit(n *Node, aSize int) bool {
	g, ok := l.Geom(n)
	if !ok {
		return false
	}
	total := length(n.Axis, g.Rect)
	a := clampSplit(aSize, total, along(n.Axis, minSize(n.A)), along(n.Axis, minSize(n.B)))
	switch {
	case n.Fixed > 0 && n.FixedSide == SideA:
		n.Fixed = max(a, 1)
	case n.Fixed > 0:
		n.Fixed = max(total-a, 1)
	case total > 0:
		n.Ratio = float64(a) / float64(total)
	}
	l.Solve(l.area)
	return true
}

// Grow makes panel id delta cells larger along axis (smaller when delta is
// negative) by moving the boundary of the nearest enclosing split on that
// axis. It reports false when no such split exists.
func (l *Layout) Grow(id ID, axis Axis, delta int) bool {
	path := l.path(id)
	for i := len(path) - 2; i >= 0; i-- {
		n := path[i]
		if n.Axis != axis {
			continue
		}
		g, ok := l.Geom(n)
		if !ok {
			return false
		}
		if path[i+1] == n.A {
			return l.SetSplit(n, g.ASize+delta)
		}
		return l.SetSplit(n, g.ASize-delta)
	}
	return false
}

// Zoom toggles zoom on id: zooming the zoomed panel restores the layout.
// It reports whether id is now zoomed.
func (l *Layout) Zoom(id ID) bool {
	if l.zoom == id || l.find(id) == nil {
		l.zoom = ""
	} else {
		l.zoom = id
	}
	l.Solve(l.area)
	return l.zoom != ""
}

// Zoomed is the zoomed panel, or "".
func (l *Layout) Zoomed() ID { return l.zoom }

func (l *Layout) find(id ID) *Node {
	p := l.path(id)
	if len(p) == 0 {
		return nil
	}
	return p[len(p)-1]
}

// path is the chain of nodes from the root to the leaf id.
func (l *Layout) path(id ID) []*Node {
	var out []*Node
	var walk func(*Node) bool
	walk = func(n *Node) bool {
		if n == nil {
			return false
		}
		out = append(out, n)
		if n.IsLeaf() && n.Panel == id || !n.IsLeaf() && (walk(n.A) || walk(n.B)) {
			return true
		}
		out = out[:len(out)-1]
		return false
	}
	walk(l.Root)
	return out
}

// Direction is a focus move.
type Direction int

const (
	Left Direction = iota
	Down
	Up
	Right
)

// Neighbor is the visible panel geometrically next to id in direction d:
// the nearest one beyond id's edge that overlaps it on the other axis,
// preferring the largest overlap, then the top-most or left-most.
func (l *Layout) Neighbor(id ID, d Direction) (ID, bool) {
	r, ok := l.rects[id]
	if !ok || r.Empty() {
		return "", false
	}
	var best ID
	bestDist, bestOv, bestPos := math.MaxInt, -1, math.MaxInt
	for _, cid := range l.Visible() {
		if cid == id {
			continue
		}
		c := l.rects[cid]
		var dist, ov, pos int
		switch d {
		case Left:
			dist, ov, pos = r.X-(c.X+c.W), overlap(r.Y, r.H, c.Y, c.H), c.Y
		case Right:
			dist, ov, pos = c.X-(r.X+r.W), overlap(r.Y, r.H, c.Y, c.H), c.Y
		case Up:
			dist, ov, pos = r.Y-(c.Y+c.H), overlap(r.X, r.W, c.X, c.W), c.X
		case Down:
			dist, ov, pos = c.Y-(r.Y+r.H), overlap(r.X, r.W, c.X, c.W), c.X
		}
		if dist < 0 || ov <= 0 {
			continue
		}
		if dist < bestDist || dist == bestDist && (ov > bestOv || ov == bestOv && pos < bestPos) {
			best, bestDist, bestOv, bestPos = cid, dist, ov, pos
		}
	}
	return best, best != ""
}

func overlap(a, alen, b, blen int) int {
	return min(a+alen, b+blen) - max(a, b)
}
