package layout

import "math"

// There is one layout, triage: Evidence, the center and the Inspector
// side by side. Its borders can be dragged, and ui.toml keeps where they
// were left (Sizes, SetSizes). There are no other layouts and no layout
// files.

// The panels the layout arranges.
const (
	Evidence  ID = "evidence"
	Center    ID = "center"
	Inspector ID = "inspector"
)

// panelMin is each panel's smallest useful size.
var panelMin = map[ID]Size{
	Evidence:  {W: 16, H: 4},
	Center:    {W: 30, H: 4},
	Inspector: {W: 16, H: 4},
}

// Name is the one layout's name: the key ui.toml's layout_sizes keeps its
// dragged borders under.
const Name = "triage"

// maxCells is the most cells a fixed side can have.
const maxCells = 1000

// Clone copies a tree.
func Clone(n *Node) *Node {
	if n == nil {
		return nil
	}
	c := *n
	c.A, c.B = Clone(n.A), Clone(n.B)
	return &c
}

// Sizes lists the tree's split sizes, outer splits first: a fixed
// side's cells, or the first side's share. It is what ui.toml keeps of
// borders that were dragged.
func Sizes(root *Node) []float64 {
	var out []float64
	var walk func(*Node)
	walk = func(n *Node) {
		if n == nil || n.IsLeaf() {
			return
		}
		if n.Fixed > 0 {
			out = append(out, float64(n.Fixed))
		} else {
			out = append(out, n.Ratio)
		}
		walk(n.A)
		walk(n.B)
	}
	walk(root)
	return out
}

// SetSizes puts sizes (as Sizes lists them) on the tree. Sizes that are
// not this tree's (another count, cells where a share belongs) change
// nothing and it reports false.
func SetSizes(root *Node, sizes []float64) bool {
	var splits []*Node
	var walk func(*Node)
	walk = func(n *Node) {
		if n == nil || n.IsLeaf() {
			return
		}
		splits = append(splits, n)
		walk(n.A)
		walk(n.B)
	}
	walk(root)
	if len(splits) != len(sizes) {
		return false
	}
	for i, n := range splits {
		v := sizes[i]
		switch {
		case math.IsNaN(v):
			return false
		case n.Fixed > 0 && (v < 1 || v > maxCells || v != math.Trunc(v)):
			return false
		case n.Fixed == 0 && (v <= 0 || v >= 1):
			return false
		}
	}
	for i, n := range splits {
		if n.Fixed > 0 {
			n.Fixed = int(sizes[i])
		} else {
			n.Ratio = sizes[i]
		}
	}
	return true
}

func leaf(id ID) *Node { return &Node{Panel: id, Min: panelMin[id]} }

// Triage is the layout's tree, with its borders where they start.
func Triage() *Node {
	return SplitFixed(Horizontal, SideA, 28, leaf(Evidence),
		SplitFixed(Horizontal, SideB, 26, leaf(Center), leaf(Inspector)))
}
