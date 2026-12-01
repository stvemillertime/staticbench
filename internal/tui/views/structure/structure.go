// Package structure is the Structure view:
// a foldable tree of the native parsers'
// model (headers, sections with entropy, imports by library, exports,
// symbols, regions, every sb.*/module feature, anomalies), with each fact's
// corpus prevalence beside it, "!" on values rarer in goodware than the
// active profile's threshold and "△" on anomalies.
// Enter (or a double-click) jumps to the node's bytes in Hex.
//
// The tree is built in a job (Build) and handed over whole; the view only
// flattens the open branches, and a frame formats only the visible rows.
package structure

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

type flatRow struct {
	n      *Node
	parent *Node // the row it is under: its group's columns (nil for the first row)
	depth  int
}

// The Structure view's markers: RareMark on a value whose goodware
// prevalence is below the profile's rare_good_pct (the meaning of
// "!"), AnomalyMark on a structural anomaly (the parsers' Anomaly; "!").
const (
	RareMark    = "!"
	AnomalyMark = "△"
)

// SetThresholds makes "!" follow a profile's thresholds (the Evidence
// panel's lens).
func (v *View) SetThresholds(f func() profile.Thresholds) { v.thresholds = f }

// View is the Structure view.
type View struct {
	store func() *session.Store
	prev  bool // an index is open: show prevalence
	// thresholds are the Evidence panel profile's: "!" marks a value whose
	// goodware prevalence is below rare_good_pct.
	thresholds func() profile.Thresholds

	root *Node
	msg  string // why there is no tree ("parsing…", "no native parser")
	// carved is the carver's branch (SetCarved), drawn as the root's last
	// child, or alone when there is no parse.
	carved *Node
	// found is the last branch, "Found in the bytes": the
	// regions of the store that are not a row of the tree (selections,
	// constants, data tables), one row each, then the carved branch.
	// foundN and foundResets are the store's region count and resets it
	// was built from.
	found               *Node
	foundN, foundResets int
	// selections are the case's carted byte ranges (SetSelections),
	// found rows too; selVer is the version the branch was built from.
	selections func() (uint64, []Selection)
	selVer     uint64
	// keep is the Evidence panel's profile (kind == region and the rest
	// filter the found rows); keepVer its version.
	keep    func(*session.Entry) bool
	keepVer func() int
	kver    int
	// facts are the engines' facts (Facts), children of root; factsN,
	// factsResets and factsRoot are the store's feature count, resets and
	// the tree they were put in.
	facts               []*Node
	factsN, factsResets int
	factsRoot           *Node
	// search is the typed search and find its words. kept is the rows
	// the searched tree draws: the ones that hold it (true) and their
	// parents (false). hits counts the first, nodes every row.
	search      string
	find        []string
	kept        map[*Node]bool
	hits, nodes int

	flat   []flatRow
	rights []rowRight // the visible rows' right edges, reused from frame to frame
	nav    views.ListNav
}

// New makes the view; the tree arrives with SetTree.
func New(store func() *session.Store, prevalence bool) *View {
	v := &View{store: store, prev: prevalence, msg: "parsing…", thresholds: func() profile.Thresholds { return profile.DefaultThresholds }}
	v.nav.Vis = 16
	return v
}

// Name implements views.View.
func (v *View) Name() string { return "Structures" }

// Short implements views.Shorter.
func (v *View) Short() string { return "Struct" }

// SetTree installs the parsed tree, or msg when there is none.
func (v *View) SetTree(root *Node, msg string) {
	v.root, v.msg = root, msg
	v.nav.Cur, v.nav.Top = 0, 0
	v.foundN = -1 // the tree's own regions changed: found again
	v.syncFacts()
	v.syncFound()
	v.flatten()
}

// syncFacts puts the engines' facts (Facts) under the format's row when
// the store's feature evidence changed: before the features branch, a
// branch folded or unfolded staying so, the cursor on the row it was on.
func (v *View) syncFacts() {
	st := v.store()
	if st == nil || v.root == nil {
		return
	}
	ents := st.Kind(evidence.KindFeature)
	resets := st.Changes().Resets
	if len(ents) == v.factsN && resets == v.factsResets && v.root == v.factsRoot {
		return
	}
	v.factsN, v.factsResets = len(ents), resets
	cur := v.cursorNode()
	open := map[string]bool{}
	var mark func(n *Node, id string)
	mark = func(n *Node, id string) {
		id += "/" + baseLabel(n.Label)
		if len(n.Children) > 0 {
			open[id] = n.Open
		}
		for _, c := range n.Children {
			mark(c, id)
		}
	}
	if v.factsRoot == v.root {
		for _, f := range v.facts {
			mark(f, "")
		}
		v.root.Children = slices.DeleteFunc(v.root.Children, func(c *Node) bool { return slices.Contains(v.facts, c) })
	}
	v.factsRoot = v.root
	v.facts = Facts(ents)
	var restore func(n *Node, id string)
	restore = func(n *Node, id string) {
		id += "/" + baseLabel(n.Label)
		if o, ok := open[id]; ok {
			n.Open = o
		}
		for _, c := range n.Children {
			restore(c, id)
		}
	}
	for _, f := range v.facts {
		restore(f, "")
		Align(f)
	}
	at := slices.IndexFunc(v.root.Children, func(c *Node) bool {
		return strings.HasPrefix(c.Label, "features (") || strings.HasPrefix(c.Label, "anomalies (") || strings.HasPrefix(c.Label, "capped: ")
	})
	if at < 0 {
		at = len(v.root.Children)
	}
	v.root.Children = slices.Insert(v.root.Children, at, v.facts...)
	alignLevel(v.root)
	v.flatten()
	if cur != nil {
		v.selectNode(func(m *Node) bool { return m == cur || cur.Key != "" && m.Key == cur.Key && m.Label == cur.Label })
	}
}

// baseLabel is a branch's label without its count ("certificates (4)").
func baseLabel(s string) string {
	if i := strings.LastIndex(s, " ("); i > 0 && strings.HasSuffix(s, ")") {
		return s[:i]
	}
	return s
}

// Selection is a carted byte range of the sample (a span item, its key
// region:sel:… once hashed): a row of "Found in the bytes".
type Selection struct {
	Key      string // region:sel:<sha256>, or "" before it is hashed
	Off, Len int64
	Label    string // "selection F-0003 · the config blob"
}

// SetSelections gives the view the case's carted byte ranges, and the
// version that changes with them.
func (v *View) SetSelections(f func() (uint64, []Selection)) { v.selections = f }

// SetRegions makes the found rows follow a profile: keep says whether a
// region passes, ver changes when the profile does. (It was SetFilter
// until the search took the name: views.Filterer.)
func (v *View) SetRegions(keep func(*session.Entry) bool, ver func() int) {
	v.keep, v.keepVer = keep, ver
}

// SetFilter implements views.Filterer: the search.
// The tree lists only the rows that hold every word of it, each under
// its parents, which are drawn unfolded while it is set whatever their
// own fold is: the folds are as they were when it is cleared. Under a
// row that holds it, the row's own fold shows all of its rows.
func (v *View) SetFilter(text string, _ bool) {
	if text == v.search {
		return
	}
	at := v.cursorNode()
	v.search, v.find = text, views.SearchWords(text)
	v.nav.Cur, v.nav.Top = 0, 0
	v.flatten()
	for i, fr := range v.flat {
		if fr.n == at {
			v.nav.Cur = i
		}
	}
	v.nav.EnsureVisible()
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SearchCount implements views.Searcher: the rows that hold the search,
// of every row of the tree.
func (v *View) SearchCount() views.SearchCount {
	return views.SearchCount{Shown: v.hits, Total: v.nodes}
}

// holds reports whether n's own row holds the search.
func (v *View) holds(n *Node) bool {
	if views.MatchWords(v.find, n.Label, n.Detail) {
		return true
	}
	if len(n.Cells) == 0 {
		return false
	}
	return views.MatchWords(v.find, append([]string{n.Label, n.Detail}, n.Cells...)...)
}

// FoundLabel is the last branch's name.
const FoundLabel = "Found in the bytes"

// syncFound rebuilds the "Found in the bytes" branch when the store's
// regions changed: every region that is not a row of the tree, one row
// each by offset, and the carved branch after them. The cursor stays on
// the row it was on.
func (v *View) syncFound() {
	var regs []*session.Entry
	resets := 0
	if st := v.store(); st != nil {
		regs, resets = st.Kind(evidence.KindRegion), st.Changes().Resets
	}
	var sver uint64
	var sels []Selection
	if v.selections != nil {
		sver, sels = v.selections()
	}
	kver := 0
	if v.keepVer != nil {
		kver = v.keepVer()
	}
	if len(regs) == v.foundN && resets == v.foundResets && sver == v.selVer && kver == v.kver {
		return
	}
	v.foundN, v.foundResets, v.selVer, v.kver = len(regs), resets, sver, kver
	cur := v.cursorNode()
	inTree := map[string]bool{}
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.Region != "" {
			inTree[n.Region] = true
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	if v.root != nil {
		walk(v.root)
	}
	var kids []*Node
	for _, e := range regs {
		if inTree[e.Key] || len(e.Spans) == 0 || v.keep != nil && !v.keep(e) {
			continue
		}
		sp := e.Spans[0]
		kids = append(kids, &Node{Label: regionLabel(e), Cells: []string{fmt.Sprintf("%#x", sp.Offset), size(sp.Length)},
			Off: sp.Offset, Len: sp.Length, Key: e.Key, Region: e.Key})
	}
	for _, sl := range sels {
		if sl.Key != "" && slices.ContainsFunc(kids, func(k *Node) bool { return k.Region == sl.Key }) {
			continue
		}
		kids = append(kids, &Node{Label: sl.Label, Cells: []string{fmt.Sprintf("%#x", sl.Off), size(sl.Len)},
			Off: sl.Off, Len: sl.Len, Key: sl.Key, Region: sl.Key})
	}
	slices.SortStableFunc(kids, func(x, y *Node) int { return cmp.Compare(x.Off, y.Off) })
	n := len(kids)
	if v.carved != nil {
		kids = append(kids, v.carved)
		n += len(v.carved.Children)
	}
	if len(kids) == 0 {
		v.found = nil
		v.flatten()
		return
	}
	open := v.found == nil || v.found.Open
	v.found = &Node{Label: fmt.Sprintf("%s (%d)", FoundLabel, n), Detail: "selections, constants, tables and carved objects: not indexed", Open: open,
		Children: kids, Heads: []string{HeadOffset, HeadSize}, Right: []bool{true, true}}
	Align(v.found)
	v.flatten()
	if cur != nil {
		v.selectNode(func(m *Node) bool { return m == cur || cur.Region != "" && m.Region == cur.Region })
	}
}

// regionLabel names a region found in the bytes by its kind.
func regionLabel(e *session.Entry) string {
	kind, _, _ := strings.Cut(strings.TrimPrefix(e.Key, "region:"), ":")
	word := map[string]string{evidence.RegionSel: "selection", "const": "constant", "table": "data table"}[kind]
	if word == "" {
		word = kind
	}
	if e.Value != "" && e.Value != kind {
		word += " " + termsafe.Line(e.Value)
	}
	return word
}

// SelectRegion puts the cursor on the row whose bytes are the region
// key (a section, a header, a row found in the bytes), unfolding what
// hides it (card C-21: a cart item, the history and ev: land here).
func (v *View) SelectRegion(key string) bool {
	v.syncFound()
	return v.selectNode(func(n *Node) bool { return n.Region == key })
}

// SelectSpan puts the cursor on the row of "Found in the bytes" whose
// bytes are exactly [off, off+n) (a selection item not hashed yet), or
// failing that any row of the tree with them.
func (v *View) SelectSpan(off, n int64) bool {
	v.syncFound()
	if v.found != nil {
		for _, c := range v.found.Children {
			if c.Off == off && c.Len == n && c.Ref == 0 {
				return v.selectNode(func(m *Node) bool { return m == c })
			}
		}
	}
	return v.selectNode(func(m *Node) bool { return m.Off == off && m.Len == n && m.Ref == 0 && len(m.Children) == 0 })
}

// selectNode puts the cursor on the first node match finds, unfolding
// its parents.
func (v *View) selectNode(match func(*Node) bool) bool {
	var path []*Node
	var find func(n *Node) bool
	find = func(n *Node) bool {
		if match(n) {
			path = append(path, n)
			return true
		}
		for _, c := range n.Children {
			if find(c) {
				path = append(path, n)
				return true
			}
		}
		return false
	}
	ok := v.root != nil && find(v.root)
	if !ok && v.found != nil {
		path = path[:0]
		ok = find(v.found)
		if ok && v.root != nil {
			v.root.Open = true
		}
	}
	if !ok {
		return false
	}
	for _, n := range path[1:] {
		n.Open = true
	}
	v.flatten()
	for i, fr := range v.flat {
		if fr.n == path[0] {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// SetCarved installs the carved objects' branch (nil: none). It arrives
// after the tree and changes as passwords and XOR candidates land, so
// the cursor stays on its row (a carved row by its Ref) and an archive
// that was folded or unfolded stays so.
func (v *View) SetCarved(n *Node) {
	ref, was := 0, v.nav.Cur
	if c := v.cursorNode(); c != nil {
		ref = c.Ref
	}
	if v.carved != nil && n != nil {
		n.Open = v.carved.Open
		open := map[int]bool{}
		for _, c := range v.carved.Children {
			if c.Ref > 0 && len(c.Children) > 0 {
				open[c.Ref] = c.Open
			}
		}
		for _, c := range n.Children {
			if o, ok := open[c.Ref]; ok && len(c.Children) > 0 {
				c.Open = o
			}
		}
	}
	Align(n)
	v.carved = n
	v.foundN = -1
	v.syncFound()
	v.nav.Cur = min(was, max(v.nav.N-1, 0))
	if ref > 0 {
		v.SelectCarved(ref)
	}
	v.nav.EnsureVisible()
}

// Carved is the number of rows in the carved branch (its header not
// counted), whether shown or folded away.
func (v *View) Carved() int {
	if v.carved == nil {
		return 0
	}
	return len(v.carved.Children)
}

// SelectCarved puts the cursor on the carved row ref, unfolding what
// hides it. Ref 0 is the branch's header.
func (v *View) SelectCarved(ref int) bool {
	if v.carved == nil {
		return false
	}
	if v.root != nil {
		v.root.Open = true
	}
	if v.found != nil {
		v.found.Open = true
	}
	if ref > 0 {
		v.carved.Open = true
		for _, c := range v.carved.Children {
			for _, m := range c.Children {
				if m.Ref == ref {
					c.Open = true
				}
			}
		}
	}
	v.flatten()
	for i, fr := range v.flat {
		if ref == 0 && fr.n == v.carved || ref > 0 && fr.n.Ref == ref {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// SelectLabel puts the cursor on the first row of the parse's tree (not
// the carved branch) whose label starts with prefix, unfolding what
// hides it.
func (v *View) SelectLabel(prefix string) bool {
	if v.root == nil {
		return false
	}
	var path []*Node
	var find func(n *Node, depth int) bool
	find = func(n *Node, depth int) bool {
		if depth > 0 && strings.HasPrefix(n.Label, prefix) {
			path = append(path, n)
			return true
		}
		for _, c := range n.Children {
			if find(c, depth+1) {
				path = append(path, n)
				return true
			}
		}
		return false
	}
	if !find(v.root, 0) {
		return false
	}
	for _, n := range path[1:] {
		n.Open = true
	}
	v.flatten()
	for i, fr := range v.flat {
		if fr.n == path[0] {
			v.nav.Cur = i
			v.nav.EnsureVisible()
			return true
		}
	}
	return false
}

// CursorCarved is the carved row under the cursor: its Ref.
func (v *View) CursorCarved() (int, bool) {
	if n := v.cursorNode(); n != nil && n.Ref > 0 {
		return n.Ref, true
	}
	return 0, false
}

// CarvedAt is the carved row at p; it moves the cursor there.
func (v *View) CarvedAt(p views.Point) (int, bool) {
	if !v.MoveTo(p) {
		return 0, false
	}
	return v.CursorCarved()
}

// CursorLabel is the label of the row under the cursor (tests, Where).
func (v *View) CursorLabel() string {
	if n := v.cursorNode(); n != nil {
		return n.Label
	}
	return ""
}

// Ready reports whether a tree (or the reason for none) has arrived.
func (v *View) Ready() bool { return v.root != nil || v.msg != "parsing…" }

// Rows is the number of visible tree rows.
func (v *View) Rows() int { return len(v.flat) }

func (v *View) flatten() {
	v.flat = v.flat[:0]
	v.mark()
	searched := len(v.find) > 0
	var walk func(n, parent *Node, d int, all bool)
	walk = func(n, parent *Node, d int, all bool) {
		// all: a parent holds the search, so its rows are all drawn.
		own, in := v.kept[n]
		if searched && !all && !in {
			return
		}
		v.flat = append(v.flat, flatRow{n, parent, d})
		all = all || own
		if n.Open || (searched && !all) {
			for _, c := range n.Children {
				walk(c, n, d+1, all)
			}
		}
	}
	rootOpen := false
	if v.root != nil {
		walk(v.root, nil, 0, false)
		_, in := v.kept[v.root]
		rootOpen = v.root.Open || (searched && in)
	}
	switch {
	case v.found == nil:
	case v.root == nil:
		walk(v.found, nil, 0, false)
	case rootOpen:
		walk(v.found, v.root, 1, searched && v.kept[v.root])
	}
	v.nav.N = len(v.flat)
	v.nav.EnsureVisible()
}

// mark finds the rows a searched tree draws (kept) and counts them.
func (v *View) mark() {
	v.hits, v.nodes = 0, 0
	if len(v.find) == 0 {
		v.kept = nil
		return
	}
	v.kept = make(map[*Node]bool, 64)
	var visit func(n *Node) bool
	visit = func(n *Node) bool {
		v.nodes++
		own := v.holds(n)
		under := false
		for _, c := range n.Children {
			if visit(c) {
				under = true
			}
		}
		if own {
			v.hits++
		}
		if own || under {
			v.kept[n] = own
		}
		return own || under
	}
	if v.root != nil {
		visit(v.root)
	}
	if v.found != nil && visit(v.found) && v.root != nil {
		if _, in := v.kept[v.root]; !in {
			v.kept[v.root] = false // the found branch is drawn under the root
		}
	}
}

// cursorNode is the node under the cursor.
func (v *View) cursorNode() *Node {
	if v.nav.Cur < len(v.flat) {
		return v.flat[v.nav.Cur].n
	}
	return nil
}

// key is the node's key as the store holds it (Key, else Alt).
func (v *View) key(n *Node) (*session.Entry, string) {
	st := v.store()
	if st == nil || n == nil {
		return nil, ""
	}
	// Region is not a row's key: a section or a header is asked about,
	// carted as its bytes; it only finds the row (SelectRegion).
	for _, k := range []string{n.Key, n.Alt} {
		if k == "" {
			continue
		}
		if e, ok := st.Key(k); ok {
			return e, k
		}
	}
	return nil, ""
}

// --- navigation ---

func (v *View) Scroll(rows int) { v.nav.ScrollRows(rows) }
func (v *View) Page(halves int) { v.nav.PageHalves(halves) }
func (v *View) Top()            { v.nav.Cur, v.nav.Top = 0, 0 }
func (v *View) Bottom()         { v.nav.Cur = v.nav.N - 1; v.nav.EnsureVisible() }

// Move moves the cursor; left and right close and open branches, as in a
// file tree.
func (v *View) Move(dx, dy int) {
	if dx != 0 && dy == 0 {
		n := v.cursorNode()
		if n == nil {
			return
		}
		switch {
		case dx > 0 && len(n.Children) > 0 && !n.Open:
			n.Open = true
			v.flatten()
		case dx < 0 && n.Open && len(n.Children) > 0:
			n.Open = false
			v.flatten()
		case dx < 0: // go to the parent
			d := v.flat[v.nav.Cur].depth
			for i := v.nav.Cur - 1; i >= 0; i-- {
				if v.flat[i].depth < d {
					v.nav.Cur = i
					v.nav.EnsureVisible()
					break
				}
			}
		}
		return
	}
	v.nav.MoveRows(dy)
}

func (v *View) MoveTo(p views.Point) bool {
	r, ok := v.nav.RowAt(p.Y, 1)
	if ok {
		v.nav.Cur = r
		v.nav.EnsureVisible()
	}
	return ok
}

func (v *View) Hit(p views.Point) views.Zone {
	r, ok := v.nav.RowAt(p.Y, 1)
	if !ok || p.X < 0 {
		return views.ZoneNone
	}
	n := v.flat[r]
	if len(n.n.Children) > 0 && p.X <= 2*n.depth+1 {
		return views.ZoneFold // the ▸/▾ glyph
	}
	return views.ZoneData
}

// ScrollPos implements views.Scroller.
func (v *View) ScrollPos() (top, visible, total int) { return v.nav.ScrollPos() }

// Fold implements views.Folder.
func (v *View) Fold(p *views.Point) bool {
	if p != nil && !v.MoveTo(*p) {
		return false
	}
	n := v.cursorNode()
	if n == nil || len(n.Children) == 0 {
		return false
	}
	n.Open = !n.Open
	v.flatten()
	return true
}

// CursorSpan implements views.Locator: the node's bytes.
func (v *View) CursorSpan() (off, length int64, ok bool) {
	n := v.cursorNode()
	if n == nil || n.Len <= 0 {
		return 0, 0, false
	}
	return n.Off, n.Len, true
}

// SpanAt implements views.Locator.
func (v *View) SpanAt(p views.Point) (off, length int64, ok bool) {
	r, ok := v.nav.RowAt(p.Y, 1)
	if !ok {
		return 0, 0, false
	}
	n := v.flat[r].n
	if n.Len <= 0 {
		return 0, 0, false
	}
	return n.Off, n.Len, true
}

// CursorRecipe is the recipe of the row under the cursor, for a row
// whose content is encoded in the file (Node.Recipe).
func (v *View) CursorRecipe() (string, bool) {
	n := v.cursorNode()
	return recipeOf(n)
}

// RecipeAt is CursorRecipe for the row at p.
func (v *View) RecipeAt(p views.Point) (string, bool) {
	r, ok := v.nav.RowAt(p.Y, 1)
	if !ok {
		return "", false
	}
	return recipeOf(v.flat[r].n)
}

func recipeOf(n *Node) (string, bool) {
	if n == nil || n.Recipe == "" {
		return "", false
	}
	return n.Recipe, true
}

// KeyAt implements views.KeyPointer: the evidence of the row at p.
func (v *View) KeyAt(p views.Point) (string, bool) {
	r, ok := v.nav.RowAt(p.Y, 1)
	if !ok || r >= len(v.flat) {
		return "", false
	}
	_, k := v.key(v.flat[r].n)
	return k, k != ""
}

// InspectKey implements views.Inspectable.
func (v *View) InspectKey() (string, bool) {
	_, k := v.key(v.cursorNode())
	return k, k != ""
}

// InspectRow implements views.RowInspector: a row that is no evidence (a
// document's part, a region, a carved row) gives the Inspector its
// whole text, which the row may have cut: the label, each cell under
// its column's heading, the detail, the note and the bytes.
func (v *View) InspectRow() (views.RowText, bool) {
	if v.nav.Cur >= len(v.flat) {
		return views.RowText{}, false
	}
	fr := v.flat[v.nav.Cur]
	n := fr.n
	if _, k := v.key(n); k != "" {
		return views.RowText{}, false
	}
	r := views.RowText{Title: n.Label}
	if p := fr.parent; p != nil && len(p.Heads) > 0 {
		for k, c := range n.Cells { // each under its column's heading
			label := FieldValue
			if k < len(p.Heads) {
				label = p.Heads[k]
			}
			r.Fields = append(r.Fields, views.RowField{Label: label, Value: c})
		}
	} else if len(n.Cells) > 0 { // a row of its own: its cells as it draws them
		r.Fields = append(r.Fields, views.RowField{Label: FieldValue, Value: strings.Join(n.Cells, "  ")})
	}
	if n.Detail != "" {
		r.Fields = append(r.Fields, views.RowField{Label: FieldDetail, Value: n.Detail})
	}
	if n.Note != "" {
		r.Fields = append(r.Fields, views.RowField{Label: FieldNote, Value: n.Note})
	}
	if n.Len > 0 {
		r.Fields = append(r.Fields, views.RowField{Label: FieldBytes, Value: fmt.Sprintf("%s +%s", hexOff(n.Off), views.Commas(int(n.Len)))})
	}
	if n.Recipe != "" {
		r.Fields = append(r.Fields, views.RowField{Label: FieldRecipe, Value: n.Recipe})
	}
	return r, len(r.Fields) > 0 // a bare heading's label is all there is, and the row shows it
}

// The labels of a row's fields in the Inspector (InspectRow), besides
// its columns' headings. Each has a glossary entry.
const (
	FieldValue  = "value"
	FieldDetail = "detail"
	FieldNote   = "note"
	FieldBytes  = "bytes"
	FieldRecipe = "recipe"
)

// ObjectAt implements views.Contexter.
func (v *View) ObjectAt(p views.Point) views.Object {
	if !v.MoveTo(p) {
		return views.ObjNone
	}
	return v.CursorObject()
}

// CursorObject implements views.Contexter.
func (v *View) CursorObject() views.Object {
	n := v.cursorNode()
	switch {
	case n == nil:
		return views.ObjNone
	case n.Ref > 0:
		return views.ObjCarved
	case len(n.Children) > 0:
		return views.ObjFold
	case n.Len > 0:
		return views.ObjNode
	}
	if _, k := v.key(n); k != "" {
		return views.ObjEvidence
	}
	return views.ObjNone
}

// Where implements views.Describer.
func (v *View) Where() string {
	n := v.cursorNode()
	if n == nil {
		return v.msg
	}
	label := termsafe.Line(n.Label) // the status line's: its hidden characters escaped
	if len(n.Cells) > 0 && fr(v).parent != nil && len(fr(v).parent.Heads) == 0 {
		label += " " + termsafe.Line(n.Cells[0]) // a value row: "image base 0x180000000"
	}
	if n.Len > 0 {
		return label + " @" + hexOff(n.Off)
	}
	return label
}

func hexOff(o int64) string {
	const digits = "0123456789abcdef"
	if o == 0 {
		return "0x0"
	}
	var b [18]byte
	i := len(b)
	for o > 0 {
		i--
		b[i] = digits[o&15]
		o >>= 4
	}
	return "0x" + string(b[i:])
}

// --- rendering ---

// rowRight is what a row draws at the panel's right edge: its marks, and
// its corpus counts, the "…" of counts not resolved yet, or a carved
// row's note.
type rowRight struct {
	anomaly, rare bool
	prev          *evidence.Prevalence // resolved counts
	pending       bool                 // counts asked for, not here yet
	note          string
	hot           bool
}

// rightCols is where the right edge's columns are in one frame. The
// widths are those of the rows on screen, so the counts of every row
// drawn are in two columns and the marks in one, and only the visible
// rows are measured.
type rightCols struct {
	marks  bool // some row on screen has a mark: the two-cell slot is kept
	wm, wg int  // the count columns; both zero when no row has counts
}

// counts is the width of the count columns with the space between.
func (c rightCols) counts() int {
	if c.wm == 0 {
		return 0
	}
	return c.wm + c.wg + 1
}

// right works out what row n draws at the right edge.
func (v *View) right(n *Node) rowRight {
	r := rowRight{anomaly: n.Anomaly}
	if e, _ := v.key(n); e != nil && v.prev && session.Indexed(e.Kind) {
		if e.Resolved {
			r.prev = e.Prevalence
			r.rare = v.thresholds().RareGood(e.Prevalence)
			r.pending = e.Prevalence == nil
		} else {
			r.pending = true
		}
	}
	if n.Note != "" { // a carved row: the corpus lookup, where a feature has its prevalence
		r.note, r.hot, r.prev, r.pending = n.Note, n.Hot, nil, false
	}
	return r
}

// Render implements views.View.
func (v *View) Render(c views.Context) string {
	if c.W <= 0 || c.H <= 0 {
		return ""
	}
	v.syncFacts() // a fact the engines just sent
	v.syncFound() // a region the engines, a cart item or a detector just added
	tk := c.Tokens
	var b strings.Builder
	b.Grow(c.H * (c.W + 32))
	hdr := "native parsers + module features"
	if v.root == nil && v.found != nil {
		hdr = v.msg + " · found in the bytes" // no tree: the found rows are all there is
	}
	right := ""
	if v.prev {
		right = "mal/good"
	}
	b.WriteString(tk.Render(theme.Dim, ansi.Truncate(hdr, max(c.W-len(right)-1, 1), "…")+strings.Repeat(" ", max(c.W-ansi.StringWidth(ansi.Truncate(hdr, max(c.W-len(right)-1, 1), "…"))-len(right), 0))+right))
	if v.root == nil && v.found == nil {
		b.WriteString("\n" + tk.Render(theme.Dim, v.msg))
		return b.String()
	}
	if len(v.flat) == 0 && v.search != "" {
		b.WriteString("\n" + tk.Render(theme.Dim, ansi.Truncate(views.NothingFound, c.W, "…")))
		return b.String()
	}
	v.nav.Vis = max(c.H-1, 1)
	v.nav.EnsureVisible()
	end := min(len(v.flat), v.nav.Top+v.nav.Vis)
	v.rights = v.rights[:0]
	var cols rightCols
	for r := v.nav.Top; r < end; r++ {
		rr := v.right(v.flat[r].n)
		v.rights = append(v.rights, rr)
		cols.marks = cols.marks || rr.anomaly || rr.rare
		if rr.prev != nil {
			m, g := views.BadgeParts(rr.prev)
			if rr.prev.Stale {
				m = "~" + m
			}
			cols.wm, cols.wg = max(cols.wm, ansi.StringWidth(m)), max(cols.wg, ansi.StringWidth(g))
		}
	}
	for r := v.nav.Top; r < end; r++ {
		b.WriteByte('\n')
		v.renderRow(&b, tk, v.flat[r], v.rights[r-v.nav.Top], cols, c.W, r == v.nav.Cur, c.Focused)
	}
	return b.String()
}

// cell is s in a column w wide, against its right edge when right.
func cell(s string, w int, right bool) string {
	pad := strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
	if right {
		return pad + s
	}
	return s + pad
}

// full is the width of the right edge of a row that has counts: what
// every row's table is fitted beside, so a group's columns do not depend
// on which of its rows has counts.
func (c rightCols) full() int {
	w := c.counts()
	if c.marks {
		w += 2
		if c.counts() > 0 {
			w++
		}
	}
	if w > 0 {
		w++ // the gap before it
	}
	return w
}

// renderRow draws one row: the label, the row's cells in its group's
// columns (or, on an unfolded parent, the headings of its children's
// columns), the detail, and at the right edge the marks and the counts.
// A group whose table does not fit beside the counts is drawn with its
// columns a cell apart and no headings (Node.table). A row still too long
// loses its detail first, then its cells from the right, whole; the label
// is cut last, and the right edge stays.
func (v *View) renderRow(b *strings.Builder, tk *theme.Tokens, fr flatRow, rr rowRight, cols rightCols, w int, cur, focused bool) {
	n := fr.n
	glyph := "  "
	if len(n.Children) > 0 {
		glyph = "▸ "
		if n.Open {
			glyph = "▾ "
		}
	}

	// The right edge: [marks] [counts], [marks] [note] or [marks] […].
	mark := ""
	if cols.marks {
		mark = "  "
		switch {
		case rr.anomaly && rr.rare:
			mark = AnomalyMark + RareMark
		case rr.anomaly:
			mark = AnomalyMark + " "
		case rr.rare:
			mark = " " + RareMark
		}
	}
	hasMark := rr.anomaly || rr.rare
	tail, tailRole := "", theme.Dim // what follows the marks, when it is not counts
	switch {
	case rr.note != "":
		tail = rr.note
		if rr.hot {
			tailRole = theme.Text
		}
	case rr.pending:
		tail = "…"
	}
	restW, any := 0, rr.prev != nil || hasMark || tail != "" // restW: the counts, or the tail in their place
	if any {
		restW = max(ansi.StringWidth(tail), cols.counts())
	}
	sep := "" // between the mark slot and what follows it
	if !cols.marks {
		mark = ""
	} else if restW > 0 {
		sep = " "
	}
	rightW := 0
	if any {
		rightW = len([]rune(mark)) + len(sep) + restW + 1 // and the gap before it
	}
	room := max(w-rightW, 1)

	// The left: the label in its group's label column, then the cells.
	// The label, cells and detail are the sample's (a section's name, a
	// stream's): their hidden characters are drawn as escapes, which the
	// column widths were measured with (width).
	left := strings.Repeat("  ", fr.depth) + glyph + views.Esc(tk, n.Label)
	par := fr.parent
	colGap := "  "
	var colW []int // the columns this row's cells are in
	heads := false // the row draws the headings of its children's columns
	if n.Open && len(n.Heads) > 0 && len(n.Cells) == 0 {
		var lw int
		if lw, colW, colGap, heads = n.table(fr.depth+1, w-cols.full()); heads {
			left = cell(left, 2*fr.depth+4+lw, false)
		}
	}
	if !heads && par != nil {
		var lw int
		lw, colW, colGap, _ = par.table(fr.depth, w-cols.full())
		if len(n.Cells) > 0 || n.Detail != "" {
			left = cell(left, 2*fr.depth+2+lw, false)
		}
	}
	left = ansi.Truncate(left, room, "…")
	used := ansi.StringWidth(left)
	cells, headText, whole := "", "", true
	if heads {
		for k, h := range n.Heads {
			seg := colGap + cell(h, colW[k], k < len(n.Right) && n.Right[k])
			if used+ansi.StringWidth(seg) > room {
				whole = false
				break
			}
			headText += seg
			used += ansi.StringWidth(seg)
		}
	}
	for k, c := range n.Cells {
		cw, right := 0, false
		if par != nil && k < len(colW) {
			cw, right = colW[k], k < len(par.Right) && par.Right[k]
		}
		c = views.Esc(tk, c)
		seg := colGap + cell(c, cw, right)
		if k == len(n.Cells)-1 && !right {
			seg = colGap + c // the last column needs no filling
		}
		if used+ansi.StringWidth(seg) > room {
			whole = false
			if k == len(n.Cells)-1 && !right && room-used >= len(colGap)+8 {
				// A long value (a hash, a path) in the last column is
				// cut rather than dropped; the Inspector has it whole.
				seg = ansi.Truncate(seg, room-used, "…")
				cells += seg
				used += ansi.StringWidth(seg)
			}
			break
		}
		cells += seg
		used += ansi.StringWidth(seg)
	}
	detail := ""
	if n.Detail != "" && whole && room-used >= 5 { // less is a lone "…"
		detail = ansi.Truncate("  "+views.Esc(tk, n.Detail), max(room-used, 0), "…")
		used += ansi.StringWidth(detail)
	}
	pad := strings.Repeat(" ", max(w-used-rightW, 0))
	if any {
		pad += " "
	}

	if cur {
		line := left + cells + headText + detail + pad
		switch {
		case rr.prev != nil:
			m, g := views.BadgeParts(rr.prev)
			if rr.prev.Stale {
				m = "~" + m
			}
			line += mark + sep + cell(m, cols.wm, true) + " " + cell(g, cols.wg, true)
		case any:
			line += mark + sep + cell(tail, restW, true)
		}
		curRole := theme.Selection
		if focused {
			curRole = theme.Cursor
		}
		b.WriteString(tk.RenderEsc(curRole, line))
		return
	}
	if in := strings.Repeat("  ", fr.depth); len(n.Children) > 0 && strings.HasPrefix(left, in+glyph) {
		// The fold's mark is what a click folds: the link colour.
		b.WriteString(tk.Render(theme.Text, in) + tk.Render(theme.Link, glyph[:len(glyph)-1]) + tk.RenderEsc(theme.Text, left[len(in)+len(glyph)-1:]))
	} else {
		b.WriteString(tk.RenderEsc(theme.Text, left))
	}
	if cells != "" {
		b.WriteString(tk.RenderEsc(theme.Text, cells))
	}
	if headText != "" {
		b.WriteString(tk.Render(theme.Dim, headText))
	}
	if detail != "" {
		b.WriteString(tk.RenderEsc(theme.Dim, detail))
	}
	b.WriteString(pad)
	if !any {
		return
	}
	if mark != "" {
		b.WriteString(tk.Render(theme.Rare, mark) + sep)
	}
	if rr.prev != nil {
		b.WriteString(views.BadgeColumnsW(tk, rr.prev, cols.wm, cols.wg))
		return
	}
	b.WriteString(tk.Render(tailRole, cell(tail, restW, true)))
}

// fr is the row under the cursor (cursorNode is not nil).
func fr(v *View) flatRow { return v.flat[v.nav.Cur] }
