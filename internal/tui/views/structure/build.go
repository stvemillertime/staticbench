package structure

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/termsafe"
)

// Node is one row of the tree. A branch has Children; a leaf may carry an
// evidence key (prevalence and Inspector) and a span (jump to bytes).
type Node struct {
	Label string
	// Cells are the row's values in the columns of its group (the rows
	// under one parent): a section's perms, entropy, offset and size, a
	// feature's value. Every row of the group draws cell k in one column
	// (Align). Detail is dimmed free text after the cells.
	Cells  []string
	Detail string
	// On a parent, for its children's columns: Heads names them (drawn
	// on the parent's own row while it is unfolded) and Right says which
	// are numbers, set against the column's right edge.
	Heads []string
	Right []bool
	// Set by Align: the width of the children's label column and of each
	// of their cell columns, with room for the headings (labelW, colW)
	// and without (labelN, colN: what a panel too narrow for the table
	// draws, see table).
	labelW, labelN int
	colW, colN     []int
	// Key is the evidence key the engines give this fact (the mirrored
	// YARA-X path when there is one); Alt is the sb.* key the features
	// adapter falls back to when YARA-X disagreed or did not run. Either
	// may be absent from the store.
	Key, Alt string
	Off, Len int64 // span in the file; Len 0 = none
	Anomaly  bool  // drawn with AnomalyMark ("△")
	Open     bool
	Children []*Node

	// A carved row: Ref is the shell's
	// 1-based reference to the carved object, archive member or XOR
	// candidate the row stands for (0: not a carved row); Note is drawn
	// at the right edge where a feature has its prevalence (the corpus
	// lookup of the object's hash), bright when Hot.
	Ref  int
	Note string
	Hot  bool

	// Region is the row's own byte range as evidence (region:<kind>:
	// <sha256>): a section, a header, the overlay, or a region
	// found in the bytes. A cart item or an ev: jump on it lands
	// on this row.
	Region string

	// Recipe opens the row's content as a derived buffer when its bytes
	// in the file are encoded (obj.Part.Recipe: a PDF stream, an RTF
	// object's hex, an archive member, a VBA module's source); "" opens
	// the span as it is.
	Recipe string
}

// FoldPath maps a YARA-X path the way the features adapter does
// (adapters.FoldPath: per-slice Mach-O paths onto the thin ones). The
// shell passes it in, so views do not import the engines.
type FoldPath func(string) string

// Build makes the tree for a parsed file. data is the parsed buffer, read
// for section entropy (under buffer.Guard: a truncated mapping returns
// the fault). It runs in a job, never on the UI goroutine.
func Build(f *obj.File, data []byte, fold FoldPath) (root *Node, err error) {
	err = buffer.Guard(func() { root = build(f, data, fold); Align(root) })
	return root, err
}

type featKey struct{ key, alt string }

func build(f *obj.File, data []byte, fold FoldPath) *Node {
	if fold == nil {
		fold = func(s string) string { return s }
	}
	root := &Node{Label: title(f), Open: true, Anomaly: len(f.Anomalies) > 0}
	if f.Slices == nil {
		body(root, f, data, fold, f.Libraries, f.Regions, f.Features)
	} else {
		fat(root, f, data, fold)
	}
	if len(f.Anomalies) > 0 {
		an := add(root, &Node{Label: fmt.Sprintf("anomalies (%d)", len(f.Anomalies)), Anomaly: true, Open: true})
		for _, a := range f.Anomalies {
			n := &Node{Label: a.Code, Detail: a.Detail, Anomaly: true}
			if a.Offset >= 0 && a.Offset < int64(len(data)) { // an anomaly may be at the end: "truncated here"
				n.Off, n.Len = a.Offset, 1
			}
			add(an, n)
		}
	}
	if len(f.Capped) > 0 {
		add(root, &Node{Label: "capped: " + strings.Join(f.Capped, ", "), Detail: fmt.Sprintf("over %d per table", obj.MaxFeatures)})
	}
	return root
}

func add(parent *Node, n *Node) *Node { parent.Children = append(parent.Children, n); return n }

// fat is a universal binary's tree: the fat header and overlay rows and
// the fat file's own features (the fat_arch table) at the root, and a
// branch per slice (arch, offset, size) holding the tree a thin Mach-O
// of that arch gets. Every slice row's offset is in the fat file. The
// anomalies stay at the root, one list for the file (the fat parse
// names each slice's).
func fat(root *Node, f *obj.File, data []byte, fold FoldPath) {
	// The fat File holds its slices' features and regions too: take out
	// one of each per slice's own, so the root keeps only the fat's.
	feats, regs := map[string]int{}, map[obj.Region]int{}
	for _, sl := range f.Slices {
		for _, ft := range sl.Features {
			feats[featID(ft)]++
		}
		for _, r := range sl.Regions {
			regs[r]++
		}
		regs[obj.Region{Kind: "slice", Name: sl.Arch, Range: sl.SliceRange}]++
	}
	var ownF []obj.Feature
	for _, ft := range f.Features {
		if id := featID(ft); feats[id] > 0 {
			feats[id]--
			continue
		}
		ownF = append(ownF, ft)
	}
	var ownR []obj.Region
	for _, r := range f.Regions {
		if regs[r] > 0 {
			regs[r]--
			continue
		}
		ownR = append(ownR, r)
	}
	var kids []*Node
	for _, sl := range f.Slices {
		r := sl.SliceRange
		n := &Node{Label: "slice " + termsafe.Line(cmp.Or(sl.Arch, "unknown")), Cells: []string{fmt.Sprintf("%#x", r.Offset), size(r.Length)},
			Detail: strings.TrimSuffix(title(sl), " "+sl.Arch), Off: r.Offset, Len: r.Length, Open: true, Anomaly: len(sl.Anomalies) > 0,
			Region: regionKey(data, "slice", r.Offset, r.Length)}
		body(n, sl, data, fold, sl.Libraries, sl.Regions, sl.Features)
		kids = append(kids, n)
	}
	body(root, f, data, fold, nil, ownR, ownF)
	// The slices go after the fat header and overlay rows, before the fat
	// file's features.
	at := slices.IndexFunc(root.Children, func(c *Node) bool { return len(c.Children) > 0 })
	if at < 0 {
		at = len(root.Children)
	}
	root.Children = slices.Insert(root.Children, at, kids...)
}

// featID tells one feature from another in a fat File's list.
func featID(ft obj.Feature) string {
	id := ft.Path + "\x00" + ft.Value + "\x00" + ft.Mirror
	if len(ft.Spans) > 0 {
		id += fmt.Sprintf("\x00%d+%d", ft.Spans[0].Offset, ft.Spans[0].Length)
	}
	return id
}

// partKey is a row's bytes and label, to find the part a region is.
type partKey struct {
	Off, Len int64
	Label    string
}

// regionKey is the region evidence key of data[off:off+n] as kind.
func regionKey(data []byte, kind string, off, n int64) string {
	b, ok := obj.Bytes(data, obj.U64(off), obj.U64(n))
	if !ok {
		return ""
	}
	k, err := evidence.RegionKey(kind, b)
	if err != nil {
		return ""
	}
	return k.String()
}

// body adds f's rows under parent: the entry and image base, the
// regions (header, signature, overlay), a document's parts, sections,
// imports by library, exports, symbols and features. libs, regions and
// feats are f's own (a fat File's, without its slices').
func body(parent *Node, f *obj.File, data []byte, fold FoldPath, libs []string, regions []obj.Region, feats []obj.Feature) {
	keys := map[string]featKey{} // path + "\x00" + raw value
	for _, ft := range feats {
		norm := evidence.NormalizeFeatureValue(cmp.Or(ft.Mirror, ft.Path), ft.Value)
		var fk featKey
		if k, err := evidence.FeatureKey(ft.Path, norm); err == nil {
			fk.alt = k.String()
		}
		if ft.Mirror != "" {
			if k, err := evidence.FeatureKey(fold(ft.Mirror), norm); err == nil {
				fk.key = k.String()
			}
		}
		if fk.key == "" {
			fk.key, fk.alt = fk.alt, ""
		}
		keys[ft.Path+"\x00"+ft.Value] = fk
	}
	short := strings.TrimSuffix(f.Format, "-fat")
	lookup := func(path, value string) featKey { return keys["sb."+short+"."+path+"\x00"+value] }
	anomalyIn := func(off, n int64) bool {
		for _, a := range f.Anomalies {
			if a.Offset >= 0 && a.Offset >= off && a.Offset < off+max(n, 1) {
				return true
			}
		}
		return false
	}

	if f.EntryOffset >= 0 && f.Entry != 0 {
		// A slice's entry_point feature is its offset in the slice.
		fk := lookup("entry_point", fmt.Sprint(f.EntryOffset-f.SliceRange.Offset))
		add(parent, &Node{Label: "entry", Cells: []string{fmt.Sprintf("%#x", f.Entry)}, Detail: fmt.Sprintf("file offset %#x", f.EntryOffset),
			Key: fk.key, Alt: fk.alt, Off: f.EntryOffset, Len: 1})
	}
	if f.ImageBase != 0 {
		fk := lookup("image_base", fmt.Sprint(f.ImageBase))
		add(parent, &Node{Label: "image base", Cells: []string{fmt.Sprintf("%#x", f.ImageBase)}, Key: fk.key, Alt: fk.alt})
	}

	// A document's own structure: storages and streams,
	// objects, embedded objects, archive entries, entropy windows.
	var part func(pt obj.Part) *Node
	part = func(pt obj.Part) *Node {
		n := &Node{Label: pt.Label, Cells: pt.Cells, Detail: pt.Detail, Right: pt.Right, Off: pt.Offset, Len: pt.Length, Anomaly: pt.Anomaly, Open: pt.Open, Recipe: pt.Recipe}
		if pt.Path != "" {
			fk := keys[pt.Path+"\x00"+pt.Value]
			n.Key, n.Alt = fk.key, fk.alt
		}
		for _, c := range pt.Children {
			k := part(c)
			n.Anomaly = n.Anomaly || k.Anomaly
			n.Children = append(n.Children, k)
		}
		return n
	}
	partAt := map[partKey]*Node{} // a top-level part's row by its range
	for _, pt := range f.Parts {
		n := add(parent, part(pt))
		if n.Len > 0 {
			partAt[partKey{n.Off, n.Len, n.Label}] = n
		}
	}

	var secs *Node
	if len(f.Sections) > 0 {
		secs = add(parent, &Node{Label: fmt.Sprintf("sections (%d)", len(f.Sections)), Open: true,
			Heads: []string{HeadPerm, HeadEntropy, HeadOffset, HeadSize}, Right: []bool{false, true, true, true}})
		ent := map[obj.Range]string{} // one pass per range, however many sections name it
		for _, s := range f.Sections {
			name := s.Name
			fk := lookup("sections.name", s.Name)
			if f.Format == "macho" || f.Format == "macho-fat" {
				name = s.Segment + "," + s.Name
				fk = lookup("segments.sections.sectname", s.Name)
			}
			cells, detail := []string{perms(f.Format, s.Flags)}, ""
			if s.Size > 0 {
				r := obj.Range{Offset: s.Offset, Length: s.Size}
				e, ok := ent[r]
				if !ok {
					e = fmt.Sprintf("%.1f", entropy(data, s.Offset, s.Size))
					ent[r] = e
				}
				cells = append(cells, e, fmt.Sprintf("%#x", s.Offset), size(s.Size))
			} else {
				detail = "no file bytes"
			}
			n := add(secs, &Node{Label: name, Cells: cells, Detail: detail, Key: fk.key, Alt: fk.alt, Off: s.Offset, Len: s.Size,
				Anomaly: anomalyIn(s.Offset, s.Size)})
			if n.Anomaly {
				secs.Anomaly = true
			}
		}
	}

	var imports, exports, defined []obj.Symbol
	for _, s := range f.Symbols {
		switch s.Kind {
		case obj.SymImport:
			imports = append(imports, s)
		case obj.SymExport:
			exports = append(exports, s)
		default:
			defined = append(defined, s)
		}
	}
	if len(imports) > 0 || len(libs) > 0 {
		byLib := map[string][]obj.Symbol{}
		var order []string
		listed := map[string]bool{}
		for _, l := range libs {
			if !listed[l] {
				listed[l] = true
				order = append(order, l)
			}
		}
		for _, s := range imports {
			if !listed[s.Library] {
				listed[s.Library] = true
				order = append(order, s.Library)
			}
			byLib[s.Library] = append(byLib[s.Library], s)
		}
		imp := add(parent, &Node{Label: fmt.Sprintf("imports (%d libs, %d fns)", len(order), len(imports)), Open: true})
		for _, lib := range order {
			fk := lookup("import_details.library_name", lib)
			if fk.key == "" {
				fk = lookup("needed", lib)
			}
			if fk.key == "" {
				fk = lookup("dylibs.name", lib)
			}
			name := cmp.Or(lib, "(no library)")
			ln := add(imp, &Node{Label: name, Detail: fmt.Sprintf("%d fns", len(byLib[lib])), Key: fk.key, Alt: fk.alt,
				Open: len(order) <= 4})
			for _, s := range byLib[lib] {
				fk := lookup("imports", strings.ToLower(lib)+"!"+s.Name)
				if fk.key == "" {
					fk = lookup("imports", lib+"!"+s.Name)
				}
				if fk.key == "" {
					fk = lookup("imports", s.Name)
				}
				n := &Node{Label: s.Name, Key: fk.key, Alt: fk.alt}
				n.Off, n.Len = s.Entry.Offset, s.Entry.Length
				add(ln, n)
			}
		}
	}
	if len(exports) > 0 {
		exp := add(parent, &Node{Label: fmt.Sprintf("exports (%d)", len(exports)), Open: len(exports) <= 16})
		for _, s := range exports {
			fk := lookup("export_details.name", s.Name)
			if fk.key == "" {
				fk = lookup("exports", s.Name)
			}
			n := &Node{Label: s.Name, Key: fk.key, Alt: fk.alt, Off: s.Offset, Len: max(s.Size, 1)}
			if s.Offset < 0 {
				n.Off, n.Len = s.Entry.Offset, s.Entry.Length
			}
			add(exp, n)
		}
	}
	if len(defined) > 0 {
		sym := add(parent, &Node{Label: fmt.Sprintf("symbols (%d)", len(defined))})
		for _, s := range defined {
			n := &Node{Label: s.Name, Off: s.Entry.Offset, Len: s.Entry.Length}
			if s.Offset >= 0 {
				n.Off, n.Len = s.Offset, max(s.Size, 1)
			}
			add(sym, n)
		}
	}
	// The format's regions: a section's is its row in
	// sections; a header, the overlay, a resource, a certificate is a row
	// of the file's own, beside the entry and the image base. Regions found in the bytes (selections, constants,
	// tables) are the view's last branch, from the store.
	var layoutRows []*Node
	for _, r := range regions {
		key := regionKey(data, r.Kind, r.Offset, r.Length)
		if r.Kind == "section" {
			if n := sectionRow(secs, r.Offset, r.Length); n != nil {
				n.Region = key
				continue
			}
		}
		// A document's part that is the region (its overlay) is the
		// region's row: one home for the bytes.
		if n := partAt[partKey{r.Offset, r.Length, r.Kind}]; n != nil && r.Name == r.Kind {
			n.Region = key
			n.Anomaly = n.Anomaly || anomalyIn(r.Offset, r.Length)
			continue
		}
		label := r.Kind
		switch name := termsafe.Line(r.Name); {
		case name == "" || name == r.Kind:
		case strings.Contains(name, r.Kind):
			label = name // "headers", not "header headers"
		default:
			label += " " + name
		}
		layoutRows = append(layoutRows, &Node{Label: label, Cells: []string{fmt.Sprintf("%#x", r.Offset), size(r.Length)}, Off: r.Offset, Len: r.Length,
			Region: key, Anomaly: anomalyIn(r.Offset, r.Length)})
	}
	// They go with the file's own rows (entry, image base), before the
	// first branch.
	at := slices.IndexFunc(parent.Children, func(c *Node) bool { return len(c.Children) > 0 })
	if at < 0 {
		at = len(parent.Children)
	}
	parent.Children = slices.Insert(parent.Children, at, layoutRows...)
	// Every feature, grouped by path: each leaf is pivotable evidence.
	groups := map[string]*Node{}
	var gorder []string
	seen := map[string]bool{}
	feat := &Node{Label: "features"}
	for _, ft := range feats {
		fk := keys[ft.Path+"\x00"+ft.Value]
		id := fk.key + "\x00" + fk.alt
		if seen[id] {
			continue
		}
		seen[id] = true
		path := ft.Path
		if ft.Mirror != "" {
			path = fold(ft.Mirror)
		}
		g := groups[path]
		if g == nil {
			g = &Node{Label: path}
			groups[path] = g
			gorder = append(gorder, path)
		}
		n := &Node{Label: ft.Value, Key: fk.key, Alt: fk.alt}
		if at, ok := evidence.FeatureTimeText(path, ft.Value); ok {
			n.Label = at // a time in full, not its bare seconds
		}
		if len(ft.Spans) > 0 {
			n.Off, n.Len = ft.Spans[0].Offset, ft.Spans[0].Length
		}
		g.Children = append(g.Children, n)
	}
	slices.Sort(gorder)
	for _, p := range gorder {
		g := groups[p]
		g.Detail = fmt.Sprintf("%d values", len(g.Children))
		if len(g.Children) == 1 { // a single value reads as one row: the path, then the value in the group's column
			c := g.Children[0]
			c.Label, c.Cells = p, []string{c.Label}
			feat.Children = append(feat.Children, c)
			continue
		}
		feat.Children = append(feat.Children, g)
	}
	if len(feat.Children) > 0 {
		feat.Label = fmt.Sprintf("features (%d)", len(seen))
		add(parent, feat)
	}
}

// The headings of the columns (Node.Heads). Each has a glossary entry.
const (
	HeadPerm    = "perm"
	HeadEntropy = "entropy"
	HeadOffset  = "offset"
	HeadSize    = "size"
)

// The widest a column is made for the rows of its group: a label or a
// cell longer than this runs on, and only its own row is out of line.
const (
	maxLabelW = 32
	maxCellW  = 40
)

// Align works out the columns of every group under n: for each parent,
// the width of its children's labels and of each of their cells, so the
// view draws the rows under one parent as a table. It walks the tree
// once; Build calls it in its job and the view calls it for the carved
// branch.
func Align(n *Node) {
	if n == nil || len(n.Children) == 0 {
		return
	}
	alignLevel(n)
	for _, c := range n.Children {
		Align(c)
	}
}

// alignLevel is Align of n's own children's columns, not deeper: what
// the view does when it puts branches of its own under a row (syncFacts).
func alignLevel(n *Node) {
	n.labelN, n.colN = 0, n.colN[:0]
	for _, c := range n.Children {
		if len(c.Cells) > 0 || c.Detail != "" {
			n.labelN = max(n.labelN, min(width(c.Label), maxLabelW))
		}
		for k, cell := range c.Cells {
			for len(n.colN) <= k {
				n.colN = append(n.colN, 0)
			}
			n.colN[k] = max(n.colN[k], min(width(cell), maxCellW))
		}
	}
	n.labelW, n.colW = n.labelN, append(n.colW[:0], n.colN...)
	for k, h := range n.Heads {
		if k == len(n.colW) {
			n.colW = append(n.colW, 0)
		}
		n.colW[k] = max(n.colW[k], ansi.StringWidth(h))
	}
	if len(n.Heads) > 0 {
		// The headings are on the parent's row, a level out from the
		// rows they name: the first column starts clear of its label.
		n.labelW = max(n.labelW, min(max(width(n.Label)-2, 0), maxLabelW))
	}
}

// table is how the rows under n are set out at depth (theirs) in room
// cells: the label column's width, the cell columns' and the space
// between two columns. full is the table with its headings; a panel too
// narrow for that gets the columns at the width of their values alone, a
// cell apart, and no headings.
func (n *Node) table(depth, room int) (labelW int, colW []int, gap string, full bool) {
	w := 2*depth + 2 + n.labelW
	for _, c := range n.colW {
		w += 2 + c
	}
	if w <= room {
		return n.labelW, n.colW, "  ", true
	}
	return n.labelN, n.colN, " ", false
}

// title is the root row: "PE32+ (DLL) x86_64".
func title(f *obj.File) string {
	if f.Title != "" {
		return f.Title
	}
	var name string
	switch f.Format {
	case "pe":
		name = "PE32"
		if f.Bits == 64 {
			name = "PE32+"
		}
	case "elf":
		name = fmt.Sprintf("ELF%d", f.Bits)
	case "macho":
		name = fmt.Sprintf("Mach-O %d", f.Bits)
	case "macho-fat":
		name = fmt.Sprintf("Mach-O universal (%d slices)", len(f.Slices))
	default:
		name = f.Format
	}
	if f.Arch != "" {
		name += " " + f.Arch
	}
	return name
}

// perms renders section flags as rwx where the format says so.
func perms(format string, flags uint64) string {
	b := []byte("---")
	switch format {
	case "pe":
		if flags&0x40000000 != 0 {
			b[0] = 'r'
		}
		if flags&0x80000000 != 0 {
			b[1] = 'w'
		}
		if flags&0x20000000 != 0 {
			b[2] = 'x'
		}
	case "elf":
		if flags&0x2 != 0 { // SHF_ALLOC
			b[0] = 'r'
		}
		if flags&0x1 != 0 {
			b[1] = 'w'
		}
		if flags&0x4 != 0 {
			b[2] = 'x'
		}
	default: // Mach-O: instructions only; protections live on the segment
		if flags&(0x80000000|0x400) != 0 {
			b[2] = 'x'
		}
	}
	return string(b)
}

// entropy is the Shannon entropy (bits per byte) of data[off:off+n],
// clamped to the buffer.
func entropy(data []byte, off, n int64) float64 {
	if off < 0 || off >= int64(len(data)) || n <= 0 {
		return 0
	}
	end := min(off+n, int64(len(data)))
	var counts [256]int
	for _, c := range data[off:end] {
		counts[c]++
	}
	total := float64(end - off)
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / total
			h -= p * math.Log2(p)
		}
	}
	return h
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

// width is the cells s takes as it is drawn: a sample's text (a label, a
// cell, a detail) is drawn with its hidden characters as escapes
// (views.Esc), which take the cells termsafe.Line's do.
func width(s string) int { return ansi.StringWidth(termsafe.Line(s)) }

// sectionRow is the row of the section at [off, off+n) in secs, the
// sections branch (nil: none).
func sectionRow(secs *Node, off, n int64) *Node {
	if secs == nil {
		return nil
	}
	for _, s := range secs.Children {
		if s.Off == off && s.Len == n {
			return s
		}
	}
	return nil
}
