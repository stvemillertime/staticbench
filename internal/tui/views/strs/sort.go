package strs

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
)

// The table is sorted by one of its column headings:
// a click on a heading sorts by it, a second click reverses it, and s
// steps through the headings drawn. The heading sorted by carries ▾, or ▴
// when reversed.

// Column is a column the table sorts by.
type Column int

const (
	ColOffset Column = iota // where the string is in the file
	ColKind
	ColLen // the length shown, in characters: the longest first
	ColGW  // the chaff filter's score: the least goodware first
	ColTags
	ColFrom // where a stack string was built: the stack list's column
	ColString
	numCols
)

var colTitles = [numCols]string{"offset", "kind", "len", "gw", "tags", "from", "string"}

func (c Column) String() string { return colTitles[c] }

// worded reports whether the column sorts by words made from the string's
// entry (words), which a rebuild makes once a row.
func (c Column) worded() bool { return c == ColKind || c == ColTags || c == ColFrom }

// written reports whether a verdict or a merge can change where a string
// sorts in the column.
func (c Column) written() bool { return c.worded() || c == ColGW }

// words is what a worded column sorts e by: "" sorts last.
func (c Column) words(e *session.Entry) string {
	switch c {
	case ColKind:
		return views.RowKind(e)
	case ColTags:
		return strings.Join(views.SortedTags(e), " ")
	case ColFrom:
		if os := origins(e); len(os) > 0 {
			return os[0].key()
		}
	}
	return ""
}

// noneLast compares x and y, reversed when desc; a row with nothing in
// the column (none) sorts after the rest either way.
func noneLast[T cmp.Ordered](x, y T, xNone, yNone, desc bool) int {
	if xNone || yNone {
		switch {
		case xNone && yNone:
			return 0
		case xNone:
			return 1
		}
		return -1
	}
	if desc {
		return cmp.Compare(y, x)
	}
	return cmp.Compare(x, y)
}

// gwKey orders strings by how much goodware has them: the kept ones by
// their n-gram coverage, then the exact hits by their file count. none: not scored (no build, not yet, or unknown).
func gwKey(e *session.Entry) (key float64, none bool) {
	s := e.Chaff
	switch {
	case s == nil || s.Unknown:
		return 0, true
	case !s.InGoodware():
		return s.Coverage, false // at most 1
	case s.Rare:
		return 2 + float64(s.Below) - 0.5, false
	}
	return 2 + float64(s.Files), false
}

// less is the table's order: the sorted column, then the offset, the
// kind and the order the strings arrived in.
func (f *filt) less(a, b int32) int {
	x, y := f.st.StringInto(a, f.sc), f.st.StringInto(b, f.sc2)
	var c int
	switch f.col {
	case ColLen:
		c = noneLast(utf8.RuneCountInString(y.Value), utf8.RuneCountInString(x.Value), false, false, f.desc)
	case ColGW:
		kx, nx := gwKey(x)
		ky, ny := gwKey(y)
		c = noneLast(kx, ky, nx, ny, f.desc)
	case ColString:
		c = noneLast(x.Value, y.Value, false, false, f.desc)
	case ColKind, ColTags, ColFrom:
		kx, ky := f.col.words(x), f.col.words(y)
		c = noneLast(kx, ky, kx == "", ky == "", f.desc)
	default:
		ox, oy := firstOffset(x), firstOffset(y)
		c = noneLast(ox, oy, ox < 0, oy < 0, f.desc)
	}
	return cmp.Or(c, tie(x, y), cmp.Compare(a, b))
}

// tie orders two strings the sorted column holds equal.
func (f *filt) tie(a, b int32) int {
	return cmp.Or(tie(f.st.StringInto(a, f.sc), f.st.StringInto(b, f.sc2)), cmp.Compare(a, b))
}

func tie(x, y *session.Entry) int {
	return cmp.Or(cmp.Compare(offsetKey(x), offsetKey(y)), cmp.Compare(views.RowKind(x), views.RowKind(y)))
}

// --- the commands ---

// Sort reports the column the table is sorted by, and whether reversed.
func (v *View) Sort() (Column, bool) { return v.sortCol, v.desc }

// SetSort sorts by c, reversed when desc.
func (v *View) SetSort(c Column, desc bool) {
	v.sync()
	v.sortCol, v.desc = c, desc
	v.rebuild()
}

// sortCycle is the columns s steps through: the ones the last frame drew.
func (v *View) sortCycle() []Column {
	out := []Column{ColOffset}
	stack := v.kind == kindFilterStack && !v.slim
	if !v.slim && !(stack && v.narrow) {
		out = append(out, ColKind, ColLen, ColGW)
	}
	switch {
	case stack:
		out = append(out, ColFrom)
	case v.tagged:
		out = append(out, ColTags)
	}
	return append(out, ColString)
}

// CycleSort implements views.Sorter: the next column.
func (v *View) CycleSort() {
	cycle := v.sortCycle()
	v.SetSort(cycle[(slices.Index(cycle, v.sortCol)+1)%len(cycle)], false)
}

// ReverseSort implements views.SortReverser.
func (v *View) ReverseSort() { v.SetSort(v.sortCol, !v.desc) }

// SortOrder is the order in words, for the status bar.
func (v *View) SortOrder() string {
	first, second := "", "reversed"
	switch v.sortCol {
	case ColLen:
		first, second = "longest first", "shortest first"
	case ColGW:
		first, second = "least goodware first", "most goodware first"
	}
	w := v.sortCol.String()
	if v.desc {
		return w + ", " + second
	}
	if first != "" {
		w += ", " + first
	}
	return w
}

// head is a column heading in the last frame: its cells, for a click.
type head struct {
	x0, x1 int
	col    Column
}

func (v *View) headAt(p views.Point) (Column, bool) {
	if p.Y != v.hdr()-1 {
		return 0, false
	}
	for _, h := range v.heads {
		if p.X >= h.x0 && p.X < h.x1 {
			return h.col, true
		}
	}
	return 0, false
}

// SortAt implements views.SortClicker: a click on a heading sorts by it,
// a second click on the same one reverses it.
func (v *View) SortAt(p views.Point) bool {
	v.sync()
	c, ok := v.headAt(p)
	if !ok {
		return false
	}
	v.SetSort(c, c == v.sortCol && !v.desc)
	return true
}

// headings is the heading row, and v.heads with it.
func (v *View) headings() string {
	l := v.lay
	title := func(c Column) string {
		t := c.String()
		if c == v.sortCol {
			if v.desc {
				return t + "▴"
			}
			return t + "▾"
		}
		return t
	}
	// A heading's cells for a click: its column and the space beside it
	// (before a right-aligned one), and the string's to the row's end.
	v.heads = v.heads[:0]
	col := func(c Column, x0, x1 int) string {
		if x0 < 0 {
			return ""
		}
		v.heads = append(v.heads, head{x0, x1, c})
		return title(c)
	}
	tags := ""
	switch {
	case v.from:
		tags = col(ColFrom, l.tagX, l.tagX+tagW+1)
	case v.tagged:
		tags = col(ColTags, l.tagX, l.tagX+tagW+1)
	}
	s := l.row(col(ColOffset, l.offX, l.offX+l.offW+1), col(ColKind, l.kindX, l.kindX+kindW),
		col(ColLen, max(l.lenX, 0)-1, l.lenX+l.lenW), col(ColGW, max(l.gwX, 0)-1, l.gwX+gwW), tags)
	return s + col(ColString, l.strX, 1<<30)
}

// --- where a stack string was built (the from column) ---

// origin is one place a deobfuscation built a string: how ("stack",
// "tight", "decoded by") and the function that did it.
type origin struct {
	how  string
	addr uint64
	has  bool   // addr is known
	at   uint64 // the instruction in it, to order one function's finds
}

// key sorts origins: by how, then by address as a number, then by the
// instruction.
func (o origin) key() string {
	if !o.has {
		return o.how
	}
	return fmt.Sprintf("%s %016x %016x", o.how, o.addr, o.at)
}

func (o origin) String() string {
	if !o.has {
		return o.how
	}
	return fmt.Sprintf("%s %#x", o.how, o.addr)
}

// origins are the places e was built, sorted: of each child that is a
// stack or tight string its function (else the instruction that ends
// it), of a decoded one its decoding routine (else where it was decoded).
func origins(e *session.Entry) []origin {
	var out []origin
	for i := range e.Children {
		c := &e.Children[i]
		how := e.How(i)
		if c.Meta["from"] == evidence.FromScan {
			continue // found in the file's bytes by a scan: no code built it
		}
		var o origin
		switch how {
		case evidence.Copied:
			// Not built here: the function copied it from the data.
			o.how = how
			o.addr, o.has = hexAddr(c.Meta["function"], c.Meta["decoder"], c.Meta["pc"])
			o.at, _ = hexAddr(c.Meta["pc"], c.Meta["decoded_at"])
		case "stack", "tight":
			o.how = how
			o.addr, o.has = hexAddr(c.Meta["function"], c.Meta["pc"])
			o.at, _ = hexAddr(c.Meta["pc"])
		case "decoded":
			o.how = "decoded by"
			o.addr, o.has = hexAddr(c.Meta["decoder"], c.Meta["decoded_at"])
			o.at, _ = hexAddr(c.Meta["decoded_at"])
		default:
			continue
		}
		if !slices.ContainsFunc(out, func(p origin) bool { return p.how == o.how && p.addr == o.addr && p.has == o.has }) {
			out = append(out, o)
		}
	}
	if len(out) == 0 {
		// Built, with no child to say where.
		switch f := e.Found(); {
		case f&session.FoundStack != 0:
			out = append(out, origin{how: "stack"})
		case f&session.FoundTight != 0:
			out = append(out, origin{how: "tight"})
		case f&session.FoundDecoded != 0:
			out = append(out, origin{how: "decoded"})
		}
	}
	slices.SortFunc(out, func(a, b origin) int { return cmp.Compare(a.key(), b.key()) })
	return out
}

// hexAddr is the first of ss that is an address ("0x401000").
func hexAddr(ss ...string) (uint64, bool) {
	for _, s := range ss {
		if !strings.HasPrefix(s, "0x") {
			continue
		}
		if a, err := strconv.ParseUint(s[2:], 16, 64); err == nil {
			return a, true
		}
	}
	return 0, false
}

// fromCell is e's from column, tagW cells: the first place it was built,
// and how many more ("stack 0x401000 +2").
func fromCell(e *session.Entry) string {
	os := origins(e)
	if len(os) == 0 {
		return padTo("—", tagW)
	}
	s := os[0].String()
	if n := len(os) - 1; n > 0 {
		s += " +" + strconv.Itoa(n)
	}
	return padTo(truncate(s, tagW), tagW)
}

// note reads string i as it folds in or is touched: FLOSS's words and
// the longest length.
func (v *View) note(_ int32, e *session.Entry) {
	v.words.learn(e)
}
