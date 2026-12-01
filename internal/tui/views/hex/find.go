package hex

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"staticbench/internal/buffer"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// The search of the bytes. The Hex view has no
// rows to take away, so its search finds: the matches are drawn in the
// Found role and stepped through (views.Finder). What is typed is text,
// looked for as ASCII and as UTF-16LE in any case, or bytes: "{4d 5a 90}",
// or two or more pairs of hex digits ("4d 5a"). A word that happens to be
// hex digits ("dead", "cafe") is text. The scan is a job (views.Async):
// a 500 MB file is read off the UI goroutine, in chunks, and a scan a
// newer search replaced stops at its next chunk.

// maxFound is how many matches a search keeps: the row then counts
// "10,000+".
const maxFound = 10000

// findChunk is how much of the file a scan reads between looks at
// whether it was replaced.
const findChunk = 4 << 20

// minText is the shortest text looked for: one letter is in every file
// thousands of times.
const minText = 2

// SearchHint is the search row over Hex with nothing typed.
const SearchHint = "/ search: text, or bytes as {4d 5a}"

// match is one place the search found: n bytes at off.
type match struct{ off, n int }

// needle is one byte string to look for; fold: in any ASCII case (the
// needle is lower case).
type needle struct {
	b    []byte
	fold bool
}

// query is a parsed search: the needles, any of which is a match.
type query struct{ needles []needle }

// parseQuery reads a search. ok is false when there is nothing to look
// for: no text, text under minText, or braces that do not hold whole
// bytes.
func parseQuery(s string) (q query, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return query{}, false
	}
	if strings.HasPrefix(s, "{") {
		b, ok := hexBytes(strings.TrimSuffix(s[1:], "}"))
		if !ok {
			return query{}, false
		}
		return query{needles: []needle{{b: b}}}, true
	}
	if f := strings.Fields(s); len(f) >= 2 && !slices.ContainsFunc(f, func(w string) bool { return len(w) != 2 || !isHex(w[0]) || !isHex(w[1]) }) {
		b, _ := hexBytes(s)
		return query{needles: []needle{{b: b}}}, true
	}
	low := strings.ToLower(s)
	if len(low) < minText {
		return query{}, false
	}
	q.needles = append(q.needles, needle{b: []byte(low), fold: true})
	u := utf16.Encode([]rune(low))
	wide := make([]byte, 0, 2*len(u))
	for _, c := range u {
		wide = binary.LittleEndian.AppendUint16(wide, c)
	}
	q.needles = append(q.needles, needle{b: wide, fold: true})
	return q, true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func nibble(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// hexBytes reads pairs of hex digits, with any spaces between them.
func hexBytes(s string) ([]byte, bool) {
	var out []byte
	hi, half := byte(0), false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			if half {
				return nil, false // a digit alone
			}
		case isHex(c):
			if half {
				out = append(out, hi<<4|nibble(c))
			} else {
				hi = nibble(c)
			}
			half = !half
		default:
			return nil, false
		}
	}
	if half || len(out) == 0 {
		return nil, false
	}
	return out, true
}

// lower is a byte in lower ASCII case.
var lower = func() (t [256]byte) {
	for i := range t {
		t[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			t[i] = byte(i) + 'a' - 'A'
		}
	}
	return t
}()

// index is the first place of nd in hay at or after from, or -1.
func (nd needle) index(hay []byte, from int) int {
	if !nd.fold {
		if i := bytes.Index(hay[from:], nd.b); i >= 0 {
			return from + i
		}
		return -1
	}
	n0, up := nd.b[0], nd.b[0]
	if n0 >= 'a' && n0 <= 'z' {
		up = n0 - ('a' - 'A')
	}
	last := len(hay) - len(nd.b)
	// lo and hi are the next byte that can start it, in each case: each
	// is looked for again only once the scan is past it, so a file full
	// of one case and bare of the other is read once, not once a match.
	lo, hi := from-1, from-1
	seek := func(c byte, i int) int {
		if i > last {
			return len(hay)
		}
		if j := bytes.IndexByte(hay[i:last+1], c); j >= 0 {
			return i + j
		}
		return len(hay)
	}
	for i := from; i <= last; i++ {
		if lo < i {
			lo = seek(n0, i)
		}
		if up == n0 {
			hi = lo
		} else if hi < i {
			hi = seek(up, i)
		}
		i = min(lo, hi)
		if i > last {
			return -1
		}
		k := 1
		for ; k < len(nd.b); k++ {
			if lower[hay[i+k]] != nd.b[k] {
				break
			}
		}
		if k == len(nd.b) {
			return i
		}
	}
	return -1
}

// scan finds q in data, lowest offset first, at most maxFound of them
// (more: there are others). It gives up, with nothing, when stale
// reports that a newer search replaced it. A match that lies over a
// chunk's end is found: each chunk is read a needle's length further.
func scan(data []byte, q query, stale func() bool) (found []match, more bool) {
	over := 0
	for _, nd := range q.needles {
		over = max(over, len(nd.b)-1)
	}
	for start := 0; start < len(data); start += findChunk {
		if stale() {
			return nil, false
		}
		end := min(start+findChunk, len(data))
		hay := data[start:min(end+over, len(data))]
		at := len(found)
		for _, nd := range q.needles {
			if len(nd.b) == 0 {
				continue
			}
			for i := nd.index(hay, 0); i >= 0 && start+i < end; i = nd.index(hay, i+1) {
				found = append(found, match{start + i, len(nd.b)})
				if len(found)-at > maxFound {
					break // this chunk alone is over the cap
				}
			}
		}
		slices.SortFunc(found[at:], func(a, b match) int { return a.off - b.off })
		if len(found) > maxFound {
			return found[:maxFound], true
		}
	}
	return found, false
}

// SetAsync runs the search's scan off the UI goroutine (views.Async).
func (v *View) SetAsync(async views.Async) { v.async = async }

// SearchHint implements views.SearchHinter.
func (v *View) SearchHint() string { return SearchHint }

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.search }

// SetFilter implements views.Filterer: it looks for text in the bytes.
// While it is typed the view shows the first match at or after where
// the cursor was when the typing began.
func (v *View) SetFilter(text string, editing bool) {
	if editing && !v.typing {
		v.origin = v.cur
	}
	v.typing = editing
	if text == v.search {
		return
	}
	v.search = text
	gen := v.findGen.Add(1)
	v.found, v.more, v.busy = nil, false, false
	q, ok := parseQuery(text)
	if !ok {
		return
	}
	v.busy = true
	data := v.data
	work := func() func() {
		var found []match
		var more bool
		_ = buffer.Guard(func() { // a file cut short while open: what was found before the fault's chunk is lost with it
			found, more = scan(data, q, func() bool { return v.findGen.Load() != gen })
		})
		return func() {
			if v.findGen.Load() != gen {
				return // a newer search
			}
			v.found, v.more, v.busy = found, more, false
			if v.typing {
				v.showFound(v.next(v.origin-1, 1))
			}
		}
	}
	if v.async == nil {
		work()()
		return
	}
	v.async("hex search", work)
}

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	return views.SearchCount{Shown: len(v.found), Found: true, More: v.more, Busy: v.busy}
}

// next is the match after byte at (dir > 0) or before it, round the
// ends; -1 with none.
func (v *View) next(at, dir int) int {
	n := len(v.found)
	if n == 0 {
		return -1
	}
	// i is the first match that starts after at.
	i := sort.Search(n, func(i int) bool { return v.found[i].off > at })
	if dir > 0 {
		return i % n
	}
	// The last match that starts before at.
	j := sort.Search(n, func(i int) bool { return v.found[i].off >= at }) - 1
	return (j + n) % n
}

// showFound selects match i and scrolls to it.
func (v *View) showFound(i int) bool {
	if i < 0 || i >= len(v.found) {
		return false
	}
	m := v.found[i]
	return v.Show(int64(m.off), int64(m.n))
}

// FindStep implements views.Finder: the next match after the cursor
// (dir < 0: the one before it), selected.
func (v *View) FindStep(dir int) bool {
	at := v.cur
	if lo, _, ok := v.Selection(); ok {
		at = lo
	}
	return v.showFound(v.next(at, dir))
}

// Found is the matches' offsets and lengths, for tests.
func (v *View) Found() (offs []int64, lens []int) {
	for _, m := range v.found {
		offs, lens = append(offs, int64(m.off)), append(lens, m.n)
	}
	return offs, lens
}

// paintFound draws the matches on the visible bytes [start, end), over
// the evidence marks.
func (v *View) paintFound(start, end int) {
	if len(v.found) == 0 {
		return
	}
	// The first match that can reach start: none is longer than the
	// longest needle, so look back from the first one at or after it.
	i := sort.Search(len(v.found), func(i int) bool { return v.found[i].off >= start })
	for i > 0 && v.found[i-1].off+v.found[i-1].n > start {
		i--
	}
	for ; i < len(v.found) && v.found[i].off < end; i++ {
		m := v.found[i]
		for b := max(m.off, start); b < min(m.off+m.n, end); b++ {
			v.marks[b-start] = uint8(theme.Found) + 1 //nolint:gosec // roles are few
		}
	}
}
