package dis

import (
	"sort"
	"strconv"
	"strings"

	"staticbench/internal/disasm"
	"staticbench/internal/tui/views"
)

// The search of the listing. A listing with lines
// taken out does not read, so the search finds: the instructions whose
// line holds every word typed (the address, the mnemonic, the operands,
// the comment) have their address drawn in the Found role and are
// stepped through (views.Finder).

// finds is the search's state.
type finds struct {
	search string
	words  []string
	// texts is each line of textFor in lower case, made once a listing
	// when a search first needs it; lines are the ones that hold the
	// search, in order.
	textFor *disasm.Listing
	texts   []string
	lines   []int
	stale   bool // the search or the listing changed: lines are found again
	typing  bool
	origin  int // the line the cursor was on when the typing began
}

// Filter implements views.Filterer.
func (v *View) Filter() string { return v.fd.search }

// SetFilter implements views.Filterer: it finds text in the listing.
// While it is typed the cursor goes to the first line that holds it at
// or after where it was when the typing began.
func (v *View) SetFilter(text string, editing bool) {
	if editing && !v.fd.typing {
		v.fd.origin, _ = v.lineAt(v.nav.Cur)
	}
	v.fd.typing = editing
	if text == v.fd.search {
		return
	}
	v.fd.search, v.fd.words, v.fd.stale = text, views.SearchWords(text), true
	if editing {
		v.gotoFound(v.nextFound(v.fd.origin-1, 1))
	}
}

// SearchCount implements views.Searcher.
func (v *View) SearchCount() views.SearchCount {
	v.find()
	return views.SearchCount{Shown: len(v.fd.lines), Found: true}
}

// find brings the found lines up to date with the search and the
// listing.
func (v *View) find() {
	f := &v.fd
	if v.l != f.textFor {
		f.textFor, f.texts, f.stale = v.l, nil, true
	}
	if !f.stale {
		return
	}
	f.stale = false
	f.lines = f.lines[:0]
	if v.l == nil || len(f.words) == 0 {
		return
	}
	if f.texts == nil {
		f.texts = make([]string, len(v.l.Lines))
		var b strings.Builder
		for i, ln := range v.l.Lines {
			b.Reset()
			b.WriteString(strconv.FormatUint(ln.Addr, 16))
			b.WriteByte(' ')
			b.WriteString(ln.Mnemonic)
			b.WriteByte(' ')
			b.WriteString(ln.OperandText())
			b.WriteString(v.comment(ln, v.noteOf(ln)))
			f.texts[i] = strings.ToLower(b.String())
		}
	}
	for i, t := range f.texts {
		if views.HasWords(t, f.words) {
			f.lines = append(f.lines, i)
		}
	}
}

// isFound reports whether line li holds the search.
func (v *View) isFound(li int) bool {
	ls := v.fd.lines
	i := sort.SearchInts(ls, li)
	return i < len(ls) && ls[i] == li
}

// nextFound is the found line after line at (dir > 0) or before it,
// round the ends; -1 with none.
func (v *View) nextFound(at, dir int) int {
	v.find()
	ls := v.fd.lines
	n := len(ls)
	if n == 0 {
		return -1
	}
	if dir > 0 {
		return ls[sort.SearchInts(ls, at+1)%n]
	}
	return ls[(sort.SearchInts(ls, at)-1+n)%n]
}

// gotoFound puts the cursor on line li.
func (v *View) gotoFound(li int) bool {
	if li < 0 || v.l == nil || li >= len(v.l.Lines) {
		return false
	}
	if v.rows != nil {
		if li >= len(v.lineRow) {
			return false
		}
		v.nav.Cur = v.lineRow[li]
	} else {
		v.nav.Cur = li
	}
	v.nav.N = max(v.nav.N, v.nav.Cur+1)
	v.nav.EnsureVisible()
	return true
}

// FindStep implements views.Finder: the next line that holds the search
// after the cursor (dir < 0: the one before it).
func (v *View) FindStep(dir int) bool {
	at, ok := v.lineAt(v.nav.Cur)
	if !ok {
		// A separator or a use row: from the instruction the cursor
		// would land on.
		at = -1
		for r := v.nav.Cur; r < len(v.rows); r++ {
			if li, ok := v.lineAt(r); ok {
				at = li - 1
				break
			}
		}
		if dir < 0 {
			at++
		}
	}
	return v.gotoFound(v.nextFound(at, dir))
}
