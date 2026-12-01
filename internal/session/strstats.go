package session

import (
	"cmp"
	"slices"
	"strings"

	"staticbench/internal/evidence"
)

// The kinds the Strings view's kinds chip filters by, in its order
// (the test is here and not in the view, so the ledger's
// counts and the chip cannot disagree). A string can be of two: a stack
// string is of its encoding's kind too.
const (
	StrKindASCII  = "ascii"
	StrKindWide   = "wide"
	StrKindUTF8   = "utf8"
	StrKindDotnet = "dotnet"
	StrKindXor    = "xor"
	StrKindStack  = "stack"
)

// StrKinds are the kinds in the chip's order.
func StrKinds() []string {
	return []string{StrKindASCII, StrKindWide, StrKindUTF8, StrKindDotnet, StrKindXor, StrKindStack}
}

// EncodingKind is e's encoding as a kind names it.
func (e *Entry) EncodingKind() string {
	switch e.Meta["encoding"] {
	case evidence.EncUTF16LE, "utf-16be": // FLOSS's, of UTF-16 read off a stack buffer's odd byte
		return StrKindWide
	case evidence.EncUTF8:
		return StrKindUTF8
	}
	return StrKindASCII
}

// IsKind reports whether the string e passes the kinds chip at kind; an
// unknown kind (and "all") passes every string.
func (e *Entry) IsKind(kind string) bool {
	switch kind {
	case StrKindASCII, StrKindWide, StrKindUTF8:
		return e.EncodingKind() == kind
	case StrKindDotnet:
		return e.Found()&FoundUS != 0
	case StrKindStack:
		return e.Found().Built() && !e.Scanned()
	case StrKindXor:
		// The scan's own, as the kind column says: not one FLOSS or the
		// detector built too (that is stack).
		return e.Found().Built() && e.Scanned()
	}
	return true
}

// The source choices that are not a source's name: found by two or more
// sources, found by one alone.
const (
	SourceMany = "2+ sources"
	SourceOne  = "1 source"
	// SourceOnly leads a source's name: the strings that source found
	// and no other did ("only strx").
	SourceOnly = "only "
	// SourceBoth joins two sources' names: the strings both found,
	// whoever else did ("strx + flogg"). No source's name holds a space.
	SourceBoth = " + "
)

// SourceRank is where source stands among the sources: strx, then every
// FLOSS install (any name that is not one of the others: each install is
// a source of its own), then stackstr and
// xorscan. Sources of one rank stand by name (SourceLess).
func SourceRank(source string) int {
	switch source {
	case "strx":
		return 0
	case "stackstr":
		return 2
	case "xorscan":
		return 3
	}
	return 1
}

// SourceLess orders two sources: by rank, then by name.
func SourceLess(a, b string) int {
	if c := cmp.Compare(SourceRank(a), SourceRank(b)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

// FoundBy are the sources that found the string e, in the order first
// met: Sources, less a source whose every child only says it looked and
// did not find (the stack-string detector's "unplaced", and the call it
// shows for a decoded string it could not place). The detector placing
// a string FLOSS decoded did find where it is built, and counts.
func (e *Entry) FoundBy() []string {
	out := make([]string, 0, 2)
	if e.Source != "" {
		out = append(out, e.Source)
	}
	for i := range e.Children {
		c := &e.Children[i]
		if c.Source == "" || slices.Contains(out, c.Source) || c.Value == evidence.Unplaced || atCallOnly(c) {
			continue
		}
		out = append(out, c.Source)
	}
	return out
}

// atCallOnly reports whether c's spans are all a call a string was seen
// at (evidence.AtCall), which is no build of it.
func atCallOnly(c *evidence.Evidence) bool {
	if len(c.Spans) == 0 {
		return false
	}
	for _, sp := range c.Spans {
		if !strings.HasSuffix(sp.Label, evidence.AtCall) {
			return false
		}
	}
	return true
}

// FromSource reports whether the string e passes a source choice: a
// source's name (it is one of e's FoundBy), SourceOnly and a name (it
// is all of e's FoundBy), two names joined by SourceBoth (both are of
// e's FoundBy), SourceMany, SourceOne; "" and "all" pass every string.
func (e *Entry) FromSource(src string) bool {
	switch src {
	case "", "all":
		return true
	case SourceMany:
		return len(e.FoundBy()) > 1
	case SourceOne:
		return len(e.FoundBy()) == 1
	}
	if name, ok := strings.CutPrefix(src, SourceOnly); ok {
		by := e.FoundBy()
		return len(by) == 1 && by[0] == name
	}
	if a, b, ok := strings.Cut(src, SourceBoth); ok {
		by := e.FoundBy()
		return slices.Contains(by, a) && slices.Contains(by, b)
	}
	return slices.Contains(e.FoundBy(), src)
}

// StringStats is how a store's strings divide by who found them: the
// numbers of the ledger's "strings, merged" rows. It is counted from the
// store's entries, one per (encoding, text) however many sources sent
// it, so Unique is the rows the Strings view lists under "all".
type StringStats struct {
	// Unique is the strings listed: each once.
	Unique int `json:"unique"`
	// Found is the sum of what each source found: Unique plus every time
	// a second source found a string again.
	Found int `json:"found"`
	// Many is the strings two or more sources found, listed once.
	Many int `json:"many"`
	// Sources are the sources in order (SourceLess): strx, each FLOSS
	// install by name, stackstr, xorscan.
	Sources []SourceStat `json:"sources"`
	// Kinds are the kinds with a string, in the chip's order; each Row's
	// By[i] is the strings of that kind Sources[i] found.
	Kinds []KindRow `json:"kinds"`
	// Pairs are the strings each two sources both found, the pairs with
	// none left out.
	Pairs []PairStat `json:"pairs,omitempty"`
}

// SourceStat is one source's strings.
type SourceStat struct {
	Name  string `json:"name"`
	Found int    `json:"found"`
	// Only is the strings no other source found.
	Only int `json:"only"`
}

// KindRow is one kind's strings: all of them, and by source.
type KindRow struct {
	Kind  string `json:"kind"`
	Total int    `json:"total"`
	By    []int  `json:"by"`
}

// PairStat is the strings two sources both found.
type PairStat struct {
	A, B string
	N    int
}

// StringStats counts s's strings. It reads every string once.
func (s *Store) StringStats() StringStats {
	var st StringStats
	idx := map[string]int{}
	at := func(name string) int {
		i, ok := idx[name]
		if !ok {
			i = len(st.Sources)
			idx[name] = i
			st.Sources = append(st.Sources, SourceStat{Name: name})
		}
		return i
	}
	kinds := StrKinds()
	cells := make([][]int, len(kinds)) // kind -> source -> n
	totals := make([]int, len(kinds))
	pairs := map[[2]int]int{}
	var sc Scratch
	var is []int
	s.EachString(&sc, func(_ SID, e *Entry) bool {
		st.Unique++
		srcs := e.FoundBy()
		is = is[:0]
		for _, n := range srcs {
			is = append(is, at(n))
		}
		st.Found += len(is)
		if len(is) > 1 {
			st.Many++
		}
		for _, i := range is {
			st.Sources[i].Found++
			if len(is) == 1 {
				st.Sources[i].Only++
			}
		}
		for a := 0; a < len(is); a++ {
			for b := a + 1; b < len(is); b++ {
				x, y := min(is[a], is[b]), max(is[a], is[b])
				pairs[[2]int{x, y}]++
			}
		}
		for k, kind := range kinds {
			if !e.IsKind(kind) {
				continue
			}
			totals[k]++
			for _, i := range is {
				for len(cells[k]) <= i {
					cells[k] = append(cells[k], 0)
				}
				cells[k][i]++
			}
		}
		return true
	})
	// The sources in order, whichever was met first: a source is here
	// because it found a string.
	keep := make([]int, 0, len(st.Sources))
	for i := range st.Sources {
		keep = append(keep, i)
	}
	slices.SortFunc(keep, func(a, b int) int { return SourceLess(st.Sources[a].Name, st.Sources[b].Name) })
	srcs := make([]SourceStat, len(keep))
	for j, i := range keep {
		srcs[j] = st.Sources[i]
	}
	for k, kind := range kinds {
		if totals[k] == 0 {
			continue
		}
		row := KindRow{Kind: kind, Total: totals[k], By: make([]int, len(keep))}
		for j, i := range keep {
			if i < len(cells[k]) {
				row.By[j] = cells[k][i]
			}
		}
		st.Kinds = append(st.Kinds, row)
	}
	for a, i := range keep {
		for _, j := range keep[a+1:] {
			if n := pairs[[2]int{min(i, j), max(i, j)}]; n > 0 {
				st.Pairs = append(st.Pairs, PairStat{A: st.Sources[i].Name, B: st.Sources[j].Name, N: n})
			}
		}
	}
	st.Sources = srcs
	return st
}
