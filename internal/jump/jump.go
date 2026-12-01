// Package jump is the index and the filter of the jump prompt
// (ctrl+k): one fuzzy list over the open sample's sections,
// functions, symbols, evidence and strings, the Library's rules and the
// recent files. The TUI builds an Index off the UI goroutine from copies
// of what it holds; Filter narrows it on every keystroke, on the UI
// goroutine, inside the redraw budget (bench TestBudgetJumpFilter).
//
// Names are the sample's own text: nothing here cleans or draws them.
// The drawer escapes them (theme.Tokens.Esc).
package jump

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// Kind is what an entry is. The order is the order of the kind chips and
// the tie-break of the ranking: a section before a function of the same
// score, a string last (a sample has the most of them).
type Kind uint8

const (
	Section Kind = iota
	Function
	Symbol
	Evidence
	Rule
	File
	String
	NumKinds
)

// kindNames are the labels drawn in the kind column and on the chips,
// and the prefixes a query can start with ("sec:", "fn:"…, as goto's).
var kindNames = [NumKinds]string{"sec", "fn", "sym", "ev", "rule", "file", "str"}

func (k Kind) String() string {
	if k < NumKinds {
		return kindNames[k]
	}
	return "all"
}

// ParseKind reads a kind label.
func ParseKind(s string) (Kind, bool) {
	i := slices.Index(kindNames[:], strings.ToLower(s))
	return Kind(i), i >= 0 //nolint:gosec // i < NumKinds
}

// Entry is one thing the prompt can jump to.
type Entry struct {
	Kind Kind
	// Name is what is matched and drawn: a section, function, symbol or
	// rule name, a string's text, an evidence key, a file's base name.
	Name string
	// Detail is the right column, when the builder words it (a rule's
	// set, a file's format); the drawer words the rest from Off.
	Detail string
	// Ref is the target the kind needs beside the offsets: an evidence
	// key, a rule name, a file's path.
	Ref string
	// Off and Len are a file range (sections, symbols, strings, a
	// function's start); VA a function's start; SID a string's row in its
	// store (session.SID).
	Off, Len int64
	VA       uint64
	SID      int32

	lower string // Name lower-cased and cut to hayMax: what is matched
}

// hayMax is how much of a name is matched: a 4 KB string is found by its
// start.
const hayMax = 512

// Index is the entries of one sample tab, in kind order.
type Index struct {
	entries []Entry
	// Counts are the entries of each kind.
	Counts [NumKinds]int
	// Strings is how many strings the store had; more than Counts[String]
	// when the build stopped at its cap.
	Strings int
}

// NewIndex makes an index of es (which it keeps and reorders): sorted by
// kind, the order within a kind kept.
func NewIndex(es []Entry, strings int) *Index {
	slices.SortStableFunc(es, func(a, b Entry) int { return int(a.Kind) - int(b.Kind) })
	ix := &Index{entries: es, Strings: strings}
	for i := range es {
		e := &es[i]
		e.lower = lowerHay(e.Name)
		ix.Counts[e.Kind]++
	}
	return ix
}

// lowerHay is s lower-cased and cut to hayMax, without a copy when s is
// already lower-case ASCII.
func lowerHay(s string) string {
	if len(s) > hayMax {
		s = s[:hayMax]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

// Len is the number of entries.
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.entries)
}

// At is entry i.
func (ix *Index) At(i int32) *Entry { return &ix.entries[i] }

// Hit is a matching entry and its score.
type Hit struct {
	I     int32
	Score int32
}

// Cap is how many hits a filter ranks and lists; the rest are counted.
const Cap = 500

// level is the matches of one query, kept so that a longer query narrows
// them and Backspace goes back to them.
type level struct {
	q      string // the query, normalised (lower-case, words parted by one space)
	words  []string
	match  []int32
	score  []int32
	counts [NumKinds]int
}

// maxLevels bounds the queries a Filter keeps.
const maxLevels = 48

// Filter is the prompt's matching state over one index.
type Filter struct {
	ix     *Index
	levels []level
	// Hits are the best matches of the kind asked for (all kinds when
	// none is), best first, at most Cap.
	Hits []Hit
	// Counts are the matches of each kind, whatever kind was asked for.
	Counts [NumKinds]int
	// Total is the matches of the kind asked for.
	Total int
	heap  []Hit
}

// Query is a typed query read: a kind prefix ("str: kernel") and the
// words.
type Query struct {
	Kind    Kind
	HasKind bool
	Text    string // normalised: lower-case, words parted by one space
}

// Parse reads q.
func Parse(q string) Query {
	var out Query
	if k, rest, ok := strings.Cut(q, ":"); ok {
		if kind, known := ParseKind(strings.TrimSpace(k)); known {
			out.Kind, out.HasKind, q = kind, true, rest
		}
	}
	out.Text = strings.Join(strings.Fields(strings.ToLower(q)), " ")
	return out
}

// Run matches q (a Query's Text) against ix and ranks the hits of kind
// only (all kinds when all is set). The matches of a query that q
// extends are narrowed, not found again, and those of a shorter one
// are kept for Backspace.
func (f *Filter) Run(ix *Index, q string, only Kind, all bool) {
	if ix != f.ix {
		f.ix, f.levels = ix, f.levels[:0]
	}
	lv := f.level(q)
	f.Counts = lv.counts
	f.Hits, f.Total = f.Hits[:0], 0
	if ix == nil {
		return
	}
	byLen := q != ""
	n := len(lv.match)
	w := workers(n)
	tops := make([][]Hit, w)
	totals := make([]int, w)
	var wg sync.WaitGroup
	for p := range w {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var h []Hit
			if p == 0 {
				h = f.heap[:0] // the first part reuses the last run's room
			}
			for j := n * p / w; j < n*(p+1)/w; j++ {
				i := lv.match[j]
				if !all && ix.entries[i].Kind != only {
					continue
				}
				totals[p]++
				hit := Hit{I: i, Score: lv.score[j]}
				if len(h) < Cap {
					h = append(h, hit)
					up(h, len(h)-1, ix, byLen)
				} else if better(ix, hit, h[0], byLen) {
					h[0] = hit
					down(h, 0, ix, byLen)
				}
			}
			tops[p] = h
		}()
	}
	wg.Wait()
	f.heap = tops[0]
	for p := range w {
		f.Total += totals[p]
		f.Hits = append(f.Hits, tops[p]...)
	}
	slices.SortFunc(f.Hits, func(a, b Hit) int {
		switch {
		case better(ix, a, b, byLen):
			return -1
		case better(ix, b, a, byLen):
			return 1
		}
		return 0
	})
	if len(f.Hits) > Cap {
		f.Hits = f.Hits[:Cap]
	}
}

// parMin is the most entries one goroutine scans: a larger scan is cut
// into parts that run at once (the first letter over 200,000 entries).
const parMin = 20_000

// workers is how many parts a scan of n entries is cut into.
func workers(n int) int {
	return max(min(n/parMin, runtime.GOMAXPROCS(0), 8), 1)
}

// level is the matches of normalised query q, from the longest kept
// query q extends.
func (f *Filter) level(q string) *level {
	// A normalised query that starts with another adds characters to its
	// last word or adds words: its matches are a subset.
	for len(f.levels) > 0 {
		top := &f.levels[len(f.levels)-1]
		if top.q == q {
			return top
		}
		if strings.HasPrefix(q, top.q) {
			break
		}
		f.levels = f.levels[:len(f.levels)-1]
	}
	lv := level{q: q, words: strings.Fields(q)}
	if f.ix != nil {
		var from []int32 // nil: every entry
		n := len(f.ix.entries)
		if len(f.levels) > 0 {
			from = f.levels[len(f.levels)-1].match
			n = len(from)
		}
		at := func(j int) int32 {
			if from == nil {
				return int32(j) //nolint:gosec // an index is under 2^31 entries
			}
			return from[j]
		}
		w := workers(n)
		parts := make([]level, w)
		var wg sync.WaitGroup
		for p := range w {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pl := &parts[p]
				lo, hi := n*p/w, n*(p+1)/w
				pl.words = lv.words
				pl.match, pl.score = make([]int32, 0, hi-lo), make([]int32, 0, hi-lo)
				for j := lo; j < hi; j++ {
					f.try(pl, at(j))
				}
			}()
		}
		wg.Wait()
		if w == 1 {
			lv.match, lv.score, lv.counts = parts[0].match, parts[0].score, parts[0].counts
		} else {
			total := 0
			for p := range parts {
				total += len(parts[p].match)
			}
			lv.match, lv.score = make([]int32, 0, total), make([]int32, 0, total)
			for p := range parts {
				lv.match = append(lv.match, parts[p].match...)
				lv.score = append(lv.score, parts[p].score...)
				for k := range lv.counts {
					lv.counts[k] += parts[p].counts[k]
				}
			}
		}
	}
	if len(f.levels) == maxLevels {
		f.levels = slices.Delete(f.levels, 1, 2) // keep the widest
	}
	f.levels = append(f.levels, lv)
	return &f.levels[len(f.levels)-1]
}

func (f *Filter) try(lv *level, i int32) {
	e := &f.ix.entries[i]
	s, ok := Score(lv.words, e.lower)
	if !ok {
		return
	}
	lv.match = append(lv.match, i)
	lv.score = append(lv.score, s)
	lv.counts[e.Kind]++
}

// Score matches the words of a query (lower-case) against hay
// (lower-case): every word must match, as a substring or, failing that,
// as a subsequence with no gap over maxGap bytes. A substring scores
// more than a subsequence, a match at a word start or at the start more,
// the whole name most. No words match everything with score 0.
//
// A longer query never matches what a shorter one it extends did not:
// a word's greedy subsequence is a prefix of its extension's, so its
// gaps are fewer (Filter narrows on this).
func Score(words []string, hay string) (int32, bool) {
	var total int32
	for _, w := range words {
		s, ok := scoreWord(w, hay)
		if !ok {
			return 0, false
		}
		total += s
	}
	if len(words) == 1 {
		switch w := words[0]; {
		case hay == w:
			total += 40
		case strings.HasPrefix(hay, w):
			total += 12
		}
	}
	return total, true
}

// maxGap is the most bytes a subsequence match may skip between two of
// its characters.
const maxGap = 10

func scoreWord(w, s string) (int32, bool) {
	n := int32(utf8.RuneCountInString(w)) //nolint:gosec // a query is short
	if i := strings.Index(s, w); i >= 0 {
		sc := 6*n + 4
		if i == 0 || boundary(s[i-1]) {
			sc += 8
		}
		return sc, true
	}
	var sc int32
	pos, prev := 0, -2
	for i := 0; i < len(w); {
		var j, size int
		if c := w[i]; c < utf8.RuneSelf {
			j, size = strings.IndexByte(s[pos:], c), 1
		} else {
			var r rune
			r, size = utf8.DecodeRuneInString(w[i:])
			j = strings.IndexRune(s[pos:], r)
		}
		if j < 0 || prev >= 0 && j > maxGap {
			return 0, false
		}
		j += pos
		switch {
		case j == prev+1:
			sc += 5
		case j == 0 || boundary(s[j-1]):
			sc += 4
		default:
			sc -= int32(min(j-pos, 5)) //nolint:gosec // at most 5
		}
		prev = j + size - 1
		pos = j + size
		i += size
	}
	return sc, true
}

// boundary reports a byte a word starts after.
func boundary(c byte) bool {
	switch c {
	case ' ', ':', '-', '/', '\\', '.', '_', '!', '=', '@', '$', ',', '(', '"':
		return true
	}
	return false
}

// better ranks a over b: the higher score, then the earlier kind, then
// (when byLen: a query was typed) the shorter name, then the index
// order (the file's, for an empty query).
func better(ix *Index, a, b Hit, byLen bool) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	ea, eb := &ix.entries[a.I], &ix.entries[b.I]
	if ea.Kind != eb.Kind {
		return ea.Kind < eb.Kind
	}
	if la, lb := len(ea.Name), len(eb.Name); byLen && la != lb {
		return la < lb
	}
	return a.I < b.I
}

// The heap keeps the Cap best hits with the worst at h[0].

func up(h []Hit, i int, ix *Index, byLen bool) {
	for i > 0 {
		p := (i - 1) / 2
		if !better(ix, h[p], h[i], byLen) {
			return
		}
		h[p], h[i] = h[i], h[p]
		i = p
	}
}

func down(h []Hit, i int, ix *Index, byLen bool) {
	for {
		l, w := 2*i+1, i
		if l < len(h) && better(ix, h[w], h[l], byLen) {
			w = l
		}
		if r := l + 1; r < len(h) && better(ix, h[w], h[r], byLen) {
			w = r
		}
		if w == i {
			return
		}
		h[i], h[w] = h[w], h[i]
		i = w
	}
}
