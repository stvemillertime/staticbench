package session

import (
	"cmp"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"staticbench/internal/chaff/verdict"
	"staticbench/internal/evidence"
)

// The string table holds a buffer's strings column-wise.
// A 500 MB file has millions of strings, and one Entry
// for each, with its key, spans, meta map, map slots and interval rows,
// cost six times the file's size. Here a string is a row of flat
// columns: its key's digest, its first offset and length, its text in a
// shared arena, and small indexes into tables of the meta maps, labels,
// sources and slots its rows share. An Entry is made only when one is
// asked for (a row drawn, a key looked up, a hit in the hex view), and a
// row becomes a full Entry for good only when a second batch merges into
// its key.
//
// Rows are only appended (their order is arrival order, a string's SID),
// so a job may read a copy of the table (snapshot) while the owner goes
// on appending: every column is appended past what the copy sees, never
// written under it, except the chaff column, which the copy owns.

// SID is a string's row in its store's string table: its arrival order
// among the buffer's strings.
type SID = int32

// strTable is the string table. Not safe for concurrent use, like Store.
type strTable struct {
	dig   [][20]byte // the key's digest
	off   []int64    // first span's offset; -1: no span
	blen  []uint32   // every span's length
	txt   []uint32   // the text's place in the arena
	tlen  []uint32   // the text's length in bytes
	attr  []uint32   // meta (8 bits), label (8), source (8), slot (8): indexes into the tables
	chaff []uint32   // index+1 into scores; 0: no verdict
	full  []*Entry   // the row's Entry, for a row that is not compact (or was merged into)
	extra map[SID][]int64

	arena  arena
	scores []verdict.Score
	scoreN map[verdict.Score]uint32
	metas  []map[string]string // interned, never written
	labels []string
	srcs   []string
	slots  [][]string // each slot as a one-element Slots slice, shared and never appended to

	// byDig finds a row by its digest's first 8 bytes; the rare second
	// digest with the same prefix goes in byKey.
	byDig map[uint64]SID
	byKey map[string]SID

	occ    occIndex
	nFull  int // rows whose full is set
	scored int // rows with a chaff verdict
	chaffN int // rows whose verdict is chaff

	size int64 // the buffer's, for occ

	// lazy is set on a snapshot, whose byDig and occ are built on first use.
	lazy *sync.Once
}

func newStrTable(size int64) *strTable {
	return &strTable{byDig: map[uint64]SID{}, scoreN: map[verdict.Score]uint32{}, size: size}
}

func (t *strTable) len() int { return len(t.dig) }

// notCompact is the attr of a row that was a full Entry from the start.
const notCompact = ^uint32(0)

const (
	maxCompactText = 1 << 16
	arenaPage      = 1 << 20
	maxArena       = 1 << 32
)

// arena holds strings' text in pages that are written once and never
// again, so text handed out (unsafe.String over a page) stays valid and
// unchanged for as long as anything holds it.
type arena struct {
	pages [][]byte
}

// put copies s into the arena and returns its position, or false when the
// arena is full (4 GiB of text).
func (a *arena) put(s string) (uint32, bool) {
	n := len(s)
	if n > arenaPage {
		return 0, false
	}
	if len(a.pages) == 0 || len(a.pages[len(a.pages)-1])+n > arenaPage {
		if (len(a.pages)+1)*arenaPage > maxArena {
			return 0, false
		}
		a.pages = append(a.pages, make([]byte, 0, arenaPage))
	}
	last := len(a.pages) - 1
	pos := last*arenaPage + len(a.pages[last])
	a.pages[last] = append(a.pages[last], s...)
	return uint32(pos), true //nolint:gosec // pos < maxArena
}

func (a *arena) get(pos, n uint32) string {
	if n == 0 {
		return ""
	}
	p := a.pages[pos/arenaPage]
	o := pos % arenaPage
	return unsafe.String(&p[o], int(n)) //nolint:gosec // a page is never written under what it handed out
}

// bytes is the arena's footprint.
func (a *arena) bytes() int64 { return int64(len(a.pages)) * arenaPage }

// intern finds or adds v in tab, at most 254 entries, so that 255 in a
// row's attr can mean "not compact" (notCompact).
func intern[T any](tab *[]T, v T, eq func(a, b T) bool) (uint32, bool) {
	for i, x := range *tab {
		if eq(x, v) {
			return uint32(i), true //nolint:gosec // < 256
		}
	}
	if len(*tab) >= 254 {
		return 0, false
	}
	*tab = append(*tab, v)
	return uint32(len(*tab) - 1), true //nolint:gosec // < 256
}

func metaEq(a, b map[string]string) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// compactMeta reports whether m can be one of the interned meta maps: at
// most a type and an encoding.
func compactMeta(m map[string]string) bool {
	for k := range m {
		if k != "type" && k != "encoding" {
			return false
		}
	}
	return true
}

// parseDigest reads a string key's digest ("string:" and 40 hex digits).
func parseDigest(key string) ([20]byte, bool) {
	var d [20]byte
	h, ok := strings.CutPrefix(key, "string:")
	if !ok || len(h) != 40 {
		return d, false
	}
	for i := 0; i < 40; i++ {
		if c := h[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return d, false
		}
	}
	if _, err := hex.Decode(d[:], []byte(h)); err != nil {
		return d, false
	}
	return d, true
}

func prefix(d *[20]byte) uint64 {
	return uint64(d[0]) | uint64(d[1])<<8 | uint64(d[2])<<16 | uint64(d[3])<<24 |
		uint64(d[4])<<32 | uint64(d[5])<<40 | uint64(d[6])<<48 | uint64(d[7])<<56
}

// find is the row of a string key.
func (t *strTable) find(key string) (SID, bool) {
	t.ready()
	d, ok := parseDigest(key)
	if !ok {
		i, ok := t.byKey[key]
		return i, ok
	}
	if i, ok := t.byDig[prefix(&d)]; ok && t.dig[i] == d {
		return i, true
	}
	i, ok := t.byKey[key]
	return i, ok
}

func (t *strTable) index(i SID) {
	p := prefix(&t.dig[i])
	if j, ok := t.byDig[p]; ok && t.dig[j] != t.dig[i] {
		if t.byKey == nil {
			t.byKey = map[string]SID{}
		}
		t.byKey[t.keyOf(i)] = i
		return
	}
	t.byDig[p] = i
}

// keyOf is row i's key.
func (t *strTable) keyOf(i SID) string {
	var b [47]byte
	return string(t.keyInto(i, &b))
}

func (t *strTable) keyInto(i SID, b *[47]byte) []byte {
	copy(b[:], "string:")
	hex.Encode(b[7:], t.dig[i][:])
	return b[:]
}

// add appends a row for e, compact when it can be. slot is the engine
// slot, buf and size the store's buffer.
func (t *strTable) add(slot string, e *evidence.Evidence, buf evidence.BufferID, size int64, seq func() int) (SID, *Entry) {
	d, okd := parseDigest(e.Key)
	i := SID(len(t.dig)) //nolint:gosec // strings are 5+ bytes: under 2^31 a buffer
	t.dig = append(t.dig, d)
	t.off = append(t.off, -1)
	t.blen = append(t.blen, 0)
	t.txt = append(t.txt, 0)
	t.tlen = append(t.tlen, 0)
	t.attr = append(t.attr, 0)
	t.chaff = append(t.chaff, 0)
	t.full = append(t.full, nil)
	if attr, ok := t.compact(i, slot, e, buf, size, okd); ok {
		t.attr[i] = attr
		t.occ.init(size)
		for j, sp := range e.Spans {
			t.occ.add(occItem{off: sp.Offset, sid: i, seq: int32(seq())}) //nolint:gosec // seq counts spans
			if j > 0 {
				if t.extra == nil {
					t.extra = map[SID][]int64{}
				}
				t.extra[i] = append(t.extra[i], sp.Offset)
			}
		}
		t.occ.maxLen = max(t.occ.maxLen, int64(t.blen[i]))
		if okd {
			t.index(i)
		} else {
			t.byKeyAdd(e.Key, i)
		}
		return i, nil
	}
	t.attr[i] = notCompact
	ent := &Entry{Evidence: *e, Slots: []string{slot}}
	ent.Spans = slices.Clone(e.Spans)
	ent.Children = slices.Clone(e.Children)
	ent.Prevalence = nil
	t.full[i] = ent
	t.nFull++
	if okd {
		t.index(i)
	} else {
		t.byKeyAdd(e.Key, i)
	}
	return i, ent
}

func (t *strTable) byKeyAdd(key string, i SID) {
	if t.byKey == nil {
		t.byKey = map[string]SID{}
	}
	t.byKey[key] = i
}

// compact fills row i's columns from e and returns its attr, or false
// when e is not a plain string: a key that is not a digest, children,
// meta past a type and an encoding, spans of other buffers, out of
// bounds or of several lengths or labels, or tables that are full.
func (t *strTable) compact(i SID, slot string, e *evidence.Evidence, buf evidence.BufferID, size int64, okd bool) (uint32, bool) {
	if !okd || len(e.Children) > 0 || e.Prevalence != nil || len(e.Value) > maxCompactText || !compactMeta(e.Meta) {
		return 0, false
	}
	var length int64
	label := ""
	for j, sp := range e.Spans {
		if sp.BufferID != buf || !sp.Valid(size) || sp.Length > 1<<31 {
			return 0, false
		}
		if j == 0 {
			length, label = sp.Length, sp.Label
		} else if sp.Length != length || sp.Label != label {
			return 0, false
		}
	}
	mi, ok1 := intern(&t.metas, e.Meta, metaEq)
	li, ok2 := intern(&t.labels, label, func(a, b string) bool { return a == b })
	si, ok3 := intern(&t.srcs, e.Source, func(a, b string) bool { return a == b })
	sl, ok4 := intern(&t.slots, []string{slot}, func(a, b []string) bool { return a[0] == b[0] })
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return 0, false
	}
	pos, ok := t.arena.put(e.Value)
	if !ok {
		return 0, false
	}
	t.txt[i], t.tlen[i] = pos, uint32(len(e.Value)) //nolint:gosec // <= maxCompactText
	if len(e.Spans) > 0 {
		t.off[i], t.blen[i] = e.Spans[0].Offset, uint32(length) //nolint:gosec // checked above
	}
	return mi | li<<8 | si<<16 | sl<<24, true
}

// value is row i's text (a compact row's; a full row's is its Entry's).
func (t *strTable) value(i SID) string {
	if e := t.full[i]; e != nil {
		return e.Value
	}
	return t.arena.get(t.txt[i], t.tlen[i])
}

// score is row i's chaff verdict, or nil.
func (t *strTable) score(i SID) *verdict.Score {
	if e := t.full[i]; e != nil {
		return e.Chaff
	}
	if c := t.chaff[i]; c != 0 {
		return &t.scores[c-1]
	}
	return nil
}

func (t *strTable) setScore(i SID, sc verdict.Score) {
	if old := t.score(i); old == nil {
		t.scored++
	} else if old.Chaff() {
		t.chaffN--
	}
	if sc.Chaff() {
		t.chaffN++
	}
	if e := t.full[i]; e != nil {
		e.Chaff = &sc
		return
	}
	n, ok := t.scoreN[sc]
	if !ok {
		t.scores = append(t.scores, sc)
		n = uint32(len(t.scores)) //nolint:gosec // distinct verdicts, few
		t.scoreN[sc] = n
	}
	t.chaff[i] = n
}

// Scratch is the room StringInto fills an Entry in, so that reading every
// string of a large buffer allocates nothing.
type Scratch struct {
	e     Entry
	key   [47]byte
	spans []evidence.Span
	sc    verdict.Score
	sid   SID
}

// fill sets e to row i of a compact row. Its key, spans and chaff live
// in sc when sc is given (valid until sc is filled again), else they are
// the Entry's own.
func (t *strTable) fill(i SID, e *Entry, buf evidence.BufferID, sc *Scratch) {
	a := t.attr[i]
	var spans []evidence.Span
	if sc != nil {
		spans = sc.spans[:0]
	}
	if t.off[i] >= 0 {
		lab := t.labels[a>>8&0xff]
		n := int64(t.blen[i])
		spans = append(spans, evidence.Span{BufferID: buf, Offset: t.off[i], Length: n, Label: lab})
		for _, o := range t.extra[i] {
			spans = append(spans, evidence.Span{BufferID: buf, Offset: o, Length: n, Label: lab})
		}
	}
	key := ""
	if sc != nil {
		sc.spans = spans
		k := t.keyInto(i, &sc.key)
		key = unsafe.String(&k[0], len(k)) //nolint:gosec // sc's room, valid until sc is filled again (Scratch)
	} else {
		key = t.keyOf(i)
	}
	// The row's own evidence, read back (made by the engine that sent it).
	*e = Entry{Slots: t.slots[a>>24]}
	ev := &e.Evidence
	ev.Key, ev.Kind, ev.Source = key, evidence.KindString, t.srcs[a>>16&0xff]
	ev.Value, ev.Spans, ev.Meta = t.arena.get(t.txt[i], t.tlen[i]), spans, t.metas[a&0xff]
	if c := t.chaff[i]; c != 0 {
		if sc != nil {
			sc.sc = t.scores[c-1]
			e.Chaff = &sc.sc
		} else {
			s := t.scores[c-1]
			e.Chaff = &s
		}
	}
}

// entry is row i as an Entry of its own: the full row's, or a new one.
func (t *strTable) entry(i SID, buf evidence.BufferID) *Entry {
	if e := t.full[i]; e != nil {
		return e
	}
	e := &Entry{}
	t.fill(i, e, buf, nil)
	return e
}

// promote makes row i a full Entry for good (a merge into it).
func (t *strTable) promote(i SID, buf evidence.BufferID) *Entry {
	if e := t.full[i]; e != nil {
		return e
	}
	e := t.entry(i, buf)
	e.Slots = slices.Clone(e.Slots)
	e.Meta = mapsClone(e.Meta)
	t.full[i] = e
	t.nFull++
	return e
}

func mapsClone(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// snapshot is a copy a job may read while the owner goes on: the columns
// to their current length (appends land past it), its own chaff column,
// and full rows deep-copied. Its lookups are built when first used.
func (t *strTable) snapshot(copyEntry func(*Entry) *Entry) *strTable {
	n := len(t.dig)
	c := &strTable{
		dig: t.dig[:n:n], off: t.off[:n:n], blen: t.blen[:n:n], txt: t.txt[:n:n], tlen: t.tlen[:n:n], attr: t.attr[:n:n],
		chaff:  slices.Clone(t.chaff),
		full:   slices.Clone(t.full),
		arena:  arena{pages: clipPages(t.arena.pages)},
		scores: slices.Clip(t.scores),
		scoreN: map[verdict.Score]uint32{},
		metas:  slices.Clip(t.metas), labels: slices.Clip(t.labels), srcs: slices.Clip(t.srcs), slots: slices.Clip(t.slots),
		nFull: t.nFull, scored: t.scored, chaffN: t.chaffN, size: t.size,
		lazy: &sync.Once{},
	}
	for k, v := range t.scoreN {
		c.scoreN[k] = v
	}
	if len(t.extra) > 0 {
		c.extra = make(map[SID][]int64, len(t.extra))
		for k, v := range t.extra {
			c.extra[k] = slices.Clip(v)
		}
	}
	for i, e := range c.full {
		if e != nil {
			c.full[i] = copyEntry(e)
		}
	}
	return c
}

// clipPages copies the page list, each page clipped to what it holds.
func clipPages(ps [][]byte) [][]byte {
	out := make([][]byte, len(ps))
	for i, p := range ps {
		out[i] = p[:len(p):len(p)]
	}
	return out
}

// ready builds a snapshot's lookups on first use.
func (t *strTable) ready() {
	if t.lazy == nil {
		return
	}
	t.lazy.Do(func() {
		t.occ.init(t.size)
		t.byDig = make(map[uint64]SID, len(t.dig))
		var zero [20]byte
		for i := range t.dig {
			if t.full[i] != nil && t.dig[i] == zero {
				t.byKeyAdd(t.full[i].Key, SID(i)) //nolint:gosec // see add
				continue
			}
			t.index(SID(i)) //nolint:gosec // see add
		}
		for i := range t.dig {
			if t.full[i] != nil {
				continue
			}
			if t.off[i] >= 0 {
				t.occ.add(occItem{off: t.off[i], sid: SID(i), seq: int32(i)}) //nolint:gosec // see add
				t.occ.maxLen = max(t.occ.maxLen, int64(t.blen[i]))
			}
			for _, o := range t.extra[SID(i)] { //nolint:gosec // see add
				t.occ.add(occItem{off: o, sid: SID(i), seq: int32(i)}) //nolint:gosec // see add
			}
		}
	})
}

// occItem is one occurrence of a compact string: its offset, its row and
// its place in the store's span order.
type occItem struct {
	off int64
	sid SID
	seq int32
}

// occIndex is the compact strings' occurrences, in buckets by offset:
// bucket b holds those that start in [b·width, (b+1)·width), sorted when
// a query first reads it after an add. A string's spans are all one
// length, and no string is longer than maxLen, so the spans over [start,
// end) start in [start-maxLen, end): a frame's query sorts at most a few
// buckets, and an add is an append. A single sorted run cost the UI
// goroutine a merge of every occurrence each time a batch's strings
// repeated earlier in the file.
type occIndex struct {
	width   int64
	buckets [][]occItem
	dirty   []bool
	n       int
	maxLen  int64
}

// occBuckets is about how many buckets a buffer's occurrences fill.
const occBuckets = 1 << 13

func (x *occIndex) init(size int64) {
	if x.width == 0 {
		x.width = max(4096, size/occBuckets+1)
	}
}

func (x *occIndex) add(it occItem) {
	b := int(it.off / x.width)
	if b >= len(x.buckets) {
		x.buckets = slices.Grow(x.buckets, b+1-len(x.buckets))[:b+1]
		x.dirty = slices.Grow(x.dirty, b+1-len(x.dirty))[:b+1]
	}
	bk := x.buckets[b]
	if n := len(bk); n > 0 && occLess(bk[n-1], it) > 0 {
		x.dirty[b] = true
	}
	x.buckets[b] = append(bk, it)
	x.n++
}

func occLess(a, b occItem) int {
	return cmp.Or(cmp.Compare(a.off, b.off), cmp.Compare(a.seq, b.seq))
}

// overlapping appends the occurrences of strings over [start, end), in
// offset order.
func (x *occIndex) overlapping(t *strTable, start, end int64, out []occItem) []occItem {
	if x.width == 0 || end <= 0 {
		return out
	}
	lo := max(start-x.maxLen, 0) / x.width
	hi := min((end-1)/x.width, int64(len(x.buckets))-1)
	for b := lo; b <= hi; b++ {
		bk := x.buckets[b]
		if x.dirty[b] {
			slices.SortFunc(bk, occLess)
			x.dirty[b] = false
		}
		for _, it := range bk {
			if it.off >= end {
				break
			}
			if it.off+int64(t.blen[it.sid]) > start {
				out = append(out, it)
			}
		}
	}
	return out
}

// footprint estimates the table's heap bytes.
func (t *strTable) footprint() int64 {
	n := int64(cap(t.dig))
	b := n*(20+8+4+4+4+4+4+8) + t.arena.bytes() + int64(t.occ.n)*16 + int64(len(t.occ.buckets))*25
	return b + int64(len(t.byDig))*20
}

// Found is how a string entry was found, as a set: in the file as is
// (static), built on the stack, built by a tight loop, decoded at run
// time, or an entry of a .NET assembly's #US heap (a user string, which
// is in the file as is too). A string can be several at once: strx finds
// it in the file and a stack string builds the same text.
type Found uint8

const (
	FoundStatic Found = 1 << iota
	FoundStack
	FoundTight
	FoundDecoded
	FoundUS
	// FoundCopied: an emulator saw it on the stack, and the detector
	// found its plain text in the data the function reads
	// (evidence.Copied). It is not built.
	FoundCopied
)

// Found is how e was found: its own type (evidence.StringType; "static"
// when it has none) and what each child says (evidence.How): a FLOSS
// child's Meta type or the stack-string detector's Value, and copied
// for a stack, tight or decoded claim the detector answered so. A child
// whose Value is static (an occurrence FLOSS lists in the file as is)
// says static.
func (e *Entry) Found() Found {
	f := foundOf(e.StringType())
	if f == 0 || f == FoundUS {
		f |= FoundStatic
	}
	for i := range e.Children {
		switch how := e.How(i); how {
		case "static":
			f |= FoundStatic
		default:
			f |= foundOf(how)
		}
	}
	return f
}

// Sources are the engines that reported e, its own and its children's,
// in the order first met: "strx", "floss". The Strings view's source
// chip lists them as it finds them; nothing branches on one.
func (e *Entry) Sources() []string {
	out := make([]string, 0, 2)
	if e.Source != "" {
		out = append(out, e.Source)
	}
	for i := range e.Children {
		if s := e.Children[i].Source; s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Tags are the tags an engine gave e (FLOSS's "#winapi"), the union over
// e and its children in the order first met; nil when none did.
func (e *Entry) Tags() []string { return e.metaWords("tags", true) }

// Sections are the layout sections an engine found e in (".text"), and
// Structures the structures in them ("import table"): FLOSS 4's.
func (e *Entry) Sections() []string   { return e.metaWords("section", false) }
func (e *Entry) Structures() []string { return e.metaWords("structure", false) }

// metaWords is the union of Meta[k] over e and its children, split on
// spaces when split.
func (e *Entry) metaWords(k string, split bool) []string {
	var out []string
	add := func(v string) {
		if v == "" {
			return
		}
		if !split {
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
			return
		}
		for w := range strings.FieldsSeq(v) {
			if !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	add(e.Meta[k])
	for i := range e.Children {
		add(e.Children[i].Meta[k])
	}
	return out
}

func foundOf(t string) Found {
	switch t {
	case "stack":
		return FoundStack
	case "tight":
		return FoundTight
	case "decoded":
		return FoundDecoded
	case "us":
		return FoundUS
	case evidence.Copied:
		return FoundCopied
	}
	return 0
}

// Built reports whether a deobfuscation made the string (stack, tight or
// decoded), whether or not it is also in the file as is.
func (f Found) Built() bool { return f&(FoundStack|FoundTight|FoundDecoded) != 0 }

// Noise reports whether the chaff filter may hide, dim or demote e: its
// verdict is chaff and no deobfuscation built it. A stack, tight or
// decoded string is never noise, however common its text is:
// the verdict stays (the gw column and the
// Inspector still say what goodware has), and nothing acts on it.
func (e *Entry) Noise() bool {
	return e.Chaff != nil && e.Chaff.Chaff() && !e.Found().Built()
}

// Names is f in words, in that order: "static", "stack", "tight",
// "decoded", "dotnet" (a .NET user string, which says static already;
// its stored type is still "us").
func (f Found) Names() []string {
	if f&FoundUS != 0 {
		f &^= FoundStatic
	}
	var out []string
	for i, n := range []string{"static", "stack", "tight", "decoded", "dotnet", evidence.Copied} {
		if f&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}
