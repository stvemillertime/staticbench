// Package session is the session core:
// the per-buffer evidence store that views read, and the prevalence
// resolver that annotates it from index.db.
package session

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"staticbench/internal/bus"
	"staticbench/internal/chaff/verdict"
	"staticbench/internal/evidence"
	"staticbench/internal/runlog"
)

// Entry is one evidence key in the store. Evidence from several engines (or
// several batches) with the same key is merged into one Entry: spans are
// unioned, meta keys added, children appended; Source and Value are the
// first engine's.
type Entry struct {
	evidence.Evidence
	Slots []string // engine slots that produced the key, first first
	// Resolved is set once the resolver has answered for the key. Then
	// Prevalence is non-nil; a key the index does not hold has zero counts.
	Resolved bool
	// Chaff is a string's prevalence: its goodware chaff verdict ("412 gw",
	// "<2 gw", coverage), nil until scored or without a chaff build.
	// Strings are never indexed, so they never get Prevalence (M1
	// decision 3).
	Chaff *verdict.Score
}

// EngineStatus is what the store knows about one engine slot for its
// buffer, for the panel headers ("capa: not enabled", "yara-x: running").
type EngineStatus struct {
	Slot    string
	Impl    string
	Version string
	Batches int
	Count   int // evidence received, before merging
	Done    bool
	Cached  bool
	Err     error
	Gaps    []evidence.Gap
	// Cancelled: the analyst cancelled the slot's run before its Done
	// batch (the jobs tray). What it sent before stays. A new
	// run's batch clears it.
	Cancelled bool
	// Steps are the engine's own ledger records (bus.EvidenceBatch.Steps),
	// the last one sent under each ID; Elapsed how long the run took.
	Steps   []runlog.Step
	Elapsed time.Duration
}

// Hit is a span found by an offset lookup.
type Hit struct {
	Entry *Entry
	Child int // index of the top-level child whose span this is, or -1
	Span  evidence.Span
}

// Store holds the evidence for one buffer, indexed by key, by kind and by
// offset (an interval tree over every span in the buffer, children's
// included). Strings are held apart, column-wise, in the string table
// (strings.go): Kind and All list every entry but strings, and the
// String* methods read them. It is fed bus.EvidenceBatch and bus.PrevalenceBatch messages
// and is not safe for concurrent use: the TUI applies messages in Update
// and views read it in View, both on the UI goroutine, and neither does
// I/O. Returned entries and slices must not be modified.
type Store struct {
	buf  evidence.BufferID
	size int64

	// raw is the evidence as received, per slot, for Reset: all of it but
	// the strings that became a compact row of the string table, which
	// keeps them itself.
	raw     map[string][]evidence.Evidence
	entries []*Entry // insertion order, strings apart
	byKey   map[string]int
	byKind  [8][]*Entry
	str     *strTable
	iv      intervalIndex
	spanTab []evidence.Span                // every indexed span; ivItem.span indexes it
	prev    map[string]evidence.Prevalence // resolved prevalence, kept across Reset
	chaff   map[string]verdict.Score       // full string rows' chaff verdicts, kept across Reset
	unscore []SID                          // strings waiting for TakeUnscored
	asked   map[string]bool                // keys handed out by Apply for lookup
	status  map[string]*EngineStatus
	order   []string // slots in first-seen order

	// Change counters, so views can tell cheaply what moved since they
	// last looked (views fold in new entries lazily, as the M0 strings
	// view did with its batches).
	touched   []SID
	strMerges int // bumped when a batch merges into a string
	resets    int // bumped by Reset: entries were rebuilt
	merges    int // bumped when a batch merges into an existing entry
	chaffGen  int // bumped by ApplyChaff
	prevGen   int // bumped by ApplyPrevalence
}

// Changes are the store's change counters.
type Changes struct {
	Resets, Merges, Chaff, Prevalence int
	// StrMerges counts merges into strings, which Merges does not.
	StrMerges int
}

// Changes reports the change counters. Entries are only ever appended
// between resets, so a view that remembers how many entries of a kind it
// has seen and the Resets count can fold in new ones without a rescan.
func (s *Store) Changes() Changes {
	return Changes{Resets: s.resets, Merges: s.merges, Chaff: s.chaffGen, Prevalence: s.prevGen, StrMerges: s.strMerges}
}

// Size is the buffer size.
func (s *Store) Size() int64 { return s.size }

// NewStore makes an empty store for buffer id of size bytes.
func NewStore(id evidence.BufferID, size int64) *Store {
	return &Store{
		buf: id, size: size,
		raw:    map[string][]evidence.Evidence{},
		byKey:  map[string]int{},
		str:    newStrTable(size),
		prev:   map[string]evidence.Prevalence{},
		chaff:  map[string]verdict.Score{},
		asked:  map[string]bool{},
		status: map[string]*EngineStatus{},
	}
}

// Buffer is the store's buffer.
func (s *Store) Buffer() evidence.BufferID { return s.buf }

// Indexed reports whether keys of kind k have corpus prevalence. Strings
// and regions are never bulk-indexed:
// a string's prevalence is its chaff verdict and a region shows
// "not indexed" (M1 decision 3).
func Indexed(k evidence.Kind) bool {
	return k == evidence.KindYaraRule || k == evidence.KindCapaRule || k == evidence.KindFeature
}

func (s *Store) statusOf(slot string) *EngineStatus {
	st := s.status[slot]
	if st == nil {
		st = &EngineStatus{Slot: slot}
		s.status[slot] = st
		s.order = append(s.order, slot)
	}
	return st
}

// Ended: nothing more comes from the slot's run, done or cancelled.
func (es EngineStatus) Ended() bool { return es.Done || es.Cancelled }

// Cancel marks slot's run cancelled before it finished (EngineStatus.
// Cancelled); a slot already done is left as it is.
func (s *Store) Cancel(slot string) {
	if st := s.status[slot]; st != nil && st.Done {
		return
	}
	s.statusOf(slot).Cancelled = true
}

// Apply adds a batch. Batches for other buffers are ignored (a cancelled
// job's last messages can arrive after a sample switch). It returns the
// keys first seen in this batch that need a prevalence lookup, so the
// caller can pass them to Resolver.Request.
func (s *Store) Apply(b bus.EvidenceBatch) (lookup []string) {
	if b.Buffer != s.buf {
		return nil
	}
	st := s.statusOf(b.Engine)
	st.Impl, st.Version = b.Impl, b.Version
	st.Cancelled = false
	st.Batches++
	st.Count += len(b.Evidence)
	st.Cached = st.Cached || b.Cached
	if b.Gap != nil {
		st.Gaps = append(st.Gaps, *b.Gap)
	}
	for _, m := range b.Steps {
		if i := slices.IndexFunc(st.Steps, func(x runlog.Step) bool { return x.ID == m.ID }); i >= 0 {
			st.Steps[i] = m
		} else {
			st.Steps = append(st.Steps, m)
		}
	}
	if b.Done {
		st.Done, st.Err, st.Elapsed = true, b.Err, b.Elapsed
	}
	if len(b.Evidence) == 0 {
		return nil
	}
	for i := range b.Evidence {
		k, compact := s.add(b.Engine, &b.Evidence[i])
		if !compact {
			s.raw[b.Engine] = append(s.raw[b.Engine], b.Evidence[i])
		}
		if k != "" {
			lookup = append(lookup, k)
		}
	}
	return lookup
}

// strEntry is the ivItem.entry of string row i: below zero.
func strEntry(i SID) int { return -1 - int(i) }

// addString adds or merges a string. compact reports a new compact row.
func (s *Store) addString(slot string, e *evidence.Evidence) (compact bool) {
	if i, ok := s.str.find(e.Key); ok {
		ent := s.str.promote(i, s.buf)
		if !slices.Contains(ent.Slots, slot) {
			ent.Slots = append(ent.Slots, slot)
		}
		s.merge(strEntry(i), ent, e)
		s.strMerges++
		s.touched = append(s.touched, i)
		return false
	}
	i, ent := s.str.add(slot, e, s.buf, s.size, func() int { n := s.iv.nextSeq; s.iv.nextSeq++; return n })
	if ent == nil {
		s.unscore = append(s.unscore, i)
		return true
	}
	if c, ok := s.chaff[e.Key]; ok {
		s.str.setScore(i, c)
	} else {
		s.unscore = append(s.unscore, i)
	}
	s.indexSpans(strEntry(i), -1, ent.Spans)
	for c := range ent.Children {
		s.indexChild(strEntry(i), c, &ent.Children[c])
	}
	return false
}

// add merges e into the store and returns its key when it now needs a
// prevalence lookup, and whether it became a compact string row.
func (s *Store) add(slot string, e *evidence.Evidence) (string, bool) {
	if e.Kind == evidence.KindString {
		return "", s.addString(slot, e)
	}
	if i, ok := s.byKey[e.Key]; ok {
		ent := s.entries[i]
		if !slices.Contains(ent.Slots, slot) {
			ent.Slots = append(ent.Slots, slot)
		}
		s.merge(i, ent, e)
		s.merges++
		return "", false
	}
	i := len(s.entries)
	ent := &Entry{Evidence: *e, Slots: []string{slot}}
	// The entry owns its slices: merges append to them.
	ent.Spans = slices.Clone(e.Spans)
	ent.Children = slices.Clone(e.Children)
	ent.Prevalence = nil
	if p, ok := s.prev[e.Key]; ok {
		ent.Prevalence, ent.Resolved = &p, true
	}
	s.entries = append(s.entries, ent)
	s.byKey[e.Key] = i
	if int(e.Kind) < len(s.byKind) {
		s.byKind[e.Kind] = append(s.byKind[e.Kind], ent)
	}
	s.indexSpans(i, -1, ent.Spans)
	for c := range ent.Children {
		s.indexChild(i, c, &ent.Children[c])
	}
	if Indexed(e.Kind) && !ent.Resolved && !s.asked[e.Key] {
		s.asked[e.Key] = true
		return e.Key, false
	}
	return "", false
}

func (s *Store) merge(i int, ent *Entry, e *evidence.Evidence) {
	have := make(map[evidence.Span]bool, len(ent.Spans))
	for _, sp := range ent.Spans {
		have[sp] = true
	}
	from := len(ent.Spans)
	for _, sp := range e.Spans {
		if !have[sp] {
			have[sp] = true
			ent.Spans = append(ent.Spans, sp)
		}
	}
	s.indexSpans(i, -1, ent.Spans[from:])
	if len(e.Meta) > 0 {
		m := maps.Clone(ent.Meta) // copy on write: the map came from a batch
		if m == nil {
			m = map[string]string{}
		}
		for k, v := range e.Meta {
			if _, ok := m[k]; !ok {
				m[k] = v
			}
		}
		ent.Meta = m
	}
	for c := range e.Children {
		ent.Children = append(ent.Children, e.Children[c])
		s.indexChild(i, len(ent.Children)-1, &ent.Children[len(ent.Children)-1])
	}
}

func (s *Store) indexChild(entry, child int, c *evidence.Evidence) {
	s.indexSpans(entry, child, c.Spans)
	for g := range c.Children {
		s.indexChild(entry, child, &c.Children[g]) // descendants report their top-level child
	}
}

// indexSpans adds the spans that lie in this buffer; others (another
// buffer's, or out of bounds) are kept on the entry but not indexed.
func (s *Store) indexSpans(entry, child int, spans []evidence.Span) {
	for _, sp := range spans {
		if sp.BufferID != s.buf || !sp.Valid(s.size) {
			continue
		}
		s.iv.add(ivItem{start: sp.Offset, end: sp.End(), entry: entry, child: child, span: len(s.spanTab)})
		s.spanTab = append(s.spanTab, sp)
	}
}

// ApplyPrevalence sets the prevalence of every key in the batch that the
// store holds and returns how many entries changed. A failed batch
// (Err set) changes nothing and lets the keys be asked for again.
func (s *Store) ApplyPrevalence(b bus.PrevalenceBatch) int {
	if b.Err != nil {
		for _, k := range b.Keys {
			delete(s.asked, k)
		}
		return 0
	}
	n := 0
	for _, k := range b.Keys {
		i, ok := s.byKey[k]
		if !ok {
			continue
		}
		p := b.Results[k] // zero when the index does not hold the key
		s.prev[k] = p
		ent := s.entries[i]
		ent.Prevalence, ent.Resolved = &p, true
		n++
	}
	s.prevGen++
	return n
}

// Reask lists every indexed key in the store and marks it asked, for a
// re-resolve after the index's generation moved (another process ran
// analyze or reindex while the sample was open). The old prevalence
// stays shown until the new batch lands.
func (s *Store) Reask() []string {
	var out []string
	for _, e := range s.entries {
		if Indexed(e.Kind) {
			s.asked[e.Key] = true
			out = append(out, e.Key)
		}
	}
	return out
}

// TakeUnscored returns the string keys first seen since the last call,
// with their text, for chaff scoring (bus.ScoreStrings). Each key is
// handed out once.
func (s *Store) TakeUnscored() (keys, values []string) {
	pending := s.unscore
	s.unscore = nil
	keys, values = make([]string, 0, len(pending)), make([]string, 0, len(pending))
	for _, i := range pending {
		if s.str.score(i) != nil {
			continue
		}
		keys = append(keys, s.str.keyOf(i))
		values = append(values, s.str.value(i))
	}
	return keys, values
}

// ApplyChaff sets the chaff verdicts in v and returns how many entries
// changed. Verdicts for another buffer are ignored.
func (s *Store) ApplyChaff(v bus.ChaffVerdicts) int {
	if v.Buffer != s.buf {
		return 0
	}
	n := 0
	for i, k := range v.Keys {
		if i >= len(v.Scores) {
			break
		}
		sc := v.Scores[i]
		j, ok := s.str.find(k)
		if !ok {
			continue
		}
		if s.str.full[j] != nil {
			s.chaff[k] = sc
		}
		s.str.setScore(j, sc)
		s.touched = append(s.touched, j)
		n++
	}
	s.chaffGen++
	return n
}

// Touched lists the strings that changed after they arrived, in the
// order they changed: a verdict landed, or a batch merged into the key (a
// string again for each change). A view that remembers how far it read
// refilters only those. Reset empties it.
func (s *Store) Touched() []SID { return s.touched }

// Unresolved lists indexed keys with no prevalence yet, for a retry after
// a failed lookup.
func (s *Store) Unresolved() []string {
	var out []string
	for _, e := range s.entries {
		if Indexed(e.Kind) && !e.Resolved && !s.asked[e.Key] {
			s.asked[e.Key] = true
			out = append(out, e.Key)
		}
	}
	return out
}

// Reset drops everything slot contributed, for a re-run after a rule edit.
// Keys other engines also produced stay, without slot's spans. Known
// prevalence is kept.
func (s *Store) Reset(slot string) {
	delete(s.raw, slot)
	delete(s.status, slot)
	if i := slices.Index(s.order, slot); i >= 0 {
		s.order = slices.Delete(s.order, i, i+1)
	}
	s.entries, s.byKind = nil, [8][]*Entry{}
	clear(s.byKey)
	old := s.str
	s.str, s.unscore, s.touched = newStrTable(s.size), nil, nil
	s.iv.reset()
	s.spanTab = nil
	s.resets++
	// The compact rows of the other slots come back as they arrived, with
	// their verdicts; everything else from raw.
	var e Entry
	for i := range old.dig {
		a := old.attr[i]
		if a == notCompact || old.slots[a>>24][0] == slot {
			continue
		}
		old.fill(SID(i), &e, s.buf, nil) //nolint:gosec // see strTable.add
		ev := e.Evidence
		ev.Meta = mapsClone(ev.Meta)
		j, _ := s.str.add(old.slots[a>>24][0], &ev, s.buf, s.size, func() int { n := s.iv.nextSeq; s.iv.nextSeq++; return n })
		if c := old.score(SID(i)); c != nil { //nolint:gosec // see strTable.add
			s.str.setScore(j, *c)
		} else {
			s.unscore = append(s.unscore, j)
		}
	}
	raw := s.raw
	s.raw = map[string][]evidence.Evidence{}
	for _, sl := range s.order {
		for i := range raw[sl] {
			if _, compact := s.add(sl, &raw[sl][i]); !compact {
				s.raw[sl] = append(s.raw[sl], raw[sl][i])
			}
		}
	}
}

// Len is the number of distinct keys, strings included.
func (s *Store) Len() int { return len(s.entries) + s.str.len() }

// Spans is the number of indexed spans.
func (s *Store) Spans() int { return s.iv.len() }

// Key looks up one key. A string's Entry may be made for the call: it is
// the string as it is now, and later verdicts do not reach it.
func (s *Store) Key(key string) (*Entry, bool) {
	if strings.HasPrefix(key, "string:") {
		i, ok := s.str.find(key)
		if !ok {
			return nil, false
		}
		return s.str.entry(i, s.buf), true
	}
	i, ok := s.byKey[key]
	if !ok {
		return nil, false
	}
	return s.entries[i], true
}

// Kind lists the entries of kind k in arrival order. Strings are not
// listed: they are in the string table (NumStrings, String).
func (s *Store) Kind(k evidence.Kind) []*Entry {
	if int(k) >= len(s.byKind) || k == evidence.KindString {
		return nil
	}
	return s.byKind[k]
}

// All lists every entry but strings in arrival order (EachString walks
// those).
func (s *Store) All() []*Entry { return s.entries }

// NumStrings is the number of distinct strings.
func (s *Store) NumStrings() int { return s.str.len() }

// String is string i as an Entry: the row's own when it was merged into,
// else one made for the call.
func (s *Store) String(i SID) *Entry { return s.str.entry(i, s.buf) }

// StringInto is string i in sc's room, valid until sc is filled again:
// reading every string of a large buffer this way allocates nothing. The
// Entry and its slices must not be kept or changed.
func (s *Store) StringInto(i SID, sc *Scratch) *Entry {
	if e := s.str.full[i]; e != nil {
		return e
	}
	s.str.fill(i, &sc.e, s.buf, sc)
	sc.sid = i
	return &sc.e
}

// StringMerged reports whether string i is a full Entry: one that was
// not plain when it came, or that a batch merged into (its spans, meta or
// children may have grown since).
func (s *Store) StringMerged(i SID) bool { return s.str.full[i] != nil }

// StringIndex finds a string key's row.
func (s *Store) StringIndex(key string) (SID, bool) { return s.str.find(key) }

// StringKey is string i's key.
func (s *Store) StringKey(i SID) string {
	if e := s.str.full[i]; e != nil {
		return e.Key
	}
	return s.str.keyOf(i)
}

// StringValue is string i's text.
func (s *Store) StringValue(i SID) string { return s.str.value(i) }

// StringChaff is string i's chaff verdict, or nil.
func (s *Store) StringChaff(i SID) *verdict.Score { return s.str.score(i) }

// EachString calls fn with every string in arrival order, each in sc's
// room (see StringInto), until fn returns false.
func (s *Store) EachString(sc *Scratch, fn func(SID, *Entry) bool) {
	for i := range s.str.len() {
		if !fn(SID(i), s.StringInto(SID(i), sc)) { //nolint:gosec // see strTable.add
			return
		}
	}
}

// Each calls fn with every entry, the strings last, each string in sc's
// room (see StringInto), until fn returns false. Own gives an entry fn
// may keep.
func (s *Store) Each(sc *Scratch, fn func(*Entry) bool) {
	for _, e := range s.entries {
		if !fn(e) {
			return
		}
	}
	s.EachString(sc, func(_ SID, e *Entry) bool { return fn(e) })
}

// Own is an Entry the caller may keep for e, which Each or StringInto
// may have filled in sc's room.
func (s *Store) Own(e *Entry, sc *Scratch) *Entry {
	if sc != nil && e == &sc.e {
		return s.str.entry(sc.sid, s.buf)
	}
	return e
}

// StringEntries makes an Entry for every string. It allocates one per
// string: for tests and the small buffers of a gate, never a view.
func (s *Store) StringEntries() []*Entry {
	out := make([]*Entry, s.str.len())
	for i := range out {
		out[i] = s.str.entry(SID(i), s.buf) //nolint:gosec // see strTable.add
	}
	return out
}

// StringCounts are the strings, those with a verdict and those whose
// verdict is chaff.
func (s *Store) StringCounts() (total, scored, chaffed int) {
	return s.str.len(), s.str.scored, s.str.chaffN
}

// StringBytes estimates the string table's heap bytes.
func (s *Store) StringBytes() int64 { return s.str.footprint() }

// At lists the spans that cover offset off.
func (s *Store) At(off int64) []Hit { return s.Overlapping(off, off+1) }

// Overlapping lists the spans that overlap [start, end), ordered by start,
// then end, then arrival. The hex view asks for its visible rows.
func (s *Store) Overlapping(start, end int64) []Hit {
	if end <= start {
		return nil
	}
	items := s.iv.overlapping(start, end, nil)
	s.str.ready()
	occ := s.str.occ.overlapping(s.str, start, end, nil)
	type hit struct {
		Hit
		seq int
	}
	out := make([]hit, 0, len(items)+len(occ))
	for _, it := range items {
		var e *Entry
		if it.entry < 0 {
			e = s.str.full[-1-it.entry]
		} else {
			e = s.entries[it.entry]
		}
		out = append(out, hit{Hit{Entry: e, Child: it.child, Span: s.spanTab[it.span]}, it.seq})
	}
	if len(occ) > 0 {
		for _, it := range occ {
			e := s.str.entry(it.sid, s.buf)
			n := int64(s.str.blen[it.sid])
			sp := evidence.Span{BufferID: s.buf, Offset: it.off, Length: n}
			if a := s.str.attr[it.sid]; a != notCompact {
				sp.Label = s.str.labels[a>>8&0xff]
			}
			out = append(out, hit{Hit{Entry: e, Child: -1, Span: sp}, int(it.seq)})
		}
		slices.SortFunc(out, func(a, b hit) int {
			return cmp.Or(cmp.Compare(a.Span.Offset, b.Span.Offset), cmp.Compare(a.Span.End(), b.Span.End()), cmp.Compare(a.seq, b.seq))
		})
	}
	hs := make([]Hit, len(out))
	for i := range out {
		hs[i] = out[i].Hit
	}
	return hs
}

// Status reports one slot.
func (s *Store) Status(slot string) (EngineStatus, bool) {
	st, ok := s.status[slot]
	if !ok {
		return EngineStatus{}, false
	}
	return *st, true
}

// Statuses lists every slot heard from, in first-seen order.
func (s *Store) Statuses() []EngineStatus {
	out := make([]EngineStatus, len(s.order))
	for i, sl := range s.order {
		out[i] = *s.status[sl]
	}
	return out
}

// Snapshot is a copy of the entries a job may read while the owner goes
// on changing s (the agent's ask): each entry with its slots,
// prevalence and chaff verdict, its spans indexed again. Engine statuses
// are not copied. Call it on the goroutine that owns s.
func (s *Store) Snapshot() *Store {
	c := NewStore(s.buf, s.size)
	c.str = s.str.snapshot(copyEntry)
	for i, e := range c.str.full {
		if e != nil {
			c.indexSpans(strEntry(SID(i)), -1, e.Spans) //nolint:gosec // see strTable.add
			for ch := range e.Children {
				c.indexChild(strEntry(SID(i)), ch, &e.Children[ch]) //nolint:gosec // see strTable.add
			}
		}
	}
	for _, e := range s.entries {
		ev := e.Evidence // add clones its spans and children; merge copies Meta on write
		slot := ""
		if len(e.Slots) > 0 {
			slot = e.Slots[0]
		}
		c.add(slot, &ev)
		ne := c.entries[len(c.entries)-1]
		ne.Slots = slices.Clone(e.Slots)
		ne.Resolved = e.Resolved
		if e.Prevalence != nil {
			p := *e.Prevalence
			ne.Prevalence = &p
		}
		if e.Chaff != nil {
			ch := *e.Chaff
			ne.Chaff = &ch
		}
	}
	return c
}

// StringsSnapshot is Snapshot of the strings alone (no other entry, no
// statuses): what a job reading every string needs, at the cost of one
// copy of the verdict column. Its Touched log is the store's so far.
func (s *Store) StringsSnapshot() *Store {
	c := NewStore(s.buf, s.size)
	c.str = s.str.snapshot(copyEntry)
	c.touched = slices.Clip(s.touched)
	c.resets = s.resets
	return c
}

// copyEntry is a deep copy of e, for a snapshot.
func copyEntry(e *Entry) *Entry {
	c := *e
	c.Spans = slices.Clone(e.Spans)
	c.Children = slices.Clone(e.Children)
	c.Meta = mapsClone(e.Meta)
	c.Slots = slices.Clone(e.Slots)
	if e.Prevalence != nil {
		p := *e.Prevalence
		c.Prevalence = &p
	}
	if e.Chaff != nil {
		ch := *e.Chaff
		c.Chaff = &ch
	}
	return &c
}
