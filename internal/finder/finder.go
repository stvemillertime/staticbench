package finder

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"math/bits"
	"runtime"
	"slices"
	"strings"
	"sync"

	"staticbench/internal/chaff/verdict"
	"staticbench/internal/code/codesig"
	"staticbench/internal/evidence"
)

// Kind is what a row is.
type Kind uint8

const (
	KindString Kind = iota + 1
	KindGram        // a masked n-gram of code
	KindFeature
	KindRule // a YARA-X rule match
	KindCapa
)

var kindNames = map[Kind]string{KindString: "string", KindGram: "hex", KindFeature: "feature", KindRule: "rule", KindCapa: "capa"}

func (k Kind) String() string { return cmp.Or(kindNames[k], "?") }

// Scanned reports whether the kind's goodware count comes from a scan
// (strings and n-grams are not indexed) and not from the index.
func (k Kind) Scanned() bool { return k == KindString || k == KindGram }

// Defaults of Options.
const (
	DefaultMinCoverage = 0.5
	DefaultGoodMax     = 1
	DefaultLimit       = 100
	// DefaultReserve rows are kept behind the limit: the confirming scan
	// drops rows goodware has, and the next ones take their place.
	DefaultReserve = 100
	// MaxMembers is the most samples one run takes.
	MaxMembers = 64
)

// Options are the finder's settings.
type Options struct {
	// MinCoverage is the share of the members an item must be in (step
	// 2; default 0.5). An item is never kept for fewer than two.
	MinCoverage float64
	// GoodMax is the goodware tolerance g_max of the score (default 1:
	// one goodware file drops an item).
	GoodMax int
	// Limit is how many rows Rows returns (default 100); Reserve how
	// many more are kept for Confirm to promote (default 100; negative:
	// none).
	Limit, Reserve int
	// Workers bounds the counting goroutines (default GOMAXPROCS).
	Workers int
}

func (o *Options) defaults() {
	if o.MinCoverage <= 0 || o.MinCoverage > 1 {
		o.MinCoverage = DefaultMinCoverage
	}
	if o.GoodMax <= 0 {
		o.GoodMax = DefaultGoodMax
	}
	if o.Limit <= 0 {
		o.Limit = DefaultLimit
	}
	switch {
	case o.Reserve == 0:
		o.Reserve = DefaultReserve
	case o.Reserve < 0:
		o.Reserve = 0
	}
	if o.Workers <= 0 {
		o.Workers = runtime.GOMAXPROCS(0)
	}
}

// Member is one selected sample.
type Member struct {
	ID evidence.BufferID
	// X is its extraction and Data the bytes it was made from, mapped
	// for the length of the run (item texts and patterns are read from
	// them).
	X    *Extract
	Data []byte
	// Keys are its indexed evidence keys: YARA-X matches, features and
	// capa matches.
	Keys []string
}

// Scorer is the goodware chaff filter (*chaff.Filter).
type Scorer interface {
	Score(s string) verdict.Score
}

// Env is what Run looks up outside the members.
type Env struct {
	// Prevalence answers for evidence keys from the corpus index (nil:
	// no index, so no key is checked against goodware).
	Prevalence func(ctx context.Context, keys []string) (map[string]evidence.Prevalence, error)
	// Chaff drops strings goodware has (nil: none dropped).
	Chaff Scorer
}

// Loc is where an item sits in one member.
type Loc struct {
	Offset, Length int64
	// Window is the run of whole instructions an n-gram was cut from: the
	// span the cart masks to get the same pattern. Zero for other kinds.
	Window evidence.Span
	Wide   bool // a string's occurrence here is UTF-16LE
}

// Item is one row: something the members share.
type Item struct {
	Kind Kind
	// ID names the item across runs: "s:<text>", "h:<hex>" or the
	// evidence key.
	ID string
	// Key is the evidence key of a feature, rule or capa row.
	Key string
	// Text is a string row's text; ASCII and Wide say how the members
	// hold it.
	Text        string
	ASCII, Wide bool
	// Pattern is an n-gram row's masked bytes.
	Pattern codesig.Pattern
	// Members is a bit per member (Result.Members order) that has the
	// item; Cover counts them.
	Members uint64
	Cover   int
	// Good is how many goodware files have the item; GoodKnown is false
	// for a string or n-gram the confirming scan has not answered for
	// (the chaff filter did not know it). Mal is a key's corpus-wide
	// malware file count.
	Good      int
	GoodKnown bool
	Mal       int
	// Chaff is the filter's verdict on a string that was kept.
	Chaff verdict.Score
	// Spec is the specificity factor and Score the whole product.
	Spec, Score float64

	h    uint64
	home int // the first member that has it
	off  int64
	n    int
}

// Label is the row's text as the view shows it.
func (it *Item) Label() string {
	switch it.Kind {
	case KindString:
		return fmt.Sprintf("%q", it.Text)
	case KindGram:
		return "{" + it.Pattern.Hex() + "}"
	case KindFeature:
		return strings.TrimPrefix(it.Key, "feature:")
	case KindRule:
		return strings.TrimPrefix(it.Key, "yara:")
	case KindCapa:
		return strings.TrimPrefix(it.Key, "capa:")
	}
	return it.ID
}

// Dropped counts what each step removed.
type Dropped struct {
	Coverage int // keys in too few members (strings and n-grams below it are never listed)
	Goodware int // keys the index has in goodware
	Chaff    int // strings the chaff filter knows
	Junk     int // strings that are relocation entries or code bytes in most members that have them
	Overlap  int // strings and n-grams collapsed into a better one
	Scanned  int // strings and n-grams the confirming scan found in goodware
}

// Result is one run.
type Result struct {
	Options Options
	// N is the number of members and Need the fewest members an item
	// must be in.
	N, Need int
	Members []evidence.BufferID
	// Items are the ranked rows, the reserve included; Rows cuts them.
	Items []Item
	// Candidates counts what coverage kept, before the goodware checks.
	Strings, Grams, Keys int
	Dropped              Dropped
	Notes                []string

	xs []*Extract
}

// Rows are the rows to show: the best Limit of the items whose score is
// above zero.
func (r *Result) Rows() []Item {
	if r == nil {
		return nil
	}
	out := make([]Item, 0, min(len(r.Items), r.Options.Limit))
	for i := range r.Items {
		if len(out) == r.Options.Limit {
			break
		}
		if r.Items[i].Score > 0 {
			out = append(out, r.Items[i])
		}
	}
	return out
}

// Unconfirmed lists the strings and n-grams whose goodware count is not
// known: what the confirming scan has to look for.
func (r *Result) Unconfirmed() []Item {
	if r == nil {
		return nil
	}
	var out []Item
	for i := range r.Items {
		if it := &r.Items[i]; it.Kind.Scanned() && !it.GoodKnown {
			out = append(out, *it)
		}
	}
	return out
}

// Confirm records the confirming scan's goodware counts by item ID (an
// item the scan looked for and did not find has 0), scores the items
// again and puts them back in order: rows goodware has fall out and the
// reserve moves up.
func (r *Result) Confirm(good map[string]int) {
	if r == nil {
		return
	}
	for i := range r.Items {
		it := &r.Items[i]
		g, ok := good[it.ID]
		if !ok || !it.Kind.Scanned() {
			continue
		}
		it.Good, it.GoodKnown = g, true
		was := it.Score
		r.score(it)
		if was > 0 && it.Score == 0 {
			r.Dropped.Scanned++
		}
	}
	sortItems(r.Items)
}

// Locate is where item it sits in member i (its first occurrence there).
func (r *Result) Locate(it *Item, i int) (Loc, bool) {
	if r == nil || i < 0 || i >= len(r.xs) || it.Members&(1<<i) == 0 {
		return Loc{}, false
	}
	x := r.xs[i]
	switch it.Kind {
	case KindString:
		rc, ok := find(x.strs, &x.sb, it.h)
		if !ok {
			return Loc{}, false
		}
		return Loc{Offset: int64(rc.off), Length: int64(rc.n), Wide: rc.flags&fAtWide != 0}, true
	case KindGram:
		rc, ok := find(x.grams, &x.gb, it.h)
		if !ok {
			return Loc{}, false
		}
		l := Loc{Offset: int64(rc.off), Length: int64(rc.n)}
		l.Window = evidence.Span{BufferID: r.Members[i], Offset: l.Offset - int64(rc.front), Length: int64(rc.front) + l.Length + int64(rc.flags)}
		return l, true
	}
	return Loc{}, false
}

// ErrTooFew: a run needs two members.
var ErrTooFew = errors.New("finder: select at least two samples")

// Run finds what members share.
func Run(ctx context.Context, members []Member, opt Options, env Env) (*Result, error) {
	opt.defaults()
	if len(members) < 2 {
		return nil, ErrTooFew
	}
	res := &Result{Options: opt}
	if len(members) > MaxMembers {
		res.Notes = append(res.Notes, fmt.Sprintf("the first %d of %d samples", MaxMembers, len(members)))
		members = members[:MaxMembers]
	}
	n := len(members)
	res.N = n
	res.Need = max(2, int(math.Ceil(opt.MinCoverage*float64(n)-1e-9)))
	xs := make([]*Extract, n)
	for i, m := range members {
		res.Members = append(res.Members, m.ID)
		xs[i] = m.X
		if xs[i] == nil {
			xs[i] = &Extract{}
		}
		for _, c := range xs[i].Capped {
			res.Notes = append(res.Notes, fmt.Sprintf("%.8s: %s capped", m.ID.String(), c))
		}
	}
	res.xs = xs

	var items []Item

	// Strings: count, read the text from the first member that has it,
	// and ask the chaff filter.
	sc := common(ctx, xs, func(x *Extract) ([]rec, *[shards + 1]uint32) { return x.strs, &x.sb }, res.Need, opt.Workers)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res.Strings = len(sc)
	for _, c := range sc {
		// The home is the first member that holds it as text; a string
		// that is junk in most of its members (junk.go) is no candidate.
		home, junk := -1, 0
		var rc rec
		for m := c.mask; m != 0; m &= m - 1 {
			i := bits.TrailingZeros64(m)
			r, _ := find(xs[i].strs, &xs[i].sb, c.h)
			if r.flags&fJunk != 0 {
				junk++
			} else if home < 0 {
				home, rc = i, r
			}
		}
		if home < 0 || 2*junk > bits.OnesCount64(c.mask) {
			res.Dropped.Junk++
			continue
		}
		text, ok := readString(members[home].Data, rc)
		if !ok {
			continue
		}
		it := Item{Kind: KindString, ID: "s:" + text, Text: text, Members: c.mask, h: c.h, home: home, off: int64(rc.off), n: int(rc.n)}
		if env.Chaff != nil {
			it.Chaff = env.Chaff.Score(text)
			if it.Chaff.Chaff() {
				res.Dropped.Chaff++
				continue
			}
		}
		for m := c.mask; m != 0; m &= m - 1 {
			i := bits.TrailingZeros64(m)
			if r, ok := find(xs[i].strs, &xs[i].sb, c.h); ok {
				it.ASCII = it.ASCII || r.flags&fASCII != 0
				it.Wide = it.Wide || r.flags&fWide != 0
			}
		}
		items = append(items, it)
	}

	// Masked n-grams. A cluster of near-identical builds shares most of
	// its windows, so they stay small records until the few that make
	// the list are picked.
	gc := common(ctx, xs, func(x *Extract) ([]rec, *[shards + 1]uint32) { return x.grams, &x.gb }, res.Need, opt.Workers)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res.Grams = len(gc)

	// Evidence keys: count, then the index's goodware and malware counts.
	keyMask := map[string]uint64{}
	for i, m := range members {
		for _, k := range m.Keys {
			keyMask[k] |= 1 << i
		}
	}
	var keys []string
	for k, m := range keyMask {
		if bits.OnesCount64(m) < res.Need {
			res.Dropped.Coverage++
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	res.Keys = len(keys)
	var prev map[string]evidence.Prevalence
	if env.Prevalence != nil && len(keys) > 0 {
		var err error
		if prev, err = env.Prevalence(ctx, keys); err != nil {
			return nil, fmt.Errorf("finder: prevalence: %w", err)
		}
	} else if len(keys) > 0 {
		res.Notes = append(res.Notes, "no index: evidence keys were not checked against goodware")
	}
	for _, k := range keys {
		pk, err := evidence.ParseKey(k)
		if err != nil {
			continue
		}
		it := Item{ID: k, Key: k, Members: keyMask[k], GoodKnown: prev != nil}
		switch pk.Kind {
		case evidence.KindFeature:
			it.Kind = KindFeature
		case evidence.KindYaraRule:
			it.Kind = KindRule
		case evidence.KindCapaRule:
			it.Kind = KindCapa
		default:
			continue
		}
		if p, ok := prev[k]; ok {
			it.Good, it.Mal = p.GoodFiles, p.MalFiles
		}
		items = append(items, it)
	}

	// Score; drop what scores nothing.
	var strs, rest []Item
	for i := range items {
		it := &items[i]
		it.Cover = bits.OnesCount64(it.Members)
		res.score(it)
		switch {
		case it.Kind == KindString:
			strs = append(strs, *it)
		case it.Score <= 0:
			res.Dropped.Goodware++
		default:
			rest = append(rest, *it)
		}
	}
	grams := make([]gram, 0, len(gc))
	for _, c := range gc {
		g := gram{h: c.h, mask: c.mask, home: bits.TrailingZeros64(c.mask), cover: bits.OnesCount64(c.mask)}
		rc, _ := find(xs[g.home].grams, &xs[g.home].gb, c.h)
		g.off, g.n = int64(rc.off), int(rc.n)
		g.spec = gramSpec(xs[g.home].maskAt(g.off, g.n))
		it := Item{Kind: KindGram, Cover: g.cover, Spec: g.spec}
		res.score(&it)
		g.score = it.Score
		grams = append(grams, g)
	}

	// Deduplicate (step 5): the best item of each stretch of bytes, and
	// no more of one kind than its share of the list. Strings go first:
	// an n-gram over a kept string's bytes is that string read as code.
	total := opt.Limit + opt.Reserve
	var taken spans
	sortItems(strs)
	picked := 0
	for i := range strs {
		it := &strs[i]
		if picked >= total/2 {
			break
		}
		if taken.hit(it.Kind, it.home, it.off, it.n) {
			res.Dropped.Overlap++
			continue
		}
		taken.add(res, it)
		rest = append(rest, *it)
		picked++
	}
	slices.SortFunc(grams, func(a, b gram) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(b.cover, a.cover), cmp.Compare(a.home, b.home), cmp.Compare(a.off, b.off), cmp.Compare(b.n, a.n))
	})
	picked = 0
	for _, g := range grams {
		if picked >= total*3/10 {
			break
		}
		if taken.hit(KindGram, g.home, g.off, g.n) {
			res.Dropped.Overlap++
			continue
		}
		mask := xs[g.home].maskAt(g.off, g.n)
		data := members[g.home].Data
		if mask == nil || g.off+int64(g.n) > int64(len(data)) {
			continue
		}
		it := Item{Kind: KindGram, Members: g.mask, Cover: g.cover, Spec: g.spec, Score: g.score, h: g.h, home: g.home, off: g.off, n: g.n}
		it.Pattern = pattern(data[g.off:g.off+int64(g.n)], mask)
		it.ID = "h:" + it.Pattern.Hex()
		taken.add(res, &it)
		rest = append(rest, it)
		picked++
	}
	sortItems(rest)
	keyQuota, nkeys := total*2/5, 0
	out := make([]Item, 0, min(len(rest), total))
	for i := range rest {
		if len(out) == total {
			break
		}
		if !rest[i].Kind.Scanned() {
			if nkeys >= keyQuota {
				continue
			}
			nkeys++
		}
		out = append(out, rest[i])
	}
	res.Items = out
	return res, ctx.Err()
}

// gram is an n-gram candidate before it is picked.
type gram struct {
	h, mask     uint64
	off         int64
	n           int
	home, cover int
	spec, score float64
}

// score is the ranking formula: coverage × goodware absence ×
// specificity. A string or n-gram the confirming scan has not
// answered for counts as absent from goodware.
func (r *Result) score(it *Item) {
	if it.Spec == 0 {
		it.Spec = spec(it)
	}
	good := 1 - math.Min(1, float64(it.Good)/float64(r.Options.GoodMax))
	it.Score = float64(it.Cover) / float64(r.N) * good * it.Spec
}

// spec is the specificity factor s, from 0 to 1: longer strings, more
// fixed bytes and keys few other malware files carry score higher.
func spec(it *Item) float64 {
	switch it.Kind {
	case KindString:
		n := len(it.Text)
		s := 0.55 + 0.45*math.Min(1, float64(n-MinString)/14)
		var seen [4]uint64
		distinct := 0
		for i := 0; i < n; i++ {
			if v := it.Text[i]; seen[v>>6]&(1<<(v&63)) == 0 {
				seen[v>>6] |= 1 << (v & 63)
				distinct++
			}
		}
		if distinct < 4 {
			s *= 0.4 // "AAAAAAAA": no atom worth having
		}
		if it.Chaff.HasCoverage {
			s *= 1 - 0.3*it.Chaff.Coverage // goodware n-grams cover part of it
		}
		return s
	case KindFeature, KindRule, KindCapa:
		// A feature whose value names a build or a project is rule
		// material; any other header value a cluster shares (a directory
		// size, a resource offset, a Rich tool count) is an artefact of
		// one build line and ranks with the n-grams, under every string
		// of full coverage.
		base := map[Kind]float64{KindFeature: GenericFeature, KindRule: 0.8, KindCapa: 0.7}[it.Kind]
		if it.Kind == KindFeature && identity(it.Key) {
			base = 0.9
		}
		// Malware files outside the selection that carry the key, per
		// member that does: a key the whole corpus has says little.
		outside := float64(max(it.Mal-bits.OnesCount64(it.Members), 0)) / float64(max(bits.OnesCount64(it.Members), 1))
		return base / (1 + math.Log2(1+outside)/4)
	}
	return 0.5
}

// identity reports whether a feature key's value names one build,
// toolchain or project (a hash, a GUID, a build ID, a PDB path) and is
// not one of the many numbers a header holds: such a value shared by a
// cluster is a pivot worth a rule condition.
func identity(key string) bool {
	path, _, _ := strings.Cut(strings.TrimPrefix(key, "feature:"), "=")
	last := path[strings.LastIndexByte(path, '.')+1:]
	switch last {
	case "sha256", "sha1", "md5", "tlsh", "ssdeep", "mvid", "typelib", "build_id", "guid", "guids", "uuid", "pdb_path":
		return true
	}
	return strings.Contains(last, "hash")
}

// GramWeight scales an n-gram's specificity so that the best n-gram
// (0.95 before it) sits just under the shortest string (0.55): with the
// same coverage and goodware absence a string outranks every n-gram.
// A masked window of 8 to 24
// bytes says less than a string of the same cluster: on the real
// clusters the n-grams every member shared were inlined runtime code,
// and the confirming scan found 37% and 73% of those listed in goodware.
const GramWeight = 0.55

// GenericFeature is the specificity of a feature key that is not an
// identity (see identity).
const GenericFeature = 0.5

// gramSpec is an n-gram's specificity from its mask: the fixed bytes it
// has, less when its longest fixed run is short, times GramWeight.
func gramSpec(mask []byte) float64 {
	fixed, run, best := 0, 0, 0
	for _, m := range mask {
		if m == 0xFF {
			fixed++
			run++
			best = max(best, run)
		} else {
			run = 0
		}
	}
	s := 0.5 + 0.45*math.Min(1, float64(fixed-MinFixed)/12)
	if best < 6 {
		s *= 0.85
	}
	return s * GramWeight
}

// sortItems orders by score, then coverage, kind and the item itself, so
// equal runs give equal lists.
func sortItems(items []Item) {
	slices.SortStableFunc(items, func(a, b Item) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.Cover, a.Cover), cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.home, b.home), cmp.Compare(a.off, b.off), cmp.Compare(b.n, a.n), cmp.Compare(a.ID, b.ID))
	})
}

// readString is the text of the string rec names in data, checked
// against its hash.
func readString(data []byte, rc rec) (string, bool) {
	lo, hi := int64(rc.off), int64(rc.off)+int64(rc.n)
	if hi > int64(len(data)) {
		return "", false
	}
	b := data[lo:hi]
	var s string
	if rc.flags&fAtWide != 0 {
		out := make([]byte, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			out = append(out, b[i])
		}
		s = string(out)
	} else {
		s = string(b)
	}
	return s, maphash.String(seed, s) == rc.h
}

// pattern is data under mask as a codesig.Pattern (wildcarded nibbles
// zero, as the normalizer writes them).
func pattern(data, mask []byte) codesig.Pattern {
	p := codesig.Pattern{Bytes: make([]byte, len(data)), Mask: slices.Clone(mask)}
	for i, b := range data {
		p.Bytes[i] = b & mask[i]
	}
	return p
}

// --- counting ---

type cand struct {
	h    uint64
	mask uint64
}

// common lists the hashes at least need of xs have, each with the
// members that have it. Every shard of the hash space is counted on its
// own: the members' hashes in it are sorted together and the runs read
// off.
func common(ctx context.Context, xs []*Extract, pick func(*Extract) ([]rec, *[shards + 1]uint32), need, workers int) []cand {
	parts := make([][]cand, shards)
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(workers, shards) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf []uint64
			for s := range next {
				buf = buf[:0]
				for _, x := range xs {
					recs, b := pick(x)
					for _, r := range recs[b[s]:b[s+1]] {
						buf = append(buf, r.h)
					}
				}
				slices.Sort(buf)
				var out []cand
				for i := 0; i < len(buf); {
					j := i + 1
					for j < len(buf) && buf[j] == buf[i] {
						j++
					}
					if j-i >= need {
						c := cand{h: buf[i]}
						for k, x := range xs {
							recs, b := pick(x)
							if _, ok := find(recs, b, c.h); ok {
								c.mask |= 1 << k
							}
						}
						out = append(out, c)
					}
					i = j
				}
				parts[s] = out
			}
		}()
	}
feed:
	for s := range shards {
		select {
		case next <- s:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	return slices.Concat(parts...)
}

// --- overlap ---

// spans are the stretches of bytes the kept strings and n-grams take in
// every member that has them, in buckets of 64 bytes.
type spans struct {
	m map[spanKey][]span
}

type spanKey struct {
	member int
	bucket int64
}

type span struct {
	lo, hi int64
	gram   bool
}

// gramNear is how close two kept n-grams may sit: one shared function
// would otherwise fill the list with its neighbouring windows.
const gramNear = 48

// hit reports whether [off, off+n) of member home overlaps a kept item
// (an n-gram: comes within gramNear bytes of a kept n-gram).
func (s *spans) hit(kind Kind, home int, off int64, n int) bool {
	lo, hi := off, off+int64(n)
	qlo, qhi := lo, hi
	if kind == KindGram {
		qlo, qhi = lo-gramNear, hi+gramNear
	}
	for b := max(qlo, 0) >> 6; b <= qhi>>6; b++ {
		for _, sp := range s.m[spanKey{home, b}] {
			if sp.gram && kind == KindGram {
				if sp.lo < qhi && qlo < sp.hi {
					return true
				}
			} else if sp.lo < hi && lo < sp.hi {
				return true
			}
		}
	}
	return false
}

// add records where it sits in each member that has it.
func (s *spans) add(r *Result, it *Item) {
	if s.m == nil {
		s.m = map[spanKey][]span{}
	}
	for m := it.Members; m != 0; m &= m - 1 {
		i := bits.TrailingZeros64(m)
		l, ok := r.Locate(it, i)
		if !ok {
			continue
		}
		sp := span{lo: l.Offset, hi: l.Offset + l.Length, gram: it.Kind == KindGram}
		for b := sp.lo >> 6; b <= (sp.hi-1)>>6; b++ {
			k := spanKey{i, b}
			s.m[k] = append(s.m[k], sp)
		}
	}
}
