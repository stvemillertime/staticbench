package chaff

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastFilter/xorfilter"

	"staticbench/internal/strx"
)

// --- helpers ---

func windowsOf(n int, ss ...string) []uint64 {
	var keys []uint64
	for _, s := range ss {
		keys = ngramKeys(s, n, keys)
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

func ngramFile(t testing.TB, keys []uint64, n int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), NgramFile(n))
	if _, err := writeNgram(p, keys, n, 2, 10); err != nil {
		t.Fatal(err)
	}
	return p
}

func openNgram(t testing.TB, path string) *Ngram {
	t.Helper()
	g, err := OpenNgram(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

// randString is n letters from a small alphabet, so windows rarely repeat
// by chance but are plain printable ASCII.
func randString(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."[r.IntN(64)]
	}
	return string(b)
}

// spreadSources: pool string j sits in files 0..j%10, so its windows have
// df j%10+1. Each file also carries strings of its own (df 1).
func spreadSources(t testing.TB, nfiles int) []Source {
	t.Helper()
	r := rand.New(rand.NewPCG(1, 2))
	pool := make([]string, 400)
	for i := range pool {
		pool[i] = randString(r, 24)
	}
	dir := t.TempDir()
	var sources []Source
	for f := range nfiles {
		var ss []string
		for j, s := range pool {
			if f <= j%10 {
				ss = append(ss, s)
			}
		}
		for range 20 {
			ss = append(ss, randString(r, 24))
		}
		sources = append(sources, fileSource(t, dir, f, blob(ss...), []string{"win11", "ubuntu"}[f%2]))
	}
	return sources
}

func buildAt(t testing.TB, sources []Source, root string, opts BuildOptions) Result {
	t.Helper()
	res, err := Build(ctx, sources, root, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// --- coverage ---

func TestCoverageKnownStrings(t *testing.T) {
	g := openNgram(t, ngramFile(t, windowsOf(6, "hello world", "GetProcAddress"), 6))
	for _, c := range []struct {
		s       string
		covered int
		short   bool
	}{
		{s: "hello world", covered: 11},
		{s: "hello there", covered: 6}, // "hello " only
		{s: "xxhello worldyy", covered: 11},
		{s: "GetProcAddressW", covered: 14},
		{s: "hello GetProc", covered: 6 + 7}, // "hello " and "GetPro","etProc"
		{s: "qwertyui", covered: 0},          // ("abcdef" is a false positive of this filter)
		{s: "hello", short: true},
		{s: "", short: true},
	} {
		got, err := g.Coverage(c.s)
		if c.short {
			if !errors.Is(err, ErrShort) {
				t.Errorf("%q: err = %v, want ErrShort", c.s, err)
			}
			continue
		}
		if err != nil || got != c.covered {
			t.Errorf("Coverage(%q) = %d, %v; want %d", c.s, got, err, c.covered)
		}
	}
}

// The interval arithmetic agrees with marking bytes one by one, whatever the
// filter answers (false positives included).
func TestCoverageMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	var src []string
	for range 300 {
		src = append(src, randString(r, 12))
	}
	for _, n := range []int{3, 6, 8} {
		g := openNgram(t, ngramFile(t, windowsOf(n, src...), n))
		for range 2000 {
			// Splice fragments of known strings with random bytes.
			var b strings.Builder
			for range 1 + r.IntN(4) {
				if r.IntN(2) == 0 {
					s := src[r.IntN(len(src))]
					i := r.IntN(len(s))
					b.WriteString(s[i:min(len(s), i+r.IntN(12)+1)])
				} else {
					b.WriteString(randString(r, r.IntN(8)+1))
				}
			}
			s := b.String()
			got, err := g.Coverage(s)
			if len(s) < n {
				if !errors.Is(err, ErrShort) {
					t.Fatalf("%q: err %v", s, err)
				}
				continue
			}
			mark := make([]bool, len(s))
			for i := 0; i+n <= len(s); i++ {
				if g.Contains(NgramKey(s[i : i+n])) {
					for j := i; j < i+n; j++ {
						mark[j] = true
					}
				}
			}
			want := 0
			for _, m := range mark {
				if m {
					want++
				}
			}
			if got != want {
				t.Fatalf("n=%d Coverage(%q) = %d, want %d", n, s, got, want)
			}
		}
	}
}

func TestScore(t *testing.T) {
	dir := t.TempDir()
	shared := []string{"common goodware phrase", "C:\\Users\\alice\\AppData\\Local", "kernel32 helper routine", "Файл не найден", "10.0.19041.1"}
	var sources []Source
	for i := range 3 {
		sources = append(sources, fileSource(t, dir, i, blob(append(slices.Clone(shared), fmt.Sprintf("unique file string %d xyz", i))...), "win11"))
	}
	res := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{})
	f, err := OpenBuild(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	for _, c := range []struct {
		s       string
		verdict Verdict
		files   uint32
		norm    bool
		hasCov  bool
		rare    bool
		label   string
		column  string
	}{
		{s: "common goodware phrase", verdict: ExactHit, files: 3, label: "chaff: exact (3 gw)", column: "3"},
		{s: "C:\\Users\\bob\\AppData\\Local", verdict: ExactHit, files: 3, norm: true, label: "chaff: exact (3 gw, normalized)", column: "3"},
		// A string in one goodware file is below T (2): it is in rare.fuse,
		// still exact chaff, with no count.
		{s: "unique file string 1 xyz", verdict: ExactHit, rare: true, label: "chaff: exact (<2 gw)", column: "<2"},
		// A new string (a digit would normalize onto the others): its
		// "unique file string " windows are shared by three files, the rest
		// of it is not.
		{s: "unique file string Q xyz", verdict: Kept, hasCov: true},
		// Every window is from shared strings, but the whole is new: no
		// goodware file holds it, so it is kept.
		{s: "kernel32 helper routine common goodware", verdict: Kept, hasCov: true},
		{s: "zzzzqqqqvvvvwwww", verdict: Kept, hasCov: true, label: "kept: 0.00 covered", column: "0.00"},
		{s: "short", verdict: Kept, label: "kept", column: "·"},
		// UTF-8 text in other scripts is in the build (Manifest.Unicode).
		{s: "Файл не найден", verdict: ExactHit, files: 3, label: "chaff: exact (3 gw)", column: "3"},
	} {
		sc := f.Score(c.s)
		if sc.Verdict != c.verdict || sc.Normalized != c.norm || sc.HasCoverage != c.hasCov || sc.Rare != c.rare || (c.files != 0 && sc.Files != c.files) {
			t.Errorf("Score(%q) = %+v", c.s, sc)
		}
		if c.label != "" && sc.String() != c.label {
			t.Errorf("Score(%q).String() = %q, want %q", c.s, sc.String(), c.label)
		}
		if c.column != "" && sc.Column() != c.column {
			t.Errorf("Score(%q).Column() = %q, want %q", c.s, sc.Column(), c.column)
		}
		if sc.Chaff() != (c.verdict != Kept) {
			t.Errorf("Score(%q).Chaff() = %v", c.s, sc.Chaff())
		}
	}
	// "kernel32 helper routine common goodware": the shared windows cover it
	// except where the two halves meet, and that is only a hint.
	sc := f.Score("kernel32 helper routine common goodware")
	if sc.Coverage < 0.9 || sc.Coverage > 1 || sc.Chaff() || !strings.HasPrefix(sc.String(), "kept: 0.") {
		t.Errorf("covered score %+v %q", sc, sc.String())
	}
	// A version number in goodware is not every address: "#.#.#.#" keeps
	// no text, so only the raw string is looked up. A normalized string
	// that keeps its words still matches.
	if sc := f.Score("10.0.19041.1"); !sc.Chaff() || sc.Normalized {
		t.Errorf("a version in goodware: %+v", sc)
	}
	for _, s := range []string{"5.39.218.152", "10.15.1.69:3128", "10.0.22621.1"} {
		if sc := f.Score(s); sc.InGoodware() || sc.Chaff() {
			t.Errorf("Score(%q) = %+v: matched by placeholders alone", s, sc)
		}
	}
	// The floor: a string in fewer than one goodware file of a thousand is
	// in goodware and not chaff. Three files have no floor; of 5000 the
	// floor is 5, over the 3 that hold these and the rare tier's 1.
	f.Manifest.Files = 5000
	for s, want := range map[string]string{
		"common goodware phrase":         "kept: few (3 gw)",
		"C:\\Users\\bob\\AppData\\Local": "kept: few (3 gw, normalized)",
		"unique file string 1 xyz":       "kept: few (<2 gw)",
	} {
		if sc := f.Score(s); sc.Chaff() || !sc.Few || !sc.InGoodware() || sc.String() != want {
			t.Errorf("under the floor, Score(%q) = %+v %q, want %q", s, sc, sc.String(), want)
		}
	}
	f.Manifest.Files = 3000 // floor 3: in 3 files is common, in 1 is not
	if sc := f.Score("common goodware phrase"); !sc.Chaff() || sc.Few {
		t.Errorf("at the floor: %+v", sc)
	}
	if sc := f.Score("unique file string 1 xyz"); sc.Chaff() {
		t.Errorf("rare under the floor: %+v", sc)
	}
	f.Manifest.Files = 3
	if names := f.OSNames(f.Score("common goodware phrase").OSMask); !slices.Equal(names, []string{"win11"}) {
		t.Errorf("OSNames = %v", names)
	}
	// A build made before strx found non-ASCII text holds none: such a
	// string is unknown, not kept; ASCII is judged as before.
	if !f.Manifest.Unicode {
		t.Fatal("a new build's manifest says unicode = false")
	}
	f.Manifest.Unicode = false
	if sc := f.Score("Файл не найден"); !sc.Unknown || sc.Chaff() || sc.Column() != "?" || !strings.HasPrefix(sc.String(), "unknown:") {
		t.Errorf("old build, non-ASCII: %+v %q", sc, sc.String())
	}
	if sc := f.Score("common goodware phrase"); sc.Unknown || sc.Verdict != ExactHit {
		t.Errorf("old build, ASCII: %+v", sc)
	}
	// A string under the build's minimum (a .NET user string of three
	// characters) is not in it either: unknown.
	if f.Manifest.MinLen != 5 {
		t.Fatalf("min_len %d", f.Manifest.MinLen)
	}
	if sc := f.Score("oeh"); !sc.Unknown || sc.Chaff() {
		t.Errorf("short string: %+v", sc)
	}
}

// --- build, fitting, IDs ---

// Every window shared by min-df files is in the tier, and windows of
// strings seen in one file mostly are not (false positives aside).
func TestBuildSyntheticNgrams(t *testing.T) {
	sources, m := syntheticGoodware(t)
	res := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{})
	g := openNgram(t, filepath.Join(res.Dir, NgramFile(DefaultN)))

	// Independent recount: window df over the distinct good samples.
	df := map[uint64]int{}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if f.Corpus != "good" || f.Size == 0 || seen[f.SHA256] {
			continue
		}
		seen[f.SHA256] = true
		data, err := os.ReadFile(filepath.Join(m.Dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		all, err := strx.All(ctx, data, strx.Options{})
		if err != nil {
			t.Fatal(err)
		}
		var vals []string
		for _, s := range all {
			vals = append(vals, s.Value)
		}
		for _, k := range windowsOf(DefaultN, vals...) {
			df[k]++
		}
	}
	shared, absent, fp := 0, 0, 0
	for k, n := range df {
		if n >= 2 {
			shared++
			if !g.Contains(k) {
				t.Fatalf("window %#x (df %d) missing", k, n)
			}
		} else {
			absent++
			if g.Contains(k) {
				fp++
			}
		}
	}
	if uint64(shared) != g.Keys() || res.Manifest.Ngram.Keys != g.Keys() {
		t.Errorf("tier holds %d windows, manifest %d, recount %d", g.Keys(), res.Manifest.Ngram.Keys, shared)
	}
	if shared == 0 || float64(fp) > 0.02*float64(absent)+2 {
		t.Errorf("%d shared windows; %d of %d df-1 windows hit", shared, fp, absent)
	}
	if res.Manifest.Ngram.MinDF != 2 || res.Manifest.Ngram.Files != res.Manifest.Files {
		t.Errorf("manifest ngram %+v", res.Manifest.Ngram)
	}
}

func TestFitMinDF(t *testing.T) {
	var h dfHist
	for d, n := range map[uint32]int{2: 1000, 3: 500, 4: 100, 9: 10} {
		for range n {
			h.add(d)
		}
	}
	size := func(k uint64) int64 { return int64(ngramHeaderSize + fuseBytes(k)) }
	for _, c := range []struct {
		avail int64
		d     int
		k     uint64
	}{
		{-1, 2, 1610},
		{size(1610), 2, 1610},
		{size(1610) - 1, 3, 610},
		{size(610) - 1, 4, 110},
		{size(110), 4, 110},
		{size(10), 5, 10}, // 5..9 all keep the same ten; the smallest wins
		{size(10) - 1, 10, 0},
		{ngramHeaderSize, 10, 0},
	} {
		d, k, err := fitMinDF(h, 2, c.avail)
		if err != nil || d != c.d || k != c.k {
			t.Errorf("fitMinDF(avail %d) = %d, %d, %v; want %d, %d", c.avail, d, k, err, c.d, c.k)
		}
	}
	if _, _, err := fitMinDF(h, 2, ngramHeaderSize-1); !errors.Is(err, ErrBudget) {
		t.Errorf("tiny budget: %v", err)
	}
}

// subFuseBytes predicts one sub-filter's size, and fuseBytes the sharded
// section's, against real output.
func TestFuseBytes(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	var b xorfilter.BinaryFuseBuilder
	for _, n := range []int{1, 2, 3, 4, 5, 10, 100, 1000, 4096, 10000, 123457} {
		keys := make([]uint64, n)
		for i := range keys {
			keys[i] = r.Uint64()
		}
		var buf countWriter
		got, err := writeSubFuse(&buf, &b, keys)
		if err != nil {
			t.Fatal(err)
		}
		if want := subFuseBytes(uint64(n)); got != want || uint64(buf) != got {
			t.Errorf("n=%d: wrote %d (%d), estimated %d", n, got, buf, want)
		}
	}
	// Sharded: the estimate takes shards as even, so allow a little slack.
	for _, n := range []uint64{0, 1, 1000, 2*minShardKeys - 1, 2 * minShardKeys, 600000} {
		keys := make([]uint64, n)
		for i := range keys {
			keys[i] = r.Uint64()
		}
		slices.Sort(keys)
		keys = slices.Compact(keys)
		fw, err := newFuseWriter(t.TempDir(), uint64(len(keys)))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			fw.add(k)
		}
		var buf countWriter
		got, err := fw.finish(&buf)
		if err != nil {
			t.Fatal(err)
		}
		want := fuseBytes(uint64(len(keys)))
		if uint64(buf) != got || got > want+want/200+1024 || got+got/200+1024 < want {
			t.Errorf("n=%d: wrote %d (%d), estimated %d", n, got, buf, want)
		}
	}
}

func TestFuseBits(t *testing.T) {
	for _, c := range []struct {
		n    uint64
		bits int
	}{{0, 0}, {1, 0}, {2*minShardKeys - 1, 0}, {2 * minShardKeys, 1}, {4 * minShardKeys, 2}, {155_000_000, 8}, {1 << 40, 8}} {
		if got := fuseBits(c.n); got != c.bits {
			t.Errorf("fuseBits(%d) = %d, want %d", c.n, got, c.bits)
		}
	}
}

// A sharded section answers every key it holds, whatever the shard sizes:
// empty shards, shards of one or two keys, and full ones.
func TestShardedFuseRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	var keys []uint64
	// 2 bits: shard 0 gets one key, shard 1 none, shard 2 two keys, shard 3
	// the bulk.
	keys = append(keys, 0x0000000000000001)
	keys = append(keys, 0x8000000000000001, 0x8000000000000002)
	for range 4*minShardKeys - 3 {
		keys = append(keys, 0xC000000000000000|r.Uint64()>>2)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	fw, err := newFuseWriter(t.TempDir(), uint64(len(keys)))
	if err != nil {
		t.Fatal(err)
	}
	if fw.bits != 2 {
		t.Fatalf("bits %d", fw.bits)
	}
	for _, k := range keys {
		fw.add(k)
	}
	var buf bytes.Buffer
	if _, err := fw.finish(&buf); err != nil {
		t.Fatal(err)
	}
	f, err := parseFuse(buf.Bytes(), uint64(len(keys)))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.check(); err != nil {
		t.Fatal(err)
	}
	for i := range f.subs {
		if sub := f.subs[i].Load().sub; (sub == nil) != (i == 1) {
			t.Fatalf("shard %d: sub-filter %v", i, sub)
		}
	}
	for _, k := range keys {
		if in, err := f.Contains(k); !in || err != nil {
			t.Fatalf("lost key %#x: %v", k, err)
		}
	}
	// Keys out of order are refused.
	dir := t.TempDir()
	fw, _ = newFuseWriter(dir, 2)
	fw.add(5)
	fw.add(3)
	if _, err := fw.finish(io.Discard); err == nil {
		t.Error("out-of-order keys accepted")
	}
	// The temp file is gone.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Errorf("left %d temp files", len(ents))
	}
}

type countWriter uint64

func (c *countWriter) Write(p []byte) (int, error) { *c += countWriter(len(p)); return len(p), nil }

func TestBudgetRaisesMinDF(t *testing.T) {
	sources := spreadSources(t, 10)
	free := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{})
	fm := free.Manifest
	if fm.Ngram.MinDF != 2 || fm.Budget != 0 {
		t.Fatalf("unbudgeted build %+v", fm.Ngram)
	}
	// Room for the exact tier and roughly half the n-gram tier.
	budget := fm.Exact.Size + fm.Rare.Size + manifestReserve + fm.Ngram.Size/2
	res := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{Budget: budget})
	m := res.Manifest
	if m.Ngram.MinDF <= 2 || m.Ngram.MinDFRequested != 2 || m.Ngram.Keys >= fm.Ngram.Keys || m.Ngram.Keys == 0 {
		t.Errorf("budgeted ngram %+v vs free %+v", m.Ngram, fm.Ngram)
	}
	if m.Total > budget-manifestReserve || m.Total != m.Exact.Size+m.Rare.Size+m.Ngram.Size || m.Budget != budget {
		t.Errorf("total %d, budget %d (exact %d, rare %d, ngram %d)", m.Total, budget, m.Exact.Size, m.Rare.Size, m.Ngram.Size)
	}
	g := openNgram(t, filepath.Join(res.Dir, m.Ngram.File))
	if g.MinDF() != m.Ngram.MinDF || g.Keys() != m.Ngram.Keys {
		t.Errorf("file min-df %d keys %d, manifest %+v", g.MinDF(), g.Keys(), m.Ngram)
	}
	// The exact tier is never thinned, and with room for it T stays put.
	if m.Exact.Keys != fm.Exact.Keys || m.Rare.Keys != fm.Rare.Keys || m.Exact.MinDF != 2 {
		t.Errorf("exact %+v rare %+v vs %+v %+v", m.Exact, m.Rare, fm.Exact, fm.Rare)
	}
	// A budget below rare.fuse alone fails and publishes nothing.
	root := filepath.Join(t.TempDir(), "chaff")
	if _, err := Build(ctx, sources, root, BuildOptions{Budget: manifestReserve + rareBytes(fm.Exact.Keys+fm.Rare.Keys) - 1}); !errors.Is(err, ErrBudget) || !strings.Contains(err.Error(), "rare.fuse alone") {
		t.Errorf("budget under rare.fuse alone: %v", err)
	}
	if ids, _ := Builds(root); len(ids) != 0 {
		t.Errorf("failed build published %v", ids)
	}
}

func TestExcludeOS(t *testing.T) {
	dir := t.TempDir()
	sources := []Source{
		fileSource(t, dir, 0, blob("ubuntu only shared text"), "ubuntu"),
		fileSource(t, dir, 1, blob("ubuntu only shared text"), "ubuntu"),
		fileSource(t, dir, 2, blob("windows shared text here"), "win11"),
		fileSource(t, dir, 3, blob("windows shared text here"), "win11", "ubuntu"),
	}
	res := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{ExcludeOS: []string{"ubuntu"}})
	f, err := OpenBuild(res.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, w := range []string{"ubuntu", "buntu ", "untu o", "ntu on", "tu onl", "u only", " only "} {
		if f.Ngram().Contains(NgramKey(w)) {
			t.Errorf("window %q from an excluded OS is in the tier", w)
		}
	}
	if !f.Ngram().Contains(NgramKey("indows")) {
		t.Error("a file also under a kept OS lost its windows")
	}
	if _, ok := f.Exact().Lookup("ubuntu only shared text"); !ok {
		t.Error("--exclude-os removed an exact string")
	}
	if res.Manifest.Ngram.Files != 2 || !slices.Equal(res.Manifest.Ngram.ExcludeOS, []string{"ubuntu"}) {
		t.Errorf("manifest %+v", res.Manifest.Ngram)
	}
	if _, err := Build(ctx, sources, t.TempDir(), BuildOptions{ExcludeOS: []string{"win10"}}); err == nil || !strings.Contains(err.Error(), "win10") {
		t.Errorf("unknown OS: %v", err)
	}
}

func TestVersionedBuilds(t *testing.T) {
	root := filepath.Join(t.TempDir(), "chaff")
	if _, err := Current(root); !errors.Is(err, ErrNoBuild) {
		t.Fatalf("Current on an empty root: %v", err)
	}
	if _, err := OpenCurrent(root); !errors.Is(err, ErrNoBuild) {
		t.Fatalf("OpenCurrent on an empty root: %v", err)
	}
	dir := t.TempDir()
	sources := []Source{fileSource(t, dir, 0, blob("first build string"), "win11"), fileSource(t, dir, 1, blob("first build string"), "win11")}
	at := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }
	a := buildAt(t, sources, root, BuildOptions{Now: now, Corpora: []string{"goodware"}})
	sources = append(sources, fileSource(t, dir, 2, blob("second build string"), "ubuntu"), fileSource(t, dir, 3, blob("second build string"), "ubuntu"))
	at = at.Add(time.Hour)
	b := buildAt(t, sources, root, BuildOptions{Now: now})
	if a.ID != "0001-20261109T120000Z" || b.ID != "0002-20261109T130000Z" {
		t.Errorf("ids %q, %q", a.ID, b.ID)
	}
	ids, err := Builds(root)
	if err != nil || !slices.Equal(ids, []string{a.ID, b.ID}) {
		t.Errorf("Builds = %v, %v", ids, err)
	}
	if cur, err := Current(root); err != nil || cur != b.ID {
		t.Errorf("Current = %q, %v", cur, err)
	}
	for _, r := range []Result{a, b} {
		ents, err := os.ReadDir(r.Dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if !slices.Equal(names, []string{ManifestFile, NgramFile(DefaultN), RareFile, ExactFile}) {
			t.Errorf("%s holds %v", r.ID, names)
		}
		m, err := ReadManifest(r.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if m.BuildID != r.ID || m.Exact.SHA256 == "" || m.Ngram.SHA256 == "" || m.KeyVersion != KeyVersion {
			t.Errorf("manifest %+v", m)
		}
		if sum, _ := fileSHA256(filepath.Join(r.Dir, ExactFile)); sum != m.Exact.SHA256 {
			t.Errorf("exact sha256 %s vs manifest %s", sum, m.Exact.SHA256)
		}
	}
	if !slices.Equal(a.Manifest.Corpora, []string{"goodware"}) || !a.Manifest.Created.Equal(time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("manifest a %+v", a.Manifest)
	}
	// The older build stays readable; the live one sees the new strings.
	fa, err := OpenBuild(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fa.Close()
	fb, err := OpenCurrent(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fb.Close()
	if fa.Score("second build string").Chaff() || !fb.Score("second build string").Chaff() || fb.ID != b.ID {
		t.Error("builds are not independent")
	}

	// A cancelled build leaves no build and no temporary directory.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Build(cctx, sources, root, BuildOptions{}); err == nil {
		t.Error("cancelled build succeeded")
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".build-") {
			t.Errorf("left %s behind", e.Name())
		}
	}
	if ids, _ := Builds(root); len(ids) != 2 {
		t.Errorf("builds after a cancelled one: %v", ids)
	}
	// A corrupt current pointer is an error, not a path.
	if err := os.WriteFile(filepath.Join(root, CurrentFile), []byte("../../etc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Current(root); !errors.Is(err, ErrCorrupt) {
		t.Errorf("bad current: %v", err)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{
		"900MB": 900e6, "900 MB": 900e6, "1.5GB": 1.5e9, "512MiB": 512 << 20, "2GiB": 2 << 30,
		"4096": 4096, "10kb": 10e3, "1KiB": 1024, "7B": 7,
	} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "MB", "-1MB", "12XB", "1e30GB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) accepted", in)
		}
	}
}

// --- corrupt n-gram files ---

func validNgram(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile(ngramFile(t, windowsOf(6, "alpha string", "gamma gamma", "delta string"), 6))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixNgramCRC(b []byte) []byte {
	if len(b) >= ngramHeaderSize {
		binary.LittleEndian.PutUint32(b[60:], crc32.ChecksumIEEE(b[:60]))
	}
	return b
}

func TestCorruptNgram(t *testing.T) {
	data := validNgram(t)
	if _, err := parseNgram(data); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(data); n += 3 {
		if _, err := parseNgram(data[:n]); err == nil {
			t.Errorf("truncated to %d bytes: accepted", n)
		}
	}
	le := binary.LittleEndian
	mutate := func(name string, f func(b []byte)) {
		b := slices.Clone(data)
		f(b)
		if _, err := parseNgram(fixNgramCRC(b)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	bad := slices.Clone(data)
	bad[20] ^= 1
	if _, err := parseNgram(bad); !errors.Is(err, ErrCorrupt) {
		t.Errorf("header changed without its crc: %v", err)
	}
	mutate("magic", func(b []byte) { b[0] = 'X' })
	mutate("n 0", func(b []byte) { le.PutUint32(b[16:], 0) })
	mutate("n 99", func(b []byte) { le.PutUint32(b[16:], 99) })
	mutate("fuse offset", func(b []byte) { le.PutUint64(b[40:], 8) })
	mutate("fuse length", func(b []byte) { le.PutUint64(b[48:], le.Uint64(b[48:])+1) })
	mutate("no keys with a fuse", func(b []byte) { le.PutUint64(b[24:], 0) })
	sub := ngramHeaderSize + int(fuseTableSize(0))
	// A shard's own header is checked by its first lookup, not at open:
	// the file opens, and the lookup is ErrCorrupt.
	lazy := func(name string, f func(b []byte)) {
		b := slices.Clone(data)
		f(b)
		g, err := parseNgram(fixNgramCRC(b))
		if err != nil {
			t.Errorf("%s: open read a shard header: %v", name, err)
			return
		}
		if _, err := g.Coverage("a string longer than the window"); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: lookup err = %v", name, err)
		}
		if !errors.Is(g.Err(), ErrCorrupt) {
			t.Errorf("%s: Err() = %v", name, g.Err())
		}
	}
	lazy("fuse seg len", func(b []byte) { le.PutUint32(b[sub+8:], 3) })
	lazy("fuse fingerprints", func(b []byte) { le.PutUint64(b[sub+24:], 5) })
	mutate("fuse sub-filter shorter than its header", func(b []byte) {
		le.PutUint64(b[ngramHeaderSize+16:], le.Uint64(b[ngramHeaderSize+8:])+4)
	})
	mutate("fuse shard bits", func(b []byte) { le.PutUint32(b[ngramHeaderSize:], 9) })
	mutate("fuse first offset", func(b []byte) { le.PutUint64(b[ngramHeaderSize+8:], 0) })
	mutate("fuse last offset", func(b []byte) { le.PutUint64(b[ngramHeaderSize+16:], 1<<40) })
	b := slices.Clone(data)
	le.PutUint32(b[12:], KeyVersion+1)
	if _, err := parseNgram(fixNgramCRC(b)); err == nil || !strings.Contains(err.Error(), "rebuild") {
		t.Errorf("key version: %v", err)
	}
	// An empty tier is valid and covers nothing.
	empty := ngramFile(t, nil, 6)
	g := openNgram(t, empty)
	if c, err := g.Coverage("anything at all"); c != 0 || err != nil || g.Keys() != 0 {
		t.Errorf("empty tier: %d, %v", c, err)
	}
}

func TestNgramTruncatedWhileMapped(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ngram6.fuse")
	if err := os.WriteFile(p, validNgram(t), 0o600); err != nil {
		t.Fatal(err)
	}
	g := openNgram(t, p)
	if c, _ := g.Coverage("alpha string"); c != 12 {
		t.Fatalf("coverage before truncation: %d", c)
	}
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	_, _ = g.Coverage("alpha string")
	if g.Err() == nil {
		t.Error("no fault reported")
	}
	if g.Contains(NgramKey("alpha ")) {
		t.Error("hit after a fault")
	}
}

func FuzzNgramReader(f *testing.F) {
	f.Add(validNgram(f))
	empty, err := os.ReadFile(ngramFile(f, nil, 6))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(empty)
	f.Add([]byte(ngramMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, b := range [][]byte{data, fixNgramCRC(slices.Clone(data))} {
			g, err := parseNgram(b)
			if err != nil {
				continue
			}
			for _, s := range []string{"alpha string", "gamma gamma", "absent string", "ab", ""} {
				_, _ = g.Coverage(s)
			}
			for i := 0; i+8 <= len(b) && i < 4096; i += 8 {
				g.Contains(binary.LittleEndian.Uint64(b[i:]))
			}
		}
	})
}

// BenchmarkScore: a strings view batch's worth of scoring, half exact hits.
func BenchmarkScore(b *testing.B) {
	sources := spreadSources(b, 10)
	res := buildAt(b, sources, filepath.Join(b.TempDir(), "chaff"), BuildOptions{})
	f, err := OpenBuild(res.Dir)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	r := rand.New(rand.NewPCG(7, 8))
	queries := make([]string, 1024)
	for i := range queries {
		queries[i] = randString(r, 8+r.IntN(24))
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		f.Score(queries[i&1023])
		i++
	}
}

// BenchmarkOpenBuild: what `staticbench open` adds before the first frame
// (manifest, two maps, header checks).
func BenchmarkOpenBuild(b *testing.B) {
	res := buildAt(b, spreadSources(b, 10), filepath.Join(b.TempDir(), "chaff"), BuildOptions{})
	for b.Loop() {
		f, err := OpenBuild(res.Dir)
		if err != nil {
			b.Fatal(err)
		}
		_ = f.Close()
	}
}

// dfSources: string j is in files 0..j%5, so its document frequency is
// j%5 + 1, and the exact tier split has something to do at every T.
func dfSources(t testing.TB) ([]Source, map[string]int) {
	t.Helper()
	dir := t.TempDir()
	df := map[string]int{}
	files := make([][]string, 5)
	for j := range 2000 {
		s := fmt.Sprintf("dfstring-%c%c%c-%s", 'a'+j%26, 'a'+j/26%26, 'a'+j/676, strings.Repeat("x", j%7))
		df[s] = j%5 + 1
		for f := 0; f <= j%5; f++ {
			files[f] = append(files[f], s)
		}
	}
	var sources []Source
	for i, ss := range files {
		sources = append(sources, fileSource(t, dir, i, blob(ss...), []string{"win11", "ubuntu"}[i%2]))
	}
	return sources, df
}

// The exact tier split: strings in T or more
// files keep counts in strings.sst, the rest are in rare.fuse; a tight
// budget raises T; no goodware string ever stops being exact chaff.
func TestExactSplit(t *testing.T) {
	sources, df := dfSources(t)
	check := func(res Result, wantT int) {
		t.Helper()
		m := res.Manifest
		if m.Exact.MinDF != wantT || m.Exact.MinDFRequested != 2 || m.Rare.Below != wantT || m.Rare.File != RareFile {
			t.Fatalf("T: exact %+v rare %+v, want %d", m.Exact, m.Rare, wantT)
		}
		f, err := OpenBuild(res.Dir)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if f.Rare().Below() != wantT || f.Rare().Keys() != m.Rare.Keys || f.Exact().Keys() != m.Exact.Keys {
			t.Errorf("files disagree with the manifest: %+v %+v", m.Exact, m.Rare)
		}
		for s, n := range df {
			sc := f.Score(s)
			switch {
			case sc.Verdict != ExactHit || sc.Normalized:
				t.Fatalf("%q (df %d) lost: %+v", s, n, sc)
			case n >= wantT && (sc.Rare || int(sc.Files) != n):
				t.Fatalf("%q (df %d) at T %d: %+v", s, n, wantT, sc)
			case n < wantT && (!sc.Rare || int(sc.Below) != wantT || sc.Column() != fmt.Sprintf("<%d", wantT)):
				t.Fatalf("%q (df %d) at T %d: %+v %q", s, n, wantT, sc, sc.Column())
			}
		}
	}
	free := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{})
	check(free, 2)
	fm := free.Manifest
	total := fm.Exact.Keys + fm.Rare.Keys
	// Splits project exactly what was built at T 2.
	for _, sp := range fm.Exact.Splits {
		if sp.MinDF == 2 && (sp.Common != fm.Exact.Keys || sp.Rare != fm.Rare.Keys || sp.SSTBytes != fm.Exact.Size || sp.RareBytes != fm.Rare.Size) {
			t.Errorf("projection %+v, built exact %+v rare %+v", sp, fm.Exact, fm.Rare)
		}
	}

	// Room for the n-gram tier (the floor) and the split at T 4 only.
	exactAt := func(d int) int64 {
		var common uint64
		for _, n := range df {
			if n >= d {
				common++
			}
		}
		// Every string here is raw only (no digits), so keys = strings.
		return sstBytes(common, fm.OS) + rareBytes(total-common)
	}
	floor := fm.Ngram.Size + 4096
	budget := manifestReserve + floor + exactAt(4)
	res := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{Budget: budget, NgramFloor: floor})
	check(res, 4)
	if m := res.Manifest; m.Total > budget-manifestReserve || m.Exact.Keys+m.Rare.Keys != total || m.Ngram.MinDF != 2 || m.NgramFloor != floor {
		t.Errorf("raised build %+v", m)
	}
	// T 1 keeps everything counted and writes no rare.fuse.
	one := buildAt(t, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{ExactMinDF: 1})
	if m := one.Manifest; m.Rare.File != "" || m.Exact.Keys != total || m.Exact.MinDF != 1 {
		t.Errorf("T 1: %+v %+v", m.Exact, m.Rare)
	}
	if _, err := os.Stat(filepath.Join(one.Dir, RareFile)); !os.IsNotExist(err) {
		t.Errorf("T 1 wrote rare.fuse: %v", err)
	}
	// A floor that leaves nothing for the exact tier is refused.
	if _, err := Build(ctx, sources, filepath.Join(t.TempDir(), "chaff"), BuildOptions{Budget: 1 << 20, NgramFloor: 1 << 20}); !errors.Is(err, ErrBudget) {
		t.Errorf("floor = budget: %v", err)
	}
}

func TestFitExactMinDF(t *testing.T) {
	var h dfHist
	for d, n := range map[uint32]int{1: 5000, 2: 1000, 3: 500, 9: 10} {
		for range n {
			h.add(d)
		}
	}
	size := func(d int, common uint64) int64 {
		s := sstBytes(common, nil)
		if d >= 2 {
			s += rareBytes(6510 - common)
		}
		return s
	}
	for _, c := range []struct {
		minDF int
		avail int64
		want  int
	}{
		{2, -1, 2},
		{1, size(1, 6510), 1},
		{2, size(2, 1510), 2},
		{2, size(2, 1510) - 1, 3},
		{2, size(3, 510) - 1, 4}, // 4..9 keep the same ten; the smallest wins
		{2, size(4, 10) - 1, 10},
	} {
		got, err := fitExactMinDF(h, c.minDF, c.avail, nil)
		if err != nil || got != c.want {
			t.Errorf("fitExactMinDF(%d, %d) = %d, %v; want %d", c.minDF, c.avail, got, err, c.want)
		}
	}
	if _, err := fitExactMinDF(h, 2, rareBytes(6510)+sstBytes(0, nil)-1, nil); !errors.Is(err, ErrBudget) {
		t.Errorf("under rare alone: %v", err)
	}
}
