package chaff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/index"
	"staticbench/internal/strx"
	"staticbench/testdata/gen"
)

var ctx = context.Background()

// --- helpers ---

// fileSource writes data to a temp file and returns it as a Source.
func fileSource(t testing.TB, dir string, i int, data []byte, osDirs ...string) Source {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("f%04d", i))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return Source{SHA256: sha256.Sum256(data), Path: p, OS: osDirs}
}

// blob joins strings with NUL separators, so each one extracts as itself.
func blob(ss ...string) []byte {
	var b bytes.Buffer
	b.WriteString("\x00\x00")
	for _, s := range ss {
		b.WriteString(s)
		b.WriteString("\x00\x00")
	}
	return b.Bytes()
}

func build(t testing.TB, sources []Source, opts Options) (string, Stats) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "strings.sst")
	st, err := BuildExact(ctx, sources, out, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out, st
}

func fileLen(t testing.TB, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func open(t testing.TB, path string) *Exact {
	t.Helper()
	e, err := OpenExact(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// syntheticGoodware ingests gen.Corpus's goodware into a fresh home and
// returns the index's sources plus the manifest.
func syntheticGoodware(t *testing.T) ([]Source, *gen.Manifest) {
	t.Helper()
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	if _, err := corpus.Add(ctx, db, paths, "goodware", index.Good, filepath.Join(m.Dir, "good"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := corpus.Add(ctx, db, paths, "malware", index.Mal, filepath.Join(m.Dir, "mal"), now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"goodware", "malware"} {
		if _, err := corpus.Ingest(ctx, db, paths, c, corpus.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	store, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	src, err := Sources(ctx, db, store)
	if err != nil {
		t.Fatal(err)
	}
	return src, m
}

type refEntry struct {
	files int
	os    map[string]bool
}

// reference recomputes every key's document frequency and OS set straight
// from the corpus files, independently of the counter and the file format.
func reference(t *testing.T, m *gen.Manifest) (map[uint64]*refEntry, int) {
	t.Helper()
	type sample struct {
		path string
		os   map[string]bool
	}
	samples := map[string]*sample{}
	for _, f := range m.Files {
		if f.Corpus != "good" || f.Size == 0 {
			continue
		}
		s := samples[f.SHA256]
		if s == nil {
			s = &sample{path: filepath.Join(m.Dir, filepath.FromSlash(f.Path)), os: map[string]bool{}}
			samples[f.SHA256] = s
		}
		if f.OS != "" {
			s.os[f.OS] = true
		}
	}
	ref := map[uint64]*refEntry{}
	for _, s := range samples {
		data, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatal(err)
		}
		all, err := strx.All(ctx, data, strx.Options{Unicode: true})
		if err != nil {
			t.Fatal(err)
		}
		keys := map[uint64]bool{}
		for _, str := range all {
			keys[RawKey(str.Value)] = true
			if n := Normalize(str.Value); n != str.Value {
				keys[hashKey(domainNorm, n)] = true
			}
		}
		for k := range keys {
			e := ref[k]
			if e == nil {
				e = &refEntry{os: map[string]bool{}}
				ref[k] = e
			}
			e.files++
			for o := range s.os {
				e.os[o] = true
			}
		}
	}
	return ref, len(samples)
}

// --- tests ---

func TestBuildSyntheticGoodware(t *testing.T) {
	sources, m := syntheticGoodware(t)
	ref, nfiles := reference(t, m)
	// A small budget forces many spills, so the merge path is exercised,
	// and a tiny per-file key buffer makes files spill their own runs.
	out, st := build(t, sources, Options{MemBudget: 4 << 10, Workers: 4, fileKeys: 16})
	e := open(t, out)
	if st.Files != nfiles || int(e.Files()) != nfiles || len(st.Failed) != 0 {
		t.Fatalf("files: stats %d, header %d, reference %d, failed %v", st.Files, e.Files(), nfiles, st.Failed)
	}
	if st.Runs < 2 {
		t.Errorf("only %d runs spilled with a 4 KiB budget", st.Runs)
	}
	if !slices.Equal(e.OS(), []string{"macos-15", "ubuntu-24.04", "win11"}) {
		t.Errorf("os %v", e.OS())
	}
	if int(e.Keys()) != len(ref) || st.Keys != e.Keys() {
		t.Errorf("%d keys (stats %d), reference %d", e.Keys(), st.Keys, len(ref))
	}
	// The split projections come from the df histogram: recount it.
	for _, sp := range st.ExactSplits {
		var common uint64
		for _, want := range ref {
			if want.files >= sp.MinDF {
				common++
			}
		}
		if sp.Common != common || sp.Common+sp.Rare != uint64(len(ref)) {
			t.Errorf("split at %d: %+v, recount %d common of %d", sp.MinDF, sp, common, len(ref))
		}
		if sp.MinDF == 1 && (sp.Rare != 0 || sp.RareBytes != 0 || fileLen(t, out) != sp.SSTBytes) {
			t.Errorf("unsplit projection %+v, file %d bytes", sp, fileLen(t, out))
		}
	}
	if len(st.ExactSplits) != len(splitMinDFs) {
		t.Errorf("%d splits", len(st.ExactSplits))
	}
	for k, want := range ref {
		n, mask, ok := e.LookupKey(k)
		var wantOS []string
		for o := range want.os {
			wantOS = append(wantOS, o)
		}
		slices.Sort(wantOS)
		if !ok || int(n) != want.files || !slices.Equal(e.OSNames(mask), wantOS) {
			t.Fatalf("key %#x: got %d %v %v, want %d %v", k, n, e.OSNames(mask), ok, want.files, wantOS)
		}
	}
	// The planted common strings are in every OS's goodware; the stray file
	// (no OS dir) counts as a file but sets no bit.
	h, ok := e.Lookup("Copyright (C) sbgen synthetic")
	if !ok || h.Normalized || h.Files < 20 || len(e.OSNames(h.OSMask)) != 3 {
		t.Errorf("common wide string: %+v %v", h, ok)
	}
	if _, ok := e.Lookup("never planted in any goodware file"); ok {
		t.Error("absent string found")
	}
	misses := 0
	for i := range 10_000 {
		if _, _, ok := e.LookupKey(RawKey(fmt.Sprintf("absent-%d", i))); ok {
			misses++
		}
	}
	if misses > 0 {
		t.Errorf("%d absent keys found (fuse false positives must still miss in the data)", misses)
	}
}

// The output depends only on the inputs: not on the memory budget, the
// number of workers or the order files finish in.
func TestBuildDeterministic(t *testing.T) {
	dir := t.TempDir()
	var sources []Source
	for i := range 40 {
		sources = append(sources, fileSource(t, dir, i, blob(
			fmt.Sprintf("unique string %d", i), "shared by every file", fmt.Sprintf("bucket-%d-name", i%5),
			strings.Repeat("x", 10+i)), []string{"a", "b", "c"}[i%3]))
	}
	a, sa := build(t, sources, Options{Workers: 1})
	b, sb := build(t, sources, Options{Workers: 8, MemBudget: 1})
	c, _ := build(t, sources, Options{Workers: 3, MemBudget: 1, fileKeys: 1})
	da, _ := os.ReadFile(a)
	db, _ := os.ReadFile(b)
	dc, _ := os.ReadFile(c)
	if !bytes.Equal(da, db) || !bytes.Equal(da, dc) {
		t.Error("budget, worker count or per-file spilling changed the output")
	}
	if sa.Runs != 0 || sb.Runs == 0 {
		t.Errorf("runs: big budget %d, tiny budget %d", sa.Runs, sb.Runs)
	}
	e := open(t, a)
	if h, ok := e.Lookup("shared by every file"); !ok || h.Files != 40 || len(e.OSNames(h.OSMask)) != 3 {
		t.Errorf("shared: %+v", h)
	}
	if h, ok := e.Lookup("bucket-3-name"); !ok || h.Files != 8 || h.Normalized {
		t.Errorf("raw bucket: %+v", h)
	}
	// "bucket-#-name" covers all five raw variants: 40 files.
	if h, ok := e.Lookup("bucket-7-name"); !ok || h.Files != 40 || !h.Normalized {
		t.Errorf("normalized bucket: %+v %v", h, ok)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"GetProcAddress":                                "GetProcAddress",
		"Microsoft Windows 10.0.19041":                  "Microsoft Windows #.#.#",
		"file_12.tmp":                                   "file_#.tmp",
		"session deadbeefcafe0001 open":                 "session H open",
		"{4F1C77A2-1234-4ABC-9DEF-0123456789AB}":        "{G}",
		`Global\{4f1c77a2-1234-4abc-9def-0123456789ab}`: `Global\{G}`,
		`C:\Users\alice\AppData\Local\Temp\x.dat`:       `C:\Users\*\AppData\Local\Temp\x.dat`,
		`c:\documents and settings\bob\desktop`:         `c:\documents and settings\*\desktop`,
		"/home/carol/.config/app":                       "/home/*/.config/app",
		"/Users/dave/Library/Caches":                    "/Users/*/Library/Caches",
		`\\FILESRV01\share\drop.exe`:                    `\\*\share\drop.exe`,
		"cafe":                                          "cafe",
		"facade12":                                      "H", // an 8-char hex run
		"ab12cd":                                        "ab#cd",
		"":                                              "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	if NormKey("v 1.2") != NormKey("v 33.44") || RawKey("v 1.2") == RawKey("v 33.44") {
		t.Error("normalized keys should match, raw keys differ")
	}
	if RawKey("x") == hashKey(domainNorm, "x") {
		t.Error("raw and normalized domains collide")
	}
	// Strings that do not change allocate nothing.
	if n := testing.AllocsPerRun(100, func() { _ = Normalize("GetProcAddress") }); n != 0 {
		t.Errorf("unchanged string: %v allocs", n)
	}
}

func TestNormalizedLookup(t *testing.T) {
	dir := t.TempDir()
	out, _ := build(t, []Source{
		fileSource(t, dir, 0, blob("Microsoft Windows 10.0.19041", `C:\Users\alice\AppData\Local\Temp`, "{4F1C77A2-1234-4ABC-9DEF-0123456789AB}"), "win11"),
		fileSource(t, dir, 1, blob("Microsoft Windows 10.0.19041"), "win10"),
	}, Options{})
	e := open(t, out)
	for _, tc := range []struct {
		s          string
		files      uint32
		normalized bool
	}{
		{"Microsoft Windows 10.0.19041", 2, false},
		{"Microsoft Windows 10.0.22621", 2, true},
		{`C:\Users\bob\AppData\Local\Temp`, 1, true},
		{"{00000000-AAAA-BBBB-CCCC-DDDDDDDDDDDD}", 1, true},
	} {
		h, ok := e.Lookup(tc.s)
		if !ok || h.Files != tc.files || h.Normalized != tc.normalized {
			t.Errorf("%q: %+v %v", tc.s, h, ok)
		}
	}
	// UTF-16 copies share the ASCII text's key.
	wide := gen.Strings(nil, []string{"Microsoft Windows 10.0.19041"}).Data
	out2, _ := build(t, []Source{fileSource(t, t.TempDir(), 0, wide)}, Options{})
	if h, ok := open(t, out2).Lookup("Microsoft Windows 10.0.19041"); !ok || h.Files != 1 || h.Normalized {
		t.Errorf("wide: %+v %v", h, ok)
	}
}

func TestOSCap(t *testing.T) {
	dir := t.TempDir()
	var sources []Source
	for i := range 70 {
		sources = append(sources, fileSource(t, dir, i, blob("in every os", fmt.Sprintf("only in os %c%c", 'A'+i/26, 'a'+i%26)), fmt.Sprintf("os%02d", i)))
	}
	out, st := build(t, sources, Options{})
	e := open(t, out)
	names := e.OS()
	if len(names) != MaxOS || names[MaxOS-1] != OtherOS || names[0] != "os00" || names[MaxOS-2] != "os62" {
		t.Fatalf("os table %v", names)
	}
	if !slices.Equal(st.Overflow, []string{"os63", "os64", "os65", "os66", "os67", "os68", "os69"}) {
		t.Errorf("overflow %v", st.Overflow)
	}
	h, ok := e.Lookup("in every os")
	if !ok || h.Files != 70 || h.OSMask != ^uint64(0) || len(e.OSNames(h.OSMask)) != MaxOS {
		t.Errorf("shared: %+v", h)
	}
	if h, _ := e.Lookup("only in os Cr"); h.OSMask != 1<<63 || !slices.Equal(e.OSNames(h.OSMask), []string{OtherOS}) { // i = 69
		t.Errorf("overflowed os: %+v", h)
	}
	if h, _ := e.Lookup("only in os Aa"); h.OSMask != 1 { // i = 0
		t.Errorf("first os: %+v", h)
	}
}

func TestEmptyAndFailedSources(t *testing.T) {
	out, st := build(t, nil, Options{})
	e := open(t, out)
	if e.Keys() != 0 || st.Files != 0 || len(e.OS()) != 0 {
		t.Errorf("empty build: %d keys", e.Keys())
	}
	if _, ok := e.Lookup("anything"); ok {
		t.Error("empty build found a string")
	}
	dir := t.TempDir()
	good := fileSource(t, dir, 0, blob("present string"), "win11")
	missing := Source{Path: filepath.Join(dir, "gone"), OS: []string{"win11"}}
	out, st = build(t, []Source{good, missing}, Options{})
	if st.Files != 1 || len(st.Failed) != 1 || !errors.Is(st.Failed[0].Err, os.ErrNotExist) {
		t.Errorf("failed sources: %+v", st)
	}
	if _, ok := open(t, out).Lookup("present string"); !ok {
		t.Error("good source lost")
	}
}

func TestBuildCancel(t *testing.T) {
	dir := t.TempDir()
	var sources []Source
	for i := range 50 {
		sources = append(sources, fileSource(t, dir, i, blob(fmt.Sprintf("string number %d", i))))
	}
	cctx, cancel := context.WithCancel(ctx)
	outDir := t.TempDir()
	out := filepath.Join(outDir, "strings.sst")
	_, err := BuildExact(cctx, sources, out, Options{Workers: 2, Progress: func(done, _ int) {
		if done == 5 {
			cancel()
		}
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(outDir); len(ents) != 0 {
		t.Errorf("cancelled build left %v", ents)
	}
}

// --- corrupt files ---

func validFile(t testing.TB) []byte {
	t.Helper()
	dir := t.TempDir()
	var sources []Source
	for i := range 6 {
		sources = append(sources, fileSource(t, dir, i, blob("alpha string", fmt.Sprintf("beta %d", i), "gamma gamma"), []string{"win11", "ubuntu"}[i%2]))
	}
	out, _ := build(t, sources, Options{})
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fixCRC recomputes the header checksum, so corruptions reach the deeper
// validation.
func fixCRC(b []byte) []byte {
	if len(b) >= headerSize {
		binary.LittleEndian.PutUint32(b[88:], crc32.ChecksumIEEE(b[:88]))
	}
	return b
}

func TestCorruptFiles(t *testing.T) {
	data := validFile(t)
	if _, err := parseExact(data); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(data); n += 7 {
		if _, err := parseExact(data[:n]); err == nil {
			t.Errorf("truncated to %d bytes: accepted", n)
		}
	}
	le := binary.LittleEndian
	mutate := func(name string, f func(b []byte)) {
		b := slices.Clone(data)
		f(b)
		if _, err := parseExact(fixCRC(b)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	h, _ := parseExact(data)
	fuse := h.h.fuseOff + fuseTableSize(0) // the single sub-filter
	mutate("header byte without crc fix", func(b []byte) { b[20] ^= 1; b[88] ^= 1 })
	mutate("magic", func(b []byte) { b[0] = 'X' })
	mutate("nkeys huge", func(b []byte) { le.PutUint64(b[16:], 1<<62) })
	mutate("block size 0", func(b []byte) { le.PutUint32(b[32:], 0) })
	mutate("index past eof", func(b []byte) { le.PutUint64(b[48:], uint64(len(b))) })
	mutate("os count", func(b []byte) { le.PutUint32(b[36:], 65) })
	// A shard's own header is checked by its first lookup, not at open:
	// the file opens, the lookup misses and Err says why.
	lazy := func(name string, f func(b []byte)) {
		b := slices.Clone(data)
		f(b)
		e, err := parseExact(fixCRC(b))
		if err != nil {
			t.Errorf("%s: open read a shard header: %v", name, err)
			return
		}
		if _, ok := e.Lookup("alpha string"); ok || !errors.Is(e.Err(), ErrCorrupt) {
			t.Errorf("%s: lookup %v, Err() = %v", name, ok, e.Err())
		}
	}
	lazy("fuse seg len not pow2", func(b []byte) { le.PutUint32(b[fuse+8:], 3) })
	lazy("fuse mask", func(b []byte) { le.PutUint32(b[fuse+12:], 0) })
	lazy("fuse segcount", func(b []byte) { le.PutUint32(b[fuse+16:], le.Uint32(b[fuse+16:])+1) })
	lazy("fuse fingerprints short", func(b []byte) { le.PutUint64(b[fuse+24:], 1) })
	mutate("fuse len 0 with keys", func(b []byte) { le.PutUint64(b[64:], 0) })
	mutate("fuse shard bits", func(b []byte) { le.PutUint32(b[h.h.fuseOff:], 9) })
	mutate("fuse shard offset", func(b []byte) { le.PutUint64(b[h.h.fuseOff+16:], 1<<40) })
	mutate("os name length", func(b []byte) { le.PutUint16(b[h.h.osOff+4:], 300) })
	b := slices.Clone(data)
	le.PutUint32(b[12:], KeyVersion+1)
	if _, err := parseExact(fixCRC(b)); err == nil || !strings.Contains(err.Error(), "rebuild") {
		t.Errorf("key version: %v", err)
	}
}

// A file truncated while mapped faults inside a lookup; the reader turns it
// into misses and an error instead of crashing.
func TestTruncatedWhileMapped(t *testing.T) {
	data := validFile(t)
	p := filepath.Join(t.TempDir(), "strings.sst")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e := open(t, p)
	if _, ok := e.Lookup("alpha string"); !ok {
		t.Fatal("lookup before truncation")
	}
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"alpha string", "gamma gamma", "beta 3"} {
		e.Lookup(s)
	}
	var fe *buffer.FaultError
	if !errors.As(e.Err(), &fe) {
		t.Errorf("Err() = %v", e.Err())
	}
	if _, ok := e.Lookup("alpha string"); ok {
		t.Error("lookup after a fault reported a hit")
	}
}

func FuzzChaffReader(f *testing.F) {
	f.Add(validFile(f))
	empty := filepath.Join(f.TempDir(), "empty.sst")
	if _, err := BuildExact(ctx, nil, empty, Options{}); err != nil {
		f.Fatal(err)
	}
	if b, err := os.ReadFile(empty); err == nil {
		f.Add(b)
	}
	f.Add([]byte(sstMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, b := range [][]byte{data, fixCRC(slices.Clone(data))} {
			e, err := parseExact(b)
			if err != nil {
				continue
			}
			for _, s := range []string{"alpha string", "beta 1", "gamma gamma", "absent", "v 1.2"} {
				e.Lookup(s)
			}
			for i := 0; i+8 <= len(b) && i < 4096; i += 8 {
				e.LookupKey(binary.LittleEndian.Uint64(b[i:]))
			}
			e.OSNames(^uint64(0))
		}
	})
}

// BenchmarkLookup: 200,000 distinct strings over 2,000 files; half the
// lookups hit (raw), half miss (the fuse filter answers most of those).
func BenchmarkLookup(b *testing.B) {
	dir := b.TempDir()
	var sources []Source
	for f := range 2000 {
		ss := make([]string, 100)
		for i := range ss {
			ss[i] = fmt.Sprintf("goodware string %d/%d", f, i)
		}
		sources = append(sources, fileSource(b, dir, f, blob(ss...), fmt.Sprintf("os%d", f%4)))
	}
	out, _ := build(b, sources, Options{})
	e := open(b, out)
	queries := make([]string, 1024)
	for i := range queries {
		if i%2 == 0 {
			queries[i] = fmt.Sprintf("goodware string %d/%d", i%2000, i%100)
		} else {
			queries[i] = fmt.Sprintf("malware string %d", i)
		}
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		e.Lookup(queries[i&1023])
		i++
	}
}
