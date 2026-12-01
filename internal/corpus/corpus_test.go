package corpus

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/testdata/gen"
)

type env struct {
	paths config.Paths
	db    *index.DB
	raw   *sql.DB // read-only, for assertions the DAO has no query for
	m     *gen.Manifest
}

var now = time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)

func setup(t *testing.T) *env {
	t.Helper()
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	raw, err := sql.Open("sqlite3", "file:"+paths.Index+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
	return &env{paths: paths, db: db, raw: raw, m: m}
}

func (e *env) add(t *testing.T, name string, pol index.Polarity, sub string) index.Corpus {
	t.Helper()
	c, err := Add(context.Background(), e.db, e.paths, name, pol, filepath.Join(e.m.Dir, sub), now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) ingest(t *testing.T, name string, opts Options) Stats {
	t.Helper()
	st, err := Ingest(context.Background(), e.db, e.paths, name, opts)
	if err != nil {
		t.Fatalf("ingest %s: %v", name, err)
	}
	return st
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.raw.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// expect derives what an ingest of one corpus should register from the
// manifest: unique sha256s and the number of registered paths.
func (e *env) expect(corpus string) (shas map[string]bool, paths int) {
	shas = map[string]bool{}
	for _, f := range e.m.Files {
		if f.Corpus == corpus && f.Size > 0 {
			shas[f.SHA256] = true
			paths++
		}
	}
	return shas, paths
}

func TestIngestSyntheticCorpus(t *testing.T) {
	e := setup(t)
	mal := e.add(t, "malware", index.Mal, "mal")
	good := e.add(t, "goodware", index.Good, "good")

	malSHAs, malPaths := e.expect("mal")
	// A labels.csv an older corpus has at its root is not a sample.
	if err := os.WriteFile(filepath.Join(e.m.Dir, "mal", "labels.csv"), []byte("sha256,label\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := e.ingest(t, "malware", Options{})
	if !st.Finished || st.Errors != 0 {
		t.Fatalf("stats %+v", st)
	}
	if st.New != len(malSHAs) || st.New+st.Dup != malPaths || st.Known != 0 {
		t.Errorf("mal: new %d dup %d known %d; want new %d, %d paths", st.New, st.Dup, st.Known, len(malSHAs), malPaths)
	}
	// symlink, empty file, labels.csv
	if st.Skipped != 3 {
		t.Errorf("mal skipped = %d, want 3", st.Skipped)
	}
	if len(st.PerOS) != 0 {
		t.Errorf("malware got OS tags: %v", st.PerOS)
	}

	var warnings []string
	var mu sync.Mutex
	goodSHAs, goodPaths := e.expect("good")
	st = e.ingest(t, "goodware", Options{Warn: func(s string) { mu.Lock(); warnings = append(warnings, s); mu.Unlock() }})
	cross := 0
	for s := range goodSHAs {
		if malSHAs[s] {
			cross++
		}
	}
	if cross == 0 {
		t.Fatal("fixture has no cross-corpus duplicates")
	}
	if st.Known != cross || st.New != len(goodSHAs)-cross || st.New+st.Known+st.Dup != goodPaths {
		t.Errorf("good: new %d known %d dup %d; want known %d of %d unique, %d paths", st.New, st.Known, st.Dup, cross, len(goodSHAs), goodPaths)
	}
	wantOS := map[string]int{}
	for _, f := range e.m.Files {
		if f.Corpus == "good" && f.OS != "" {
			wantOS[f.OS]++
		}
	}
	if !mapsEqual(st.PerOS, wantOS) {
		t.Errorf("per-OS %v, want %v", st.PerOS, wantOS)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "stray.bin") || st.Warnings != 1 {
		t.Errorf("warnings %q (count %d), want one about stray.bin", warnings, st.Warnings)
	}

	// OS tags in corpus_member, including the NULL for the stray file.
	for _, f := range e.m.Files {
		if f.Corpus != "good" {
			continue
		}
		rel := strings.TrimPrefix(f.Path, "good/")
		var os sql.NullString
		err := e.raw.QueryRow(`SELECT m.os FROM corpus_member m JOIN source_file s
			ON s.corpus_id = m.corpus_id AND s.sample_id = m.sample_id WHERE s.corpus_id = ? AND s.path = ?`, good.ID, rel).Scan(&os)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if os.String != f.OS || os.Valid != (f.OS != "") {
			t.Errorf("%s: os %v, want %q", rel, os, f.OS)
		}
	}

	// Dedupe across corpora: one sample row per distinct sha256, with the
	// cross-corpus copies members of both.
	all := map[string]bool{}
	for s := range malSHAs {
		all[s] = true
	}
	for s := range goodSHAs {
		all[s] = true
	}
	if n := e.count(t, `SELECT count(*) FROM sample`); n != len(all) {
		t.Errorf("samples = %d, want %d", n, len(all))
	}
	if n := e.count(t, `SELECT count(*) FROM (SELECT sample_id FROM corpus_member GROUP BY sample_id HAVING count(*) = 2)`); n != cross {
		t.Errorf("samples in both corpora = %d, want %d", n, cross)
	}
	if n := e.count(t, `SELECT count(*) FROM corpus_member WHERE corpus_id = ?`, mal.ID); n != len(malSHAs) {
		t.Errorf("mal members = %d, want %d", n, len(malSHAs))
	}

	// Symlinks are recorded as skipped, never followed.
	for _, l := range e.m.Symlinks {
		var status, detail string
		if err := e.raw.QueryRow(`SELECT status, detail FROM source_file WHERE corpus_id = ? AND path = ?`,
			mal.ID, strings.TrimPrefix(l, "mal/")).Scan(&status, &detail); err != nil {
			t.Fatal(err)
		}
		if status != index.StatusSkipped || detail != SkipSymlink {
			t.Errorf("%s: %s/%s", l, status, detail)
		}
	}

	// The store holds each distinct sha256 once, 0400 in 0700 directories,
	// with the right bytes.
	store, err := OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	for s := range all {
		id, _ := evidence.ParseBufferID(s)
		p := store.Path(id)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o400 {
			t.Errorf("%s: mode %v", p, fi.Mode())
		}
		if di, _ := os.Stat(filepath.Dir(p)); di.Mode().Perm() != 0o700 {
			t.Errorf("%s: mode %v", filepath.Dir(p), di.Mode())
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s {
			t.Errorf("%s: stored bytes hash to %x", s, sum)
		}
	}

	// Format sniffing and digests made it into the rows.
	for _, f := range e.m.Files {
		if f.Size == 0 {
			continue
		}
		id, _ := evidence.ParseBufferID(f.SHA256)
		s, err := e.db.SampleBySHA256(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Size != f.Size || len(s.MD5) != 16 || len(s.SHA1) != 20 || s.Format == "" || s.FirstSeen == 0 {
			t.Errorf("%s: %+v", f.Path, s)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE finished IS NULL`); n != 0 {
		t.Errorf("%d unfinished generations", n)
	}
	if v, err := e.db.Meta(context.Background(), "good_total"); err != nil || v != strconv.Itoa(len(goodSHAs)) {
		t.Errorf("good_total = %s, want %d", v, len(goodSHAs))
	}
}

func TestSecondIngestIsNoOp(t *testing.T) {
	e := setup(t)
	e.add(t, "goodware", index.Good, "good")
	first := e.ingest(t, "goodware", Options{})
	samples := e.count(t, `SELECT count(*) FROM sample`)
	var warned int
	second := e.ingest(t, "goodware", Options{Warn: func(string) { warned++ }})
	if second.New+second.Known+second.Dup+second.Skipped+second.Errors+second.Cloned+second.Copied != 0 || second.Bytes != 0 {
		t.Errorf("second run did work: %+v", second)
	}
	if second.Unchanged != first.Walked || second.Walked != first.Walked {
		t.Errorf("unchanged %d walked %d, want %d", second.Unchanged, second.Walked, first.Walked)
	}
	if warned != 0 {
		t.Errorf("second run warned %d times", warned)
	}
	if n := e.count(t, `SELECT count(*) FROM sample`); n != samples {
		t.Errorf("samples %d → %d", samples, n)
	}
	if second.Gen == first.Gen || second.Resumed {
		t.Errorf("second run gen %d resumed=%v (first %d)", second.Gen, second.Resumed, first.Gen)
	}
}

func TestIngestChangedFileIsReprocessed(t *testing.T) {
	e := setup(t)
	e.add(t, "goodware", index.Good, "good")
	e.ingest(t, "goodware", Options{})
	p := filepath.Join(e.m.Dir, "good", "win11", "tool-00.exe")
	if err := os.WriteFile(p, []byte("rewritten bytes, now a different sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	st := e.ingest(t, "goodware", Options{})
	if st.New != 1 || st.Unchanged != st.Walked-1 {
		t.Errorf("stats %+v", st)
	}
	// The removal pass drops the old bytes, which only that path held.
	if st.Pruned.Members != 1 || st.Pruned.Orphans != 1 || st.StoreDeleted != 1 {
		t.Errorf("pruned %+v, store deleted %d", st.Pruned, st.StoreDeleted)
	}
}

// A read error keeps the sample the path held, so a transient failure does
// not drop a membership; a deleted file does, and a duplicate path takes
// over as the member's source.
func TestIngestRemovalPassKeepsErroredPaths(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode 000 files")
	}
	e := setup(t)
	e.add(t, "goodware", index.Good, "good")
	e.ingest(t, "goodware", Options{})
	members := e.count(t, `SELECT count(*) FROM corpus_member`)
	p := filepath.Join(e.m.Dir, "good", "win11", "tool-02.exe")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	st := e.ingest(t, "goodware", Options{})
	if st.Errors != 1 || st.Pruned.Members != 0 || e.count(t, `SELECT count(*) FROM corpus_member`) != members {
		t.Errorf("read error dropped a membership: %+v pruned %+v", st, st.Pruned)
	}
	if n := e.count(t, `SELECT count(*) FROM source_file WHERE path = 'win11/tool-02.exe' AND status = 'error' AND sample_id IS NOT NULL`); n != 1 {
		t.Error("errored path lost its sample")
	}

	// Deleting one of two paths holding the same bytes keeps the member and
	// repoints its source.
	also := filepath.Join(e.m.Dir, "good", "win11", "also-mal-0.exe")
	b, err := os.ReadFile(also)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.m.Dir, "good", "win11", "zz-copy.exe"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	e.ingest(t, "goodware", Options{})
	if err := os.Remove(also); err != nil {
		t.Fatal(err)
	}
	st = e.ingest(t, "goodware", Options{})
	if st.Deleted != 1 || st.Pruned.Paths != 1 || st.Pruned.Members != 0 {
		t.Errorf("deleting a duplicate path: %+v pruned %+v", st, st.Pruned)
	}
	if n := e.count(t, `SELECT count(*) FROM corpus_member WHERE source = 'win11/zz-copy.exe' AND os = 'win11'`); n != 1 {
		t.Error("member source not repointed to the remaining path")
	}
}

func TestIngestCancelThenResume(t *testing.T) {
	e := setup(t)
	mal := e.add(t, "malware", index.Mal, "mal")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	commits := 0
	st, err := Ingest(ctx, e.db, e.paths, "malware", Options{
		Workers: 2, BatchSize: 5,
		Progress: func(Stats) { commits++; cancel() },
	})
	if !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err = %v", err)
	}
	if st.Finished || commits == 0 {
		t.Fatalf("finished=%v commits=%d", st.Finished, commits)
	}
	recorded := e.count(t, `SELECT count(*) FROM source_file WHERE corpus_id = ?`, mal.ID)
	if recorded == 0 || recorded >= len(e.m.Files) {
		t.Fatalf("interrupted run recorded %d of ~%d paths", recorded, len(e.m.Files))
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE finished IS NULL`); n != 1 {
		t.Fatalf("%d unfinished generations, want 1", n)
	}

	res := e.ingest(t, "malware", Options{})
	if !res.Resumed || res.Gen != st.Gen || !res.Finished {
		t.Errorf("resume: gen %d (was %d) resumed=%v finished=%v", res.Gen, st.Gen, res.Resumed, res.Finished)
	}
	if res.Unchanged != recorded {
		t.Errorf("resume skipped %d unchanged, want %d", res.Unchanged, recorded)
	}
	shas, _ := e.expect("mal")
	if n := e.count(t, `SELECT count(*) FROM corpus_member WHERE corpus_id = ?`, mal.ID); n != len(shas) {
		t.Errorf("members = %d, want %d", n, len(shas))
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE finished IS NULL`); n != 0 {
		t.Errorf("%d unfinished generations", n)
	}
	if n := e.count(t, `SELECT count(*) FROM generation`); n != 1 {
		t.Errorf("%d generations, want the one resumed", n)
	}
}

func TestDryRun(t *testing.T) {
	e := setup(t)
	e.add(t, "malware", index.Mal, "mal")
	st, err := Ingest(context.Background(), e.db, e.paths, "malware", Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	_, paths := e.expect("mal")
	if st.ToHash != paths || st.Skipped != 2 || st.Gen != 0 {
		t.Errorf("dry run %+v, want %d to hash", st, paths)
	}
	if n := e.count(t, `SELECT count(*) FROM source_file`) + e.count(t, `SELECT count(*) FROM generation`); n != 0 {
		t.Errorf("dry run wrote %d rows", n)
	}
	if ents, _ := os.ReadDir(e.paths.Store); len(ents) != 0 {
		t.Errorf("dry run stored %d entries", len(ents))
	}
}

func TestAddValidation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	cases := []struct {
		name, root string
		want       error
	}{
		{"inside-home", e.paths.Store, ErrRootInHome},
		{"is-home", e.paths.Home, ErrRootInHome},
		{"contains-home", filepath.Dir(e.paths.Home), ErrRootInHome},
		{"../evil", filepath.Join(e.m.Dir, "mal"), ErrBadName},
		{"", filepath.Join(e.m.Dir, "mal"), ErrBadName},
		{"file-root", filepath.Join(e.m.Dir, filepath.FromSlash(e.m.Empty[0])), ErrNotDir},
	}
	for _, c := range cases {
		if _, err := Add(ctx, e.db, e.paths, c.name, index.Mal, c.root, now); !errors.Is(err, c.want) {
			t.Errorf("%q %s: err = %v, want %v", c.name, c.root, err, c.want)
		}
	}
	// A symlink into the home is caught after resolution.
	link := filepath.Join(t.TempDir(), "sneaky")
	if err := os.Symlink(e.paths.Cache, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, e.db, e.paths, "sneaky", index.Mal, link, now); !errors.Is(err, ErrRootInHome) {
		t.Errorf("symlink into home: err = %v", err)
	}
	if _, err := Add(ctx, e.db, e.paths, "ok", "evil", filepath.Join(e.m.Dir, "mal"), now); err == nil {
		t.Error("bad polarity accepted")
	}
	c := e.add(t, "malware", index.Mal, "mal")
	if want, _ := filepath.EvalSymlinks(filepath.Join(e.m.Dir, "mal")); c.Root != want {
		t.Errorf("root %q, want %q", c.Root, want)
	}
	if _, err := Add(ctx, e.db, e.paths, "malware", index.Mal, filepath.Join(e.m.Dir, "good"), now); !errors.Is(err, index.ErrExists) {
		t.Errorf("duplicate name: err = %v", err)
	}
}

func TestStorePut(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	data := []byte("inert synthetic bytes for the store test")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sha := evidence.BufferID(sha256.Sum256(data))
	s, err := OpenStore(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Put(src, data, sha)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" && res != Cloned {
		t.Logf("same-volume put was %v (not APFS?)", res)
	}
	if res, err := s.Put(src, data, sha); err != nil || res != Present {
		t.Errorf("second put: %v %v", res, err)
	}

	// Another volume: always a copy.
	s2, err := OpenStore(filepath.Join(dir, "store2"))
	if err != nil {
		t.Fatal(err)
	}
	s2.dev = ^uint64(0)
	if res, err := s2.Put(src, data, sha); err != nil || res != Copied {
		t.Errorf("cross-volume put: %v %v", res, err)
	}
	// A clone whose size disagrees with the hashed bytes is discarded for a copy.
	s3, err := OpenStore(filepath.Join(dir, "store3"))
	if err != nil {
		t.Fatal(err)
	}
	short := data[:10]
	if res, err := s3.Put(src, short, evidence.BufferID(sha256.Sum256(short))); err != nil || res != Copied {
		t.Errorf("mismatched clone: %v %v", res, err)
	}
	for _, st := range []*Store{s, s2} {
		b, err := os.ReadFile(st.Path(sha))
		if err != nil || string(b) != string(data) {
			t.Errorf("stored %q, %v", b, err)
		}
		ents, _ := os.ReadDir(filepath.Dir(st.Path(sha)))
		if len(ents) != 1 {
			t.Errorf("temp files left behind: %v", ents)
		}
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestIngestFlatGoodwareWarnsOnce: a goodware corpus with every file at
// its root (no folders) is a layout, not a mistake a file: one warning
// for the ingest, with the count and the first file, and none again when
// nothing is new.
func TestIngestFlatGoodwareWarnsOnce(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.bin", i)), fmt.Appendf(nil, "inert flat goodware %d", i), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Add(context.Background(), e.db, e.paths, "flat", index.Good, dir, now); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	var mu sync.Mutex
	warn := func(s string) { mu.Lock(); warnings = append(warnings, s); mu.Unlock() }
	st := e.ingest(t, "flat", Options{Warn: warn})
	if st.New != 5 || len(st.PerOS) != 0 {
		t.Fatalf("flat ingest: %+v", st)
	}
	if len(warnings) != 1 || st.Warnings != 1 || !strings.Contains(warnings[0], "5 goodware files at the corpus root") || !strings.Contains(warnings[0], "f0.bin") {
		t.Errorf("warnings %q (count %d), want one for the five files", warnings, st.Warnings)
	}
	if st = e.ingest(t, "flat", Options{Warn: warn}); len(warnings) != 1 || st.Warnings != 0 {
		t.Errorf("second run: warnings %q (count %d)", warnings, st.Warnings)
	}
}
