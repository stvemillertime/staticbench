package upkeep

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/testdata/gen"
)

var now = time.Unix(1_800_000_000, 0)

func keeper(t *testing.T) (*Keeper, *gen.Manifest) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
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
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rulesets.EnsureProd(ctx, filepath.Join(paths.Rulesets, rulesets.ProdName)); err != nil {
		t.Fatal(err)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(rs.Close)
	return &Keeper{DB: db, Paths: paths, RuleSets: rs, Now: func() time.Time { return now }}, m
}

// TestSweep: a folder added as a corpus is named after it; a sweep stores
// and registers its files and analyzes them, so the corpus's counts say
// how many files it holds, how large they are, that none is left to index
// and when; a second sweep finds nothing; a file dropped into the folder
// later is picked up by the next one.
func TestSweep(t *testing.T) {
	k, m := keeper(t)
	ctx := context.Background()
	dir := filepath.Join(m.Dir, "mal")
	name, err := k.AddFolder(ctx, dir, index.Mal)
	if err != nil || name != "mal" {
		t.Fatalf("AddFolder: %q %v", name, err)
	}
	if again, err := k.AddFolder(ctx, dir, index.Mal); err != nil || again != name {
		t.Fatalf("the same folder again: %q %v", again, err)
	}
	var said []string
	sw, err := k.Sweep(ctx, name, func(s string) { said = append(said, s) })
	if err != nil || sw.New == 0 || sw.Analyzed == 0 || len(said) < 2 {
		t.Fatalf("first sweep: %+v %v (%d progress lines)", sw, err, len(said))
	}
	stats, err := k.Corpora(ctx)
	if err != nil || len(stats) != 1 {
		t.Fatalf("corpora: %+v %v", stats, err)
	}
	st := stats[0]
	if st.Name != "mal" || st.Polarity != index.Mal || st.Files != sw.Analyzed || st.Bytes == 0 || st.Unindexed != 0 ||
		!st.Ingested.Equal(now) || !st.Indexed.Equal(now) {
		t.Errorf("stats after the sweep: %+v (swept %+v)", st, sw)
	}
	if real, _ := filepath.EvalSymlinks(dir); st.Root != real {
		t.Errorf("root %q, want %q", st.Root, real)
	}
	if sw2, err := k.Sweep(ctx, name, nil); err != nil || sw2.New != 0 || sw2.Analyzed != 0 || sw2.String() != "mal: nothing new" {
		t.Errorf("second sweep: %+v %v", sw2, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dropped.bin"), []byte("MZ a file dropped into the watched folder later"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sw3, err := k.Sweep(ctx, name, nil); err != nil || sw3.New != 1 || sw3.Analyzed != 1 {
		t.Errorf("sweep after a new file: %+v %v", sw3, err)
	}
}

// TestIndexFile: a file opened in the app that no corpus holds is stored,
// registered in the corpus of opened files under the path it was opened
// from, and analyzed; opening it again adds nothing; and the corpus of
// opened files cannot be walked.
func TestIndexFile(t *testing.T) {
	k, _ := keeper(t)
	ctx := context.Background()
	data := []byte("MZ a file the analyst opened from somewhere on disk")
	path := filepath.Join(t.TempDir(), "opened.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sha := evidence.BufferID(sha256.Sum256(data))
	added, err := k.IndexFile(ctx, path, sha)
	if err != nil || !added {
		t.Fatalf("IndexFile: %v %v", added, err)
	}
	s, err := k.DB.SampleBySHA256(ctx, sha)
	if err != nil || s.Size != int64(len(data)) {
		t.Fatalf("the sample is not in the index: %+v %v", s, err)
	}
	stats, _ := k.Corpora(ctx)
	if len(stats) != 1 || stats[0].Name != corpus.OpenedName || stats[0].Files != 1 || stats[0].Unindexed != 0 || stats[0].Polarity != index.Unknown {
		t.Fatalf("corpora: %+v", stats)
	}
	rows, err := k.DB.PivotSamples(ctx, []int64{s.ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("pivot row: %+v %v", rows, err)
	}
	abs, _ := filepath.Abs(path)
	if got := filepath.Join(rows[0].Root, filepath.FromSlash(rows[0].Source)); got != abs {
		t.Errorf("the row's file is %q, opened from %q", got, abs)
	}
	if again, err := k.IndexFile(ctx, path, sha); err != nil || again {
		t.Errorf("a second open: %v %v", again, err)
	}
	if _, err := k.IndexFile(ctx, path, evidence.BufferID{1}); err == nil {
		t.Error("a file that is not the one that was opened was indexed")
	}
	if _, err := k.Sweep(ctx, corpus.OpenedName, nil); err == nil {
		t.Error("the corpus of opened files was walked")
	}
	if _, err := corpus.Ingest(ctx, k.DB, k.Paths, corpus.OpenedName, corpus.Options{}); err == nil {
		t.Error("corpus ingest walked the corpus of opened files")
	}
}

func TestCorpusName(t *testing.T) {
	for in, want := range map[string]string{"Inbox": "inbox", "New Samples (2026)": "new-samples-2026", "2026-drops": "inbox-2026-drops", "___": "inbox", "mal": "mal"} {
		if got := corpusName(in); got != want || !corpus.ValidName(got) {
			t.Errorf("corpusName(%q) = %q, want %q", in, got, want)
		}
	}
}
