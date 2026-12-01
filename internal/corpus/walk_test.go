package corpus

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/index"
)

// mkfiles writes each relative path under root with distinct bytes.
func mkfiles(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, r := range rels {
		p := filepath.Join(root, filepath.FromSlash(r))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("walk test bytes of "+r), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestWalkMergesInPathOrder: the walk visits a directory where its
// children's paths sort ("a/x" after "a-c" and "a.b", before "a0"), so
// its merge with the source_file rows finds every file
// unchanged on a second run and only the removed ones deleted.
func TestWalkMergesInPathOrder(t *testing.T) {
	e := setup(t)
	root := filepath.Join(t.TempDir(), "tree")
	rels := []string{"a-c", "a.b", "a/x", "a/y/deep/z", "a0", "ab/z", "b", "win11/a b", "win11/sub/k", "zz"}
	mkfiles(t, root, rels...)
	if _, err := Add(t.Context(), e.db, e.paths, "tree", index.Mal, root, now); err != nil {
		t.Fatal(err)
	}
	first := e.ingest(t, "tree", Options{})
	if first.Walked != len(rels) || first.New+first.Known != len(rels) {
		t.Fatalf("first run %+v", first)
	}
	second := e.ingest(t, "tree", Options{})
	if second.Unchanged != len(rels) || second.Deleted != 0 || second.New != 0 {
		t.Fatalf("second run %+v", second)
	}
	for _, r := range []string{"a/x", "a-c", "zz"} {
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(r))); err != nil {
			t.Fatal(err)
		}
	}
	mkfiles(t, root, "a/w", "c")
	third := e.ingest(t, "tree", Options{})
	if third.Deleted != 3 || third.New != 2 || third.Unchanged != len(rels)-3 {
		t.Fatalf("third run %+v", third)
	}
	if n := e.count(t, `SELECT count(*) FROM source_file`); n != len(rels)-1 {
		t.Errorf("%d source_file rows, want %d", n, len(rels)-1)
	}
}

// An unreadable directory is an error row, and the rows below it are
// kept: they are not known to be gone.
func TestWalkKeepsRowsUnderUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode 000 directories")
	}
	e := setup(t)
	root := filepath.Join(t.TempDir(), "tree")
	mkfiles(t, root, "d-x", "d/one", "d/two", "e")
	if _, err := Add(t.Context(), e.db, e.paths, "tree", index.Mal, root, now); err != nil {
		t.Fatal(err)
	}
	e.ingest(t, "tree", Options{})
	d := filepath.Join(root, "d")
	if err := os.Chmod(d, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	st := e.ingest(t, "tree", Options{})
	if st.Deleted != 0 || st.Errors != 1 {
		t.Fatalf("unreadable dir: %+v", st)
	}
	if n := e.count(t, `SELECT count(*) FROM source_file WHERE path IN ('d/one', 'd/two')`); n != 2 {
		t.Errorf("rows under the unreadable dir: %d", n)
	}
	// Readable again: the dir's error row is gone and nothing else is.
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	st = e.ingest(t, "tree", Options{})
	if st.Deleted != 1 || st.Unchanged != 4 {
		t.Fatalf("readable again: %+v", st)
	}
}

// A DirMemo trusts a directory whose time and entry count are unchanged:
// a new file is still found (its directory's time moves), a file
// rewritten in place is not, and a walk without the memo finds it.
func TestWalkDirMemo(t *testing.T) {
	e := setup(t)
	root := filepath.Join(t.TempDir(), "tree")
	mkfiles(t, root, "win11/a", "win11/b", "win11/sub/c", "ubuntu/d")
	if _, err := Add(t.Context(), e.db, e.paths, "tree", index.Good, root, now); err != nil {
		t.Fatal(err)
	}
	memo := &DirMemo{}
	e.ingest(t, "tree", Options{Dirs: memo})
	st := e.ingest(t, "tree", Options{Dirs: memo})
	if st.Unchanged != 4 {
		t.Fatalf("trusted run %+v", st)
	}
	// A dry run counts the OS directories of trusted files too.
	if st = e.ingest(t, "tree", Options{Dirs: memo, DryRun: true}); st.Unchanged != 4 || st.PerOS["win11"] != 3 || st.PerOS["ubuntu"] != 1 {
		t.Fatalf("trusted dry run %+v", st)
	}
	mkfiles(t, root, "win11/sub/new")
	if st = e.ingest(t, "tree", Options{Dirs: memo}); st.New != 1 || st.Unchanged != 4 {
		t.Fatalf("new file under a trusted tree: %+v", st)
	}
	p := filepath.Join(root, "ubuntu", "d")
	dir := filepath.Join(root, "ubuntu")
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("rewritten in place, longer than before"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if st = e.ingest(t, "tree", Options{Dirs: memo}); st.New != 0 || st.Unchanged != 5 {
		t.Fatalf("rewrite in place under the memo: %+v", st)
	}
	if st = e.ingest(t, "tree", Options{}); st.New != 1 {
		t.Fatalf("rewrite in place without the memo: %+v", st)
	}
}

// A DirMemo saved after a walk is the next session's: loaded from
// index.db's source_dir rows, it trusts the same directories, and a
// directory that went is not kept.
func TestDirMemoSurvivesSession(t *testing.T) {
	e := setup(t)
	root := filepath.Join(t.TempDir(), "tree")
	mkfiles(t, root, "win11/a", "win11/sub/c", "gone/d")
	c, err := Add(t.Context(), e.db, e.paths, "tree", index.Good, root, now)
	if err != nil {
		t.Fatal(err)
	}
	memo := &DirMemo{}
	e.ingest(t, "tree", Options{Dirs: memo})
	if err := memo.Save(t.Context(), e.db, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "gone")); err != nil {
		t.Fatal(err)
	}
	next, err := LoadDirMemo(t.Context(), e.db, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := next.get("win11/sub"); !ok {
		t.Fatal("win11/sub not in the loaded memo")
	}
	p := filepath.Join(root, "win11", "a")
	dir := filepath.Join(root, "win11")
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("rewritten in place"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	// Trusted from the saved rows: the rewrite in place is not seen.
	if st := e.ingest(t, "tree", Options{Dirs: next}); st.New != 0 || st.Unchanged != 2 || st.Deleted != 1 {
		t.Fatalf("second session's walk: %+v", st)
	}
	if err := next.Save(t.Context(), e.db, c.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := e.db.SourceDirs(t.Context(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Path == "gone" {
			t.Error("the removed directory's row was kept")
		}
	}
}
