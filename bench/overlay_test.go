package bench

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"staticbench/internal/config"
	"staticbench/internal/index"
)

// overlayHome is a home in a temporary folder made from the real one,
// for a gate that runs the binary and the App on the real index without
// changing the real home. Nothing in it is a link into the real home:
// SQLite does not follow a linked index.db to its
// -wal and -shm, so a linked index read a stale database (the real one's
// last checkpoint, without what its WAL holds), and a write through it
// put a WAL beside the link that the real index never sees, or wrote the
// real file under another connection's lock.
//
// The index is an APFS clone of index.db and its -wal, taken while
// neither changes (cloneIndex); the -shm is never cloned, SQLite makes it
// again. The rule sets, the chaff filter, the profiles and config.toml
// are clones too (copies off APFS): the gate may write drafts or rebuild
// a filter in its own. The store and the corpora folder are the gate's
// own and empty: a sample the gate opens is mapped from its own path,
// and an open that ingests puts the file in the gate's store. The result
// cache, compiled rules, cases, plugins and ui.toml are the gate's.
func overlayHome(t *testing.T, real config.Paths) config.Paths {
	t.Helper()
	paths := config.PathsFor(filepath.Join(t.TempDir(), "home"))
	if err := os.MkdirAll(paths.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cloneIndex(real.Index, paths.Index); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rulesets", "chaff", "profiles", "config.toml"} {
		src := filepath.Join(real.Home, name)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if err := cloneTree(src, filepath.Join(paths.Home, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := noLinkInto(paths.Home, real.Home); err != nil {
		t.Fatal(err)
	}
	// Both sides scan prod; the plugins that are on are the gate's three.
	if err := config.WriteUI(paths.UIPath(), config.UI{}); err != nil {
		t.Fatal(err)
	}
	return paths
}

// noLinkInto fails when a link under home resolves into real: a write
// through it would land in the real home.
func noLinkInto(home, real string) error {
	r, err := filepath.EvalSymlinks(real)
	if err != nil {
		return err
	}
	return filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink == 0 {
			return err
		}
		to, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil //nolint:nilerr // a broken link reaches nothing
		}
		if rel, err := filepath.Rel(r, to); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s is a link into the real home (%s): a write through it would change the real home", p, to)
		}
		return nil
	})
}

// cloneIndex clones index.db and its -wal (when there is one) to dst,
// and takes them again if either changed while they were taken: a
// checkpoint between the two clones would pair a WAL with a database it
// does not belong to.
func cloneIndex(src, dst string) error {
	stamp := func() (s [2]fileStamp) {
		for i, p := range []string{src, src + "-wal"} {
			if fi, err := os.Stat(p); err == nil {
				s[i] = fileStamp{fi.Size(), fi.ModTime()}
			}
		}
		return s
	}
	for range 10 {
		before := stamp()
		for _, p := range []string{dst, dst + "-wal", dst + "-shm"} {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if err := cloneTree(src, dst); err != nil {
			return err
		}
		if before[1] != (fileStamp{}) {
			if err := cloneTree(src+"-wal", dst+"-wal"); err != nil {
				return err
			}
		}
		if stamp() == before {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the real index kept changing while it was cloned: close staticbench and run the gate again")
}

type fileStamp struct {
	size int64
	mod  time.Time
}

// cloneTree makes dst a copy-on-write clone of src, a file or a folder
// (clonefile(2) clones a folder's whole tree, a link as a link), or a
// copy of it where the volume cannot clone: its folders and regular
// files, a link left out.
func cloneTree(src, dst string) error {
	if err := clonefile(src, dst, cloneNoFollow); err == nil {
		return nil
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(to, 0o700)
		case !d.Type().IsRegular():
			return nil // a link is left out, never followed
		}
		return copyFile(p, to)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // a file of the home being copied
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // in the gate's temporary home
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// TestOverlayHomeKeepsTheRealIndex fails when an overlay home's index is
// the real one by another path: it must hold what the real index's WAL
// holds (a linked index.db reads without it), and a write through it, as
// the App and the binary open it, must leave the real index as it was.
func TestOverlayHomeKeepsTheRealIndex(t *testing.T) {
	ctx := context.Background()
	real := config.PathsFor(filepath.Join(t.TempDir(), "real"))
	if err := real.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real.Config, []byte("# the analyst's\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(real.Rulesets, "prod"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.WriteUI(real.UIPath(), config.UI{}); err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(ctx, real.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// The real home is in use: a connection holds a WAL whose last write
	// is not checkpointed into index.db.
	live, err := sql.Open("sqlite3", "file:"+real.Index+"?_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	live.SetMaxOpenConns(1)
	for _, q := range []string{"PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0", "INSERT INTO meta (k, v) VALUES ('gate-test', 'in the WAL')"} {
		if _, err := live.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if fi, err := os.Stat(real.Index + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("the real index has no WAL to read (%v)", err)
	}
	stamps := func() map[string]fileStamp {
		m := map[string]fileStamp{}
		for _, p := range []string{real.Index, real.Index + "-wal", real.Config} {
			if fi, err := os.Stat(p); err == nil {
				m[p] = fileStamp{fi.Size(), fi.ModTime()}
			}
		}
		return m
	}
	before := stamps()

	paths := overlayHome(t, real)
	if err := noLinkInto(paths.Home, real.Home); err != nil {
		t.Fatal(err)
	}
	ro, err := sql.Open("sqlite3", "file:"+paths.Index+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var v string
	if err := ro.QueryRowContext(ctx, "SELECT v FROM meta WHERE k = 'gate-test'").Scan(&v); err != nil || v != "in the WAL" {
		t.Errorf("the overlay's index reads %q (%v): not what the real index's WAL holds", v, err)
	}
	_ = ro.Close()
	over, err := index.Open(ctx, paths.Index) // read-write, as the App and the binary open it
	if err != nil {
		t.Fatal(err)
	}
	if err := over.Write(ctx, func(tx *index.Tx) error {
		_, err := tx.EnsureSlotEngine(ctx, "gate", "gate-wrote", "1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := over.Close(); err != nil {
		t.Fatal(err)
	}

	var n int
	if err := live.QueryRowContext(ctx, "SELECT count(*) FROM engine WHERE name = 'gate-wrote'").Scan(&n); err != nil || n != 0 {
		t.Errorf("the gate's write reached the real index (%d rows, %v)", n, err)
	}
	for p, st := range stamps() {
		if before[p] != st {
			t.Errorf("%s changed while the overlay was written", p)
		}
	}
}
