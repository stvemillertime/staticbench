package index

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestRVSEC012IndexIsPrivate: index.db
// (every sample's hashes and corpus names) is made 0644, like
// its -wal and -shm, and only the home's 0700 keeps it from other users.
// A home the analyst made first (STATICBENCH_HOME at a 0755 folder) keeps
// its mode, and then anyone can read the index.
func TestRVSEC012IndexIsPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		if st, err := os.Stat(f); err == nil && st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is %v", filepath.Base(f), st.Mode().Perm())
		}
	}
}

// TestRVSEC012OlderIndexMadePrivate: an index an older binary made 0644,
// with its -wal and -shm, is 0600 after the next open.
func TestRVSEC012OlderIndexMadePrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err = Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, f := range []string{p, p + "-wal", p + "-shm"} {
		if st, err := os.Stat(f); err == nil && st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is %v", filepath.Base(f), st.Mode().Perm())
		}
	}
}
