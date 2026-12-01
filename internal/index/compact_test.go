package index

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestRVSTOR010Compact: compacting gives the free pages back and keeps
// the data.
func TestRVSTOR010Compact(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error {
		for i := range 3000 {
			if _, err := tx.EnsureKeyString(ctx, "feature:pe.test="+string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676)), "t", 0); err != nil {
				return err
			}
		}
		return nil
	})
	write(t, w.db, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `DELETE FROM key_hash WHERE id IN (SELECT id FROM evidence_key WHERE source = 't');
			DELETE FROM evidence_key WHERE source = 't'`)
		return err
	})
	before, after, err := w.db.Compact(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.FreePages == 0 || after.FreePages != 0 || after.Pages >= before.Pages || after.WALBytes != 0 {
		t.Errorf("before %+v, after %+v", before, after)
	}
	res, err := w.db.Pivot(ctx, w.keys["k1"], PivotOptions{})
	if err != nil || res.Total != 7 {
		t.Errorf("pivot after compact: %d, %v", res.Total, err)
	}
}

// TestRVSTOR007Backups: the backups beside index.db are listed with
// their schema and size, and only a listed one is removed.
func TestRVSTOR007Backups(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "index.db")
	for _, n := range []string{"index.db", "index.db.bak-5", "index.db.bak-6.2", "index.db.backup", "other.db.bak-6"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bs, err := Backups(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) != 2 {
		t.Fatalf("backups %+v", bs)
	}
	for _, b := range bs {
		if (b.Name == "index.db.bak-5" && b.Version != 5) || (b.Name == "index.db.bak-6.2" && b.Version != 6) {
			t.Errorf("%s: schema %d", b.Name, b.Version)
		}
	}
	for _, bad := range []string{"index.db", "other.db.bak-6", "../index.db.bak-5", "index.db.backup"} {
		if _, err := RemoveBackup(db, bad); !errors.Is(err, ErrNotBackup) {
			t.Errorf("RemoveBackup(%q): %v", bad, err)
		}
	}
	if _, err := RemoveBackup(db, "index.db.bak-5"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "index.db.bak-5")); !os.IsNotExist(err) {
		t.Error("backup not removed")
	}
	if _, err := os.Stat(db); err != nil {
		t.Error("the index went with its backup")
	}
}
