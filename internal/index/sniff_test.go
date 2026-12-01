package index

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

// TestSetSampleFormat: a re-sniff that finds another format corrects the
// row and drops the sample's runs of every slot but YARA-X's (prod's and
// another set's), so analyze reruns them; one that agrees changes
// nothing, runs included.
func TestSetSampleFormat(t *testing.T) {
	db := openTest(t)
	var id, other int64
	write(t, db, func(tx *Tx) error {
		gen, _, err := tx.BeginGeneration(ctx, "test", time.Unix(1, 0))
		if err != nil {
			return err
		}
		if id, _, err = tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte("pdf")), Size: 3, Format: "unknown", IngestedGen: gen}); err != nil {
			return err
		}
		if other, _, err = tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte("pe")), Size: 2, Format: "pe", Arch: "x86", Bits: 32, IngestedGen: gen}); err != nil {
			return err
		}
		for _, slot := range []string{"yara-x", "features", "plugin.x", "yara-xx"} {
			eid, err := tx.EnsureSlotEngine(ctx, slot, slot+"-engine", "1")
			if err != nil {
				return err
			}
			for _, s := range []int64{id, other} {
				if err := tx.SetSampleEngine(ctx, s, eid, gen, RunOK, "c"); err != nil {
					return err
				}
			}
		}
		return nil
	})
	slots := func(sample int64) []string {
		rows, err := db.r.Query(`SELECT e.slot FROM sample_engine se JOIN engine e ON e.id = se.engine_id WHERE se.sample_id = ? ORDER BY e.slot`, sample)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	set := func(sample int64, fi evidence.FormatInfo) bool {
		var changed bool
		write(t, db, func(tx *Tx) error {
			var err error
			changed, err = tx.SetSampleFormat(ctx, sample, fi)
			return err
		})
		return changed
	}
	if set(other, evidence.FormatInfo{Format: "pe", Arch: "x86", Bits: 32, Endian: "le"}) {
		t.Error("an agreeing sniff changed the row")
	}
	if got := slots(other); len(got) != 4 {
		t.Errorf("an agreeing sniff dropped runs: %v", got)
	}
	if !set(id, evidence.FormatInfo{Format: "pdf"}) {
		t.Fatal("unknown → pdf not recorded")
	}
	if got, want := slots(id), []string{"yara-x"}; !slices.Equal(got, want) {
		t.Errorf("runs kept %v, want %v", got, want)
	}
	if got := slots(other); len(got) != 4 {
		t.Errorf("another sample lost runs: %v", got)
	}
	s, err := db.SampleBySHA256(ctx, sha256.Sum256([]byte("pdf")))
	if err != nil || s.Format != "pdf" || s.Arch != "" || s.Bits != 0 {
		t.Fatalf("row %+v, %v", s, err)
	}
	// Arch and bits alone are a change too, and clear to NULL.
	if !set(other, evidence.FormatInfo{Format: "pe"}) {
		t.Error("pe/x86/32 → pe not recorded")
	}
	s, _ = db.SampleBySHA256(ctx, sha256.Sum256([]byte("pe")))
	if s.Arch != "" || s.Bits != 0 {
		t.Errorf("arch %q bits %d, want cleared", s.Arch, s.Bits)
	}
	ts, err := db.SniffTargets(ctx, id+1, 10)
	if err != nil || len(ts) != 1 || ts[0].ID != other || ts[0].Format.Format != "pe" {
		t.Fatalf("SniffTargets from %d: %+v, %v", id+1, ts, err)
	}
	if n, err := db.CountSamplesFrom(ctx, 0); err != nil || n != 2 {
		t.Fatalf("CountSamplesFrom = %d, %v", n, err)
	}
}

// TestOpenReadOnly: a read-only open migrates nothing and writes nothing,
// and a missing file is an error rather than a new index.
func TestOpenReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.db")
	if _, err := OpenReadOnly(ctx, path); err == nil {
		t.Fatal("opened a missing index")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a read-only open made %s", path)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, db, func(tx *Tx) error { return tx.SetMeta(ctx, "k", "v") })
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	if v, err := ro.Meta(ctx, "k"); err != nil || v != "v" {
		t.Fatalf("meta = %q, %v", v, err)
	}
	if err := ro.Write(ctx, func(*Tx) error { return nil }); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Write = %v, want ErrReadOnly", err)
	}
	if _, _, err := ro.Compact(ctx); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Compact = %v, want ErrReadOnly", err)
	}
	if _, err := ro.r.Exec(`INSERT INTO meta (k, v) VALUES ('x', 'y')`); err == nil {
		t.Fatal("the read pool wrote")
	}
}
