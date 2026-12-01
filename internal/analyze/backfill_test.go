package analyze

import (
	"context"
	"encoding/binary"
	"os"
	"testing"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// TestBackfillBuilt: a sample analyzed before the exact time was kept
// holds only the month, and its features run is current, so no pass
// reruns it. The next pass reads the seconds from the file's header,
// only when they fall in that month.
func TestBackfillBuilt(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.run(t, e.opts(t, "features"))
	store, err := corpus.OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := e.raw.Query(`SELECT id, sha256 FROM sample WHERE format = 'pe' ORDER BY id LIMIT 2`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	var shas []evidence.BufferID
	for rows.Next() {
		var id int64
		var sha []byte
		if err := rows.Scan(&id, &sha); err != nil {
			t.Fatal(err)
		}
		var b evidence.BufferID
		copy(b[:], sha)
		ids, shas = append(ids, id), append(shas, b)
	}
	_ = rows.Close()
	if len(ids) < 2 {
		t.Fatalf("%d PE samples, want 2", len(ids))
	}
	// Both files say 2011-10-07 18:32:25. The first index row holds that
	// month, as an old index does; the second holds another month (the
	// header is not what the index saw), which is left alone.
	const at = 1318012345
	for _, sha := range shas {
		p := store.Path(sha)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint32(data[binary.LittleEndian.Uint32(data[0x3c:])+8:], at)
		_ = os.Chmod(p, 0o600)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err = e.db.Write(ctx, func(tx *index.Tx) error {
		if err := tx.SetBuilt(ctx, ids[0], "2011-10"); err != nil {
			return err
		}
		return tx.SetBuilt(ctx, ids[1], "2012-03")
	})
	if err != nil {
		t.Fatal(err)
	}
	st := e.run(t, e.opts(t, "features"))
	if st.Analyzed != 0 {
		t.Fatalf("analyzed %d samples, want none (all current)", st.Analyzed)
	}
	if st.BuiltFilled != 1 {
		t.Fatalf("BuiltFilled = %d, want 1", st.BuiltFilled)
	}
	built := func(id int64) int64 {
		var b int64
		if err := e.raw.QueryRow(`SELECT built FROM sample WHERE id = ?`, id).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	if got := built(ids[0]); got != at {
		t.Errorf("built = %d, want %d", got, at)
	}
	if got, want := built(ids[1]), int64(1330560000); got != want { // 2012-03-01
		t.Errorf("another month's built = %d, want %d kept", got, want)
	}
	if got := index.BuiltText(built(ids[0])); got != "2011-10-07 18:32:25 UTC" {
		t.Errorf("BuiltText = %q", got)
	}
	if st := e.run(t, e.opts(t, "features")); st.BuiltFilled != 0 {
		t.Fatalf("second pass filled %d", st.BuiltFilled)
	}
}
