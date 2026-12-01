package analyze

import (
	"context"
	"encoding/binary"
	"os"
	"slices"
	"testing"

	"staticbench/internal/corpus"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// TestStampsOf: a run carries every exact time of its time features, by
// field, junk left out and keys out of scope ignored.
func TestStampsOf(t *testing.T) {
	month, _ := evidence.FeatureKey("pe.signatures.not_before", "2024-02")
	sig := evidence.New(month, "pe", "1708012345")
	sig.Meta = map[string]string{"path": "pe.signatures.not_before"}
	sig.AddTime(1708012345)
	sig.AddTime(1708099999)
	hk, _ := evidence.FeatureKey("pe.timestamp", "1992-06")
	delphi := evidence.New(hk, "pe", "708992537")
	delphi.Meta = map[string]string{"path": "pe.timestamp"}
	ok, _ := evidence.FeatureKey("sb.ole.summary.created", "2022-06-18 04:26:40.5 UTC")
	doc := evidence.New(ok, "ole", "2022-06-18 04:26:40.5 UTC")
	doc.Meta = map[string]string{"path": "sb.ole.summary.created"}
	ck, _ := evidence.FeatureKey("pe.checksum", "1708012345")
	sum := evidence.New(ck, "pe", "1708012345")
	ev := []evidence.Evidence{sig, delphi, doc, sum}
	keys := map[string]string{}
	for _, e := range ev {
		keys[e.Key] = "x"
	}
	nb, _ := evidence.StampPathID("pe.signatures.not_before")
	created, _ := evidence.StampPathID("sb.ole.summary.created")
	want := []index.Stamp{{T: 1708012345, Path: nb}, {T: 1708099999, Path: nb}, {T: 1655526400, Path: created}}
	if got := stampsOf(ev, keys); !slices.Equal(got, want) {
		t.Fatalf("stampsOf = %v, want %v", got, want)
	}
	delete(keys, sig.Key)
	if got := stampsOf(ev, keys); len(got) != 1 || got[0].Path != created {
		t.Fatalf("out of scope: %v", got)
	}
}

// TestAnalyzeWritesStamps: the features slot writes a sample's exact
// times to the stamp table, so a time pivot finds it; a pass that runs
// again writes nothing twice, and a sample whose header is junk has no
// row.
func TestAnalyzeWritesStamps(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	store, err := corpus.OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := e.raw.Query(`SELECT id, sha256 FROM sample WHERE format = 'pe' ORDER BY id LIMIT 3`)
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
	if len(ids) < 3 {
		t.Fatalf("%d PE samples, want 3", len(ids))
	}
	// Two say 2024-02-15 15:52:25 and 7 s later; the third is Delphi's.
	const at = 1708012345
	for i, v := range []uint32{at, at + 7, evidence.DelphiTime} {
		p := store.Path(shas[i])
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint32(data[binary.LittleEndian.Uint32(data[0x3c:])+8:], v)
		_ = os.Chmod(p, 0o600)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.run(t, e.opts(t, "features"))
	count := func() (n int) {
		if err := e.raw.QueryRow(`SELECT count(*) FROM stamp`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got, err := e.db.SampleStamps(ctx, ids[0]); err != nil || !slices.Equal(got, []index.Stamp{{T: at, Path: evidence.StampBuilt}}) {
		t.Fatalf("stamps of the first: %v %v", got, err)
	}
	if got, _ := e.db.SampleStamps(ctx, ids[2]); len(got) != 0 {
		t.Fatalf("Delphi's constant was stored: %v", got)
	}
	exact, err := e.db.PivotTime(ctx, at, 0, index.PivotOptions{})
	if err != nil || exact.Total != 1 || exact.Rows[0].ID != ids[0] || exact.Rows[0].Field != "pe.timestamp" {
		t.Fatalf("exact: %+v %v", exact, err)
	}
	near, err := e.db.PivotTime(ctx, at, 60, index.PivotOptions{})
	if err != nil || near.Total != 2 || near.Rows[1].ID != ids[1] || near.Rows[1].Delta != 7 {
		t.Fatalf("±60s: %+v %v", near, err)
	}
	n := count()
	e.run(t, e.opts(t, "features"))
	if count() != n {
		t.Fatalf("a second pass changed the stamps: %d → %d", n, count())
	}
}
