package index

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

var ctx = context.Background()

func write(t *testing.T, db *DB, fn func(*Tx) error) {
	t.Helper()
	if err := db.Write(ctx, fn); err != nil {
		t.Fatal(err)
	}
}

func TestCorpusDAO(t *testing.T) {
	db := openTest(t)
	now := time.Unix(1_700_000_000, 0)
	write(t, db, func(tx *Tx) error {
		if _, err := tx.AddCorpus(ctx, Corpus{Name: "malware", Polarity: Mal, Root: "/m", Created: now}); err != nil {
			return err
		}
		_, err := tx.AddCorpus(ctx, Corpus{Name: "goodware", Polarity: Good, Root: "/g", Created: now})
		return err
	})
	err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddCorpus(ctx, Corpus{Name: "malware", Polarity: Mal, Root: "/other"})
		return err
	})
	if !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate corpus: %v", err)
	}
	if err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddCorpus(ctx, Corpus{Name: "x", Polarity: "evil", Root: "/x"})
		return err
	}); err == nil {
		t.Fatal("bad polarity accepted")
	}
	c, err := db.Corpus(ctx, "malware")
	if err != nil || c.Root != "/m" || c.Polarity != Mal || !c.Created.Equal(now) {
		t.Fatalf("Corpus = %+v, %v", c, err)
	}
	if _, err := db.Corpus(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing corpus: %v", err)
	}
	all, err := db.Corpora(ctx)
	if err != nil || len(all) != 2 || all[0].Name != "goodware" {
		t.Fatalf("Corpora = %+v, %v", all, err)
	}
}

func TestSampleDAO(t *testing.T) {
	db := openTest(t)
	full := Sample{
		SHA256: sha256.Sum256([]byte("a")), MD5: make([]byte, 16), SHA1: make([]byte, 20),
		TLSH: "T1ABC", Size: 1, Format: "pe", Arch: "x86_64", Bits: 64, FirstSeen: 1234, IngestedGen: 1,
	}
	bare := Sample{SHA256: sha256.Sum256([]byte("b")), Size: 2, Format: "unknown", IngestedGen: 1}
	var idA, idB int64
	write(t, db, func(tx *Tx) error {
		var ins bool
		var err error
		if idA, ins, err = tx.InsertSample(ctx, full); err != nil || !ins {
			t.Fatalf("insert: %d %v %v", idA, ins, err)
		}
		if idB, ins, err = tx.InsertSample(ctx, bare); err != nil || !ins {
			t.Fatalf("insert bare: %v %v", ins, err)
		}
		dup := full
		dup.Size = 99
		id, ins, err := tx.InsertSample(ctx, dup)
		if err != nil || ins || id != idA {
			t.Fatalf("dup insert: id %d (want %d) inserted %v %v", id, idA, ins, err)
		}
		return nil
	})
	got, err := db.SampleBySHA256(ctx, full.SHA256)
	full.ID = idA
	if err != nil || got.Size != 1 || got.TLSH != full.TLSH || got.Bits != 64 || got.FirstSeen != 1234 || got.ID != idA || got.SHA256 != full.SHA256 {
		t.Fatalf("got %+v, %v", got, err)
	}
	got, err = db.SampleBySHA256(ctx, bare.SHA256)
	if err != nil || got.ID != idB || got.MD5 != nil || got.TLSH != "" || got.Arch != "" || got.Bits != 0 {
		t.Fatalf("bare sample: %+v, %v", got, err)
	}
	if _, err := db.SampleBySHA256(ctx, sha256.Sum256([]byte("c"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing sample: %v", err)
	}
}

func TestMembersSourceFilesAndForeignKeys(t *testing.T) {
	db := openTest(t)
	var cid, sid int64
	write(t, db, func(tx *Tx) error {
		var err error
		if cid, err = tx.AddCorpus(ctx, Corpus{Name: "g", Polarity: Good, Root: "/g"}); err != nil {
			return err
		}
		if sid, _, err = tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte("x")), Size: 1, IngestedGen: 1}); err != nil {
			return err
		}
		if err := tx.AddMember(ctx, cid, sid, "win11/a.dll", "win11"); err != nil {
			return err
		}
		if err := tx.AddMember(ctx, cid, sid, "win11/copy.dll", "win11"); err != nil {
			return err
		}
		if err := tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cid, Path: "win11/a.dll", Size: 1, MtimeNS: 5, SampleID: sid, Status: StatusOK}); err != nil {
			return err
		}
		if err := tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cid, Path: "link", Status: StatusSkipped, Detail: "symlink"}); err != nil {
			return err
		}
		return tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cid, Path: "win11/a.dll", Size: 2, MtimeNS: 6, SampleID: sid, Status: StatusOK})
	})
	var src string
	if err := db.r.QueryRowContext(ctx, `SELECT source FROM corpus_member`).Scan(&src); err != nil || src != "win11/a.dll" {
		t.Fatalf("member source %q, %v", src, err)
	}
	files, err := db.SourceFiles(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if f := files["win11/a.dll"]; f.Size != 2 || f.MtimeNS != 6 || f.SampleID != sid {
		t.Fatalf("upsert not applied: %+v", f)
	}
	if f := files["link"]; f.Status != StatusSkipped || f.Detail != "symlink" || f.SampleID != 0 {
		t.Fatalf("skipped row: %+v", f)
	}
	// foreign_keys=ON: a member pointing at no sample is rejected.
	if err := db.Write(ctx, func(tx *Tx) error { return tx.AddMember(ctx, cid, 9999, "", "") }); err == nil {
		t.Fatal("dangling corpus_member accepted")
	}
	if err := db.Write(ctx, func(tx *Tx) error {
		return tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cid, Path: "p", Status: "weird"})
	}); err == nil {
		t.Fatal("bad status accepted")
	}
}

func TestGenerations(t *testing.T) {
	db := openTest(t)
	t0 := time.Unix(100, 0)
	var g1, g2 int64
	write(t, db, func(tx *Tx) error {
		var resumed bool
		var err error
		if g1, resumed, err = tx.BeginGeneration(ctx, "ingest malware", t0); err != nil || resumed {
			t.Fatalf("begin: %v %v", resumed, err)
		}
		// Interrupted, rerun: the unfinished generation is reused.
		if g2, resumed, err = tx.BeginGeneration(ctx, "ingest malware", t0); err != nil || !resumed || g2 != g1 {
			t.Fatalf("resume: %d %v %v", g2, resumed, err)
		}
		if g2, resumed, err = tx.BeginGeneration(ctx, "ingest goodware", t0); err != nil || resumed || g2 == g1 {
			t.Fatalf("other reason: %d %v %v", g2, resumed, err)
		}
		return tx.FinishGeneration(ctx, g1, t0.Add(time.Minute))
	})
	if latest, err := db.LatestGeneration(ctx); err != nil || latest != g1 {
		t.Fatalf("latest %d, %v", latest, err)
	}
	if err := db.Write(ctx, func(tx *Tx) error { return tx.FinishGeneration(ctx, g1, t0) }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finishing twice: %v", err)
	}
	write(t, db, func(tx *Tx) error {
		g, resumed, err := tx.BeginGeneration(ctx, "ingest malware", t0)
		if err != nil || resumed || g <= g2 {
			t.Fatalf("after finish: %d %v %v", g, resumed, err)
		}
		return nil
	})
}

func TestEnginesAndKeys(t *testing.T) {
	db := openTest(t)
	write(t, db, func(tx *Tx) error {
		e1, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil {
			return err
		}
		e2, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil || e1 != e2 {
			t.Fatalf("engine not idempotent: %d %d %v", e1, e2, err)
		}
		k, _ := evidence.YaraKey("prod", "MAL_Test")
		id1, err := tx.EnsureKey(ctx, k, "yara-x", e1)
		if err != nil {
			return err
		}
		id2, err := tx.EnsureKey(ctx, k, "yara-x", e1)
		if err != nil || id1 != id2 {
			t.Fatalf("key not idempotent: %d %d %v", id1, id2, err)
		}
		if _, err := tx.EnsureKey(ctx, evidence.StringKey("hello"), "strx", 0); !errors.Is(err, ErrStringKey) {
			t.Fatalf("string key: %v", err)
		}
		return nil
	})
}

func TestGoodSamples(t *testing.T) {
	db := openTest(t)
	sha := func(s string) evidence.BufferID { return sha256.Sum256([]byte(s)) }
	write(t, db, func(tx *Tx) error {
		g1, err := tx.AddCorpus(ctx, Corpus{Name: "good1", Polarity: Good, Root: "/g1"})
		if err != nil {
			return err
		}
		g2, err := tx.AddCorpus(ctx, Corpus{Name: "good2", Polarity: Good, Root: "/g2"})
		if err != nil {
			return err
		}
		mal, err := tx.AddCorpus(ctx, Corpus{Name: "mal", Polarity: Mal, Root: "/m"})
		if err != nil {
			return err
		}
		ids := map[string]int64{}
		for _, s := range []string{"a", "b", "c", "d"} {
			if ids[s], _, err = tx.InsertSample(ctx, Sample{SHA256: sha(s), Size: int64(len(s) * 10), IngestedGen: 1}); err != nil {
				return err
			}
		}
		for _, m := range []struct {
			corpus int64
			s, os  string
		}{
			{g1, "a", "win11"}, {g2, "a", "ubuntu"}, {g2, "b", ""}, {mal, "a", ""}, {mal, "c", ""}, {g1, "d", "win11"}, {g2, "d", "win11"},
		} {
			if err := tx.AddMember(ctx, m.corpus, ids[m.s], m.s, m.os); err != nil {
				return err
			}
		}
		return nil
	})
	got, err := db.GoodSamples(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []GoodSample{
		{SHA256: sha("a"), Size: 10, OS: []string{"ubuntu", "win11"}},
		{SHA256: sha("b"), Size: 10},
		{SHA256: sha("d"), Size: 10, OS: []string{"win11"}},
	}
	if !slices.EqualFunc(got, want, func(a, b GoodSample) bool {
		return a.SHA256 == b.SHA256 && a.Size == b.Size && slices.Equal(a.OS, b.OS)
	}) {
		t.Errorf("good samples %+v", got)
	}
	got, err = db.GoodSamples(ctx, "good1", "mal")
	if err != nil {
		t.Fatal(err)
	}
	want = []GoodSample{
		{SHA256: sha("a"), Size: 10, OS: []string{"win11"}},
		{SHA256: sha("d"), Size: 10, OS: []string{"win11"}},
	}
	if !slices.EqualFunc(got, want, func(a, b GoodSample) bool {
		return a.SHA256 == b.SHA256 && a.Size == b.Size && slices.Equal(a.OS, b.OS)
	}) {
		t.Errorf("good samples in good1 %+v", got)
	}
}

// TestWriterCacheSize: the write connection runs with the large page
// cache (M1 gate: a 2 MiB cache made the corpus analyze writer the
// bottleneck past a few GB of index); read connections keep the default.
func TestWriterCacheSize(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	var got int64
	write(t, db, func(tx *Tx) error {
		row, err := tx.queryRow(ctx, `PRAGMA cache_size`)
		if err != nil {
			return err
		}
		return row.Scan(&got)
	})
	if got != -writerCacheKiB {
		t.Errorf("writer cache_size %d, want %d", got, -writerCacheKiB)
	}
	var r int64
	if err := db.r.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&r); err != nil {
		t.Fatal(err)
	}
	if r == -writerCacheKiB {
		t.Errorf("read pool got the writer's cache too (%d)", r)
	}
}

// TestBulkKeysAndPostings covers the analyze writer's bulk forms: chunk
// boundaries, duplicates, existing keys keeping their source, and the
// posting B-tree and its by-sample index staying in step.
func TestBulkKeysAndPostings(t *testing.T) {
	db := openTest(t)
	var sids [3]int64
	write(t, db, func(tx *Tx) error {
		for i := range sids {
			id, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte{byte(i)}), Size: 1, Format: "pe", IngestedGen: 1})
			if err != nil {
				return err
			}
			sids[i] = id
		}
		return nil
	})
	var e1, oldID int64
	yk, _ := evidence.YaraKey("prod", "MAL_Old")
	write(t, db, func(tx *Tx) error {
		var err error
		if e1, err = tx.EnsureEngine(ctx, "yara-x", "1.23.0"); err != nil {
			return err
		}
		oldID, err = tx.EnsureKey(ctx, yk, "prod", e1)
		return err
	})
	n := 2*bulkChunk + 7
	keys := []NewKey{{Key: yk.String(), Source: "other", EngineID: 0}}
	for i := range n {
		k, _ := evidence.FeatureKey("pe.test", strconv.Itoa(i))
		keys = append(keys, NewKey{Key: k.String(), Source: "yarax-dump", EngineID: e1})
	}
	keys = append(keys, keys[5]) // a duplicate
	var ids map[string]int64
	write(t, db, func(tx *Tx) error {
		var err error
		ids, err = tx.EnsureKeys(ctx, keys)
		return err
	})
	if len(ids) != n+1 || ids[yk.String()] != oldID {
		t.Fatalf("EnsureKeys: %d ids (want %d), old key %d (want %d)", len(ids), n+1, ids[yk.String()], oldID)
	}
	var src string
	var eng sql.NullInt64
	if err := db.r.QueryRow(`SELECT source, engine_id FROM evidence_key WHERE id = ?`, oldID).Scan(&src, &eng); err != nil || src != "prod" || eng.Int64 != e1 {
		t.Fatalf("existing key rewritten: %q %v %v", src, eng, err)
	}
	f0, _ := evidence.FeatureKey("pe.test", "0")
	var kind int
	if err := db.r.QueryRow(`SELECT kind, source, engine_id FROM evidence_key WHERE id = ?`, ids[f0.String()]).Scan(&kind, &src, &eng); err != nil ||
		kind != int(evidence.KindFeature) || src != "yarax-dump" || eng.Int64 != e1 {
		t.Fatalf("new key: kind %d source %q engine %v %v", kind, src, eng, err)
	}
	// Again: every key exists, ids are stable.
	write(t, db, func(tx *Tx) error {
		again, err := tx.EnsureKeys(ctx, keys)
		if err != nil {
			return err
		}
		for k, id := range ids {
			if again[k] != id {
				t.Fatalf("id of %s changed: %d -> %d", k, id, again[k])
			}
		}
		return nil
	})
	write(t, db, func(tx *Tx) error {
		if _, err := tx.EnsureKeys(ctx, []NewKey{{Key: evidence.StringKey("hello").String(), Source: "strx"}}); !errors.Is(err, ErrStringKey) {
			t.Fatalf("string key: %v", err)
		}
		if _, err := tx.EnsureKeys(ctx, []NewKey{{Key: "nonsense", Source: "x"}}); err == nil {
			t.Fatal("bad key accepted")
		}
		return nil
	})

	var ps []KeySample
	for _, id := range ids {
		for _, s := range sids {
			ps = append(ps, KeySample{Key: id, Sample: s})
		}
	}
	ps = append(ps, ps[3]) // a duplicate posting is a no-op
	var drop []KeySample
	for i, p := range ps[:len(ps)-1] {
		if i%3 == 0 {
			drop = append(drop, p)
		}
	}
	write(t, db, func(tx *Tx) error {
		if err := tx.PostMany(ctx, ps); err != nil {
			return err
		}
		return tx.UnpostMany(ctx, drop)
	})
	want := len(ps) - 1 - len(drop)
	for _, q := range []string{
		`SELECT count(*) FROM posting`,
		`SELECT count(*) FROM posting INDEXED BY posting_by_sample WHERE sample_id > 0`,
	} {
		var got int
		if err := db.r.QueryRow(q).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: %d postings (want %d) %v", q, got, want, err)
		}
	}
	var gone int
	if err := db.r.QueryRow(`SELECT count(*) FROM posting WHERE key_id = ? AND sample_id = ?`, drop[1].Key, drop[1].Sample).Scan(&gone); err != nil || gone != 0 {
		t.Fatalf("unposted row still there: %d %v", gone, err)
	}
	write(t, db, func(tx *Tx) error { return tx.PostMany(ctx, nil) })
}
