package corpus

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// removeEnv ingests both synthetic corpora and posts one feature key on
// every malware sample, so a removal has memberships, orphans, shared
// samples and prevalence to undo.
func removeEnv(t *testing.T) (e *env, mal, good map[string]bool, key string) {
	t.Helper()
	e = setup(t)
	e.add(t, "malware", index.Mal, "mal")
	e.add(t, "goodware", index.Good, "good")
	e.ingest(t, "malware", Options{})
	e.ingest(t, "goodware", Options{})

	mal, _ = e.expect("mal")
	good, _ = e.expect("good")
	key = "feature:pe.imphash=f34d5f2d4577ed6d9ceec516c1f5a744"
	k, err := evidence.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = e.db.Write(ctx, func(tx *index.Tx) error {
		kid, err := tx.EnsureKey(ctx, k, "test", 0)
		if err != nil {
			return err
		}
		for s := range mal {
			id, _ := evidence.ParseBufferID(s)
			var sid int64
			if err := e.raw.QueryRow(`SELECT id FROM sample WHERE sha256 = ?`, id[:]).Scan(&sid); err != nil {
				return err
			}
			if err := tx.Post(ctx, kid, sid); err != nil {
				return err
			}
		}
		return tx.Recompute(ctx, 1, []string{key})
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, mal, good, key
}

func (e *env) storeHas(t *testing.T, sha string) bool {
	t.Helper()
	id, err := evidence.ParseBufferID(sha)
	if err != nil {
		t.Fatal(err)
	}
	s := Store{root: e.paths.Store}
	_, err = os.Lstat(s.Path(id))
	return err == nil
}

func (e *env) prevalence(t *testing.T, key string) evidence.Prevalence {
	t.Helper()
	p, err := e.db.Prevalence(context.Background(), []string{key})
	if err != nil {
		t.Fatal(err)
	}
	return p[key]
}

func split(mal, good map[string]bool) (orphans, shared int) {
	for s := range mal {
		if good[s] {
			shared++
		} else {
			orphans++
		}
	}
	return orphans, shared
}

func TestRemoveDryRunChangesNothing(t *testing.T) {
	e, mal, good, key := removeEnv(t)
	tables := []string{"corpus", "corpus_member", "source_file", "sample", "posting", "generation"}
	before := map[string]int{}
	for _, tb := range tables {
		before[tb] = e.count(t, `SELECT count(*) FROM `+tb)
	}
	prev := e.prevalence(t, key)

	st, err := Remove(context.Background(), e.db, e.paths, "malware", RemoveOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	orphans, shared := split(mal, good)
	if !st.DryRun || st.Orphans != orphans || st.Shared != shared || st.Members != len(mal) || st.Keys != 1 || st.Postings != orphans {
		t.Errorf("dry-run stats %+v; want %d orphans, %d shared, %d members", st, orphans, shared, len(mal))
	}
	if st.SourceFiles == 0 || st.OrphanBytes == 0 {
		t.Errorf("dry-run stats %+v: want paths and bytes counted", st)
	}
	for _, tb := range tables {
		if n := e.count(t, `SELECT count(*) FROM `+tb); n != before[tb] {
			t.Errorf("%s: %d rows after dry run, %d before", tb, n, before[tb])
		}
	}
	if p := e.prevalence(t, key); p.MalFiles != prev.MalFiles || p.GoodFiles != prev.GoodFiles || p.MalTotal != prev.MalTotal || p.Gen != prev.Gen {
		t.Errorf("prevalence changed by dry run: %+v → %+v", prev, p)
	}
	for s := range mal {
		if !e.storeHas(t, s) {
			t.Fatalf("dry run deleted store file %s", s)
		}
	}
}

func TestRemoveCorpus(t *testing.T) {
	e, mal, good, key := removeEnv(t)
	ctx := context.Background()
	if p := e.prevalence(t, key); p.MalFiles != len(mal) || p.MalTotal != len(mal) {
		t.Fatalf("setup prevalence %+v", p)
	}
	goodSamples := e.count(t, `SELECT count(*) FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE c.name = 'goodware'`)

	st, err := Remove(ctx, e.db, e.paths, "malware", RemoveOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	orphans, shared := split(mal, good)
	if st.DryRun || st.Orphans != orphans || st.Shared != shared || st.StoreDeleted != orphans || st.StoreMissing != 0 || len(st.StoreErrors) != 0 {
		t.Errorf("stats %+v; want %d orphans deleted, %d shared", st, orphans, shared)
	}
	if shared == 0 {
		t.Fatal("synthetic corpus has no bytes in both corpora; the shared path is untested")
	}

	if n := e.count(t, `SELECT count(*) FROM corpus WHERE name = 'malware'`); n != 0 {
		t.Errorf("corpus row survived")
	}
	if n := e.count(t, `SELECT count(*) FROM source_file f LEFT JOIN corpus c ON c.id = f.corpus_id WHERE c.id IS NULL`); n != 0 {
		t.Errorf("%d source_file rows without a corpus", n)
	}
	if n := e.count(t, `SELECT count(*) FROM sample s WHERE NOT EXISTS (SELECT 1 FROM corpus_member m WHERE m.sample_id = s.id)`); n != 0 {
		t.Errorf("%d samples without a corpus", n)
	}
	if n := e.count(t, `SELECT count(*) FROM sample`); n != len(good) {
		t.Errorf("%d samples left, want the %d goodware ones", n, len(good))
	}
	if n := e.count(t, `SELECT count(*) FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE c.name = 'goodware'`); n != goodSamples {
		t.Errorf("goodware members %d → %d", goodSamples, n)
	}

	if n := e.count(t, `SELECT count(*) FROM posting`); n != shared {
		t.Errorf("%d postings left, want %d (shared samples keep theirs)", n, shared)
	}
	p := e.prevalence(t, key)
	if p.MalFiles != 0 || p.MalTotal != 0 || p.GoodFiles != shared || p.GoodTotal != len(good) {
		t.Errorf("prevalence after remove %+v; want 0 mal, %d good of %d", p, shared, len(good))
	}
	for s := range mal {
		if want := good[s]; e.storeHas(t, s) != want {
			t.Errorf("store file %s present=%v, want %v", s, !want, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE reason = 'corpus remove malware' AND finished IS NOT NULL`); n != 1 {
		t.Errorf("remove generation rows = %d", n)
	}

	// The goodware is untouched: a rerun is a no-op.
	if st := e.ingest(t, "goodware", Options{}); st.New+st.Known+st.Dup != 0 || st.Errors != 0 {
		t.Errorf("goodware rerun after remove: %+v", st)
	}
	// The name is free again; re-adding registers the orphans as new and the
	// shared bytes as known.
	e.add(t, "malware", index.Mal, "mal")
	st2 := e.ingest(t, "malware", Options{})
	if st2.New != orphans || st2.Known != shared || st2.Resumed {
		t.Errorf("re-ingest: %+v; want %d new, %d known", st2, orphans, shared)
	}
}

func TestRemoveKeepStore(t *testing.T) {
	e, mal, _, _ := removeEnv(t)
	st, err := Remove(context.Background(), e.db, e.paths, "malware", RemoveOptions{KeepStore: true})
	if err != nil {
		t.Fatal(err)
	}
	if !st.StoreKept || st.StoreDeleted != 0 {
		t.Errorf("stats %+v", st)
	}
	for s := range mal {
		if !e.storeHas(t, s) {
			t.Fatalf("--keep-store deleted %s", s)
		}
	}
}

func TestRemoveGoodwareKeepsMalware(t *testing.T) {
	e, mal, good, key := removeEnv(t)
	st, err := Remove(context.Background(), e.db, e.paths, "goodware", RemoveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, shared := split(mal, good)
	if st.Shared != shared || st.Orphans != len(good)-shared {
		t.Errorf("stats %+v", st)
	}
	if n := e.count(t, `SELECT count(*) FROM sample`); n != len(mal) {
		t.Errorf("%d samples left, want the %d malware ones", n, len(mal))
	}
	if p := e.prevalence(t, key); p.MalFiles != len(mal) || p.GoodFiles != 0 || p.GoodTotal != 0 {
		t.Errorf("prevalence %+v", p)
	}
	for s := range mal {
		if !e.storeHas(t, s) {
			t.Errorf("malware store file %s deleted", s)
		}
	}
}

func TestRemoveClosesInterruptedIngest(t *testing.T) {
	e := setup(t)
	e.add(t, "malware", index.Mal, "mal")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Ingest(ctx, e.db, e.paths, "malware", Options{}); err == nil {
		t.Log("ingest finished before the cancel took effect")
	}
	if _, err := Remove(context.Background(), e.db, e.paths, "malware", RemoveOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM generation WHERE finished IS NULL`); n != 0 {
		t.Errorf("%d unfinished generations after remove", n)
	}
}

func TestRemoveUnknownCorpus(t *testing.T) {
	e := setup(t)
	_, err := Remove(context.Background(), e.db, e.paths, "nope", RemoveOptions{})
	if !errors.Is(err, index.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
	if n := e.count(t, `SELECT count(*) FROM generation`); n != 0 {
		t.Errorf("failed remove left %d generations", n)
	}
}
