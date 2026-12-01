package analyze

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// TestWriterSampleTwiceInBatch: the writer queues posting changes and
// writes them sorted at the end of the batch; a sample that comes back in
// the same batch must diff against its queued postings, not the stale ones.
func TestWriterSampleTwiceInBatch(t *testing.T) {
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var sid, eid int64
	if err := db.Write(ctx, func(tx *index.Tx) error {
		if sid, _, err = tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256([]byte("s")), Size: 1, Format: "pe", IngestedGen: 1}); err != nil {
			return err
		}
		eid, err = tx.EnsureSlotEngine(ctx, "features", "test", "1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fk := func(v string) string {
		k, _ := evidence.FeatureKey("pe.test", v)
		return k.String()
	}
	sp := &spec{
		Spec:     Spec{Scope: index.PostingScope{Kinds: []evidence.Kind{evidence.KindFeature}}},
		info:     engine.Info{Slot: "features"},
		config:   "c",
		engineID: eid,
	}
	st := &Stats{Gen: 1, Runs: map[string]*RunStats{"features": {}}}
	w := &writer{db: db, specs: []*spec{sp}, st: st, ids: map[string]int64{}, start: time.Now(),
		opts: Options{BatchSize: 100, FlushEvery: time.Hour, Now: time.Now}}
	res := func(vals ...string) result {
		keys := map[string]string{}
		for _, v := range vals {
			keys[fk(v)] = "test"
		}
		return result{job: job{t: index.AnalyzeTarget{ID: sid}}, runs: []run{{spec: 0, status: index.RunOK, keys: keys}}}
	}
	ch := make(chan result, 3)
	ch <- res("a", "b")
	ch <- res("b", "c")
	close(ch)
	if err := w.loop(ctx, ch); err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		ids, err := tx.SamplePostings(ctx, sid, sp.Scope)
		for k, id := range w.ids {
			if ids[id] {
				have[k] = true
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(have) != 2 || !have[fk("b")] || !have[fk("c")] {
		t.Errorf("postings %v, want b and c", have)
	}
	if r := st.Runs["features"]; r.Posted != 3 || r.Unposted != 1 || r.OK != 2 {
		t.Errorf("stats %+v, want 3 posted, 1 unposted, 2 ok", r)
	}
	if n, err := db.DirtyKeys(ctx); err != nil || n != 3 {
		t.Errorf("%d dirty keys (%v), want 3", n, err)
	}
}

// TestWriterLoneKeys: under the features slot's scope a key one sample
// carries is a lone row; a second sample's run promotes it to a key with
// both postings; when one of them stops carrying it, the recompute makes
// it lone again on the other (the lean schema, index keys.go).
func TestWriterLoneKeys(t *testing.T) {
	ctx := context.Background()
	db, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var s1, s2, eid int64
	if err := db.Write(ctx, func(tx *index.Tx) error {
		c, err := tx.AddCorpus(ctx, index.Corpus{Name: "m", Polarity: index.Mal, Root: "/m"})
		if err != nil {
			return err
		}
		for i, p := range []*int64{&s1, &s2} {
			if *p, _, err = tx.InsertSample(ctx, index.Sample{SHA256: sha256.Sum256([]byte{byte(i)}), Size: 1, Format: "pe", IngestedGen: 1}); err != nil {
				return err
			}
			if err := tx.AddMember(ctx, c, *p, "x", ""); err != nil {
				return err
			}
		}
		eid, err = tx.EnsureSlotEngine(ctx, "features", "test", "1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fk := func(v string) string {
		k, _ := evidence.FeatureKey("pe.test", v)
		return k.String()
	}
	sp := &spec{Spec: Spec{Scope: FeatureScope()}, info: engine.Info{Slot: "features"}, config: "c", engineID: eid}
	pass := func(rs ...result) {
		t.Helper()
		st := &Stats{Gen: 1, Runs: map[string]*RunStats{"features": {}}}
		w := &writer{db: db, specs: []*spec{sp}, st: st, ids: map[string]int64{}, start: time.Now(),
			opts: Options{BatchSize: 1, FlushEvery: time.Hour, Now: time.Now}}
		ch := make(chan result, len(rs))
		for _, r := range rs {
			ch <- r
		}
		close(ch)
		if err := w.loop(ctx, ch); err != nil {
			t.Fatal(err)
		}
		if err := db.Write(ctx, func(tx *index.Tx) error { _, err := tx.RecomputeDirty(ctx, 2); return err }); err != nil {
			t.Fatal(err)
		}
	}
	res := func(sid int64, vals ...string) result {
		keys := map[string]string{}
		for _, v := range vals {
			keys[fk(v)] = "pe"
		}
		return result{job: job{t: index.AnalyzeTarget{ID: sid}}, runs: []run{{spec: 0, status: index.RunOK, keys: keys}}}
	}
	files := func(v string) (int, bool) {
		p, err := db.Prevalence(ctx, []string{fk(v)})
		if err != nil {
			t.Fatal(err)
		}
		got, ok := p[fk(v)]
		return got.MalFiles, ok
	}
	isKey := func(v string) bool {
		r, err := db.Pivot(ctx, fk(v), index.PivotOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return r.Total > 1
	}
	pass(res(s1, "a", "b"), res(s2, "b", "c"))
	for v, want := range map[string]int{"a": 1, "b": 2, "c": 1} {
		if n, ok := files(v); !ok || n != want {
			t.Errorf("%s: %d files (answered %v), want %d", v, n, ok, want)
		}
	}
	if !isKey("b") || isKey("a") {
		t.Error("b, on two samples, is not a key, or a is")
	}
	// s1 stops carrying b: b is lone on s2, and a is gone with nothing.
	pass(res(s1, "d"))
	for v, want := range map[string]int{"b": 1, "c": 1, "d": 1} {
		if n, ok := files(v); !ok || n != want {
			t.Errorf("after re-analyze, %s: %d files (answered %v), want %d", v, n, ok, want)
		}
	}
	if _, ok := files("a"); ok {
		t.Error("a, carried by no sample, still answers")
	}
	if r, err := db.Pivot(ctx, fk("b"), index.PivotOptions{}); err != nil || r.Total != 1 || r.Rows[0].ID != s2 {
		t.Errorf("pivot on b: %+v, %v; want s2 alone", r, err)
	}
	var keys int
	_ = db.Write(ctx, func(tx *index.Tx) error {
		ids, _, err := tx.ResolveKeys(ctx, []string{fk("a"), fk("b"), fk("c"), fk("d")})
		keys = len(ids)
		return err
	})
	if keys != 0 {
		t.Errorf("%d of a..d are keys; each is on one sample at most", keys)
	}
}
