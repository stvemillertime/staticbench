package index

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

// world is a small synthetic index:
//
//	mal corpus:   m1, m2, m3, m4, dup
//	good corpus:  g1, g2, dup (the same bytes as in mal)
//	unknown:      u1
//
// k1 is on m1 m2 m3 m4 g1 dup u1; k2 on m1 only; k3 on g1 g2; k4 on nothing.
type world struct {
	db      *DB
	samples map[string]int64
	keys    map[string]string // k1.. → key string
}

func feature(t *testing.T, v string) evidence.Key {
	t.Helper()
	k, err := evidence.FeatureKey("pe.imphash", v)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{db: openTest(t), samples: map[string]int64{}, keys: map[string]string{}}
	write(t, w.db, func(tx *Tx) error {
		cids := map[Polarity]int64{}
		for _, p := range []Polarity{Mal, Good, Unknown} {
			id, err := tx.AddCorpus(ctx, Corpus{Name: string(p) + "ware", Polarity: p, Root: "/" + string(p)})
			if err != nil {
				return err
			}
			cids[p] = id
		}
		member := map[string][]Polarity{
			"m1": {Mal}, "m2": {Mal}, "m3": {Mal}, "m4": {Mal}, "dup": {Mal, Good},
			"g1": {Good}, "g2": {Good}, "u1": {Unknown},
		}
		for name, pols := range member {
			id, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte(name)), Size: 1, IngestedGen: 1})
			if err != nil {
				return err
			}
			w.samples[name] = id
			for _, p := range pols {
				if err := tx.AddMember(ctx, cids[p], id, name, ""); err != nil {
					return err
				}
			}
		}
		post := map[string][]string{
			"k1": {"m1", "m2", "m3", "m4", "g1", "dup", "u1"},
			"k2": {"m1"},
			"k3": {"g1", "g2"},
			"k4": nil,
		}
		for k, on := range post {
			key := feature(t, k)
			w.keys[k] = key.String()
			kid, err := tx.EnsureKey(ctx, key, "test", 0)
			if err != nil {
				return err
			}
			for _, s := range on {
				if err := tx.Post(ctx, kid, w.samples[s]); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return w
}

func (w *world) prevalence(t *testing.T, ks ...string) map[string]evidence.Prevalence {
	t.Helper()
	var keys []string
	for _, k := range ks {
		keys = append(keys, w.keys[k])
	}
	got, err := w.db.Prevalence(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]evidence.Prevalence{}
	for k, full := range w.keys {
		if p, ok := got[full]; ok {
			out[k] = p
		}
	}
	return out
}

func TestRecomputeOnSyntheticPostings(t *testing.T) {
	w := newWorld(t)
	if got := w.prevalence(t, "k1", "k2"); len(got) != 0 {
		t.Fatalf("prevalence before recompute: %v", got)
	}
	write(t, w.db, func(tx *Tx) error {
		return tx.Recompute(ctx, 7, []string{w.keys["k1"], w.keys["k2"], w.keys["k3"], w.keys["k4"], w.keys["k1"], "feature:not.indexed=x"})
	})
	got := w.prevalence(t, "k1", "k2", "k3", "k4")
	want := map[string]evidence.Prevalence{
		// m1..m4 + dup are malware; g1 + dup are goodware; u1 is neither.
		"k1": {MalFiles: 5, GoodFiles: 2, MalTotal: 5, GoodTotal: 3, Gen: 7},
		// k2 is on m1 alone: a lone row (keys.go), answered from m1 at the
		// latest generation (none recorded here).
		"k2": {MalFiles: 1, GoodFiles: 0, MalTotal: 5, GoodTotal: 3, Gen: 0},
		"k3": {MalFiles: 0, GoodFiles: 2, MalTotal: 5, GoodTotal: 3, Gen: 7},
	}
	if _, ok := got["k4"]; ok {
		t.Error("k4, on no sample, still answers after recompute")
	}
	for k, wp := range want {
		if gp := got[k]; fmt.Sprint(gp) != fmt.Sprint(wp) {
			t.Errorf("%s: got %+v\nwant %+v", k, gp, wp)
		}
	}

	// Post k1 on g2 too, then recompute k2 only: k1 keeps its old row.
	write(t, w.db, func(tx *Tx) error {
		kid, err := tx.EnsureKey(ctx, feature(t, "k1"), "test", 0)
		if err != nil {
			return err
		}
		if err := tx.Post(ctx, kid, w.samples["g2"]); err != nil {
			return err
		}
		return tx.Recompute(ctx, 8, []string{w.keys["k2"]})
	})
	got = w.prevalence(t, "k1", "k2")
	if p := got["k1"]; p.Gen != 7 || p.GoodFiles != 2 || p.MalFiles != 5 {
		t.Fatalf("untouched k1 changed: %+v", p)
	}

	write(t, w.db, func(tx *Tx) error { return tx.RecomputeAll(ctx, 9) })
	got = w.prevalence(t, "k1")
	if p := got["k1"]; p.Gen != 9 || p.GoodFiles != 3 || p.MalFiles != 5 {
		t.Fatalf("after RecomputeAll: %+v", p)
	}
}

func TestRecomputeWithNoKeysUpdatesTotals(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error { return tx.Recompute(ctx, 1, nil) })
	for k, want := range map[string]string{"mal_total": "5", "good_total": "3"} {
		if v, err := w.db.Meta(ctx, k); err != nil || v != want {
			t.Errorf("meta %s = %q, %v; want %s", k, v, err, want)
		}
	}
	if got := w.prevalence(t, "k1"); len(got) != 0 {
		t.Fatalf("totals-only recompute wrote prevalence: %v", got)
	}
}

func TestPrevalenceEdgeCases(t *testing.T) {
	w := newWorld(t)
	got, err := w.db.Prevalence(ctx, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("no keys: %v %v", got, err)
	}
	write(t, w.db, func(tx *Tx) error { return tx.RecomputeAll(ctx, 1) })
	// Duplicates, unknown keys and odd text are fine in the batch.
	got, err = w.db.Prevalence(ctx, []string{w.keys["k2"], w.keys["k2"], "capa:\"quoted\" <and> \\", "string:" + fmt.Sprintf("%040x", 0)})
	if err != nil || len(got) != 1 || got[w.keys["k2"]].MalFiles != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestReadsDoNotWaitForTheWriter(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error { return tx.RecomputeAll(ctx, 1) })
	hold := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- w.db.Write(ctx, func(tx *Tx) error {
			if err := tx.SetMeta(ctx, "busy", "1"); err != nil {
				return err
			}
			<-hold
			return nil
		})
	}()
	time.Sleep(20 * time.Millisecond) // let the writer take its lock
	start := time.Now()
	got := w.prevalence(t, "k1")
	close(hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || time.Since(start) > time.Second {
		t.Fatalf("read during write: %v after %v", got, time.Since(start))
	}
}

// TestPrevalenceChunked: a key list long enough to be split into
// concurrent chunks gets the same rows as one query of
// each key, with unknown keys, duplicates across chunks and the stale
// rule keys mixed in.
func TestPrevalenceChunked(t *testing.T) {
	w := newWorld(t)
	write(t, w.db, func(tx *Tx) error { return tx.RecomputeAll(ctx, 1) })
	var keys []string
	for i := range 3 * prevalenceChunkMin {
		switch i % 5 {
		case 0, 1, 2:
			keys = append(keys, w.keys[fmt.Sprintf("k%d", 1+i%4)])
		default:
			keys = append(keys, "string:"+fmt.Sprintf("%040x", i))
		}
	}
	if n := prevalenceChunks(len(keys), 8); n < 2 {
		t.Fatalf("%d keys over 8 connections made %d chunk", len(keys), n)
	}
	got, err := w.db.Prevalence(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]evidence.Prevalence{}
	for _, k := range keys {
		if err := w.db.prevalenceInto(ctx, []string{k}, func(k string, p evidence.Prevalence) { want[k] = p }); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != len(want) || len(want) == 0 {
		t.Fatalf("chunked %d rows, one by one %d", len(got), len(want))
	}
	for k, p := range want {
		if !reflect.DeepEqual(got[k], p) {
			t.Errorf("%s: chunked %+v, alone %+v", k, got[k], p)
		}
	}
}

func TestPrevalenceChunks(t *testing.T) {
	for _, c := range []struct{ n, procs, want int }{
		{0, 16, 1}, {255, 16, 1}, {256, 16, 4}, {500, 16, 7}, {2000, 16, 16}, {100000, 16, 16}, {2000, 1, 1}, {2000, 4, 4},
	} {
		if got := prevalenceChunks(c.n, c.procs); got != c.want {
			t.Errorf("prevalenceChunks(%d, %d) = %d, want %d", c.n, c.procs, got, c.want)
		}
	}
}
