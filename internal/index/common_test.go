package index

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"staticbench/internal/evidence"
)

// commonFixture: a mal and a good corpus, five samples (3 mal, 2 good),
// and a feature key, a second feature key and a rule key on all of them,
// recomputed with the cap at 4 so the feature keys go common.
type commonFixture struct {
	db                *DB
	sids              []int64
	feat, feat2, rule string
	featID, ruleID    int64
}

func newCommonFixture(t *testing.T) commonFixture {
	t.Helper()
	old := commonCap
	commonCap = 4
	t.Cleanup(func() { commonCap = old })
	f := commonFixture{db: openTest(t)}
	fk, _ := evidence.FeatureKey("pe.is_pe", "true")
	fk2, _ := evidence.FeatureKey("pe.machine", "i386")
	rk, _ := evidence.YaraKey("prod", "Everywhere")
	f.feat, f.feat2, f.rule = fk.String(), fk2.String(), rk.String()
	write(t, f.db, func(tx *Tx) error {
		mal, err := tx.AddCorpus(ctx, Corpus{Name: "mal", Polarity: "mal", Root: "/m", Created: time.Unix(1, 0)})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, Corpus{Name: "good", Polarity: "good", Root: "/g", Created: time.Unix(1, 0)})
		if err != nil {
			return err
		}
		for i := range 5 {
			id, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte{byte(i)}), Size: 1, Format: "pe", IngestedGen: 1})
			if err != nil {
				return err
			}
			c := mal
			if i >= 3 {
				c = good
			}
			if err := tx.AddMember(ctx, c, id, "x", ""); err != nil {
				return err
			}
			f.sids = append(f.sids, id)
		}
		e, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil {
			return err
		}
		ids, err := tx.EnsureKeys(ctx, []NewKey{{Key: f.feat, Source: "yarax-dump", EngineID: e}, {Key: f.feat2, Source: "yarax-dump", EngineID: e}})
		if err != nil {
			return err
		}
		f.featID = ids[f.feat]
		if f.ruleID, err = tx.EnsureKey(ctx, rk, "prod", e); err != nil {
			return err
		}
		var ps []KeySample
		for _, k := range []int64{f.featID, ids[f.feat2], f.ruleID} {
			for _, s := range f.sids {
				ps = append(ps, KeySample{Key: k, Sample: s})
			}
		}
		if err := tx.PostMany(ctx, ps); err != nil {
			return err
		}
		if err := tx.MarkDirty(ctx, []int64{f.featID, f.ruleID}); err != nil {
			return err
		}
		if _, err := tx.RecomputeDirty(ctx, 1); err != nil {
			return err
		}
		return tx.Recompute(ctx, 1, []string{f.feat2})
	})
	return f
}

func (f commonFixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.r.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// TestCommonKeyFreezesCounts: a feature key on more than the cap's
// samples keeps its counts, loses its postings, and is flagged common, by
// RecomputeDirty and by Recompute alike; a rule key on as many is not.
func TestCommonKeyFreezesCounts(t *testing.T) {
	f := newCommonFixture(t)
	if n := f.count(t, `SELECT count(*) FROM common_key`); n != 2 {
		t.Fatalf("%d common keys, want 2 (both feature keys)", n)
	}
	if n := f.count(t, `SELECT count(*) FROM posting WHERE key_id = ?`, f.featID); n != 0 {
		t.Fatalf("common key kept %d postings", n)
	}
	if n := f.count(t, `SELECT count(*) FROM posting WHERE key_id = ?`, f.ruleID); n != 5 {
		t.Fatalf("rule key has %d postings, want 5", n)
	}
	prev, err := f.db.Prevalence(ctx, []string{f.feat, f.feat2, f.rule})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{f.feat, f.feat2} {
		p := prev[k]
		if !p.Common || p.MalFiles != 3 || p.GoodFiles != 2 {
			t.Fatalf("%s: %+v, want common with 3 mal and 2 good", k, p)
		}
	}
	if p := prev[f.rule]; p.Common || p.MalFiles != 3 {
		t.Fatalf("rule key: %+v", p)
	}
	if n, err := f.db.CommonKeys(ctx); err != nil || n != 2 {
		t.Fatalf("CommonKeys = %d %v", n, err)
	}
}

// TestCommonKeyStaysFrozen: posting, queueing and recomputing a common
// key change nothing; a recompute of every key keeps its counts, and a
// key with no postings left is not demoted away.
func TestCommonKeyStaysFrozen(t *testing.T) {
	f := newCommonFixture(t)
	write(t, f.db, func(tx *Tx) error {
		if err := tx.PostMany(ctx, []KeySample{{Key: f.featID, Sample: f.sids[0]}}); err != nil {
			return err
		}
		if err := tx.MarkDirty(ctx, []int64{f.featID}); err != nil {
			return err
		}
		if n := f.count(t, `SELECT count(*) FROM dirty_key`); n != 0 {
			t.Fatalf("a common key was queued")
		}
		// Queued behind MarkDirty's back (as removal's join would).
		if _, err := tx.exec(ctx, `INSERT INTO dirty_key (key_id) VALUES (?)`, f.featID); err != nil {
			return err
		}
		if _, err := tx.RecomputeDirty(ctx, 2); err != nil {
			return err
		}
		if err := tx.Recompute(ctx, 2, []string{f.feat}); err != nil {
			return err
		}
		return tx.RecomputeAll(ctx, 3)
	})
	if n := f.count(t, `SELECT count(*) FROM posting WHERE key_id = ?`, f.featID); n != 0 {
		t.Fatalf("a common key was posted: %d rows", n)
	}
	prev, err := f.db.Prevalence(ctx, []string{f.feat})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := prev[f.feat]; !ok || !p.Common || p.MalFiles != 3 || p.GoodFiles != 2 || p.Gen != 1 {
		t.Fatalf("common key after recomputes: %+v (present %v), want frozen at gen 1", p, ok)
	}
}

// TestCommonKeyPivots: a pivot to a common key says so and lists nothing;
// a composed pivot that names one is ErrCommonKey.
func TestCommonKeyPivots(t *testing.T) {
	f := newCommonFixture(t)
	res, err := f.db.Pivot(ctx, f.feat, PivotOptions{})
	if err != nil || !res.Common || len(res.Rows) != 0 || res.Total != 0 {
		t.Fatalf("Pivot(common) = %+v, %v", res, err)
	}
	if res, err := f.db.Pivot(ctx, f.rule, PivotOptions{}); err != nil || res.Common || res.Total != 5 {
		t.Fatalf("Pivot(rule) = %+v, %v", res, err)
	}
	_, err = f.db.PivotSet(ctx, []PivotTerm{{Key: f.rule}, {Op: And, Key: f.feat}}, PivotOptions{})
	if !errors.Is(err, ErrCommonKey) {
		t.Fatalf("PivotSet with a common key: %v, want ErrCommonKey", err)
	}
	if c, err := f.db.IsCommon(ctx, f.feat); err != nil || !c {
		t.Fatalf("IsCommon = %v %v", c, err)
	}
}
