package index

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSaveProbeCountsLikePrevalence(t *testing.T) {
	w := newWorld(t)
	h := sha256.Sum256([]byte("$p = \"x\" ascii"))
	if _, err := w.db.ProbeByHash(ctx, h); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	s := w.samples
	var got Probe
	write(t, w.db, func(tx *Tx) error {
		var err error
		got, err = tx.SaveProbe(ctx, Probe{Hash: h, Pattern: `$p = "x" ascii`, FirstFlag: "abc/F-0001", State: ProbeDone,
			ScannedGen: 1, Updated: time.Unix(10, 0)}, []int64{s["m1"], s["m2"], s["m3"], s["m4"], s["dup"], s["g1"], s["u1"], 99999})
		return err
	})
	// m1 m2 m3 m4 dup are malware, dup and g1 goodware, u1 neither;
	// 99999 is not a sample.
	if got.Mal != 5 || got.Good != 2 || got.ID == 0 {
		t.Fatalf("%+v", got)
	}
	hits, err := w.db.ProbeHits(ctx, h)
	if err != nil || len(hits) != 7 {
		t.Fatalf("%v %v", hits, err)
	}
	// Saving again (a catch-up) adds hits, keeps the first cart item.
	write(t, w.db, func(tx *Tx) error {
		var err error
		got, err = tx.SaveProbe(ctx, Probe{Hash: h, Pattern: `$p = "x" ascii`, FirstFlag: "def/F-0009", State: ProbeCommon,
			ScannedGen: 2, Updated: time.Unix(20, 0)}, []int64{s["g2"], s["m1"]})
		return err
	})
	if got.Good != 3 || got.Mal != 5 || got.State != ProbeCommon || got.FirstFlag != "abc/F-0001" || got.ScannedGen != 2 {
		t.Fatalf("%+v", got)
	}
	write(t, w.db, func(tx *Tx) error {
		_, err := tx.SaveProbe(ctx, Probe{Hash: h, State: "running"}, nil)
		if err == nil {
			t.Error("a running probe was stored")
		}
		return nil
	})
	// No posting, key or prevalence row came from the probe.
	var keys int
	if err := w.db.r.QueryRow(`SELECT count(*) FROM evidence_key`).Scan(&keys); err != nil || keys != 4 {
		t.Fatalf("%d keys %v", keys, err)
	}
}

func TestRemoveCorpusRecountsProbes(t *testing.T) {
	w := newWorld(t)
	h := sha256.Sum256([]byte("p"))
	s := w.samples
	write(t, w.db, func(tx *Tx) error {
		_, err := tx.SaveProbe(ctx, Probe{Hash: h, Pattern: "p", State: ProbeDone, ScannedGen: 1, Updated: time.Unix(1, 0)},
			[]int64{s["m1"], s["m3"], s["dup"], s["g1"]})
		return err
	})
	c, err := w.db.Corpus(ctx, "malware")
	if err != nil {
		t.Fatal(err)
	}
	write(t, w.db, func(tx *Tx) error {
		_, _, err := tx.RemoveCorpus(ctx, c, 2)
		return err
	})
	p, err := w.db.ProbeByHash(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	// m1 and m3 were orphans (gone with their hits); dup stays as goodware.
	if p.Mal != 0 || p.Good != 2 {
		t.Fatalf("%+v", p)
	}
	hits, _ := w.db.ProbeHits(ctx, h)
	if len(hits) != 2 {
		t.Fatalf("hits %v", hits)
	}
}

func TestProbeMalwareMembers(t *testing.T) {
	w := newWorld(t)
	s := w.samples
	a, b, none := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b")), sha256.Sum256([]byte("none"))
	write(t, w.db, func(tx *Tx) error {
		if _, err := tx.SaveProbe(ctx, Probe{Hash: a, Pattern: "a", State: ProbeDone, ScannedGen: 1, Updated: time.Unix(1, 0)},
			[]int64{s["m1"], s["m2"], s["dup"], s["g1"], s["u1"]}); err != nil {
			return err
		}
		_, err := tx.SaveProbe(ctx, Probe{Hash: b, Pattern: "b", State: ProbeDone, ScannedGen: 1, Updated: time.Unix(1, 0)},
			[]int64{s["m2"], s["m3"], s["g2"]})
		return err
	})
	if _, err := w.db.w.Exec(`UPDATE sample SET format = 'pe', size = 4096 WHERE id = ?`, s["m2"]); err != nil {
		t.Fatal(err)
	}
	got, err := w.db.ProbeMalwareMembers(ctx, [][32]byte{none, a, b})
	if err != nil {
		t.Fatal(err)
	}
	// Malware only (dup is in both corpora; g1, g2 and u1 are not malware),
	// in sample id order, with the probes' indexes into the hashes asked for.
	want := map[int64][]int{s["m1"]: {1}, s["m2"]: {1, 2}, s["m3"]: {2}, s["dup"]: {1}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, m := range got {
		if i > 0 && got[i-1].SampleID >= m.SampleID {
			t.Errorf("order %+v", got)
		}
		if fmt.Sprint(m.Probes) != fmt.Sprint(want[m.SampleID]) {
			t.Errorf("sample %d probes %v, want %v", m.SampleID, m.Probes, want[m.SampleID])
		}
		if m.SampleID == s["m2"] && (m.Format != "pe" || m.Size != 4096 || m.SHA256 != sha256.Sum256([]byte("m2"))) {
			t.Errorf("m2 %+v", m)
		}
	}
	if got, err := w.db.ProbeMalwareMembers(ctx, nil); err != nil || got != nil {
		t.Errorf("no hashes: %v %v", got, err)
	}
}
