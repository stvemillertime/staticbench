package index

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

// TestGoodByOS: a key's goodware files counted per folder, from the
// samples' paths: a sample in two folders counts in each, a file at the
// root is folder "", malware is left out, a lone key answers from its one
// sample, a common key has no split, and with two goodware corpora each
// folder is named after its corpus too.
func TestGoodByOS(t *testing.T) {
	db := openTest(t)
	ids := map[string]int64{}
	keys := map[string]string{}
	var goodID int64
	write(t, db, func(tx *Tx) error {
		var err error
		goodID, err = tx.AddCorpus(ctx, Corpus{Name: "goodware", Polarity: Good, Root: "/good"})
		if err != nil {
			return err
		}
		malID, err := tx.AddCorpus(ctx, Corpus{Name: "malware", Polarity: Mal, Root: "/mal"})
		if err != nil {
			return err
		}
		files := []struct {
			name, path string
			cid        int64
		}{
			{"g1", "w11/a.dll", goodID}, {"g1", "linux/lib/a.so", goodID}, {"g2", "w11/b.dll", goodID},
			{"g3", "top.bin", goodID}, {"m1", "apt/m1.exe", malID},
		}
		for _, f := range files {
			id, ok := ids[f.name]
			if !ok {
				if id, _, err = tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte(f.name)), Size: 1, IngestedGen: 1}); err != nil {
					return err
				}
				ids[f.name] = id
				if err := tx.AddMember(ctx, f.cid, id, f.path, ""); err != nil {
					return err
				}
			}
			if err := tx.UpsertSourceFile(ctx, SourceFile{CorpusID: f.cid, Path: f.path, Size: 1, SampleID: id, Status: StatusOK}); err != nil {
				return err
			}
		}
		for k, on := range map[string][]string{"kA": {"g1", "g2", "m1"}, "kB": {"g1"}, "kC": {"g2", "g3"}} {
			key := feature(t, k)
			keys[k] = key.String()
			kid, err := tx.EnsureKey(ctx, key, "test", 0)
			if err != nil {
				return err
			}
			for _, s := range on {
				if err := tx.Post(ctx, kid, ids[s]); err != nil {
					return err
				}
			}
		}
		return tx.Recompute(ctx, 2, []string{keys["kA"], keys["kB"], keys["kC"]})
	})
	check := func(k string, want []evidence.OSCount) {
		t.Helper()
		got, err := db.GoodByOS(ctx, keys[k])
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("GoodByOS(%s) = %v, %v; want %v", k, got, err, want)
		}
	}
	check("kA", []evidence.OSCount{{OS: "w11", Files: 2}, {OS: "linux", Files: 1}})
	check("kB", []evidence.OSCount{{OS: "linux", Files: 1}, {OS: "w11", Files: 1}}) // lone: g1 alone
	check("kC", []evidence.OSCount{{OS: "", Files: 1}, {OS: "w11", Files: 1}})
	if got, err := db.GoodByOS(ctx, "feature:pe.imphash=nothing"); err != nil || len(got) != 0 {
		t.Errorf("a key not indexed: %v, %v", got, err)
	}
	tot, err := db.GoodOSTotals(ctx)
	if want := []evidence.OSCount{{OS: "w11", Files: 2}, {OS: "", Files: 1}, {OS: "linux", Files: 1}}; err != nil || !reflect.DeepEqual(tot, want) {
		t.Errorf("GoodOSTotals = %v, %v; want %v", tot, err, want)
	}
	if split, err := db.GoodSplits(ctx); err != nil || !split {
		t.Errorf("GoodSplits = %v, %v; want true", split, err)
	}
	folders, err := db.GoodFolders(ctx, []int64{ids["g1"], ids["g2"], ids["m1"]})
	if want := map[int64][]string{ids["g1"]: {"linux", "w11"}, ids["g2"]: {"w11"}}; err != nil || !reflect.DeepEqual(folders, want) {
		t.Errorf("GoodFolders = %v, %v; want %v", folders, err, want)
	}

	// A common key: no postings, no split.
	write(t, db, func(tx *Tx) error {
		_, err := tx.exec(ctx, `INSERT INTO common_key (key_id) SELECT id FROM evidence_key WHERE key = ?`, keys["kA"])
		return err
	})
	if _, err := db.GoodByOS(ctx, keys["kA"]); !errors.Is(err, ErrCommonFolders) {
		t.Errorf("common key: %v", err)
	}

	// A second goodware corpus: every folder is named after its corpus.
	write(t, db, func(tx *Tx) error {
		cid, err := tx.AddCorpus(ctx, Corpus{Name: "extra", Polarity: Good, Root: "/extra"})
		if err != nil {
			return err
		}
		if err := tx.AddMember(ctx, cid, ids["g2"], "win7/b.dll", ""); err != nil {
			return err
		}
		return tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cid, Path: "win7/b.dll", Size: 1, SampleID: ids["g2"], Status: StatusOK})
	})
	check("kC", []evidence.OSCount{{OS: "extra/win7", Files: 1}, {OS: "goodware", Files: 1}, {OS: "goodware/w11", Files: 1}})
}

// TestGoodSplits: goodware in one folder, or all at its corpus's root,
// has no split by folder; a second folder, or a second goodware corpus,
// makes one. Malware's folders do not count.
func TestGoodSplits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string // "corpus:path"
		want  bool
	}{
		{"no goodware", []string{"mal:apt/a.exe", "mal:crime/b.exe"}, false},
		{"flat", []string{"good:a.dll", "good:b.dll", "mal:apt/a.exe", "mal:crime/b.exe"}, false},
		{"one folder", []string{"good:all/win/a.dll", "good:all/linux/b.so"}, false},
		{"two folders", []string{"good:win/a.dll", "good:linux/b.so"}, true},
		{"a folder and the root", []string{"good:win/a.dll", "good:b.so"}, true},
		{"two flat corpora", []string{"good:a.dll", "extra:b.so"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openTest(t)
			write(t, db, func(tx *Tx) error {
				cids := map[string]int64{}
				for _, c := range []Corpus{{Name: "good", Polarity: Good, Root: "/good"}, {Name: "extra", Polarity: Good, Root: "/extra"}, {Name: "mal", Polarity: Mal, Root: "/mal"}} {
					id, err := tx.AddCorpus(ctx, c)
					if err != nil {
						return err
					}
					cids[c.Name] = id
				}
				for _, p := range tc.paths {
					corpus, path, _ := strings.Cut(p, ":")
					id, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte(p)), Size: 1, IngestedGen: 1})
					if err != nil {
						return err
					}
					if err := tx.AddMember(ctx, cids[corpus], id, path, ""); err != nil {
						return err
					}
					if err := tx.UpsertSourceFile(ctx, SourceFile{CorpusID: cids[corpus], Path: path, Size: 1, SampleID: id, Status: StatusOK}); err != nil {
						return err
					}
				}
				return nil
			})
			got, err := db.GoodSplits(ctx)
			if err != nil || got != tc.want {
				t.Errorf("GoodSplits = %v, %v; want %v", got, err, tc.want)
			}
			tot, err := db.GoodOSTotals(ctx)
			if err != nil || (len(tot) > 1) != got {
				t.Errorf("GoodOSTotals = %v, %v: its folders disagree with GoodSplits %v", tot, err, got)
			}
		})
	}
}
