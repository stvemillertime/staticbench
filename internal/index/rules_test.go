package index

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"staticbench/internal/evidence"
)

func TestRuleTables(t *testing.T) {
	db := openTest(t)
	var setID, keyA, keyB int64
	write(t, db, func(tx *Tx) error {
		var err error
		if setID, err = tx.UpsertRuleset(ctx, Ruleset{Name: "prod", Role: RoleProd, Path: "/p", CompiledHash: []byte{1}}); err != nil {
			return err
		}
		eng, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil {
			return err
		}
		ka, _ := evidence.YaraKey("prod", "A")
		kb, _ := evidence.YaraKey("prod", "B")
		if keyA, err = tx.EnsureKey(ctx, ka, "prod", eng); err != nil {
			return err
		}
		if keyB, err = tx.EnsureKey(ctx, kb, "prod", eng); err != nil {
			return err
		}
		for _, r := range []RuleRow{{Name: "A", SourceHash: []byte{0xa}, KeyID: keyA, Status: StatusPublished}, {Name: "B", SourceHash: []byte{0xb}, KeyID: keyB, Status: StatusPublished}} {
			if err := tx.UpsertRule(ctx, setID, r); err != nil {
				return err
			}
		}
		sid, _, err := tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte("s")), Size: 1, IngestedGen: 1})
		if err != nil {
			return err
		}
		return tx.Post(ctx, keyB, sid)
	})
	write(t, db, func(tx *Tx) error {
		// Re-upserting updates in place; the id is stable.
		id, err := tx.UpsertRuleset(ctx, Ruleset{Name: "prod", Role: RoleProd, Path: "/p2", CompiledHash: []byte{2}})
		if err != nil || id != setID {
			t.Fatalf("re-upsert id %d, %v", id, err)
		}
		if err := tx.UpsertRule(ctx, setID, RuleRow{Name: "A", SourceHash: []byte{0xaa}, KeyID: keyA, Status: StatusPublished}); err != nil {
			return err
		}
		rows, err := tx.RulesOf(ctx, setID)
		if err != nil {
			return err
		}
		if len(rows) != 2 || !bytes.Equal(rows["A"].SourceHash, []byte{0xaa}) || rows["B"].KeyID != keyB {
			t.Fatalf("rows %+v", rows)
		}
		if k, p, err := tx.OrphanRuleKeys(ctx, "prod"); err != nil || k != 0 || p != 0 {
			t.Fatalf("orphans before delete %d/%d, %v", k, p, err)
		}
		if err := tx.DeleteRule(ctx, rows["B"].ID); err != nil {
			return err
		}
		if k, p, err := tx.OrphanRuleKeys(ctx, "prod"); err != nil || k != 1 || p != 1 {
			t.Fatalf("orphans after delete %d/%d, %v", k, p, err)
		}
		if k, _, err := tx.OrphanRuleKeys(ctx, "drafts"); err != nil || k != 0 {
			t.Fatalf("drafts orphans %d, %v", k, err)
		}
		return nil
	})
	rs, err := db.RulesetByName(ctx, "prod")
	if err != nil || rs.Path != "/p2" || !bytes.Equal(rs.CompiledHash, []byte{2}) {
		t.Fatalf("RulesetByName %+v, %v", rs, err)
	}
	if err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.UpsertRuleset(ctx, Ruleset{Name: "x", Role: "bogus", Path: "/x"})
		return err
	}); err == nil {
		t.Fatal("bad role accepted")
	}
}

// TestRenameRuleKey: a renamed rule keeps its key id, so its postings are
// the new name's with no scan, and the old key is not a key any more.
func TestRenameRuleKey(t *testing.T) {
	db := openTest(t)
	var keyA, sid int64
	write(t, db, func(tx *Tx) error {
		setID, err := tx.UpsertRuleset(ctx, Ruleset{Name: "prod", Role: RoleProd, Path: "/p", CompiledHash: []byte{1}})
		if err != nil {
			return err
		}
		eng, err := tx.EnsureEngine(ctx, "yara-x", "1.23.0")
		if err != nil {
			return err
		}
		for _, n := range []string{"A", "B"} {
			k, _ := evidence.YaraKey("prod", n)
			id, err := tx.EnsureKey(ctx, k, "prod", eng)
			if err != nil {
				return err
			}
			if n == "A" {
				keyA = id
			}
			if err := tx.UpsertRule(ctx, setID, RuleRow{Name: n, SourceHash: []byte{0xa}, KeyID: id, Status: StatusPublished}); err != nil {
				return err
			}
		}
		if sid, _, err = tx.InsertSample(ctx, Sample{SHA256: sha256.Sum256([]byte("s")), Size: 1, IngestedGen: 1}); err != nil {
			return err
		}
		if err := tx.Post(ctx, keyA, sid); err != nil {
			return err
		}
		return tx.MarkRuleIndexed(ctx, "prod", "A")
	})
	write(t, db, func(tx *Tx) error {
		if _, err := tx.RenameRuleKey(ctx, "prod", "A", "B"); err == nil {
			t.Error("renamed onto another rule")
		}
		if ok, err := tx.RenameRuleKey(ctx, "prod", "Nope", "C"); err != nil || ok {
			t.Errorf("a rule the set does not have: %v, %v", ok, err)
		}
		ok, err := tx.RenameRuleKey(ctx, "prod", "A", "A2")
		if err != nil || !ok {
			t.Fatalf("rename: %v, %v", ok, err)
		}
		ids, _, err := tx.ResolveKeys(ctx, []string{"yara:prod/A", "yara:prod/A2"})
		if err != nil {
			return err
		}
		if _, old := ids["yara:prod/A"]; old || ids["yara:prod/A2"] != keyA {
			t.Errorf("keys after the rename: %v, want A2 = %d only", ids, keyA)
		}
		have, err := tx.KeySamples(ctx, keyA)
		if err != nil || !have[sid] {
			t.Errorf("the posting did not stay: %v, %v", have, err)
		}
		if n, err := tx.ChangedRules(ctx, "prod"); err != nil || n != 1 { // B was never indexed
			t.Errorf("changed rules = %d, %v; the renamed rule must stay indexed", n, err)
		}
		if k, _, err := tx.OrphanRuleKeys(ctx, "prod"); err != nil || k != 0 {
			t.Errorf("orphans = %d, %v", k, err)
		}
		return nil
	})
}
