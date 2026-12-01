package rulesets

import (
	"bytes"
	"context"
	"sort"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

// EngineName is the engine row YARA-X rule keys are recorded under.
const EngineName = "yara-x"

// SyncReport is what Sync changed in the ruleset/rule tables. Rule names
// in each list are sorted.
type SyncReport struct {
	Added     []string `json:"added"`
	Changed   []string `json:"changed"` // source_hash differs
	Unchanged int      `json:"unchanged"`
	Deleted   []string `json:"deleted"` // rows removed: the rule is gone from the files
	// OrphanKeys counts the set's rule keys no rule row explains (rules
	// deleted since the last reindex), and OrphanPosted those of them that
	// still have postings, which a reindex drops.
	OrphanKeys   int `json:"orphan_keys"`
	OrphanPosted int `json:"orphan_posted"`
}

// Sync brings the index's ruleset row and rule rows in step with a
// compiled set, in one transaction. Private rules have no rows: they
// never match on their own, so they have no evidence key. Postings are
// not touched; `corpus reindex` acts on what changed.
func Sync(ctx context.Context, db *index.DB, c *Compiled) (SyncReport, error) {
	var rep SyncReport
	err := db.Write(ctx, func(tx *index.Tx) error {
		rep = SyncReport{Added: []string{}, Changed: []string{}, Deleted: []string{}}
		setID, err := tx.UpsertRuleset(ctx, index.Ruleset{Name: c.Set.Name, Role: c.Set.Role, Path: c.Set.Dir, CompiledHash: c.Key[:]})
		if err != nil {
			return err
		}
		engineID, err := tx.EnsureSlotEngine(ctx, EngineName, EngineName, yarax.Version)
		if err != nil {
			return err
		}
		old, err := tx.RulesOf(ctx, setID)
		if err != nil {
			return err
		}
		for _, r := range c.Rules {
			if r.Private {
				continue
			}
			k, err := evidence.YaraKey(c.Set.Name, r.Name)
			if err != nil {
				return err
			}
			keyID, err := tx.EnsureKey(ctx, k, c.Set.Name, engineID)
			if err != nil {
				return err
			}
			prev, existed := old[r.Name]
			delete(old, r.Name)
			row := index.RuleRow{Name: r.Name, SourceHash: r.SourceHash[:], KeyID: keyID, Status: c.Set.Status()}
			if existed && r.LegacyHash != r.SourceHash && bytes.Equal(prev.SourceHash, r.LegacyHash[:]) {
				// An older build's hash of this very text (it covered the
				// name and the meta section too): the rule did not
				// change, so what was indexed for it still holds.
				if err := tx.AdoptRuleHash(ctx, prev.ID, row.SourceHash); err != nil {
					return err
				}
				prev.SourceHash = row.SourceHash
			}
			switch {
			case !existed:
				rep.Added = append(rep.Added, r.Name)
			case !bytes.Equal(prev.SourceHash, row.SourceHash):
				rep.Changed = append(rep.Changed, r.Name)
			case prev.KeyID == keyID && prev.Status == row.Status:
				rep.Unchanged++
				continue
			default:
				rep.Unchanged++
			}
			if err := tx.UpsertRule(ctx, setID, row); err != nil {
				return err
			}
		}
		for name, r := range old {
			if err := tx.DeleteRule(ctx, r.ID); err != nil {
				return err
			}
			rep.Deleted = append(rep.Deleted, name)
		}
		// prod's orphan keys wait for a reindex, which drops them with
		// their postings. Nothing indexes any other set (drafts): a key
		// its rule left would stay for good, so it goes here.
		if c.Set.Name != ProdName {
			if _, _, err := tx.DropOrphanRuleKeys(ctx, c.Set.Name); err != nil {
				return err
			}
		}
		rep.OrphanKeys, rep.OrphanPosted, err = tx.OrphanRuleKeys(ctx, c.Set.Name)
		return err
	})
	sort.Strings(rep.Added)
	sort.Strings(rep.Changed)
	sort.Strings(rep.Deleted)
	return rep, err
}
