package index

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"staticbench/internal/evidence"
)

// Rule-set roles (ruleset.role) and rule statuses (rule.status), as the
// schema's CHECK constraints allow them.
const (
	RoleProd   = "prod"
	RoleDrafts = "drafts"

	StatusDraft     = "draft"
	StatusPublished = "published"
)

// Ruleset is a row of the ruleset table.
type Ruleset struct {
	ID           int64
	Name         string
	Role         string
	Path         string
	CompiledHash []byte // the compiled-rules cache key
}

// RuleRow is a row of the rule table.
type RuleRow struct {
	ID         int64
	Name       string
	SourceHash []byte
	KeyID      int64
	Status     string
}

// UpsertRuleset adds or updates a rule set by name and returns its id.
func (t *Tx) UpsertRuleset(ctx context.Context, rs Ruleset) (int64, error) {
	row, err := t.queryRow(ctx, `INSERT INTO ruleset (name, role, path, compiled_hash) VALUES (?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET role = excluded.role, path = excluded.path, compiled_hash = excluded.compiled_hash
		RETURNING id`, rs.Name, rs.Role, rs.Path, nullBytes(rs.CompiledHash))
	if err != nil {
		return 0, err
	}
	var id int64
	return id, row.Scan(&id)
}

// RulesOf returns a rule set's rule rows by name.
func (t *Tx) RulesOf(ctx context.Context, rulesetID int64) (map[string]RuleRow, error) {
	s, err := t.stmt(ctx, `SELECT id, name, source_hash, key_id, status FROM rule WHERE ruleset_id = ?`)
	if err != nil {
		return nil, err
	}
	rows, err := s.QueryContext(ctx, rulesetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RuleRow{}
	for rows.Next() {
		var r RuleRow
		var key sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Name, &r.SourceHash, &key, &r.Status); err != nil {
			return nil, err
		}
		r.KeyID = key.Int64
		out[r.Name] = r
	}
	return out, rows.Err()
}

// UpsertRule adds or updates a rule by (ruleset, name).
func (t *Tx) UpsertRule(ctx context.Context, rulesetID int64, r RuleRow) error {
	_, err := t.exec(ctx, `INSERT INTO rule (ruleset_id, name, source_hash, key_id, status) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (ruleset_id, name) DO UPDATE SET source_hash = excluded.source_hash,
			key_id = excluded.key_id, status = excluded.status`,
		rulesetID, r.Name, r.SourceHash, nullInt(r.KeyID), r.Status)
	return err
}

// AdoptRuleHash gives a rule row a new source hash for the same rule
// text: a rule that was indexed under the old hash is indexed under the
// new one.
func (t *Tx) AdoptRuleHash(ctx context.Context, id int64, hash []byte) error {
	_, err := t.exec(ctx, `UPDATE rule SET indexed_hash = CASE WHEN indexed_hash = source_hash THEN ?1 ELSE indexed_hash END,
		source_hash = ?1 WHERE id = ?2`, hash, id)
	return err
}

// DeleteRule deletes a rule row. Its evidence key and postings stay until
// the rule set is reindexed (see OrphanRuleKeys).
func (t *Tx) DeleteRule(ctx context.Context, id int64) error {
	_, err := t.exec(ctx, `DELETE FROM rule WHERE id = ?`, id)
	return err
}

// OrphanRuleKeys counts the YARA-X evidence keys of a rule set that no rule
// row explains any more, and how many of them still have postings: the
// rules deleted since the set was last indexed. A reindex drops their
// postings.
func (t *Tx) OrphanRuleKeys(ctx context.Context, ruleset string) (keys, posted int, err error) {
	row, err := t.queryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM posting p WHERE p.key_id = k.id))
		FROM evidence_key k
		WHERE k.kind = ? AND k.source = ? AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = k.id)`,
		int(evidence.KindYaraRule), ruleset)
	if err != nil {
		return 0, 0, err
	}
	err = row.Scan(&keys, &posted)
	return keys, posted, err
}

// RulesetByName reads a rule set row.
func (db *DB) RulesetByName(ctx context.Context, name string) (Ruleset, error) {
	var rs Ruleset
	err := db.r.QueryRowContext(ctx, `SELECT id, name, role, path, compiled_hash FROM ruleset WHERE name = ?`, name).
		Scan(&rs.ID, &rs.Name, &rs.Role, &rs.Path, &rs.CompiledHash)
	if errors.Is(err, sql.ErrNoRows) {
		return rs, fmt.Errorf("%w: ruleset %q", ErrNotFound, name)
	}
	return rs, err
}

// RenameRuleKey gives a rule of a rule set a new name: its rule row and
// its evidence key (yara:<set>/<name>) take it. The key keeps its id, so
// its postings and prevalence are the renamed rule's with no scan. ok is
// false when the set has no row for the rule (it was never synced): there
// is nothing to rename. A rule or a key that already has the new name is
// an error.
func (t *Tx) RenameRuleKey(ctx context.Context, ruleset, was, name string) (ok bool, err error) {
	oldKey, err := evidence.YaraKey(ruleset, was)
	if err != nil {
		return false, err
	}
	newKey, err := evidence.YaraKey(ruleset, name)
	if err != nil {
		return false, err
	}
	row, err := t.queryRow(ctx, `SELECT r.id, r.key_id FROM rule r JOIN ruleset s ON s.id = r.ruleset_id WHERE s.name = ? AND r.name = ?`, ruleset, was)
	if err != nil {
		return false, err
	}
	var ruleID int64
	var key sql.NullInt64
	if err := row.Scan(&ruleID, &key); errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	row, err = t.queryRow(ctx, `SELECT count(*) FROM rule r JOIN ruleset s ON s.id = r.ruleset_id WHERE s.name = ? AND r.name = ?`, ruleset, name)
	if err != nil {
		return false, err
	}
	var n int
	if err := row.Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, fmt.Errorf("index: %s already has a rule %s", ruleset, name)
	}
	if _, taken, err := keyID(ctx, t.tx, newKey.String()); err != nil {
		return false, err
	} else if taken {
		return false, fmt.Errorf("index: the key %s is already there", newKey)
	}
	if _, err := t.exec(ctx, `UPDATE rule SET name = ? WHERE id = ?`, name, ruleID); err != nil {
		return false, err
	}
	if !key.Valid {
		return true, nil
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM key_hash WHERE h = ? AND id = ?`, []any{H64(oldKey.String()), key.Int64}},
		{`UPDATE evidence_key SET key = ? WHERE id = ?`, []any{newKey.String(), key.Int64}},
		{`INSERT INTO key_hash (h, id) VALUES (?, ?)`, []any{H64(newKey.String()), key.Int64}},
	} {
		if _, err := t.exec(ctx, q.sql, q.args...); err != nil {
			return false, err
		}
	}
	return true, nil
}
