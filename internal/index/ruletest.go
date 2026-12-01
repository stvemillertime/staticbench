package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"staticbench/internal/evidence"
)

// Reads and one write for the wizard's corpus test.
// The test's own matches are never written: they stay in
// memory, like every corpus scan's.

// RuleOverlap is how a published rule's indexed malware matches overlap a
// tested rule's true positives.
type RuleOverlap struct {
	Key    string // yara:prod/<rule>
	Shared int    // TP files the published rule also matches
	Theirs int    // malware files the published rule matches
}

// RuleOverlaps lists every rule of the set (yara:<set>/…) posted on at
// least one of the given malware sample ids. A key no rule has any more
// (a deleted rule's, until a reindex drops it) is not a rule and is left
// out: a rule is never redundant with one that is gone. Each comes with
// how many of them it matches and its own malware total, largest overlap
// first.
func (db *DB) RuleOverlaps(ctx context.Context, set string, tp []int64) ([]RuleOverlap, error) {
	if len(tp) == 0 {
		return nil, nil
	}
	ids, err := json.Marshal(tp)
	if err != nil {
		return nil, err
	}
	lo := "yara:" + set + "/"
	hi := "yara:" + set + "0" // '0' sorts right after '/'
	rows, err := db.r.QueryContext(ctx, `
WITH tp AS MATERIALIZED (SELECT DISTINCT value AS id FROM json_each(?1)),
  shared AS (
    SELECT p.key_id, count(*) AS n FROM tp JOIN posting p ON p.sample_id = tp.id
    JOIN evidence_key ek ON ek.id = p.key_id AND ek.key >= ?2 AND ek.key < ?3
    WHERE EXISTS (SELECT 1 FROM rule r WHERE r.key_id = p.key_id)
    GROUP BY p.key_id),
  mal AS MATERIALIZED (
    SELECT DISTINCT cm.sample_id FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE c.polarity = 'mal')
SELECT ek.key, shared.n,
  (SELECT count(*) FROM posting p JOIN mal ON mal.sample_id = p.sample_id WHERE p.key_id = shared.key_id)
FROM shared JOIN evidence_key ek ON ek.id = shared.key_id
ORDER BY shared.n DESC, ek.key`, string(ids), lo, hi)
	if err != nil {
		return nil, fmt.Errorf("index: rule overlaps: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RuleOverlap
	for rows.Next() {
		var o RuleOverlap
		if err := rows.Scan(&o.Key, &o.Shared, &o.Theirs); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ReferencesCorpus is the corpus that holds reference binaries found in
// neither corpus. Its polarity is unknown,
// so prevalence, pivot polarity and default corpus scans leave it out.
const ReferencesCorpus = "references"

// ScanTargetsBySHA256 looks samples up by sha256 for an explicit scan
// plan (the wizard test's references). Unknown sha256s are left out.
func (db *DB) ScanTargetsBySHA256(ctx context.Context, shas []evidence.BufferID) ([]ScanTarget, error) {
	var out []ScanTarget
	for _, sha := range shas {
		s, err := db.SampleBySHA256(ctx, sha)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		t := ScanTarget{ID: s.ID, SHA256: s.SHA256, Size: s.Size, Format: s.Format, Gen: s.IngestedGen}
		err = db.r.QueryRowContext(ctx, `SELECT
			  coalesce(max(c.polarity = 'mal'), 0), coalesce(max(c.polarity = 'good'), 0)
			FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = ?`, s.ID).Scan(&t.Mal, &t.Good)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// AddReference registers a stored sample in the references corpus unless
// some corpus already holds it, creating the corpus (root: the given
// folder, which ingest would walk and find empty) on first use. It
// returns whether a membership was added. The caller puts the bytes in
// the store first.
func (db *DB) AddReference(ctx context.Context, s Sample, root string, now time.Time) (added bool, err error) {
	err = db.Write(ctx, func(tx *Tx) error {
		var n int
		row, err := tx.queryRow(ctx, `SELECT count(*) FROM sample s JOIN corpus_member m ON m.sample_id = s.id WHERE s.sha256 = ?`, s.SHA256[:])
		if err != nil {
			return err
		}
		if err := row.Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		var cid int64
		row, err = tx.queryRow(ctx, `SELECT id FROM corpus WHERE name = ?`, ReferencesCorpus)
		if err != nil {
			return err
		}
		switch err := row.Scan(&cid); {
		case errors.Is(err, sql.ErrNoRows):
			if cid, err = tx.AddCorpus(ctx, Corpus{Name: ReferencesCorpus, Polarity: Unknown, Root: root, Created: now}); err != nil {
				return err
			}
		case err != nil:
			return err
		}
		if s.IngestedGen == 0 {
			row, err := tx.queryRow(ctx, `SELECT coalesce(max(gen), 0) FROM generation`)
			if err != nil {
				return err
			}
			if err := row.Scan(&s.IngestedGen); err != nil {
				return err
			}
		}
		id, _, err := tx.InsertSample(ctx, s)
		if err != nil {
			return err
		}
		added, err = tx.AddMembership(ctx, cid, id, "wizard reference", "")
		return err
	})
	return added, err
}
