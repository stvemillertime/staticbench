package index

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// Publishing a rule indexes
// one rule across the corpora without a full reindex: the promotion's
// gating test already scanned both corpora with the rule, so its hits are
// posted directly when nothing the hits depend on changed since the test
// started. These are the index's side of it.

// CorpusStamp says which corpus contents a scan saw: the newest
// generation, how many generations were open (an ingest, removal or
// analyze in flight) and how many corpus memberships there were. Two
// equal stamps mean no ingest, removal, analyze pass or
// reference registration happened in between.
type CorpusStamp struct {
	Gen     int64 `json:"gen"`
	Open    int   `json:"open"`
	Members int64 `json:"members"`
}

func (s CorpusStamp) String() string {
	return fmt.Sprintf("gen %d (%d open), %d memberships", s.Gen, s.Open, s.Members)
}

// CorpusStamp reads the current stamp in one read transaction.
func (db *DB) CorpusStamp(ctx context.Context) (CorpusStamp, error) {
	var s CorpusStamp
	tx, err := db.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(gen), 0), count(*) FILTER (WHERE finished IS NULL) FROM generation`).
		Scan(&s.Gen, &s.Open); err != nil {
		return s, err
	}
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM corpus_member`).Scan(&s.Members)
	return s, err
}

// KeySamples lists the samples a key is posted on.
func (t *Tx) KeySamples(ctx context.Context, keyID int64) (map[int64]bool, error) {
	s, err := t.stmt(ctx, `SELECT sample_id FROM posting WHERE key_id = ?`)
	if err != nil {
		return nil, err
	}
	rows, err := s.QueryContext(ctx, keyID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// MarkRuleIndexed records that one rule's postings were built from its
// current source (MarkRulesIndexed for a single rule).
func (t *Tx) MarkRuleIndexed(ctx context.Context, ruleset, name string) error {
	_, err := t.exec(ctx, `UPDATE rule SET indexed_hash = source_hash
		WHERE ruleset_id = (SELECT id FROM ruleset WHERE name = ?) AND name = ?`, ruleset, name)
	return err
}

// ScanTargetsByID looks samples up by id for an explicit scan plan (the
// publish step's samples the gating test did not cover), in id order.
// Unknown ids are left out.
func (db *DB) ScanTargetsByID(ctx context.Context, ids []int64) ([]ScanTarget, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := db.r.QueryContext(ctx, `SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), s.ingested_gen,
		  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id), 0),
		  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member m JOIN corpus c ON c.id = m.corpus_id WHERE m.sample_id = s.id), 0)
		FROM sample s WHERE s.id IN (SELECT value FROM json_each(?)) ORDER BY s.id`, string(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ScanTarget
	for rows.Next() {
		var t ScanTarget
		var sha []byte
		if err := rows.Scan(&t.ID, &sha, &t.Size, &t.Format, &t.Gen, &t.Mal, &t.Good); err != nil {
			return nil, err
		}
		copy(t.SHA256[:], sha)
		out = append(out, t)
	}
	return out, rows.Err()
}
